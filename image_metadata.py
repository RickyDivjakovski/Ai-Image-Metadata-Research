"""Extract descriptive image metadata locally without decoding raster data."""
import os
import struct
import warnings
import zlib

from PIL import ExifTags, Image, IptcImagePlugin

FIELD_LIMIT = 4 * 1024 * 1024
TOTAL_LIMIT = 16 * 1024 * 1024
FILE_LIMIT = 512 * 1024 * 1024
MAX_RECORDS = 4096
PNG = b"\x89PNG\r\n\x1a\n"
XMP_PREFIX = b"http://ns.adobe.com/xap/1.0/\x00"
EXTENDED_XMP = b"http://ns.adobe.com/xmp/extension/\x00"
JUMBF_STORE_UUID = bytes.fromhex("6332706100110010800000aa00389b71")
BMFF_C2PA_UUID = bytes.fromhex("d8fec3d61b0e483c92975828877ec481")


class Records:
    def __init__(self):
        self.fields = []
        self.warnings = []
        self.total = 0

    def warn(self, message):
        if message not in self.warnings:
            self.warnings.append(message)

    def add(self, name, value):
        if isinstance(value, bytes):
            if len(value) > FIELD_LIMIT:
                self.warn("An oversized metadata field was skipped.")
                return
            value = decode_text(value)
        if not isinstance(value, str) or not value:
            return
        if len(value) > FIELD_LIMIT or self.total + len(value) > TOTAL_LIMIT or len(self.fields) >= MAX_RECORDS:
            self.warn("Some metadata exceeded inspection limits.")
            return
        self.total += len(value)
        self.fields.append((name, value.rstrip("\x00")))


def decode_text(data):
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def read_ifd(ifd, source, records, endian="<"):
    # Only read descriptive tags. Camera offsets and binary MakerNotes can be
    # large and do not represent free text or generation records.
    tags = (269, 270, 271, 272, 285, 305, 315, 33432, 37510, 40091, 40092,
            40093, 40094, 40095, 42032, 700)
    for tag in tags:
        if tag not in ifd:
            continue
        value = ifd[tag]
        if tag == 700:
            records.add("XMP", value)
            continue
        if tag in range(40091, 40096) and isinstance(value, (bytes, tuple)):
            if len(value) > FIELD_LIMIT:
                records.warn("An oversized EXIF text field was skipped.")
                continue
            value = bytes(value).decode("utf-16-le", "replace")
        if tag == 37510 and isinstance(value, bytes):
            if value.startswith(b"UNICODE\0"):
                raw = value[8:]
                if raw.startswith((b"\xfe\xff", b"\xff\xfe")):
                    value = raw.decode("utf-16", "replace")
                else:
                    # Some writers always use big-endian Unicode, even in a
                    # little-endian IFD. ASCII-range runs reveal that order.
                    sample = raw[:256]
                    even = sample[0::2].count(0)
                    odd = sample[1::2].count(0)
                    little = endian == "<"
                    if max(even, odd) >= 4 and min(even, odd) == 0:
                        little = odd > even
                    value = raw.decode("utf-16-le" if little else "utf-16-be", "replace")
            elif value.startswith(b"ASCII\0\0\0"):
                value = value[8:]
            elif value.startswith(b"JIS\0\0\0\0\0"):
                value = value[8:].decode("shift_jis", "replace")
            elif value.startswith(b"\0" * 8):
                value = value[8:]
        records.add(source + ":" + ExifTags.TAGS.get(tag, str(tag)), value)


def read_exif(exif, source, records):
    try:
        if isinstance(exif, bytes):
            parsed = Image.Exif()
            parsed.load(exif)
            exif = parsed
        read_ifd(exif, source, records, exif.endian)
        if 34665 in exif:
            read_ifd(exif.get_ifd(34665), "EXIF", records, exif.endian)
    except (OSError, ValueError, TypeError, IndexError, KeyError, SyntaxError, struct.error, OverflowError):
        records.warn("An EXIF directory could not be fully read.")


def png_text(kind, payload, records):
    key, data = payload.split(b"\0", 1)
    if not 1 <= len(key) <= 79:
        raise ValueError("Invalid PNG keyword")
    encoding = "latin-1"
    compressed = False
    if kind == b"zTXt":
        if data[:1] != b"\0":
            raise ValueError("Unknown compression method")
        compressed, data = True, data[1:]
    elif kind == b"iTXt":
        flag, method = data[:2]
        if method or flag not in (0, 1):
            raise ValueError("Invalid international text header")
        compressed, encoding = bool(flag), "utf-8"
        _, _, data = data[2:].split(b"\0", 2)
    if compressed:
        inflater = zlib.decompressobj()
        data = inflater.decompress(data, FIELD_LIMIT + 1)
        if len(data) > FIELD_LIMIT or not inflater.eof:
            raise ValueError("Incomplete or oversized compressed text")
    name = key.decode("latin-1")
    if name.lower() in ("raw profile type exif", "raw profile type xmp"):
        # ImageMagick's PNG profile convention stores a decimal byte count
        # followed by newline-wrapped hexadecimal bytes.
        lines = data.strip().splitlines()
        if len(lines) < 3:
            raise ValueError("Incomplete raw profile")
        count = int(lines[1])
        binary = bytes.fromhex(b"".join(lines[2:]).decode("ascii"))
        if len(binary) != count:
            raise ValueError("Invalid raw profile length")
        if name.lower().endswith("exif"):
            read_exif(binary, "EXIF", records)
        else:
            records.add("XMP", binary)
        return
    field = "XMP" if name.casefold() == "xml:com.adobe.xmp" else "PNG:" + name
    records.add(field, data.decode(encoding))


def read_png(fp, size, records):
    # Walk past IDAT/fdAT by offset. Metadata can legally follow the pixels.
    fp.seek(8)
    seen_image = False
    scanned = 0
    chunks = 0
    while True:
        header = fp.read(8)
        if len(header) != 8:
            raise ValueError("Missing PNG end chunk.")
        length, kind = struct.unpack(">I4s", header)
        end = fp.tell() + length + 4
        if end > size:
            raise ValueError("Truncated PNG chunk.")
        chunks += 1
        if chunks == 1 and (kind != b"IHDR" or length != 13):
            raise ValueError("Invalid PNG header.")
        if chunks > 1_000_000:
            raise ValueError("PNG chunk count exceeds the inspection limit.")
        if kind == b"IEND":
            if length or not seen_image:
                raise ValueError("Incomplete PNG image structure.")
            return
        if kind == b"IDAT":
            seen_image = True
        if kind == b"caBX":
            records.add("C2PA:container", "embedded")
        if kind in (b"tEXt", b"zTXt", b"iTXt", b"eXIf"):
            scanned += length
            if length > FIELD_LIMIT or scanned > TOTAL_LIMIT or records.total >= TOTAL_LIMIT:
                records.warn("Some PNG metadata exceeded inspection limits.")
            else:
                payload = fp.read(length)
                crc = int.from_bytes(fp.read(4), "big")
                if zlib.crc32(payload, zlib.crc32(kind)) != crc:
                    records.warn("A PNG metadata chunk with an invalid checksum was skipped.")
                elif kind == b"eXIf":
                    read_exif(payload, "EXIF", records)
                else:
                    try:
                        png_text(kind, payload, records)
                    except (ValueError, IndexError, zlib.error):
                        records.warn("An invalid or oversized PNG text chunk was skipped.")
        fp.seek(end)


def read_webp(fp, size, records):
    fp.seek(4)
    boundary = int.from_bytes(fp.read(4), "little") + 8
    if boundary > size:
        raise ValueError("Truncated WebP file.")
    fp.seek(12)
    seen_image = False
    chunks = 0
    while fp.tell() < boundary:
        header = fp.read(8)
        if len(header) != 8:
            raise ValueError("Invalid WebP chunk header.")
        kind, length = struct.unpack("<4sI", header)
        end = fp.tell() + length + length % 2
        if end > boundary:
            raise ValueError("Truncated WebP chunk.")
        chunks += 1
        if chunks > 1_000_000:
            raise ValueError("WebP chunk count exceeds the inspection limit.")
        if kind in (b"VP8 ", b"VP8L", b"ANMF"):
            seen_image = True
        if kind == b"C2PA":
            records.add("C2PA:container", "embedded")
        if kind in (b"EXIF", b"XMP "):
            if length > FIELD_LIMIT or records.total >= TOTAL_LIMIT:
                records.warn("Some WebP metadata exceeded inspection limits.")
            elif kind == b"EXIF":
                read_exif(fp.read(length), "EXIF", records)
            else:
                records.add("XMP", fp.read(length))
        fp.seek(end)
    if not seen_image:
        raise ValueError("Missing WebP image chunk.")


def read_jpeg(img, records):
    # Extended XMP can span multiple APP1 segments with explicit offsets.
    extended = {}
    used = 0
    for marker, data in img.applist:
        if marker == "APP11" and data.startswith(b"JP") and data[4:8] == b"\x00\x00\x00\x01":
            # JPEG XT header, first JUMBF superbox and its description box.
            if (data[12:16] == b"jumb" and data[20:24] == b"jumd"
                    and data[24:40] == JUMBF_STORE_UUID):
                records.add("C2PA:container", "embedded")
        elif marker == "COM":
            records.add("JPEG:Comment", data)
        elif marker == "APP1" and data.startswith(XMP_PREFIX):
            records.add("XMP", data[len(XMP_PREFIX):])
        elif marker == "APP1" and data.startswith(EXTENDED_XMP):
            block = data[len(EXTENDED_XMP):]
            used += len(block)
            if len(block) < 40 or used > TOTAL_LIMIT:
                records.warn("An extended XMP packet could not be fully read.")
                continue
            length, offset = struct.unpack(">II", block[32:40])
            if length > FIELD_LIMIT:
                records.warn("An oversized extended XMP packet was skipped.")
                continue
            extended.setdefault((block[:32], length), []).append((offset, block[40:]))
    for (guid, length), pieces in extended.items():
        # Unreferenced extension packets may be stale after an editor rewrite.
        if not any(guid.decode("ascii", "replace").lower() in value.lower()
                   for field, value in records.fields if field == "XMP"):
            records.warn("An unlinked extended XMP packet was skipped.")
            continue
        result = bytearray()
        for offset, piece in sorted(pieces):
            if offset != len(result) or offset + len(piece) > length:
                break
            result.extend(piece)
        else:
            if len(result) == length:
                records.add("XMP", bytes(result))
                continue
        records.warn("An incomplete extended XMP packet was skipped.")
    records.add("XMP", img.info.get("photoshop", {}).get(0x0424))


def read_gif(fp, records):
    def take(count):
        data = fp.read(count)
        if len(data) != count:
            raise ValueError("Truncated GIF block.")
        return data

    def skip_palette(packed):
        if packed & 128:
            fp.seek(3 << ((packed & 7) + 1), os.SEEK_CUR)

    fp.seek(6)
    skip_palette(take(7)[4])
    frames = 0
    blocks = 0
    while True:
        marker = take(1)
        if marker == b";":
            if not frames:
                raise ValueError("Missing GIF image frame.")
            return
        field = None
        if marker == b",":
            frames += 1
            skip_palette(take(9)[8])
            take(1)  # LZW minimum code size
        elif marker == b"!":
            label = take(1)
            if label == b"\xfe":
                field = "GIF:Comment"
            elif label == b"\xff":
                ident = take(take(1)[0])
                if ident == b"XMP DataXMP":
                    field = "XMP"
                elif ident == b"C2PA_GIF\x01\x00\x00":
                    records.add("C2PA:container", "embedded")
        else:
            raise ValueError("Unrecognized GIF block.")
        value = bytearray()
        while True:
            count = take(1)[0]
            if not count:
                break
            blocks += 1
            if blocks > 4_000_000:
                raise ValueError("GIF sub-block count exceeds the inspection limit.")
            if field and len(value) + count + 1 > FIELD_LIMIT:
                records.warn("An oversized GIF metadata field was skipped.")
                field = None
            if field:
                if field == "XMP":
                    value.append(count)  # Length bytes are part of the XMP packet.
                value.extend(take(count))
            else:
                fp.seek(count, os.SEEK_CUR)
        if field == "XMP":
            trailer = b"\x01" + bytes(range(255, -1, -1))
            if not value.endswith(trailer):
                records.warn("A malformed GIF XMP packet was skipped.")
                continue
            del value[-len(trailer):]
        if field:
            records.add(field, bytes(value))


def read_iptc(img, records):
    labels = {5: "ObjectName", 25: "Keywords", 40: "SpecialInstructions",
              65: "OriginatingProgram", 70: "ProgramVersion", 80: "Byline",
              105: "Headline", 110: "Credit", 115: "Source", 120: "Caption"}
    try:
        data = IptcImagePlugin.getiptcinfo(img) or {}
        for tag, label in labels.items():
            values = data.get((2, tag), [])
            for value in values if isinstance(values, list) else [values]:
                records.add("IPTC:" + label, value)
    except (OSError, ValueError, IndexError, KeyError, SyntaxError, struct.error):
        records.warn("An IPTC directory could not be fully read.")


def check_avif_credentials(fp, size, records):
    fp.seek(0)
    for _ in range(1_000_000):
        start = fp.tell()
        if start == size:
            return
        header = fp.read(8)
        if len(header) != 8:
            break
        length, kind = struct.unpack(">I4s", header)
        if length == 1:
            length = int.from_bytes(fp.read(8), "big")
        elif length == 0:
            length = size - start
        end = start + length
        if end <= start or end > size or end < fp.tell():
            break
        if kind == b"uuid" and end - fp.tell() >= 27:
            if fp.read(16) == BMFF_C2PA_UUID:
                fp.read(4)  # FullBox version/flags
                purpose = fp.read(min(9, end - fp.tell())).split(b"\0")[0]
                if purpose in (b"manifest", b"update", b"original"):
                    records.add("C2PA:container", "embedded")
                    return
        fp.seek(end)
    records.warn("AVIF credential boxes could not be fully inspected.")


def read_metadata(path):
    """Return (format, [(qualified field name, text)], scan limitations)."""
    records = Records()
    with open(path, "rb") as fp, warnings.catch_warnings(record=True) as diagnostics:
        size = os.fstat(fp.fileno()).st_size
        if size > FILE_LIMIT:
            raise ValueError("File exceeds the 512 MiB inspection limit.")
        magic = fp.read(12)
        if magic.startswith(PNG):
            fmt = "PNG"
            read_png(fp, size, records)
        elif magic.startswith(b"RIFF") and magic[8:] == b"WEBP":
            fmt = "WEBP"
            read_webp(fp, size, records)
        elif magic.startswith((b"GIF89a", b"GIF87a")):
            fmt = "GIF"
            read_gif(fp, records)
        else:
            fp.seek(0)
            with Image.open(fp, formats=["JPEG", "TIFF", "AVIF"]) as img:
                fmt = img.format
                if fmt == "MPO":
                    fmt = "JPEG"
                    records.warn("Only the primary image in this multi-picture JPEG was inspected.")
                read_exif(img.getexif(), "TIFF" if fmt == "TIFF" else "EXIF", records)
                if fmt == "JPEG":
                    read_jpeg(img, records)
                elif fmt == "AVIF":
                    records.add("XMP", img.info.get("xmp"))
                    check_avif_credentials(fp, size, records)
                if fmt in ("JPEG", "TIFF"):
                    read_iptc(img, records)
                if fmt == "TIFF" and img.is_animated:
                    records.warn("Only the first TIFF page was inspected.")
                if fmt == "TIFF" and 52545 in img.tag_v2:
                    records.add("C2PA:container", "embedded")
        if diagnostics:
            records.warn("The image reader reported a warning. Metadata coverage may be incomplete.")
    return fmt, records.fields, records.warnings
