"""Remove recognized AI records from PNG metadata and copy the raster chunks verbatim."""
import struct
import zlib

from image_metadata import FIELD_LIMIT, PNG, TOTAL_LIMIT
from strip_fields import clean_exif, clean_field, clean_xmp


def _clean_profile(name, value):
    # ImageMagick encodes these profiles as a byte length followed by hex rows.
    lines = value.strip().splitlines()
    if len(lines) < 3:
        raise ValueError("Incomplete PNG raw profile.")
    profile = bytes.fromhex(b"".join(lines[2:]).decode("ascii"))
    if int(lines[1]) != len(profile):
        raise ValueError("Incorrect PNG raw profile length.")
    cleaned = clean_exif(profile) if name.endswith("exif") else clean_xmp(profile)
    if cleaned == profile:
        return value
    if cleaned is None:
        return None
    rows = [cleaned[i:i + 36].hex().encode("ascii") for i in range(0, len(cleaned), 36)]
    return b"\n" + lines[0] + b"\n" + str(len(cleaned)).encode("ascii") + b"\n" + b"\n".join(rows) + b"\n"


def _clean_text(kind, payload, budget):
    key, data = payload.split(b"\0", 1)
    if not 1 <= len(key) <= 79:
        raise ValueError("Invalid PNG text keyword.")
    name = key.decode("latin-1")
    compressed = False
    if kind == b"zTXt":
        if data[:1] != b"\0":
            raise ValueError("Unknown PNG text compression.")
        compressed, data = True, data[1:]
    elif kind == b"iTXt":
        if len(data) < 2 or data[0] not in (0, 1) or data[1] != 0:
            raise ValueError("Invalid PNG international text header.")
        compressed = bool(data[0])
        _, _, data = data[2:].split(b"\0", 2)
    prefix = payload[:len(payload) - len(data)]
    if compressed:
        decoder = zlib.decompressobj()
        try:
            data = decoder.decompress(data, min(budget, FIELD_LIMIT) + 1)
        except zlib.error as exc:
            raise ValueError("Invalid compressed PNG metadata.") from exc
        if not decoder.eof or decoder.unused_data:
            raise ValueError("Incomplete or oversized compressed PNG metadata.")
    if len(data) > budget:
        raise ValueError("PNG text exceeds the metadata inspection limit.")
    lower = name.casefold()
    if lower in ("raw profile type exif", "raw profile type xmp"):
        cleaned = _clean_profile(lower, data)
    elif lower == "xml:com.adobe.xmp":
        cleaned = clean_xmp(data)
    else:
        value = data.decode("utf-8" if kind == b"iTXt" else "latin-1")
        cleaned = None if clean_field("PNG:" + name, value) else data
    if cleaned == data:
        return payload, len(data)
    if cleaned is None:
        return None, len(data)
    return prefix + (zlib.compress(cleaned) if compressed else cleaned), len(data)


def strip_png(data: bytes, *, remove_credentials=True) -> bytes:
    """Rewrite only AI metadata chunks. Preserve all frames and compression."""
    if not data.startswith(PNG):
        raise ValueError("Invalid PNG signature.")
    view = memoryview(data)
    parts = []
    start = len(PNG)
    unchanged_start = 0
    text_budget = TOTAL_LIMIT
    seen_image = False
    for _ in range(1_000_000):
        if start + 12 > len(data):
            raise ValueError("Missing or incomplete PNG chunk.")
        length, kind = struct.unpack_from(">I4s", data, start)
        end = start + 12 + length
        if end > len(data):
            raise ValueError("Truncated PNG chunk.")
        if start == len(PNG) and (kind != b"IHDR" or length != 13):
            raise ValueError("Invalid PNG header.")
        if zlib.crc32(view[start + 4:end - 4]) != struct.unpack_from(">I", data, end - 4)[0]:
            raise ValueError("PNG chunk checksum mismatch.")
        if kind == b"IDAT":
            seen_image = True
        if kind == b"IEND":
            if not seen_image or length or end != len(data):
                raise ValueError("Invalid PNG end chunk or trailing data.")
            return b"".join([*parts, view[unchanged_start:]]) if parts else data

        if kind == b"caBX" and remove_credentials:
            cleaned = None
        elif kind in (b"tEXt", b"zTXt", b"iTXt", b"eXIf"):
            if length > FIELD_LIMIT:
                raise ValueError("PNG metadata chunk exceeds the inspection limit.")
            payload = data[start + 8:end - 4]
            if kind == b"eXIf":
                cleaned, inspected = clean_exif(payload), length
            else:
                cleaned, inspected = _clean_text(kind, payload, text_budget)
            text_budget -= inspected
            if text_budget < 0:
                raise ValueError("PNG metadata exceeds the inspection limit.")
            if cleaned == payload:
                start = end
                continue
        else:
            start = end
            continue
        parts.append(view[unchanged_start:start])
        if cleaned is not None:
            chunk = kind + cleaned
            parts.append(struct.pack(">I", len(cleaned)) + chunk + struct.pack(">I", zlib.crc32(chunk)))
        unchanged_start = start = end
    raise ValueError("PNG chunk count exceeds the inspection limit.")
