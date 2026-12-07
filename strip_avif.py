"""Clean metadata items in still-image AVIF files without re-encoding AV1 data."""
from dataclasses import dataclass
import struct

from image_metadata import BMFF_C2PA_UUID, FIELD_LIMIT
from strip_fields import clean_exif, clean_xmp


def _boxes(data, start, end):
    while start < end:
        if end - start < 8:
            raise ValueError("Truncated AVIF box header.")
        length, kind = struct.unpack_from(">I4s", data, start)
        content = start + 8
        if length == 1:
            if end - content < 8:
                raise ValueError("Truncated AVIF extended box size.")
            length = struct.unpack_from(">Q", data, content)[0]
            content += 8
        elif length == 0:
            length = end - start
        if length < content - start or length > end - start:
            raise ValueError("Invalid AVIF box size.")
        yield kind, start, content, start + length
        start += length


class _Cursor:
    def __init__(self, data, start, end):
        self.data, self.pos, self.end = data, start, end

    def number(self, width):
        if width > self.end - self.pos:
            raise ValueError("Truncated AVIF item table.")
        self.pos += width
        return int.from_bytes(self.data[self.pos-width:self.pos], "big")


def _metadata_items(data, start, end):
    cursor = _Cursor(data, start, end)
    version = cursor.number(4) >> 24
    if version > 1:
        raise ValueError("Unsupported AVIF item info version.")
    count = cursor.number(4 if version else 2)
    items = {}
    for kind, _, payload, stop in _boxes(data, cursor.pos, end):
        if kind != b"infe":
            raise ValueError("Invalid AVIF item info entry.")
        cursor = _Cursor(data, payload, stop)
        version = cursor.number(4) >> 24
        if version not in (2, 3):
            raise ValueError("Unsupported AVIF item descriptor version.")
        item = cursor.number(2 if version == 2 else 4)
        protected = cursor.number(2)
        item_type = cursor.number(4).to_bytes(4, "big")
        if item_type == b"mime":
            mime = data[cursor.pos:stop].split(b"\0")
            if len(mime) < 3:
                raise ValueError("Invalid AVIF MIME descriptor.")
            if mime[1].lower() == b"application/rdf+xml":
                if any(mime[2:]):
                    raise ValueError("Encoded XMP inside AVIF is unsupported.")
                item_type = b"XMP"
        if item_type in (b"XMP", b"Exif"):
            if protected or item in items:
                raise ValueError("Encrypted or duplicate AVIF metadata item.")
            items[item] = item_type
        count -= 1
    if count:
        raise ValueError("Invalid AVIF item info count.")
    return items


@dataclass
class _Extent:
    item: int
    start: int
    end: int
    length_pos: int
    length_width: int
    offset_pos: int
    offset_width: int
    base: int
    method: int


def _locations(data, start, end, stores, idat):
    cursor = _Cursor(data, start, end)
    version = cursor.number(4) >> 24
    if version > 2:
        raise ValueError("Unsupported AVIF location table version.")
    widths, extra = cursor.number(1), cursor.number(1)
    offset_width, length_width = widths >> 4, widths & 15
    base_width, index_width = extra >> 4, (extra & 15) if version else 0
    if max(offset_width, length_width, base_width, index_width) > 8:
        raise ValueError("Invalid AVIF location field width.")
    extents = []
    for _ in range(cursor.number(4 if version == 2 else 2)):
        item = cursor.number(4 if version == 2 else 2)
        method = cursor.number(2) if version else 0
        if cursor.number(2) or method not in (0, 1) or (method == 1 and idat is None):
            raise ValueError("External or derived AVIF item storage is unsupported.")
        base = cursor.number(base_width)
        for _ in range(cursor.number(2)):
            cursor.number(index_width)
            offset_pos = cursor.pos
            offset = base + cursor.number(offset_width)
            length_pos = cursor.pos
            length = cursor.number(length_width)
            if method == 1:
                offset += idat[0]
            if not length or not any(lo <= offset and offset + length <= hi
                                     for lo, hi in ([idat] if method else stores)):
                raise ValueError("AVIF item extent lies outside local image data.")
            extents.append(_Extent(item, offset, offset + length, length_pos, length_width,
                                   offset_pos, offset_width, base, method))
    if cursor.pos != end:
        raise ValueError("Unexpected data in AVIF location table.")
    return extents


def strip_avif(data: bytes, *, remove_credentials=True) -> bytes:
    boxes = list(_boxes(data, 0, len(data)))
    meta = [(p, e) for k, _, p, e in boxes if k == b"meta"]
    if len(meta) != 1:
        raise ValueError("AVIF stripping requires a single primary metadata box.")
    start, end = meta[0]
    children = list(_boxes(data, start + 4, end))

    def singleton(kind):
        found = [(p, e) for k, _, p, e in children if k == kind]
        if len(found) != 1:
            raise ValueError("Missing or duplicate AVIF item table.")
        return found[0]

    items = _metadata_items(data, *singleton(b"iinf"))
    idats = [(p, e) for k, _, p, e in children if k == b"idat"]
    stores = [(p, e) for k, _, p, e in boxes if k == b"mdat"]
    patches = []
    appended = bytearray()
    if items:
        if len(idats) > 1:
            raise ValueError("Multiple AVIF item data boxes are unsupported.")
        extents = _locations(data, *singleton(b"iloc"), stores, idats[0] if idats else None)
        for item, kind in items.items():
            match = [ext for ext in extents if ext.item == item]
            if len(match) != 1:
                raise ValueError("Fragmented AVIF metadata items are unsupported.")
            ext = match[0]
            size = ext.end - ext.start
            if size > FIELD_LIMIT:
                raise ValueError("AVIF metadata item exceeds the inspection limit.")
            payload = data[ext.start:ext.end]
            if kind == b"Exif":
                offset = 4 + int.from_bytes(payload[:4], "big")
                if offset >= size:
                    raise ValueError("Invalid AVIF TIFF offset.")
                clean = payload[:offset] + clean_exif(payload[offset:])
            else:
                clean = clean_xmp(payload)
                if clean is None:
                    clean = b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"/>'
            if clean == payload:
                continue
            if any(k in (b"moov", b"moof") for k, *_ in boxes):
                raise ValueError("Editing timed AVIF metadata is unsupported.")
            if any(other is not ext and ext.start < other.end and other.start < ext.end for other in extents):
                raise ValueError("AVIF metadata shares storage with another item.")
            if len(clean) >= 1 << (8 * ext.length_width):
                raise ValueError("Cleaned AVIF item exceeds its length field.")
            patches.append((ext.length_pos, len(clean).to_bytes(ext.length_width, "big")))
            if len(clean) <= size:
                patches.append((ext.start, clean.ljust(size, b"\0")))
            else:
                # Append in a separate mdat so no existing image offsets move.
                if ext.method or data[boxes[-1][1]:boxes[-1][1]+4] == b"\0" * 4:
                    raise ValueError("Cannot expand metadata in this AVIF layout.")
                offset = len(data) + 8 + len(appended) - ext.base
                if not 0 <= offset < 1 << (8 * ext.offset_width):
                    raise ValueError("Expanded AVIF metadata exceeds its offset field.")
                patches.append((ext.offset_pos, offset.to_bytes(ext.offset_width, "big")))
                patches.append((ext.start, bytes(size)))
                appended.extend(clean)
    if remove_credentials:
        for kind, start, payload, end in boxes:
            if kind == b"uuid" and data[payload:payload+16] == BMFF_C2PA_UUID:
                # Keep the box length, including any extended-size header.
                patches.extend([(start + 4, b"free"), (payload, bytes(end - payload))])
    if not patches:
        return data
    result = bytearray(data)
    for pos, value in patches:
        result[pos:pos+len(value)] = value
    if appended:
        result.extend(struct.pack(">I4s", len(appended) + 8, b"mdat"))
        result.extend(appended)
    return bytes(result)
