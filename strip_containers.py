"""Lossless metadata edits for JPEG and RIFF WebP images."""
import hashlib
import re
import struct
from xml.dom import minidom, Node

from image_metadata import EXTENDED_XMP, FIELD_LIMIT, JUMBF_STORE_UUID, XMP_PREFIX, decode_text
from strip_fields import clean_exif, clean_field, clean_xmp


def strip_webp(data, remove_credentials=True):
    if data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        raise ValueError("Invalid WebP signature.")
    end = int.from_bytes(data[4:8], "little") + 8
    if end != len(data):
        raise ValueError("Invalid WebP container length.")
    out = bytearray(data[:12])
    pos = 12
    vp8x = None
    kept = set()
    while pos < end:
        if pos + 8 > end:
            raise ValueError("Truncated WebP chunk header.")
        kind, size = struct.unpack_from("<4sI", data, pos)
        payload_end = pos + 8 + size
        next_pos = payload_end + size % 2
        if next_pos > end:
            raise ValueError("Truncated WebP chunk.")
        if kind == b"VP8X":
            if size != 10 or vp8x is not None:
                raise ValueError("Invalid extended WebP header.")
            vp8x = len(out) + 8
        if kind == b"C2PA" and remove_credentials:
            pass
        elif kind in (b"XMP ", b"EXIF"):
            if size > FIELD_LIMIT:
                raise ValueError("WebP metadata is too large to inspect.")
            original = data[pos + 8:payload_end]
            changed = (clean_xmp if kind == b"XMP " else clean_exif)(original)
            if changed is not None:
                kept.add(kind)
                if changed == original:
                    out.extend(data[pos:next_pos])
                else:
                    out.extend(struct.pack("<4sI", kind, len(changed)))
                    out.extend(changed)
                    if len(changed) % 2:
                        out.append(0)
        else:
            kept.add(kind)
            out.extend(memoryview(data)[pos:next_pos])
        pos = next_pos
    if not kept.intersection((b"VP8 ", b"VP8L", b"ANMF")):
        raise ValueError("Missing WebP image data.")
    if vp8x is not None:
        for kind, flag in ((b"XMP ", 4), (b"EXIF", 8)):
            if kind not in kept:
                out[vp8x] &= ~flag
    out[4:8] = (len(out) - 8).to_bytes(4, "little")
    return bytes(out)


def _jpeg_metadata(data):
    """Yield metadata ranges; skip entropy-coded bytes and restart markers."""
    if not data.startswith(b"\xff\xd8"):
        raise ValueError("Invalid JPEG signature.")
    pos = 2
    saw_scan = False
    while pos < len(data):
        start = pos
        while pos < len(data) and data[pos] == 255:
            pos += 1
        if start == pos or pos >= len(data):
            raise ValueError("Invalid JPEG marker.")
        marker = data[pos]
        pos += 1
        if marker == 0xd9:
            if not saw_scan:
                raise ValueError("Missing JPEG scan.")
            return
        if marker == 1 or 0xd0 <= marker <= 0xd7:
            continue
        if pos + 2 > len(data):
            raise ValueError("Missing JPEG segment length.")
        size = int.from_bytes(data[pos:pos + 2], "big")
        end = pos + size
        if size < 2 or end > len(data):
            raise ValueError("Invalid JPEG segment length.")
        if marker in (0xe1, 0xe2, 0xeb, 0xed, 0xfe):
            yield pos - 2, end, marker, data[pos + 2:end]
        pos = end
        if marker == 0xda:
            saw_scan = True
            match = _SCAN_END.search(data, pos)
            if not match:
                raise ValueError("Truncated JPEG scan.")
            pos = match.start()
    raise ValueError("Missing JPEG end marker.")


_SCAN_END = re.compile(b"\xff[\x01-\xcf\xd8-\xfe]")
_PHOTOSHOP = b"Photoshop 3.0\0"
_IPTC_NAMES = {
    5: "ObjectName", 25: "Keywords", 40: "SpecialInstructions", 65: "OriginatingProgram",
    70: "ProgramVersion", 80: "Byline", 105: "Headline", 110: "Credit",
    115: "Source", 120: "Caption",
}


def clean_iptc(data):
    out = bytearray()
    pos = 0
    while pos < len(data):
        start = pos
        # TIFF LONG fields sometimes pad the complete IPTC stream to four bytes.
        if len(data) - pos < 4 and not any(data[pos:]):
            out.extend(data[pos:])
            break
        if pos + 5 > len(data) or data[pos] != 28:
            raise ValueError("Invalid Photoshop IPTC data.")
        record, tag = data[pos + 1:pos + 3]
        length = int.from_bytes(data[pos + 3:pos + 5], "big")
        pos += 5
        if length & 0x8000:
            count = length & 0x7fff
            if not 1 <= count <= 4 or pos + count > len(data):
                raise ValueError("Invalid extended IPTC length.")
            length = int.from_bytes(data[pos:pos + count], "big")
            pos += count
        end = pos + length
        if end > len(data):
            raise ValueError("Truncated IPTC value.")
        if record != 2 or tag not in _IPTC_NAMES or not clean_field(
            "IPTC:" + _IPTC_NAMES[tag], decode_text(data[pos:end])
        ):
            out.extend(data[start:end])
        pos = end
    return bytes(out)


def clean_photoshop(data):
    pos = 0
    resources = []
    iptc_changed = False
    while pos < len(data):
        if data[pos:pos + 4] != b"8BIM" or pos + 7 > len(data):
            raise ValueError("Unsupported Photoshop image resource layout.")
        start = pos
        code = int.from_bytes(data[pos + 4:pos + 6], "big")
        pos += 7 + data[pos + 6]
        pos += pos % 2
        size = int.from_bytes(data[pos:pos + 4], "big")
        end = pos + 4 + size
        next_pos = end + size % 2
        if next_pos > len(data):
            raise ValueError("Truncated Photoshop image resource.")
        payload = data[pos + 4:end]
        cleaned = payload
        if code == 0x0424:
            cleaned = clean_xmp(payload)
        elif code == 0x0404:
            cleaned = clean_iptc(payload) or None
            iptc_changed |= cleaned != payload
        elif code in (0x0422, 0x0423):
            cleaned = clean_exif(payload)
        if cleaned == payload:
            resources.append((code, data[start:next_pos]))
        elif cleaned is not None:
            resource = data[start:pos] + len(cleaned).to_bytes(4, "big") + cleaned
            resources.append((code, resource + b"\0" * (len(cleaned) % 2)))
        pos = next_pos
    # The optional IPTC checksum applies to the original IPTC block.
    return b"".join(raw for code, raw in resources if not (iptc_changed and code == 0x0425))


def _segment(marker, payload):
    if len(payload) > 65533:
        raise ValueError("Cleaned JPEG metadata exceeds its segment capacity.")
    return bytes((255, marker)) + (len(payload) + 2).to_bytes(2, "big") + payload


def _extended_edits(groups, edits):
    links = {}
    for guid, pieces in groups.items():
        packet = bytearray()
        for offset, size, start, block in sorted(pieces):
            if offset != len(packet) or size != pieces[0][1] or size > FIELD_LIMIT:
                raise ValueError("Invalid extended JPEG XMP layout.")
            packet.extend(block)
        if len(packet) != size:
            raise ValueError("Incomplete extended JPEG XMP.")
        original = bytes(packet)
        cleaned = clean_xmp(original)
        if cleaned == original:
            continue
        # Keep a valid, empty RDF packet when no extended properties remain.
        if cleaned is None:
            cleaned = b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"/>'
        new_guid = hashlib.md5(cleaned, usedforsecurity=False).hexdigest().upper().encode()
        links[guid] = new_guid
        header = EXTENDED_XMP + new_guid + len(cleaned).to_bytes(4, "big")
        cap = 65533 - len(header) - 4
        new_segments = [_segment(0xe1, header + i.to_bytes(4, "big") + cleaned[i:i + cap])
                        for i in range(0, len(cleaned), cap)]
        for _, _, start, _ in pieces:
            edits[start] = b""
        edits[pieces[0][2]] = b"".join(new_segments)
    return links


def _credential_id(payload):
    if not payload.startswith(b"JP") or payload[4:8] != b"\0\0\0\x01" or payload[12:16] != b"jumb":
        return None
    pos = 24 if payload[8:12] == b"\0\0\0\x01" else 16
    if payload[pos + 4:pos + 8] != b"jumd":
        return None
    offset = pos + (16 if payload[pos:pos + 4] == b"\0\0\0\x01" else 8)
    if payload[offset:offset + 16] == JUMBF_STORE_UUID:
        return payload[2:4]


def _relink_xmp(packet, links, linked):
    """Change only xmpNote:HasExtendedXMP values pointing at edited packets."""
    doc = minidom.parseString(packet)
    namespace = "http://ns.adobe.com/xmp/note/"
    prop = "HasExtendedXMP"
    changed = False

    def replacement(text):
        key = text.strip().upper().encode("ascii", errors="replace")
        if key in links:
            linked.add(key)
            return links[key].decode("ascii")
        return None

    for node in doc.getElementsByTagName("*"):
        attr = node.getAttributeNodeNS(namespace, prop)
        if attr is not None:
            value = replacement(attr.value)
            if value:
                attr.value = value
                changed = True
        if node.namespaceURI == namespace and node.localName == prop:
            for child in node.childNodes:
                if child.nodeType in (Node.TEXT_NODE, Node.CDATA_SECTION_NODE):
                    value = replacement(child.data)
                    if value:
                        child.data = value
                        changed = True
    return doc.toxml(encoding="utf-8") if changed else packet


def strip_jpeg(data, remove_credentials=True):
    segments = list(_jpeg_metadata(data))
    creds = {_credential_id(p) for _, _, m, p in segments if m == 0xeb} - {None}
    exifs = [p for _, _, m, p in segments if m == 0xe1 and p.startswith(b"Exif\0\0")]
    extended = {}
    edits = {}
    for start, _, marker, payload in segments:
        if marker == 0xe1 and payload.startswith(EXTENDED_XMP):
            part = payload[len(EXTENDED_XMP):]
            if len(part) < 40 or not re.fullmatch(b"[0-9A-Fa-f]{32}", part[:32]):
                raise ValueError("Invalid extended JPEG XMP header.")
            size, offset = struct.unpack(">II", part[32:40])
            extended.setdefault(part[:32].upper(), []).append((offset, size, start, part[40:]))
    links = _extended_edits(extended, edits)
    linked = set()
    for start, _, marker, payload in segments:
        cleaned = payload
        if marker == 0xe1 and payload.startswith(XMP_PREFIX):
            packet = clean_xmp(payload[len(XMP_PREFIX):])
            if packet is not None and links:
                packet = _relink_xmp(packet, links, linked)
            cleaned = XMP_PREFIX + packet if packet is not None else None
        elif marker == 0xe1 and payload.startswith(b"Exif\0\0"):
            if len(exifs) > 1:
                raise ValueError("Multi-segment JPEG EXIF is unsupported.")
            cleaned = clean_exif(payload)
        elif marker == 0xed and payload.startswith(_PHOTOSHOP):
            body = clean_photoshop(payload[len(_PHOTOSHOP):])
            cleaned = _PHOTOSHOP + body if body else None
        elif marker == 0xfe and clean_field("JPEG:Comment", decode_text(payload)):
            cleaned = None
        elif marker == 0xeb and remove_credentials and payload.startswith(b"JP") and payload[2:4] in creds:
            cleaned = None
        if cleaned != payload:
            edits[start] = _segment(marker, cleaned) if cleaned is not None else b""
    if linked != links.keys():
        raise ValueError("Rewritten extended XMP could not be linked to its main packet.")
    if not edits:
        return data
    if any(m == 0xe2 and p.startswith(b"MPF\0") for _, _, m, p in segments):
        raise ValueError("Lossless metadata editing of multi-picture JPEG is unsupported.")
    parts = []
    previous = 0
    for start, end, _, _ in segments:
        if start in edits:
            parts.extend((memoryview(data)[previous:start], edits[start]))
            previous = end
    parts.append(memoryview(data)[previous:])
    return b"".join(parts)
