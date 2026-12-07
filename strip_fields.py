"""Selectively remove metadata fields recognized by the checker."""
from bisect import bisect_left
import json
import struct
from xml.dom import Node, minidom
from xml.parsers.expat import ExpatError

from ai_evidence import classify, IPTC, RDF, TIFF, XMP
from image_metadata import decode_text, FIELD_LIMIT, Records, read_ifd


_FIELD_NORMALIZATION = str.maketrans("", "", "-_ ")
_DEDICATED_FIELDS = {"aipromptinformation", "aipromptwritername", "aisystemused",
                     "aisystemversionused", "aimodel", "aigenerator", "aigenerated",
                     "isaigenerated", "isgeneratedbyai", "invokeaimetadata", "invokeaigraph",
                     "invokeainodemetadata", "invokeaiworkflow", "sdmetadata"}


def clean_field(field, value):
    if isinstance(value, bytes):
        value = decode_text(value)
    name = field.partition(":")[2].casefold().translate(_FIELD_NORMALIZATION)
    if name in _DEDICATED_FIELDS:
        return True
    if name in {"prompt", "workflow"} and isinstance(value, str) and value.lstrip().startswith("{"):
        try:
            graph = json.loads(value)
        except (ValueError, RecursionError):
            graph = None
        if isinstance(graph, dict):
            if name == "prompt" and any(
                isinstance(node, dict) and isinstance(node.get("class_type"), str)
                and isinstance(node.get("inputs"), dict) for node in graph.values()
            ):
                return True
            if name == "workflow" and isinstance(graph.get("nodes"), list) and any(
                isinstance(node, dict) and isinstance(node.get("type"), str) and "id" in node
                for node in graph["nodes"]
            ) and ("links" in graph or "last_node_id" in graph):
                return True
    return bool(classify([(field, value)]))


_RDF = RDF[1:-1]
_XMP_FIELDS = {
    IPTC[1:-1]: {"DigitalSourceType", "AISystemUsed", "AISystemVersionUsed",
                  "AIPromptInformation", "AIPromptWriterName"},
    TIFF[1:-1]: {"Software"},
    XMP[1:-1]: {"CreatorTool"},
    "http://ns.adobe.com/photoshop/1.0/": {"Credit"},
    "http://purl.org/dc/elements/1.1/": {"description"},
}


def _elements(parent):
    return [n for n in parent.childNodes if n.nodeType == Node.ELEMENT_NODE]


def _rdf(node, *names):
    return node.namespaceURI == _RDF and node.localName in names


def _ai_property(node, value):
    if node.namespaceURI == "http://www.w3.org/2000/xmlns/":
        return False
    return (node.localName.casefold().translate(_FIELD_NORMALIZATION) in _DEDICATED_FIELDS
            or (node.localName in _XMP_FIELDS.get(node.namespaceURI, ())
                and clean_field("XMP:" + node.localName, value)))


def _value(node):
    return node.getAttributeNS(_RDF, "resource") or "".join(
        c.data for c in node.childNodes if c.nodeType in (Node.TEXT_NODE, Node.CDATA_SECTION_NODE)
    )


def clean_xmp(data):
    """Preserve prefixes, unrelated properties and RDF list entries."""
    if len(data) > FIELD_LIMIT:
        raise ValueError("XMP packet exceeds the metadata limit.")
    # Reject DTDs before parsing, including UTF-16/32 encoded declarations.
    if b"<!DOCTYPE" in data.replace(b"\x00", b"").upper():
        raise ValueError("Cannot safely rewrite XMP containing a document type.")
    try:
        doc = minidom.parseString(data)
    except (ExpatError, LookupError, ValueError) as error:
        raise ValueError("Cannot rewrite malformed XMP.") from error
    root = doc.documentElement
    subjects = [root] if _rdf(root, "RDF") else [n for n in _elements(root) if _rdf(n, "RDF")]
    changed = False
    for rdf in subjects:
        for desc in _elements(rdf):
            if not _rdf(desc, "Description") or any(
                desc.getAttributeNS(_RDF, key) for key in ("about", "ID", "nodeID")
            ):
                continue
            for attr in list(desc.attributes.values()):
                if _ai_property(attr, attr.value):
                    desc.removeAttributeNode(attr)
                    changed = True
            for prop in _elements(desc):
                if _ai_property(prop, _value(prop)):
                    desc.removeChild(prop)
                    changed = True
                    continue
                for group in _elements(prop):
                    if not _rdf(group, "Bag", "Seq", "Alt"):
                        continue
                    for entry in _elements(group):
                        if _rdf(entry, "li") and _ai_property(prop, _value(entry)):
                            group.removeChild(entry)
                            changed = True
    # A declaration can change encoding during serialization. Use UTF-8
    # explicitly so all names and namespace-qualified values remain readable.
    if changed:
        try:
            return doc.toxml(encoding="utf-8")
        except RecursionError as error:
            raise ValueError("XMP nesting exceeds the rewrite limit.") from error
    return data


# Classic TIFF field types, sizes in bytes per item.
_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2,
          9: 4, 10: 8, 11: 4, 12: 8, 13: 4, 16: 8, 17: 8, 18: 8}
_TEXT_TAGS = {269, 270, 271, 272, 285, 305, 315, 33432, 37510, 40091,
              40092, 40093, 40094, 40095, 42032}
_POINTERS = {330, 34665, 34853, 40965}


def clean_exif(data):
    prefix = b"Exif\0\0"
    if data.startswith(prefix):
        result = clean_tiff(data[len(prefix):])
        return prefix + result
    return clean_tiff(data)


def clean_tiff(data, remove_credentials=False):
    """Keep raster, thumbnail and MakerNote offsets stable in classic TIFF."""
    if len(data) < 8 or data[:2] not in (b"II", b"MM"):
        raise ValueError("Invalid TIFF/EXIF byte order.")
    order = "<" if data[:2] == b"II" else ">"
    u16 = struct.Struct(order + "H")
    u32 = struct.Struct(order + "I")
    header = struct.Struct(order + "HHI")
    if u16.unpack_from(data, 2)[0] != 42:
        raise ValueError("Only classic TIFF/EXIF can be rewritten.")
    size = len(data)
    regions = [(0, 8)]
    changed_regions = []
    directory_edits = []
    value_edits = []
    todo = [u32.unpack_from(data, 4)[0]]
    seen = set()

    def numbers(kind, count, start):
        if kind not in (3, 4, 13) or count > 1_000_000:
            raise ValueError("Unsupported TIFF offset table.")
        unit = u16 if kind == 3 else u32
        return [unit.unpack_from(data, start + i * unit.size)[0] for i in range(count)]

    def region(start, length):
        if start < 0 or start + length > size:
            raise ValueError("Invalid TIFF offset or field size.")
        if length:
            regions.append((start, start + length))

    while todo:
        offset = todo.pop()
        if not offset or offset in seen:
            continue
        if offset + 2 > size or len(seen) >= 8192:
            raise ValueError("Invalid or oversized TIFF directory graph.")
        seen.add(offset)
        count = u16.unpack_from(data, offset)[0]
        tail = offset + 2 + count * 12
        region(offset, tail + 4 - offset)
        entries = []
        image_locations = {}
        for i in range(count):
            entry = offset + 2 + i * 12
            tag, kind, items = header.unpack_from(data, entry)
            if kind not in _SIZES:
                raise ValueError("Unsupported TIFF field type.")
            length = items * _SIZES[kind]
            start = entry + 8
            if length > 4:
                start = u32.unpack_from(data, start)[0]
                region(start, length)
            if tag in _POINTERS:
                todo.extend(numbers(kind, items, start))
            if tag in (273, 279, 324, 325, 513, 514):
                image_locations[tag] = numbers(kind, items, start)

            removed = False
            replacement = None
            if tag in _TEXT_TAGS or tag in (700, 33723, 34377):
                if length > FIELD_LIMIT:
                    raise ValueError("TIFF metadata field exceeds the size limit.")
                original = data[start:start + length]
                if tag == 700:
                    replacement = clean_xmp(original)
                    removed = replacement is None
                elif tag in (33723, 34377):
                    from strip_containers import clean_iptc, clean_photoshop
                    replacement = clean_iptc(original) if tag == 33723 else clean_photoshop(original)
                    removed = not replacement
                else:
                    rec = Records()
                    read_ifd({tag: original}, "EXIF", rec, order)
                    removed = bool(classify(rec.fields))
                if replacement == original:
                    replacement = None
            if tag == 52545 and remove_credentials:
                removed = True
            if removed or replacement is not None:
                if length > 4:
                    changed_regions.append((start, start + length))
                    value_edits.append((start, length))
                if removed:
                    continue
                unit = _SIZES[kind]
                # Metadata blocks are octet strings; retain legacy LONG encoding
                # for IPTC data, which permits trailing zero padding.
                if len(replacement) % unit:
                    if tag != 33723:
                        raise ValueError("Cannot preserve TIFF metadata element width.")
                    replacement += bytes(-len(replacement) % unit)
                entries.append((data[entry:entry + 4], len(replacement) // unit,
                                replacement, start if len(replacement) <= length and length > 4 else None))
            else:
                entries.append(data[entry:entry + 12])
        for ptr_tag, len_tag in ((273, 279), (324, 325), (513, 514)):
            if ptr_tag not in image_locations and len_tag not in image_locations:
                continue
            locations, lengths = image_locations.get(ptr_tag, []), image_locations.get(len_tag, [])
            if len(locations) != len(lengths):
                raise ValueError("Incomplete TIFF image offset table.")
            for start, length in zip(locations, lengths):
                region(start, length)
        next_ifd = data[tail:tail + 4]
        todo.append(u32.unpack(next_ifd)[0])
        if len(entries) != count or any(not isinstance(e, bytes) for e in entries):
            directory_edits.append((offset, tail + 4, entries, next_ifd))
            changed_regions.append((offset, tail + 4))

    if not directory_edits:
        return data
    # Refuse to zero a shared buffer or rewrite an IFD that overlaps raster
    # data, another value or another directory.
    regions.sort()
    max_ends = []
    for _, end in regions:
        max_ends.append(max(end, max_ends[-1] if max_ends else 0))
    for start, end in changed_regions:
        i = bisect_left(regions, (start, end))
        if (i and max_ends[i - 1] > start) or (i + 1 < len(regions) and regions[i + 1][0] < end):
            raise ValueError("Overlapping TIFF regions prevent lossless metadata removal.")
    result = bytearray(data)
    for start, length in value_edits:
        result[start:start + length] = bytes(length)
    for start, end, entries, next_ifd in directory_edits:
        rebuilt = bytearray(u16.pack(len(entries)))
        for item in entries:
            if isinstance(item, bytes):
                rebuilt.extend(item)
                continue
            prefix, count, raw, target = item
            if len(raw) <= 4:
                address = raw.ljust(4, b"\0")
            else:
                if target is None:
                    if len(result) % 2:
                        result.append(0)
                    target = len(result)
                result[target:target + len(raw)] = raw
                address = u32.pack(target)
            rebuilt.extend(prefix + u32.pack(count) + address)
        rebuilt.extend(next_ifd)
        result[start:end] = rebuilt.ljust(end - start, b"\0")
    return bytes(result)
