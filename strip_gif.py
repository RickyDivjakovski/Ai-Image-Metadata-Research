"""Remove selected GIF metadata without decoding or rewriting frames."""
from image_metadata import FIELD_LIMIT, decode_text
from strip_fields import clean_field, clean_xmp


def strip_gif(data, remove_credentials=True):
    if data[:6] not in (b"GIF87a", b"GIF89a"):
        raise ValueError("Invalid GIF header.")
    pos = 6

    def take(n):
        nonlocal pos
        if pos + n > len(data):
            raise ValueError("Truncated GIF block.")
        start = pos
        pos += n
        return data[start:pos]

    def palette(flags):
        if flags & 128:
            take(3 << (1 + (flags & 7)))

    palette(take(7)[4])
    out = bytearray(data[:pos])
    while pos < len(data):
        start = pos
        kind = take(1)
        if kind == b";":
            out.extend(data[start:])
            return bytes(out)
        comment = xmp = credential = False
        if kind == b",":
            palette(take(9)[8])
            take(1)
        elif kind == b"!":
            label = take(1)
            comment = label == b"\xfe"
            if label == b"\xff":
                ident = take(take(1)[0])
                xmp = ident == b"XMP DataXMP"
                credential = ident == b"C2PA_GIF\x01\x00\x00"
        else:
            raise ValueError("Invalid GIF block type.")

        payload_start = pos
        value = bytearray()
        while (size := take(1)[0]):
            block = take(size)
            if comment:
                if len(value) + size > FIELD_LIMIT:
                    raise ValueError("GIF comment exceeds the inspection limit.")
                value.extend(block)
        if credential and remove_credentials:
            continue
        if comment and clean_field("GIF:Comment", decode_text(value)):
            continue
        if xmp:
            # GIF XMP includes sub-block length bytes in its XML byte stream.
            # The descending trailer synchronizes the final sub-block boundary.
            trailer = b"\x01" + bytes(range(255, -1, -1))
            raw = data[payload_start:pos - 1]
            if len(raw) > FIELD_LIMIT or not raw.endswith(trailer):
                raise ValueError("Invalid or oversized GIF XMP packet.")
            packet = raw[:-len(trailer)]
            cleaned = clean_xmp(packet)
            if cleaned is None:
                continue
            if cleaned != packet:
                if b"\0" in cleaned:
                    raise ValueError("Cannot encode this XMP packet in GIF.")
                out.extend(data[start:payload_start])
                out.extend(cleaned + trailer + b"\0")
                continue
        out.extend(data[start:pos])
    raise ValueError("Missing GIF trailer.")
