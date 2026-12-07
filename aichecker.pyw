"""Check one image's embedded metadata from a terminal."""
import argparse
from pathlib import Path
import sys


def display(value):
    """Keep filenames and metadata on one printable terminal line."""
    return "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in str(value))


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python aichecker.pyw",
        description=(
            "Check one PNG, JPEG, WebP, TIFF, GIF or AVIF for embedded AI metadata. "
            "Each finding identifies its source field. For TIFF, metadata inspection covers the first page."
        ),
        epilog='Example: python aichecker.pyw "AI Lab.png"',
    )
    parser.add_argument("image", type=Path, metavar="FILE", help="path to the image")
    args = parser.parse_args(argv)

    try:
        from inspection import inspect_image
        from PIL import Image, UnidentifiedImageError
    except ImportError as exc:
        if exc.name == "PIL":
            parser.exit(1, "Install Pillow with: python -m pip install Pillow\n")
        raise

    try:
        if not args.image.is_file():
            raise ValueError("expected an existing image file")
        file_format, findings, warnings = inspect_image(args.image)
    except UnidentifiedImageError:
        parser.exit(1, f"Could not inspect {display(args.image)}: unsupported or damaged image.\n")
    except (OSError, ValueError, Image.DecompressionBombError, SyntaxError) as exc:
        parser.exit(1, f"Could not inspect {display(args.image)}: {display(exc)}\n")

    categories = {category for category, _, _ in findings}
    if "source" in categories:
        verdict = "Metadata declares AI generation"
    elif "generation" in categories:
        verdict = "AI generation records found"
    elif "edit" in categories:
        verdict = "Metadata indicates AI editing or compositing"
    elif "tool" in categories:
        verdict = "AI tool identified in metadata. Extent of use unknown"
    else:
        verdict = "No recognized AI metadata found in the records inspected. Origin unknown"

    print(f"{display(args.image)} ({file_format})\n{verdict}.")
    for _, field, detail in findings:
        print(f"  - {display(field)}: {display(detail)}")
    if findings:
        print("Embedded records can be edited or copied.")
    for note in warnings:
        print(f"Inspection note: {display(note)}")
    return 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    sys.exit(main())
