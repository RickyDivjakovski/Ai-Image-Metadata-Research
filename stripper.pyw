"""Losslessly remove recognized AI metadata and write the image to stdout."""
import argparse
from pathlib import Path
import sys
from tempfile import TemporaryDirectory


def strip_image(path):
    from ai_evidence import classify
    from credentials import ACTIVE_MANIFEST_NOTE, read_credentials
    from image_metadata import FILE_LIMIT, read_metadata
    from inspection import inspect_image
    from strip_avif import strip_avif
    from strip_containers import strip_jpeg, strip_webp
    from strip_fields import clean_tiff
    from strip_gif import strip_gif
    from strip_png import strip_png

    writers = {"PNG": strip_png, "JPEG": strip_jpeg, "WEBP": strip_webp,
               "TIFF": clean_tiff, "GIF": strip_gif, "AVIF": strip_avif}
    fmt, fields, _ = read_metadata(path)
    writer = writers[fmt]
    with path.open("rb") as stream:
        original = stream.read(FILE_LIMIT + 1)
    if len(original) > FILE_LIMIT:
        raise ValueError("Input exceeds the 512 MiB limit.")

    claims, notes = read_credentials(path, fields, fmt)
    has_manifest = ACTIVE_MANIFEST_NOTE in notes
    if ("C2PA:container", "embedded") in fields and not has_manifest:
        raise ValueError("Could not inspect the embedded Content Credentials. " + " ".join(notes))
    remove_manifest = bool(classify(claims))

    result = writer(original, remove_credentials=remove_manifest)
    if has_manifest and not remove_manifest and result != original:
        # Rewriting metadata can break a credential's binding to this file.
        remove_manifest = True
        result = writer(original, remove_credentials=True)

    # Use the checker's normal file entry point before emitting any binary output.
    with TemporaryDirectory() as directory:
        candidate = Path(directory) / ("check." + fmt.lower())
        candidate.write_bytes(result)
        checked_fmt, remaining, output_notes = inspect_image(candidate)
        if remove_manifest and ACTIVE_MANIFEST_NOTE in output_notes:
            raise ValueError("Embedded Content Credentials could not be removed from this image.")
        if checked_fmt != fmt or remaining:
            fields_left = ", ".join(dict.fromkeys(field for _, field, _ in remaining))
            raise ValueError(f"Could not verify cleaned output ({fields_left or 'format changed'}).")
    return result, remove_manifest


def main():
    parser = argparse.ArgumentParser(
        prog="python stripper.pyw",
        description="Remove recognized AI metadata and write binary image data to standard output.",
        epilog='Command Prompt example: python stripper.pyw "AI Lab.png" > "AI Lab clean.png". '
               'Use a different output filename with the same extension. Redirection overwrites that file.',
    )
    parser.add_argument("image", type=Path, metavar="INPUT_IMAGE")
    args = parser.parse_args()
    if sys.stdout is None or sys.stdout.isatty():
        parser.exit(2, 'Redirect the image to a new file using > "output.png".\n')
    try:
        result, removed_manifest = strip_image(args.image)
        if removed_manifest:
            print("Removed the embedded Content Credentials manifest as a whole.", file=sys.stderr)
        sys.stdout.buffer.write(result)
        sys.stdout.buffer.flush()
    except ModuleNotFoundError as exc:
        if exc.name == "PIL":
            parser.exit(1, "Install Pillow with: python -m pip install Pillow\n")
        raise
    except (OSError, ValueError, SyntaxError) as exc:
        parser.exit(1, f"Could not strip image: {exc}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
