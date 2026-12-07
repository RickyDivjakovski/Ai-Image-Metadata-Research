"""Common inspection entry point for the terminal and desktop file picker."""
from ai_evidence import classify
from credentials import read_credentials
from image_metadata import read_metadata


def inspect_image(path):
    file_format, fields, warnings = read_metadata(path)
    credential_fields, credential_warnings = read_credentials(path, fields, file_format)
    notes = [*warnings, *credential_warnings]
    findings = classify([*fields, *credential_fields], notes)
    return file_format, list(dict.fromkeys(findings)), list(dict.fromkeys(notes))
