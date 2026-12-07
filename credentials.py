"""Read the active embedded C2PA action records locally, as self-declared metadata."""

import json
from pathlib import Path
import re
import sys

from PIL import Image


# Allow a project-local SDK installation alongside ordinary Python packages.
_LOCAL_DEPS = Path(__file__).resolve().parent / ".deps"
ACTIVE_MANIFEST_NOTE = "Content Credentials report the active manifest's assertions. Signature trust was not evaluated."
if _LOCAL_DEPS.is_dir() and str(_LOCAL_DEPS) not in sys.path:
    sys.path.append(str(_LOCAL_DEPS))


def _action_fields(store):
    manifest = store["manifests"][store["active_manifest"]]
    fields = []
    for assertion in manifest.get("assertions", []):
        if not isinstance(assertion, dict):
            continue
        label = assertion.get("label")
        if not isinstance(label, str) or not re.fullmatch(r"c2pa\.actions(?:\.v[0-9]+)?(?:__[0-9]+)?", label):
            continue
        data = assertion.get("data")
        if not isinstance(data, dict):
            continue
        for action in data.get("actions", []):
            if not isinstance(action, dict):
                continue
            name = action.get("action")
            if name == "c2pa.created":
                prefix = "C2PA created"
            elif name in ("c2pa.edited", "c2pa.placed", "c2pa.enhanced"):
                prefix = "C2PA edit"
            else:
                continue
            source = action.get("digitalSourceType")
            if isinstance(source, str):
                fields.append((prefix + ":DigitalSourceType", source))
            agent = action.get("softwareAgent")
            index = action.get("softwareAgentIndex")
            agents = data.get("softwareAgents", [])
            if agent is None and isinstance(agents, list) and type(index) is int and 0 <= index < len(agents):
                agent = agents[index]
            if isinstance(agent, dict):
                agent = agent.get("name")
            if isinstance(agent, str):
                fields.append((prefix + ":Software", agent))
    return list(dict.fromkeys(fields))


def read_credentials(path, fields=(), file_format=None):
    """Return active-manifest fields and any coverage limitations for this file."""
    marker = ("C2PA:container", "embedded") in fields
    try:
        from c2pa import C2paError, Context, Reader
    except (ImportError, OSError):
        if marker or not file_format:
            return [], ["Content Credentials inspection requires c2pa-python. Install it with python -m pip install c2pa-python."]
        return [], []

    settings = {
        "core": {"allowed_network_hosts": []},
        "verify": {"verify_after_reading": False, "remote_manifest_fetch": False, "ocsp_fetch": False},
    }
    try:
        if not file_format:
            with Image.open(path) as image:
                file_format = image.format
        mime = "image/" + file_format.lower()
        if mime not in Reader.get_supported_mime_types():
            return [], ["The C2PA reader does not support this image format."] if marker else []
        # A stream prevents the SDK from discovering neighboring sidecar manifests.
        with open(path, "rb") as stream, Context.from_dict(settings) as context:
            with Reader(mime, stream, context=context) as reader:
                raw = reader.json()
        if len(raw) > 16 * 1024 * 1024:
            return [], ["The decoded Content Credentials report exceeded the 16 MiB inspection limit."]
        return _action_fields(json.loads(raw)), [ACTIVE_MANIFEST_NOTE]
    except C2paError.ManifestNotFound:
        return [], ["A Content Credentials container was present but its manifest could not be read."] if marker else []
    except C2paError.RemoteManifest:
        return [], ["The image references external Content Credentials. Only embedded credentials were inspected."]
    except (C2paError, KeyError, TypeError, ValueError, OSError, AttributeError, RecursionError) as error:
        return [], [f"Embedded Content Credentials could not be inspected ({type(error).__name__})."]
