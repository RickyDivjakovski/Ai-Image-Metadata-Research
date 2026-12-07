"""Interpret embedded metadata as declarations and workflow evidence."""

import json
import re
from xml.etree import ElementTree as ET


IPTC = "{http://iptc.org/std/Iptc4xmpExt/2008-02-29/}"
RDF = "{http://www.w3.org/1999/02/22-rdf-syntax-ns#}"
XMP = "{http://ns.adobe.com/xap/1.0/}"
TIFF = "{http://ns.adobe.com/tiff/1.0/}"

# A generator can be used for part of an image. A software tag alone only
# identifies a tool. Keep general-purpose editors and camera names out.
AI_TOOLS = re.compile(
    r"(?<!\w)(?:Stable[ _-]Diffusion(?: XL)?|ComfyUI|Midjourney|"
    r"DALL[ ·._-]?E(?:[ -]?[23])?|Invoke[ -]?AI|AUTOMATIC1111|NovelAI|"
    r"OpenAI Image Generation|GPT[ -]Image[ -]\d+(?:\.\d+)?|"
    r"Adobe Firefly|Fooocus|Easy Diffusion|Draw Things|"
    r"Leonardo\.Ai|Bing Image Creator|Microsoft Designer Image Creator|"
    r"Google Imagen|Google Gemini|Black Forest Labs|FLUX\.1|"
    r"DreamStudio|DiffusionBee|SD\.Next|Diffusers|Imagine with Meta AI|"
    r"Topaz (?:Photo AI|Gigapixel(?: AI)?|DeNoise AI|Sharpen AI))(?!\w)",
    re.I,
)
TOOL_FIELDS = {"software", "creatortool", "generator", "aimodel", "aigenerator", "originatingprogram"}
COMMENT_FIELDS = {"parameters", "usercomment", "comment", "imagedescription", "description"}
SOURCE_TYPE = re.compile(
    r"(?:https?://cv\.iptc\.org/newscodes/digitalsourcetype/)?"
    r"(trainedAlgorithmicMedia|composited?WithTrainedAlgorithmicMedia)", re.I
)
UNKNOWN = {"", "no", "none", "unknown", "false", "n/a", "null", "not applicable"}
SAMPLERS = {"KSampler", "KSamplerAdvanced", "SamplerCustom", "SamplerCustomAdvanced"}


def _simple_field(field, name, value):
    is_edit = field.startswith("C2PA edit:")
    if name == "digitalsourcetype":
        match = SOURCE_TYPE.fullmatch(value)
        if match:
            code = match.group(1)
            category = "edit" if is_edit or code.lower().startswith("composite") else "source"
            return category, field, f"Declares {code}."
    if name in TOOL_FIELDS:
        match = AI_TOOLS.search(value)
        if not match and field.startswith("C2PA "):
            match = re.fullmatch(r"ChatGPT(?: [\d.]+)?", value, re.I)
        if match:
            return ("edit" if is_edit else "tool"), field, f"Names {match[0]}."
    if name in {"aigenerated", "isaigenerated", "isgeneratedbyai"}:
        if value.casefold() in {"true", "1", "yes"}:
            return "source", field, "AI-generated flag is set."
    if name in {"credit", "copyright", "comment", "usercomment", "imagedescription", "description"}:
        if value.casefold().rstrip(".") == "made with google ai":
            return "tool", field, 'Carries the credit “Made with Google AI”.'
        # Require a complete declaration. Captions, prompts and arbitrary
        # descriptions which merely mention a generator don't qualify.
        if re.fullmatch(r"(?:AI[- ]generated(?: image)?|(?:image )?generated (?:with|by) AI)\.?", value, re.I):
            return "source", field, "Explicitly labels the image as AI-generated."
        credit = re.fullmatch(r"(?:image )?generated (?:with|by|using) (.{1,90}?)\.?", value, re.I)
        if credit and AI_TOOLS.fullmatch(credit[1]):
            return "source", field, f"Explicitly credits generation to {credit[1]}."
    if name in {"aisystemused", "aisystemversionused"} and value.casefold() not in UNKNOWN:
        return "tool", field, f"Records an AI system or version ({value[:120]})."
    if name in {"aipromptinformation", "aipromptwritername"} and value.casefold() not in UNKNOWN:
        return "generation", field, "Contains a dedicated AI generation prompt or writer field."


def _xmp_findings(packet, warn):
    # External schemas, DTDs and nested ingredient records aren't needed for
    # reading asset-level properties. Only inspect the document's own subject.
    if re.search(r"<!DOCTYPE\b", packet, re.I):
        warn("XMP packet with a document type declaration was skipped.")
        return
    try:
        root = ET.fromstring(packet.strip(" \t\r\n\x00\ufeff"))
    except (ET.ParseError, ValueError, LookupError):
        warn("An XMP packet could not be parsed.")
        return
    rdf = root if root.tag == RDF + "RDF" else root.find(RDF + "RDF")
    if rdf is None:
        return
    for description in rdf.findall(RDF + "Description"):
        if any(description.get(RDF + key) for key in ("about", "ID", "nodeID")):
            continue  # A named subject can describe a different asset.
        properties = list(description.attrib.items())
        for child in description:
            val = child.get(RDF + "resource") or child.text or ""
            properties.append((child.tag, val))
            # Some writers store single-valued properties in an RDF list.
            for container in child:
                if container.tag in {RDF + "Bag", RDF + "Seq", RDF + "Alt"}:
                    properties.extend((child.tag, li.get(RDF + "resource") or li.text or "")
                                      for li in container.findall(RDF + "li"))
        for qualified, val in properties:
            if qualified.startswith(IPTC):
                name = qualified[len(IPTC):]
                if name not in {"DigitalSourceType", "AISystemUsed", "AISystemVersionUsed",
                                "AIPromptInformation", "AIPromptWriterName"}:
                    continue
                label = "XMP IPTC:" + name
            elif qualified == XMP + "CreatorTool" or qualified == TIFF + "Software":
                name = qualified.split("}")[-1]
                label = "XMP:" + name
            elif qualified == "{http://ns.adobe.com/photoshop/1.0/}Credit":
                name = "Credit"
                label = "XMP:Credit"
            else:
                continue
            result = _simple_field(label, name.lower(), val.strip())
            if result:
                yield result


def _settings_line(value):
    # Match the settings line itself, never tool names in the prompt above it.
    for line in reversed(value.splitlines()):
        if not re.match(r"^\s*Steps:\s*\d+\s*,", line, re.I):
            continue
        if re.search(r",\s*Sampler:\s*[^,\s]", line, re.I) and re.search(
            r",\s*Seed:\s*-?\d+(?:\s*,|\s*$)", line, re.I
        ):
            return True
    return False


def _workflow(field, name, value, warn):
    if name not in COMMENT_FIELDS | {"workflow", "prompt", "invokeaimetadata", "sdmetadata"}:
        return
    if name in COMMENT_FIELDS and _settings_line(value):
        return "generation", field, "Records diffusion sampling steps, sampler and seed."
    if not value.startswith("{"):
        return
    try:
        record = json.loads(value)
    except (ValueError, RecursionError):
        if name in {"workflow", "invokeaimetadata", "sdmetadata"}:
            warn(f"A workflow record in {field} could not be parsed.")
        return
    if not isinstance(record, dict):
        return
    if name == "prompt":
        nodes = record.values()
        type_key = "class_type"
    elif name == "workflow" and isinstance(record.get("nodes"), list):
        nodes = record["nodes"]
        type_key = "type"
    else:
        nodes = ()
        type_key = ""
    for node in nodes:
        if isinstance(node, dict):
            node_type = node.get(type_key)
            if isinstance(node_type, str) and node_type in SAMPLERS:
                return "generation", field, f"ComfyUI workflow contains a {node_type} node."
    if name == "invokeaimetadata" and {"seed", "steps"} <= record.keys():
        if record.keys() & {"model", "generation_mode", "positive_prompt", "cfg_scale"}:
            return "generation", field, "Contains an InvokeAI generation record with seed and steps."
    if name == "sdmetadata" and isinstance(record.get("image"), dict):
        if {"seed", "steps", "sampler"} <= record["image"].keys():
            return "generation", field, "Contains legacy Stable Diffusion generation settings."
    if name in COMMENT_FIELDS:
        keys = {k.lower().replace(" ", "_") for k in record}
        if {"seed", "sampler", "base_model"} <= keys and keys & {"guidance_scale", "scheduler"}:
            return "generation", field, "Records diffusion sampler, base model, seed and guidance or scheduler."
        if {"seed", "steps", "sampler", "scale"} <= keys and keys & {"uc", "v4_prompt"}:
            return "generation", field, "Contains NovelAI-style sampling and conditioning parameters."


def classify(fields, warnings=None):
    """Return unique (category, field, reason) tuples for extracted text records."""
    notes = warnings if warnings is not None else []
    def warn(message):
        if message not in notes:
            notes.append(message)

    findings = []
    for field, value in fields:
        if not isinstance(value, str):
            continue
        if field == "XMP":
            findings.extend(_xmp_findings(value, warn))
            continue
        name = re.sub(r"[\s_-]", "", field.split(":", 1)[-1]).lower()
        value = value.strip(" \t\r\n\x00")
        if not value:
            continue
        result = _simple_field(field, name, value) or _workflow(field, name, value, warn)
        if result:
            findings.append(result)
    return list(dict.fromkeys(findings))
