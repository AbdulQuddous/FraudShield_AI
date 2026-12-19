from services.ocr_service import extract_image
from utils.models import ScanState
from utils.validation import INJECTION, InputError, clean, prepare


def extract(state: ScanState):
    value = state["content"]
    if state["channel"] == "Screenshot":
        if not isinstance(value, bytes):
            raise InputError("Upload a screenshot first.")
        value = extract_image(value)
    if not isinstance(value, str):
        raise InputError("Expected text for this channel.")
    safe, flags, links = prepare(value, state["channel"] == "URL")
    blocked = bool(INJECTION.search(" ".join(clean(value).split())))
    return {
        "content": "",
        "text": safe,
        "links": links,
        "url_flags": flags,
        "blocked": blocked,
    }
