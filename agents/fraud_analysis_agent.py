from services.ai_service import Ollama, Unavailable, use_embedded
from services.embedded import Embedded
from utils.models import ScanState


def bypass(state: ScanState):
    return {
        "fallback": "Possible embedded instructions detected. The model was bypassed."
    }


def analyze(state: ScanState):
    ai = Embedded() if use_embedded() else Ollama()
    try:
        return {
            "analysis": ai.analyze(state["channel"], state["text"]),
            "model": ai.model,
        }
    except Unavailable as exc:
        return {"fallback": str(exc)}
