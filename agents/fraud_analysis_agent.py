from services.ai_service import Ollama, Unavailable
from utils.models import ScanState


def bypass(state: ScanState):
    return {
        "fallback": "Possible embedded instructions detected. The model was bypassed."
    }


def analyze(state: ScanState):
    ai = Ollama()
    try:
        return {
            "analysis": ai.analyze(state["channel"], state["text"]),
            "model": ai.model,
        }
    except Unavailable as exc:
        return {"fallback": str(exc)}
