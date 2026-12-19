from datetime import UTC, datetime
from uuid import uuid4

from utils.models import Report, ScanState


def generate(state: ScanState):
    score = state["score"]
    level = "High" if score >= 60 else "Medium" if score >= 25 else "Low"
    issues = state["indicators"]
    summary = (
        "Strongest signals include "
        + " and ".join(i.title.lower() for i in issues[:2])
        + "."
        if issues
        else "No supported warning signs were detected. Verify unexpected requests independently."
    )
    limits = [
        "This indicator score is not a fraud probability. Legitimate content may be flagged and scams can be missed.",
        "Sender identity and authenticity have not been verified.",
    ]
    if state["links"]:
        limits.append(
            "Addresses were inspected as text only. No page, redirect, DNS or reputation checks were performed."
        )
    if state["channel"] == "Screenshot":
        limits.append(
            "OCR can misread or omit text. Review the extracted text before relying on this result."
        )
    if state.get("fallback"):
        limits.append(
            "Rule-based fallback only. Contextual AI analysis was unavailable or bypassed."
        )
    else:
        limits.append(
            "Local AI can misinterpret context even when quoted text matches."
        )
    report = Report(
        id=uuid4().hex[:10].upper(),
        created=datetime.now(UTC).isoformat(timespec="seconds"),
        channel=state["channel"],
        language=state["language"],
        category=state["category"],
        score=score,
        level=level,
        summary=summary,
        indicators=issues,
        recommendations=state["recommendations"],
        limitations=limits,
        model=state.get("model"),
        fallback=state.get("fallback"),
        links=state["links"],
    )
    return {"report": report}
