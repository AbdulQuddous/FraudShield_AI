"""Five agents share transient state. Nothing is checkpointed."""

from collections.abc import Callable
from typing import get_args

from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context

from agents.extraction_agent import extract
from agents.fraud_analysis_agent import analyze, bypass
from agents.report_agent import generate
from agents.risk_assessment_agent import assess
from agents.safety_agent import recommend
from utils.models import Channel, Language, Report, ScanState
from utils.validation import InputError

STEPS = (
    "Extraction",
    "Fraud analysis",
    "Risk assessment",
    "Safety advice",
    "Report generation",
)


def build_graph():
    graph = StateGraph(ScanState)
    for name, handler in zip(
        STEPS, (extract, analyze, assess, recommend, generate), strict=True
    ):
        graph.add_node(name, handler)
    graph.add_edge(START, STEPS[0])
    graph.add_node("Bypass", bypass)
    graph.add_conditional_edges(
        STEPS[0],
        lambda state: "Bypass" if state["blocked"] else STEPS[1],
        ["Bypass", STEPS[1]],
    )
    graph.add_edge("Bypass", STEPS[2])
    graph.add_edge(STEPS[1], STEPS[2])
    graph.add_edge(STEPS[2], STEPS[3])
    graph.add_edge(STEPS[3], STEPS[4])
    graph.add_edge(STEPS[4], END)
    return graph.compile()


WORKFLOW = build_graph()


class WorkflowError(RuntimeError):
    """A safe message that never contains raw input or internal exceptions."""


def scan(
    channel: Channel,
    content: str | bytes,
    language: Language = "English",
    progress: Callable[[str, dict], None] | None = None,
) -> Report:
    if channel not in get_args(Channel) or language not in get_args(Language):
        raise InputError("Choose a supported input type and advice language.")
    state: ScanState = {"channel": channel, "content": content, "language": language}
    completed = 0
    report = None
    try:
        with tracing_context(enabled=False):
            for event in WORKFLOW.stream(state, stream_mode="updates"):
                for step, update in event.items():
                    name = STEPS[1] if step == "Bypass" else step
                    if name != STEPS[completed]:
                        raise WorkflowError
                    if name == STEPS[-1]:
                        report = Report.model_validate(update["report"])
                    if progress:
                        # Keep model quotations and full graph updates out of UI callbacks.
                        details = {}
                        if name == STEPS[0] and channel == "Screenshot":
                            details["text"] = update["text"]
                        if update.get("fallback"):
                            details["fallback"] = True
                        progress(name, details)
                    completed += 1
            if report is None:
                raise WorkflowError
    except InputError:
        raise
    except Exception:  # noqa: BLE001 - do not leak third-party exceptions or scan data
        stage = STEPS[min(completed, len(STEPS) - 1)]
        raise WorkflowError(
            f"{stage} could not finish. No report was saved. Please retry."
        ) from None
    return report
