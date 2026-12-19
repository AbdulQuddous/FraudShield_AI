"""Contracts shared by the local model, LangGraph, and the UI."""

from typing import Literal, TypedDict

from pydantic import BaseModel, ConfigDict, Field

Channel = Literal["SMS", "WhatsApp", "Email", "Job offer", "URL", "Screenshot"]
Language = Literal["English", "Urdu"]
Pattern = Literal[
    "credentials",
    "payment",
    "impersonation",
    "pressure",
    "secrecy",
    "reward",
    "job_fee",
    "malicious_link",
    "remote_access",
    "identity",
]


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    pattern: Pattern
    quote: str = Field(min_length=3, max_length=120)


class Analysis(BaseModel):
    model_config = ConfigDict(extra="forbid")
    findings: list[Finding] = Field(max_length=6)


class Indicator(BaseModel):
    key: str
    title: str
    explanation: str
    points: int = Field(ge=0, le=100)
    source: Literal["Rule", "Local AI", "Rule + AI"] = "Rule"
    cues: list[str] = Field(default_factory=list)


class Report(BaseModel):
    id: str
    created: str
    channel: Channel
    language: Language
    category: str
    score: int = Field(ge=0, le=100)
    level: Literal["Low", "Medium", "High"]
    summary: str
    indicators: list[Indicator]
    recommendations: list[str]
    limitations: list[str]
    model: str | None
    fallback: str | None
    links: int


class ScanState(TypedDict, total=False):
    channel: Channel
    language: Language
    content: str | bytes
    text: str
    url_flags: list[str]
    links: int
    blocked: bool
    analysis: Analysis
    fallback: str
    model: str
    indicators: list[Indicator]
    category: str
    score: int
    recommendations: list[str]
    report: Report
