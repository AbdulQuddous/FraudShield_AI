"""Run with python -m streamlit run app.py from the project directory."""

import os
import sys

import streamlit as st
from dotenv import load_dotenv

from agents.safety_agent import recommend
from ui import (
    ASSETS,
    activity,
    history_view,
    html,
    icon,
    overview,
    score_guide,
    show_report,
    sidebar,
    title,
)
from utils.examples import EXAMPLES
from utils.validation import MAX_TEXT, MAX_URL, InputError
from workflows.fraud_workflow import STEPS, WorkflowError, scan

load_dotenv(ASSETS.parent / ".env")
if sys.platform == "linux":
    os.environ.setdefault("FRAUDSHIELD_ENGINE", "embedded")
st.set_page_config(
    page_title="FraudShield AI", page_icon=str(ASSETS / "logo.svg"), layout="wide"
)
html("<style>" + (ASSETS / "style.css").read_text(encoding="utf-8") + "</style>")
state = st.session_state
for key, default in {
    "page": "Fraud scanner",
    "history": [],
    "result": None,
    "lang": "English",
    "upload_id": 0,
    "last_channel": "SMS",
}.items():
    state.setdefault(key, default)


def reset():
    state.result = None
    state.pop("preview", None)
    state.pop("message", None)
    state.pop("address", None)
    state.upload_id += 1


def example(key, channel):
    state[key] = EXAMPLES[channel]


def scanner():
    url = state.page == "URL analyzer"
    image = state.page == "Screenshot analyzer"
    subtitle = (
        "Inspect a web address without opening the website."
        if url
        else "Extract and screen text from a screenshot using local OCR."
        if image
        else "Check suspicious messages, emails and job offers for signs of fraud."
    )
    title(state.page, subtitle, True)
    if state.result:
        if state.result.language != state.lang:
            advice = recommend(
                {
                    "language": state.lang,
                    "indicators": state.result.indicators,
                    "links": state.result.links,
                }
            )
            state.result = state.result.model_copy(
                update={"language": state.lang, **advice}
            )
            state.history[0] = state.result
        with st.container(horizontal=True, vertical_alignment="center"):
            st.button("New scan", icon=":material/add:", on_click=reset)
            st.caption(f"Scan complete  ·  {state.result.id}")
        show_report(state.result)
        if state.get("preview"):
            with st.expander("Extracted text · redacted OCR preview"):
                st.text(state.preview)
        with st.expander("Agent activity"):
            html(activity(len(STEPS), fallback=bool(state.result.fallback)))
        return

    left, right = st.columns([1.65, 1], gap="medium")
    with right:
        panel = st.empty()
        panel.markdown(activity(), unsafe_allow_html=True)
    with left, st.container(border=True, key="scanner"):
        channel = (
            "Screenshot"
            if image
            else "URL"
            if url
            else state.get("channel", state.last_channel)
        )
        key = "address" if url else "message"
        heading = (
            "Website address" if url else "Screenshot" if image else "Message input"
        )
        with st.container(
            horizontal=True,
            vertical_alignment="center",
            horizontal_alignment="distribute",
            key="panelhead",
        ):
            html(f"<h3>{heading}</h3>")
            if not image:
                st.button(
                    "Load example",
                    icon=":material/auto_awesome:",
                    type="tertiary",
                    key="example",
                    on_click=example,
                    args=(key, channel),
                )
            else:
                st.download_button(
                    "Sample image",
                    (ASSETS / "sample.png").read_bytes(),
                    "sample.png",
                    "image/png",
                    type="tertiary",
                    icon=":material/download:",
                    on_click="ignore",
                )
        if not (url or image):
            labels = {
                "SMS": "sms",
                "WhatsApp": "chat",
                "Email": "mail",
                "Job offer": "work",
            }
            channel = st.segmented_control(
                "Message type",
                list(labels),
                default=state.last_channel,
                required=True,
                format_func=lambda name: f":material/{labels[name]}: {name}",
                key="channel",
                width="stretch",
                label_visibility="collapsed",
                on_change=reset,
            )
            state.last_channel = channel
        if image:
            uploaded = st.file_uploader(
                "PNG or JPEG · up to 5 MB and 12 megapixels",
                type=["png", "jpg", "jpeg"],
                key=f"image{state.upload_id}",
            )
            st.caption("Crop out private details. OCR may miss text in blurry images.")
        elif url:
            content = st.text_input(
                "URL", placeholder="https://example.org", max_chars=MAX_URL, key=key
            )
            st.caption(
                "The scanner checks domain structure and common lures. Query values and fragments are excluded from AI review."
            )
        else:
            hint = {
                "SMS": "SMS message",
                "WhatsApp": "WhatsApp message",
                "Email": "email subject and body",
                "Job offer": "job offer",
            }
            content = st.text_area(
                "Content",
                height=208,
                key=key,
                max_chars=MAX_TEXT,
                label_visibility="collapsed",
                placeholder=f"Paste the {hint[channel]} here…",
            )
        html(
            f'<div class="privacy">{icon("lock")} Remove passwords, one-time codes and personal details before scanning.</div>'
        )
        action = (
            "Analyze URL"
            if url
            else "Analyze screenshot"
            if image
            else "Analyze message"
        )
        submitted = st.button(
            action, type="primary", icon=":material/radar:", width="stretch", key="run"
        )
        html(
            f'<div class="footnote">{icon("verified_user")} Processed on the app server · Use fictional examples only</div>'
        )
    if submitted:
        if image:
            content = uploaded.getvalue() if uploaded else b""
        panel.markdown(activity(0, True), unsafe_allow_html=True)
        fallback = False

        def update(step, data):
            nonlocal fallback
            if image and step == STEPS[0]:
                state.preview = data["text"]
            if data.get("fallback"):
                fallback = True
            count = STEPS.index(step) + 1
            panel.markdown(
                activity(count, count < len(STEPS), fallback), unsafe_allow_html=True
            )

        try:
            with st.spinner(
                "Analyzing content. The first scan can take a minute.", show_time=True
            ):
                result = scan(channel, content, state.lang, update)
        except (InputError, WorkflowError) as exc:
            state.pop("preview", None)
            panel.markdown(activity(), unsafe_allow_html=True)
            left.error(str(exc))
        else:
            state.history.insert(0, result)
            del state.history[50:]
            state.result = result
            st.rerun()
    score_guide()


sidebar()
if state.page == "Overview":
    overview(state.history)
elif state.page == "Analysis history":
    history_view(state.history)
else:
    scanner()
