"""Streamlit views. HTML fragments contain only trusted labels and escaped metadata."""

import base64
from datetime import datetime
from functools import lru_cache
from html import escape
from pathlib import Path

import streamlit as st

from services.ai_service import Ollama, Unavailable, use_embedded
from services.embedded import load_model
from utils.models import Report
from utils.report_generator import download
from workflows.fraud_workflow import STEPS

ASSETS = Path(__file__).parent / "assets"
PAGES = {
    "Overview": "space_dashboard",
    "Fraud scanner": "radar",
    "Screenshot analyzer": "image_search",
    "URL analyzer": "link",
    "Analysis history": "history",
}
COLORS = {"Low": "#32d9b1", "Medium": "#ffbc58", "High": "#ff7085"}
ICONS = ["document_scanner", "psychology", "speed", "shield", "description"]


def html(markup):
    st.markdown(markup, unsafe_allow_html=True)


@lru_cache(maxsize=2)
def svg(name):
    data = base64.b64encode((ASSETS / f"{name}.svg").read_bytes()).decode()
    return f'<img alt="" class="{name}" src="data:image/svg+xml;base64,{data}">'


def icon(name):
    return f'<span class="mi" aria-hidden="true">{name}</span>'


def navigate(page):
    st.session_state.page = page
    st.session_state.result = None
    st.session_state.pop("preview", None)


@st.cache_data(ttl=20, show_spinner=False)
def connection(model, url):
    try:
        Ollama().check()
        return None
    except Unavailable as exc:
        return str(exc)


def sidebar():
    with st.sidebar:
        html(
            f'<div class="brand">{svg("logo")}<span>FraudShield <b>AI</b></span></div><div class="eyebrow">Workspace</div>'
        )
        for name, glyph in PAGES.items():
            active = name == st.session_state.page
            st.button(
                name,
                key=f"nav_{glyph}",
                icon=f":material/{glyph}:",
                width="stretch",
                type="primary" if active else "tertiary",
                on_click=navigate,
                args=(name,),
            )
        if use_embedded():
            with st.container(key="engine"):
                html('<div class="eyebrow">Analysis engine</div>')
                st.text("FLAN-T5 small · CPU")
                st.caption(
                    "Model loaded"
                    if load_model.cache_info().currsize
                    else "Loads on first scan · about 97 MB"
                )
            html(f'<div class="local">{icon("lock")} Session-only history</div>')
            return
        ai = Ollama()
        error = connection(ai.model, ai.url)
        with st.container(key="engine"):
            html('<div class="eyebrow">Analysis engine</div>')
            with st.container(
                horizontal=True, vertical_alignment="center", gap="small"
            ):
                label = "Rule-based mode" if error else "Model available"
                color = COLORS["Medium" if error else "Low"]
                html(
                    f'<div class="engine-name"><i style="--dot:{color}"></i>{label}</div>'
                )
                st.button(
                    "",
                    icon=":material/refresh:",
                    help="Recheck local model",
                    key="refresh",
                    type="tertiary",
                    on_click=connection.clear,
                )
            html(f'<div class="model">Ollama &nbsp;·&nbsp; {escape(ai.model)}</div>')
            if error:
                st.caption(error)
        html(f'<div class="local">{icon("lock")} Session-only history</div>')


def title(name, subtitle, language=False):
    with st.container(
        horizontal=True,
        vertical_alignment="center",
        horizontal_alignment="distribute",
        gap="medium",
    ):
        html(f'<div class="title"><h1>{name}</h1><p>{subtitle}</p></div>')
        if language:
            lang = st.selectbox(
                "Safety advice language",
                ["English", "Urdu"],
                index=int(st.session_state.lang == "Urdu"),
                format_func=lambda s: "English" if s == "English" else "Urdu · اردو",
                key="language",
                width=152,
                icon=":material/translate:",
                label_visibility="collapsed",
            )
            st.session_state.lang = lang


def activity(completed=0, running=False, fallback=False):
    status = (
        f"Step {completed + 1} of {len(STEPS)}"
        if running
        else "Complete"
        if completed == len(STEPS)
        else "Ready"
    )
    lines = ""
    for i, (name, glyph) in enumerate(zip(STEPS, ICONS)):
        done = i < completed
        active = running and i == completed
        mode = (
            "fallback"
            if fallback and i == 1
            else "done"
            if done
            else "active"
            if active
            else ""
        )
        marker = icon("check_circle") if done else '<i class="circle"></i>'
        if mode == "fallback":
            marker = "Rules only"
        lines += f'<div class="stage {mode}">{icon(glyph)}<span>{name}</span><span class="marker">{marker}</span></div>'
    return f"""<section class="activity"><div class="row"><h3>Agent activity</h3>
        <span class="status"><i></i>{status}</span></div>{svg("radar")}
        <div class="stages">{lines}</div></section>"""


def score_guide():
    html(f"""<section class="guide"><div>{icon("info")}<strong>Risk score guide</strong></div>
      <div class="levels">{"".join(f'<span><i style="--dot:{COLORS[level]}"></i>{level} <b>{span}</b></span>' for level, span in [("Low", "0–24"), ("Medium", "25–59"), ("High", "60–100")])}</div></section>
      <div class="disclaimer">Scores reflect warning signs, not the probability of fraud. Scams can be missed and legitimate messages can be flagged.</div>""")


def show_report(report: Report):
    color = COLORS[report.level]
    label = (
        ("FLAN-T5 + rules" if report.model.startswith("FLAN-T5") else "Ollama + rules")
        if report.model
        else "Rule-based fallback"
    )
    html(f"""<section class="risk" style="--level:{color};--arc:{report.score * 3.6}deg">
    <div class="gauge"><div>{report.score}<small>/100</small></div></div>
    <div><div class="risklabel">{report.level} risk &nbsp; · &nbsp; {report.channel} &nbsp; · &nbsp; {label}</div>
    <h2>{escape(report.category)}</h2><p>{escape(report.summary)}</p></div></section>""")
    st.caption(
        "This score reflects warning signs. Even a low score can miss a scam. Verify unexpected requests independently."
    )
    if report.fallback:
        st.warning("Rule-based fallback · " + report.fallback)
    left, right = st.columns(2, gap="medium")
    with left:
        st.subheader("Evidence")
        if not report.indicators:
            st.caption("No matching indicators. A low score cannot establish safety.")
        for item in report.indicators:
            with st.expander(f"+{item.points}  ·  {item.title}"):
                st.write(item.explanation)
                if item.cues:
                    st.caption("Matching terms · " + " · ".join(item.cues))
                st.caption("Source · " + item.source)
        st.caption("Each signal counts once. Total capped at 100.")
    with right:
        st.subheader("Safety recommendations")
        direction = "rtl" if report.language == "Urdu" else "ltr"
        html(
            f'<ol dir="{direction}">'
            + "".join(f"<li>{escape(t)}</li>" for t in report.recommendations)
            + "</ol>"
        )
    with st.expander("Limitations and scan details"):
        for limit in report.limitations:
            st.write("• " + limit)
        st.text(
            f"{report.id}  ·  {report.created}  ·  {report.model or 'Rules only'}  ·  {report.links} link(s)"
        )
    st.download_button(
        "Download report",
        download(report),
        file_name=f"FraudShield-{report.id}.json",
        mime="application/json",
        icon=":material/download:",
        on_click="ignore",
    )


def scan_label(report):
    stamp = datetime.fromisoformat(report.created).astimezone().strftime("%d %b, %H:%M")
    return f"{stamp}   ·   {report.channel}   ·   {report.category}   ·   {report.level} ({report.score})   ·   {report.id[:4]}"


def overview(history):
    title("Overview", "Scan activity and risk indicators in this session.")
    a, b, c = st.columns(3)
    a.metric("Total scans", len(history), border=True)
    b.metric("High risk", sum(r.level == "High" for r in history), border=True)
    c.metric("AI-assisted scans", sum(bool(r.model) for r in history), border=True)
    if not history:
        st.info(
            "Run a scan to see risk levels, channel trends and recent reports here."
        )
        st.button(
            "Start a scan",
            icon=":material/radar:",
            type="primary",
            on_click=navigate,
            args=("Fraud scanner",),
        )
        score_guide()
        return
    import pandas as pd
    import plotly.express as px

    data = pd.DataFrame([{"Channel": r.channel, "Risk": r.level} for r in history])
    channels = st.multiselect(
        "Filter charts by channel",
        data.Channel.unique().tolist(),
        placeholder="All channels",
    )
    if channels:
        data = data[data.Channel.isin(channels)]
    left, right = st.columns(2)
    counts = data.groupby(["Channel", "Risk"]).size().reset_index(name="Scans")
    opts = {
        "color": "Risk",
        "color_discrete_map": COLORS,
        "category_orders": {"Risk": list(COLORS)},
    }
    distribution = counts.groupby("Risk", as_index=False)["Scans"].sum()
    donut = px.pie(distribution, names="Risk", values="Scans", hole=0.68, **opts)
    donut.update_traces(textfont_color="#071524", textposition="inside")
    donut.add_annotation(
        text=f"<b>{len(data)}</b><br>{'scan' if len(data) == 1 else 'scans'}",
        showarrow=False,
        font={"size": 18, "color": "#ecf5ff"},
    )
    bars = px.bar(counts, x="Channel", y="Scans", **opts)
    bars.update_yaxes(
        dtick=1 if len(data) < 12 else None, gridcolor="#24354a", rangemode="tozero"
    )
    bars.update_layout(bargap=0.52, xaxis_title=None, yaxis_title=None)
    for col, fig, heading in [
        (left, donut, "Risk distribution"),
        (right, bars, "Scans by channel"),
    ]:
        with col.container(border=True):
            st.subheader(heading)
            fig.update_layout(
                font={"color": "#c2d2e7", "size": 13},
                height=270,
                margin={"l": 10, "r": 10, "t": 15, "b": 5},
                legend={"orientation": "h", "title": None},
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
            )
            st.plotly_chart(
                fig, theme=None, config={"displayModeBar": False}, width="stretch"
            )
    st.subheader("Recent scans")
    for r in history[:5]:
        if st.button(
            scan_label(r), key=r.id, icon=":material/description:", width="stretch"
        ):
            st.session_state.selected = r.id
            navigate("Analysis history")
            st.rerun()


def history_view(history):
    title("Analysis history", "Review up to 50 reports from this browser session.")
    if not history:
        st.info("Your session has no scans yet.")
        st.button(
            "Start a scan", type="primary", on_click=navigate, args=("Fraud scanner",)
        )
        return
    with st.container(horizontal=True, vertical_alignment="bottom"):
        reports = {r.id: r for r in history}
        if st.session_state.get("selected") not in reports:
            st.session_state.selected = history[0].id
        selected = st.selectbox(
            "Choose a report",
            list(reports),
            format_func=lambda key: scan_label(reports[key]),
            key="selected",
        )
        with st.popover("Clear history", icon=":material/delete:"):
            st.write("Remove all reports from this session?")
            if st.button("Clear all reports", type="primary"):
                history.clear()
                navigate("Analysis history")
                st.rerun()
    show_report(reports[selected])
