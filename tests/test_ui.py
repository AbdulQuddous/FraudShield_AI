"""Streamlit smoke tests use a deliberately missing model, never a real request."""

from pathlib import Path

from streamlit.testing.v1 import AppTest

from services.ai_service import Ollama, Unavailable


def test_scan_history_and_clear(monkeypatch):
    def missing(self):
        raise Unavailable("Model missing in test.")

    monkeypatch.setattr(Ollama, "check", missing)
    monkeypatch.setenv("FRAUDSHIELD_ENGINE", "ollama")
    monkeypatch.setenv("OLLAMA_MODEL", "demo:missing")
    app = AppTest.from_file(
        str(Path(__file__).parents[1] / "app.py"), default_timeout=40
    )
    app.run()
    assert not app.exception
    app.button(key="example").click().run()
    assert "OTP" in app.text_area[0].value
    app.button(key="run").click().run()
    assert not app.exception
    result = app.session_state["result"]
    assert result.level == "High" and result.fallback
    assert len(app.session_state["history"]) == 1
    app.selectbox(key="language").select("Urdu").run()
    assert app.session_state["history"][0].language == "Urdu"
    assert app.session_state["result"].id == result.id
    app.button(key="nav_history").click().run()
    assert not app.exception
    next(b for b in app.button if b.label == "Clear all reports").click().run()
    assert not app.session_state["history"]
    assert not app.exception
