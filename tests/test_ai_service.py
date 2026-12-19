import json
import os
from unittest.mock import Mock

import pytest
import requests
from dotenv import load_dotenv

from services.ai_service import Ollama, Unavailable
from utils.examples import EXAMPLES
from workflows.fraud_workflow import scan


def reply(data, status=200):
    return Mock(status_code=status, json=Mock(return_value=data))


@pytest.fixture
def local(monkeypatch):
    monkeypatch.setenv("OLLAMA_MODEL", "demo:1b")
    monkeypatch.setenv("OLLAMA_URL", "http://127.0.0.1:11434")
    monkeypatch.setenv("OLLAMA_RETRIES", "1")
    request = Mock()
    monkeypatch.setattr(requests.Session, "request", request)
    return request


TAGS = {"models": [{"name": "demo:1b"}]}


def test_ollama_contract(local):
    findings = {"findings": [{"pattern": "pressure", "quote": "act now"}]}
    local.side_effect = [
        requests.ConnectionError(),
        reply(TAGS),
        reply({"done": True, "message": {"content": json.dumps(findings)}}),
    ]
    report = scan("Email", "Please act now")
    assert report.model == "demo:1b" and report.score == 15
    assert local.call_count == 3
    args, kwargs = local.call_args
    assert args == ("POST", "http://127.0.0.1:11434/api/chat")
    assert kwargs["allow_redirects"] is False and kwargs["timeout"][0] == 2
    assert kwargs["json"]["format"]["type"] == "object"


@pytest.mark.parametrize(
    "response",
    [
        "bad json",
        "{}",
        '{"findings":[{"pattern":"pressure","quote":"invented quote"}]}',
        '{"findings":[],"score":100}',
    ],
)
def test_invalid_model_output(local, response):
    local.side_effect = [
        reply(TAGS),
        reply({"done": True, "message": {"content": response}}),
    ]
    report = scan("SMS", "Act now")
    assert report.fallback and not report.model and report.score == 15


def test_timeout(local):
    local.side_effect = [reply(TAGS), requests.Timeout()]
    result = scan("SMS", "Act now")
    assert "timed out" in result.fallback and result.score == 15


@pytest.mark.parametrize(
    "data",
    [
        {},
        {"models": []},
        {"models": [{"name": []}]},
        {"models": [{"name": "demo:1b", "remote_host": "cloud"}]},
    ],
)
def test_missing_or_remote_model(local, data):
    local.return_value = reply(data)
    with pytest.raises(Unavailable):
        Ollama().analyze("SMS", "demo")
    assert local.call_count == 1


def test_external_endpoint_rejected(local, monkeypatch):
    monkeypatch.setenv("OLLAMA_URL", "https://example.org")
    assert scan("SMS", "hello").fallback
    local.assert_not_called()


@pytest.mark.parametrize(
    "extra",
    [
        {"done": False},
        {"done_reason": "length"},
        {"error": "private diagnostic"},
        {"message": []},
        {"message": {"role": "user", "content": '{"findings":[]}'}},
    ],
)
def test_bad_envelope(local, extra):
    data = {"done": True, "message": {"content": '{"findings":[]}'}, **extra}
    local.side_effect = [reply(TAGS), reply(data)]
    r = scan("SMS", "Act now")
    assert (
        r.fallback and not r.model and "private diagnostic" not in r.model_dump_json()
    )


def test_redirect_is_not_followed(local):
    local.return_value = reply({}, 302)
    assert scan("SMS", "Urgent").fallback
    assert local.call_count == 1 and local.call_args.kwargs["allow_redirects"] is False


@pytest.mark.skipif(
    os.getenv("LIVE_OLLAMA") != "1", reason="Set LIVE_OLLAMA=1 to run a real model"
)
def test_live_api():
    load_dotenv()
    report = scan("SMS", EXAMPLES["SMS"])
    assert report.model and report.fallback is None, report.fallback
    assert report.score >= 60
