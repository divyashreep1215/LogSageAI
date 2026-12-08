import json
import sqlite3
from pathlib import Path

import pytest

from logsage.parser import parse_log
from logsage.ai import (DEFAULT_MODEL, MAX_COMPLETION_TOKENS, analyze_with_groq, extract_usage, investigate_with_groq, validate_analysis)
from logsage.database import save_investigation, list_investigations, delete_investigation, get_groq_cache

SAMPLES = {
    "python_module_not_found.log": ("ModuleNotFoundError", "High", "Import / module"),
    "python_type_error.log": ("TypeError", "High", "Python type error"),
    "javascript_type_error.log": ("TypeError", "High", "JavaScript type error"),
    "database_connection.log": ("Database/connection error", "High", "Database / connectivity"),
    "http_500.log": ("HTTP 5xx error", "High", "HTTP server error"),
}

@pytest.mark.parametrize("filename,expected", SAMPLES.items())
def test_all_sample_logs(filename, expected):
    result = parse_log((Path(__file__).parents[1] / "samples" / filename).read_text(encoding="utf-8"))
    assert (result["error_type"], result["severity"], result["category"]) == expected
    assert result["message"] and result["root_cause"] and result["recommended_fix"]
    assert "not AI-generated" in result["uncertainty"]

@pytest.mark.parametrize("log,category,expected_text", [
    ("Traceback\n  File \"main.py\", line 8\nTypeError: bad", "Python type error", "incompatible type"),
    ("TypeError: Cannot read properties of undefined\n at render (src/app.js:9:2)", "JavaScript type error", "undefined"),
    ("GET /orders 500 Internal Server Error\nrequest_id=abc", "HTTP server error", "does not identify"),
    ("GET /private 403 Forbidden", "HTTP client error", "HTTP 4xx"),
])
def test_error_specific_explanations(log, category, expected_text):
    result = parse_log(log)
    assert result["category"] == category
    assert expected_text.lower() in (result["root_cause"] + result["explanation"]).lower()


@pytest.mark.parametrize("log", [
    'GET /api/orders 500 Internal Server Error\nFATAL: database "app_db" does not exist\n  File "service.py", line 44, in load',
    'HTTP 500 Internal Server Error\nFATAL: database "app_db" does not exist',
])
def test_http_500_prioritizes_explicit_missing_database_error(log):
    result = parse_log(log)
    assert result["error_type"] == "Database does not exist"
    assert result["category"] == "Database / missing database"
    assert "database \"app_db\" does not exist" in result["message"]
    assert "database server reported" in result["root_cause"].lower()
    assert result["http_status"] == 500
    assert any("500" in item for item in result["supporting_context"])
    assert result["confidence"] == "Low"
    if "service.py" in log:
        assert result["location"] == {"file": "service.py", "line": 44}
        assert any("service.py:44" in item for item in result["supporting_context"])

def test_generic_authentication_failure_is_not_assumed_to_be_database():
    result = parse_log("AuthenticationError: authentication failed")
    assert result["error_type"] == "AuthenticationError"
    assert result["category"] == "Python exception"

def test_missing_database_without_http_status_is_specific_but_cautious():
    result = parse_log('FATAL: database "app_db" does not exist')
    assert result["error_type"] == "Database does not exist"
    assert result["http_status"] is None
    assert result["confidence"] == "Low"

@pytest.mark.parametrize("log,error_type,category", [
    ("psycopg2.OperationalError: connection refused", "Database/connection error", "Database / connectivity"),
    ('FATAL: password authentication failed for user "api"', "Database authentication error", "Database / authentication"),
    ("ValueError: invalid literal", "ValueError", "Python exception"),
    ("KeyError: missing", "KeyError", "Python exception"),
    ("AttributeError: no attribute", "AttributeError", "Python exception"),
])
def test_specific_database_and_python_exception_detection(log, error_type, category):
    result = parse_log("HTTP/1.1 500 Internal Server Error\n" + log)
    assert result["error_type"] == error_type
    assert result["category"] == category
    assert result["http_status"] == 500
    assert result["confidence"] == "Low"

def test_http_summary_uses_status_line():
    result = parse_log("ERROR GET /api/items 500 Internal Server Error\nrequest_id=abc")
    assert "500 Internal Server Error" in result["message"]
    assert result["severity"] == "High"

@pytest.mark.parametrize("log", ["", " ", None, 42])
def test_empty_or_invalid_input(log):
    with pytest.raises(ValueError):
        parse_log(log)

def test_unknown_malformed_log_is_cautious():
    result = parse_log("garbled ???\nnot a traceback")
    assert result["error_type"] == "Unknown error"
    assert result["severity"] == "Unknown"
    assert "No supported error signature" in result["root_cause"]
    assert result["confidence"] == "Low"

def test_critical_severity_and_location():
    result = parse_log('FATAL: stopped\n  File "worker.py", line 22, in run')
    assert result["severity"] == "Critical"
    assert result["location"] == {"file": "worker.py", "line": 22}

def valid_response():
    return {"root_cause":"Likely a missing configuration value", "explanation":"The log reports that the required value was unavailable.",
            "recommended_fixes":["Set the required value in deployment configuration.", "Confirm the service reads the expected variable."],
            "prevention_tip":"Validate required configuration during startup.", "confidence":"medium"}

class FakeClient:
    def __init__(self, content=None, usage=None, error=None):
        from types import SimpleNamespace
        self.calls = []
        self.content, self.usage, self.error = content, usage, error
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))
    def create(self, **kwargs):
        from types import SimpleNamespace
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        content = self.content if self.content is not None else json.dumps(valid_response())
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=content))], usage=self.usage)

def test_groq_success_model_limits_and_usage():
    from types import SimpleNamespace
    usage = SimpleNamespace(prompt_tokens=101, completion_tokens=75, total_tokens=176,
                            prompt_tokens_details=SimpleNamespace(cached_tokens=20))
    client = FakeClient(usage=usage)
    result, tokens = analyze_with_groq("TypeError: x", model="chosen/model", client=client)
    assert result == valid_response()
    assert tokens == {"prompt_tokens":101,"completion_tokens":75,"total_tokens":176,"cached_tokens":20}
    call = client.calls[0]
    assert call["model"] == "chosen/model"
    assert call["max_completion_tokens"] == MAX_COMPLETION_TOKENS == 250
    assert call["response_format"] == {"type":"json_object"}
    assert call["reasoning_effort"] == "low"

def test_groq_usage_does_not_invent_missing_values():
    assert extract_usage(None) == {}
    assert extract_usage({"prompt_tokens":4}) == {"prompt_tokens":4}

def test_groq_caps_input_at_3000_chars():
    client = FakeClient()
    analyze_with_groq("x" * 3000 + "SECRET_SENTINEL", client=client)
    prompt = client.calls[0]["messages"][1]["content"]
    assert prompt.endswith("x" * 3000)
    assert "SECRET_SENTINEL" not in prompt

def test_groq_rejects_empty_and_malformed_responses():
    with pytest.raises(ValueError, match="non-empty log"):
        analyze_with_groq("  ", client=FakeClient())
    for content in ("not JSON", "{}", json.dumps({**valid_response(), "recommended_fixes":["only one"]})):
        with pytest.raises(ValueError, match="malformed analysis"):
            analyze_with_groq("log", client=FakeClient(content=content))

def test_missing_groq_api_key(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="GROQ_API_KEY is missing"):
        analyze_with_groq("log", api_key="", client=None)

def _sdk_error(kind):
    import httpx, groq
    request = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    if kind == "timeout":
        return groq.APITimeoutError(request=request)
    if kind == "network":
        return groq.APIConnectionError(request=request)
    status = 429 if kind == "rate" else 401 if kind == "key" else 404
    response = httpx.Response(status, request=request)
    cls = groq.RateLimitError if kind == "rate" else groq.AuthenticationError if kind == "key" else groq.NotFoundError
    return cls("mock failure", response=response, body=None)

@pytest.mark.parametrize("kind,message", [("rate","rate limit"),("key","rejected the API key"),
    ("missing_model","unavailable"),("timeout","timed out"),("network","reach GroqCloud")])
def test_groq_service_errors_are_friendly(kind, message):
    with pytest.raises(RuntimeError, match=message):
        analyze_with_groq("log", client=FakeClient(error=_sdk_error(kind)))

def test_groq_sqlite_cache_hit_miss_and_model_key(tmp_path):
    path = tmp_path / "cache.db"
    calls = []
    def factory(*args, **kwargs):
        client = FakeClient()
        calls.append(client)
        return client
    import logsage.ai as ai
    original = ai.Groq
    ai.Groq = factory
    try:
        first = investigate_with_groq("hello  ", model="model-a", api_key="test-only", db_path=path)
        second = investigate_with_groq("hello\n", model="model-a", api_key=None, db_path=path)
        third = investigate_with_groq("hello", model="model-b", api_key="test-only", db_path=path)
    finally:
        ai.Groq = original
    assert first[2] == "groq" and second[2] == "sqlite-cache" and third[2] == "groq"
    assert len(calls) == 2
    assert get_groq_cache("hello", "model-a", path)["analysis"] == valid_response()

def test_db_persistence_and_parameterized_delete(tmp_path):
    path = tmp_path / "history.db"
    analysis = parse_log("TypeError: first")
    rid = save_investigation("first", analysis, db_path=path)
    save_investigation("second", analysis, db_path=path)
    assert len(list_investigations(path)) == 2
    assert not delete_investigation("1 OR 1=1", path)
    assert len(list_investigations(path)) == 2
    assert delete_investigation(rid, path)
    assert len(list_investigations(path)) == 1

def test_db_error_is_reported(tmp_path):
    with pytest.raises(sqlite3.Error):
        list_investigations(tmp_path / "missing" / "history.db")


def test_bare_request_id_is_not_misclassified_as_http():
    result = parse_log("request_id=404\\nworker completed")
    assert result["error_type"] == "Unknown error"
    assert result["severity"] == "Unknown"

def test_javascript_type_error_does_not_assume_missing_property():
    result = parse_log("TypeError: value is not a function\\n at run (src/app.js:3:1)")
    assert result["category"] == "JavaScript type error"
    assert "do not assume" in result["explanation"]

