import requests
from backend.ai import ollama_client


class MockResponse:
    def raise_for_status(self):
        pass

    def json(self):
        return {"response": "Security explanation generated."}


def test_successful_ollama_response(monkeypatch):
    monkeypatch.setattr(
        ollama_client.requests,
        "post",
        lambda *args, **kwargs: MockResponse()
    )

    result = ollama_client.generate_ai_response("Explain public SSH.")

    assert result == "Security explanation generated."


def test_handles_empty_response(monkeypatch):
    class EmptyResponse(MockResponse):
        def json(self):
            return {"response": ""}

    monkeypatch.setattr(
        ollama_client.requests,
        "post",
        lambda *args, **kwargs: EmptyResponse()
    )

    result = ollama_client.generate_ai_response("Explain security.")

    assert result == "ERROR: Ollama returned an empty response."


def test_handles_connection_error(monkeypatch):
    def mock_post(*args, **kwargs):
        raise requests.exceptions.ConnectionError()

    monkeypatch.setattr(ollama_client.requests, "post", mock_post)

    result = ollama_client.generate_ai_response("Test prompt")

    assert "Cannot connect to Ollama" in result


def test_handles_timeout(monkeypatch):
    def mock_post(*args, **kwargs):
        raise requests.exceptions.Timeout()

    monkeypatch.setattr(ollama_client.requests, "post", mock_post)

    result = ollama_client.generate_ai_response("Test prompt")

    assert "timed out" in result


def test_handles_http_error(monkeypatch):
    def mock_post(*args, **kwargs):
        raise requests.exceptions.HTTPError("Server error")

    monkeypatch.setattr(ollama_client.requests, "post", mock_post)

    result = ollama_client.generate_ai_response("Test prompt")

    assert "Ollama request failed" in result


def test_handles_invalid_json(monkeypatch):
    class InvalidResponse(MockResponse):
        def json(self):
            raise ValueError("Invalid JSON")

    monkeypatch.setattr(
        ollama_client.requests,
        "post",
        lambda *args, **kwargs: InvalidResponse()
    )

    result = ollama_client.generate_ai_response("Test prompt")

    assert result == "ERROR: Invalid response received from Ollama."