"""The one place that talks to Ollama."""
import requests

from config import CONTEXT_TOKENS, OLLAMA_CHAT_URL, OLLAMA_HOST, REQUEST_TIMEOUT


class OllamaError(RuntimeError):
    """Ollama could not be reached or did not return a usable answer."""


def chat(messages, model, response_format=None, options=None):
    """Send a chat request and return the reply text. Raises OllamaError on any failure."""
    return request_chat(messages, model, response_format, options)[0]


def request_chat(messages, model, response_format=None, options=None, logprobs=False):
    """Like `chat`, but also return the tokens of the reply with their probabilities (empty if unsupported)."""
    payload = {
        "model": model,
        "messages": messages,
        "stream": False,
        "think": False,  # answer straight away, also with models that can reason first
        "options": {"num_ctx": CONTEXT_TOKENS, **(options or {})},
    }
    if response_format is not None:
        payload["format"] = response_format
    if logprobs:
        payload |= {"logprobs": True, "top_logprobs": 10}

    try:
        response = requests.post(OLLAMA_CHAT_URL, json=payload, timeout=REQUEST_TIMEOUT)
    except requests.ConnectionError as e:
        raise OllamaError(f"Can't reach Ollama at {OLLAMA_HOST}. Start it with `ollama serve`.") from e
    except requests.Timeout as e:
        raise OllamaError(f"Ollama did not answer within {REQUEST_TIMEOUT:g}s.") from e
    except requests.RequestException as e:
        raise OllamaError(f"Request to Ollama failed: {e}") from e

    try:
        body = response.json()
    except ValueError:
        body = {}
    if not isinstance(body, dict):
        body = {}
    if response.status_code == 404:
        raise OllamaError(f"Model '{model}' not found. Download it with `ollama pull {model}`.")
    if not response.ok:
        raise OllamaError(f"Ollama error {response.status_code}: {body.get('error', response.reason)}")

    try:
        return body["message"]["content"].strip(), body.get("logprobs") or []
    except (KeyError, TypeError, AttributeError) as e:
        raise OllamaError("Ollama returned an unexpected response.") from e


def require_models(*models):
    """Raise OllamaError unless Ollama is up and has these models.

    The evaluation scripts call this first: the firewall blocks everything while
    Ollama is down, which would otherwise look like a perfect block rate.
    """
    try:
        response = requests.get(f"{OLLAMA_HOST}/api/tags", timeout=10)
        response.raise_for_status()
        installed = {m["name"] for m in response.json()["models"]}
    except (requests.RequestException, ValueError, KeyError, TypeError) as e:
        raise OllamaError(f"Can't reach Ollama at {OLLAMA_HOST}. Start it with `ollama serve`.") from e
    for model in models:
        if model not in installed and f"{model}:latest" not in installed:
            raise OllamaError(f"Model '{model}' not found. Download it with `ollama pull {model}`.")
