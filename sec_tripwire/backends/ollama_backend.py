"""Ollama backend — uses Ollama's OpenAI-compatible /v1/chat/completions endpoint.

No extra dependencies: calls the API with the `requests` library that's
already in requirements.txt.

Ollama must be running locally (or wherever base_url points). Pull the model
first with: ollama pull <model>
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import requests

if TYPE_CHECKING:
    from sec_tripwire.config import Config

log = logging.getLogger(__name__)

_TIMEOUT = 300  # seconds — large models + batch responses need more time


class OllamaBackend:
    def __init__(self, config: "Config") -> None:
        base = config.triager.base_url.rstrip("/")
        self._endpoint = f"{base}/v1/chat/completions"
        self._model = config.triager.model
        self._max_tokens = config.triager.max_tokens

    def complete(self, system: str, user: str) -> str:
        payload = {
            "model": self._model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "max_tokens": self._max_tokens,
            "stream": False,
            "options": {
                "num_ctx": 32768,
                "num_predict": self._max_tokens,  # Ollama-native equivalent of max_tokens
            },
        }
        resp = requests.post(self._endpoint, json=payload, timeout=_TIMEOUT)
        resp.raise_for_status()
        data = resp.json()
        return data["choices"][0]["message"]["content"].strip()
