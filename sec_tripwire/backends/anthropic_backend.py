"""Anthropic Claude backend."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import anthropic

if TYPE_CHECKING:
    from sec_tripwire.config import Config

log = logging.getLogger(__name__)


class AnthropicBackend:
    def __init__(self, config: "Config") -> None:
        self._client = anthropic.Anthropic(api_key=config.anthropic_api_key)
        self._model = config.triager.model
        self._max_tokens = config.triager.max_tokens

    def complete(self, system: str, user: str) -> str:
        response = self._client.messages.create(
            model=self._model,
            max_tokens=self._max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        parts: list[str] = []
        for block in response.content:
            if getattr(block, "type", None) == "text":
                parts.append(block.text)
        return "\n".join(parts).strip()
