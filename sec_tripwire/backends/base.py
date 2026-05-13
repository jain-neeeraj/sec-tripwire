"""Provider-agnostic LLM backend interface.

Any backend must implement `complete(system, user) -> str`. The triager
calls this and never knows which provider is underneath.

Add a new backend by:
  1. Creating sec_tripwire/backends/<name>_backend.py with a class that
     implements the LLMBackend protocol.
  2. Adding a branch in get_backend() below.
  3. Adding the provider name to TriagerConfig in config.py.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from sec_tripwire.config import Config


@runtime_checkable
class LLMBackend(Protocol):
    def complete(self, system: str, user: str) -> str:
        """Send a system + user message pair and return the model's text response."""
        ...


def get_backend(config: "Config") -> LLMBackend:
    """Instantiate the backend named in config.triager.provider."""
    provider = config.triager.provider
    if provider == "anthropic":
        from sec_tripwire.backends.anthropic_backend import AnthropicBackend
        return AnthropicBackend(config)
    if provider == "ollama":
        from sec_tripwire.backends.ollama_backend import OllamaBackend
        return OllamaBackend(config)
    raise ValueError(
        f"Unknown LLM provider '{provider}'. "
        "Supported values: 'anthropic', 'ollama'."
    )
