"""LLM provider configurable through an environment variable.

CENTINEL_MODEL uses the "provider:model" format, for example "anthropic:claude-sonnet-5-5".
If it is not set, the agents work in deterministic mode, unless `answering_with` gives them another one (see host.py).
"""

from __future__ import annotations

import os
from contextlib import contextmanager

# Includes the reasoning tokens of models that think before answering.
MAX_TOKENS = 16000


_substitute = None


@contextmanager
def answering_with(llm):
    """Uses `llm` instead of the configured model."""
    global _substitute
    previous, _substitute = _substitute, llm
    try:
        yield llm
    finally:
        _substitute = previous


def get_llm():
    if _substitute is not None:
        return _substitute
    model = os.getenv("CENTINEL_MODEL", "").strip()
    if not model:
        return None
    from langchain.chat_models import init_chat_model

    # No `temperature`: current Anthropic models reject values other than the default.
    return init_chat_model(model, max_tokens=MAX_TOKENS)


def structured(llm, schema):
    """Structured output through JSON schema: forced tool calling fails on recent models."""
    return llm.with_structured_output(schema, method="json_schema")


def text_of(message) -> str:
    """Text of a response, without the reasoning blocks."""
    content = message.content
    if isinstance(content, str):
        return content.strip()
    return "".join(b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text").strip()
