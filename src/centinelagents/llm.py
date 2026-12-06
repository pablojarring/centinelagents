"""Proveedor de LLM configurable por variable de entorno.

CENTINEL_MODEL usa el formato "proveedor:modelo", por ejemplo "anthropic:claude-sonnet-5-5".
Si no está definida, los agentes trabajan en modo determinista.
"""

from __future__ import annotations

import os


def get_llm():
    model = os.getenv("CENTINEL_MODEL", "").strip()
    if not model:
        return None
    from langchain.chat_models import init_chat_model

    return init_chat_model(model, temperature=0)
