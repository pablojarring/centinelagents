"""Proveedor de LLM configurable por variable de entorno.

CENTINEL_MODEL usa el formato "proveedor:modelo", por ejemplo "anthropic:claude-sonnet-5-5".
Si no está definida, los agentes trabajan en modo determinista.
"""

from __future__ import annotations

import os

# Incluye los tokens de razonamiento de los modelos que piensan antes de responder.
MAX_TOKENS = 16000


def get_llm():
    model = os.getenv("CENTINEL_MODEL", "").strip()
    if not model:
        return None
    from langchain.chat_models import init_chat_model

    # Sin `temperature`: los modelos actuales de Anthropic rechazan valores distintos del predeterminado.
    return init_chat_model(model, max_tokens=MAX_TOKENS)


def structured(llm, schema):
    """Salida estructurada por JSON schema: el modo por llamada a herramienta forzada falla en modelos recientes."""
    return llm.with_structured_output(schema, method="json_schema")


def text_of(message) -> str:
    """Texto de una respuesta, sin los bloques de razonamiento."""
    content = message.content
    if isinstance(content, str):
        return content.strip()
    return "".join(b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text").strip()
