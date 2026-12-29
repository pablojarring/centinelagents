"""The model that the agents use: a public API, the company's own cloud, or a server inside its network.

CENTINEL_MODEL         "provider:model", for example "anthropic:claude-sonnet-5-5" or "bedrock_converse:<model id>".
                       Without it the agents work in deterministic mode, unless `answering_with` gives them another one (see host.py).
CENTINEL_BASE_URL      Address of the model, when it is not the provider's usual one: a gateway, a private endpoint, vLLM...
CENTINEL_OUTPUT        "schema" (default) uses the provider's structured output. "text" asks for the JSON in the prompt, for servers without it.
CENTINEL_PRIVATE_ONLY  "1" refuses to send code to the public API of a vendor.
"""

from __future__ import annotations

import json
import os
import re
from contextlib import contextmanager
from dataclasses import dataclass
from urllib.parse import urlsplit

from pydantic import BaseModel, ValidationError

# Includes the reasoning tokens of models that think before answering.
MAX_TOKENS = 16000

# Providers that work with the company's own account or machine: the address depends on its credentials and region.
OWN_CLOUD = {
    "bedrock": "your AWS account", "bedrock_converse": "your AWS account", "anthropic_bedrock": "your AWS account",
    "bedrock_mantle_anthropic": "your AWS account", "bedrock_mantle_openai": "your AWS account",
    "google_vertexai": "your Google Cloud project", "google_anthropic_vertex": "your Google Cloud project",
    "azure_openai": "your Azure resource", "azure_ai": "your Azure resource", "ollama": "this machine (Ollama)",
}
# Providers whose package was seen sending the request to CENTINEL_BASE_URL. Others can ignore it without saying so (ChatAnthropicBedrock
# does), and the code would go somewhere else than what Centinel says.
CUSTOM_URL = {"openai", "anthropic", "azure_openai", "bedrock_converse", "google_anthropic_vertex", "ollama"}
EXTRAS = {"langchain_anthropic": "anthropic", "langchain_openai": "openai", "langchain_aws": "aws", "langchain_google_vertexai": "google",
          "langchain_ollama": "ollama"}
_LOCAL = {"localhost", "127.0.0.1", "::1"}


class ModelError(Exception):
    """The configured model cannot be used."""


@dataclass(frozen=True)
class ModelConfig:
    provider: str
    model: str
    url: str = ""
    output: str = "schema"
    private_only: bool = False

    @property
    def destination(self) -> str:
        """Where the code goes, for people to read."""
        if self.url:
            return urlsplit(self.url).netloc
        return OWN_CLOUD.get(self.provider, f"the public API of {self.provider}")

    @property
    def private(self) -> bool:
        return bool(self.url) or self.provider in OWN_CLOUD

    @property
    def in_clear(self) -> bool:
        parts = urlsplit(self.url)
        return parts.scheme == "http" and parts.hostname not in _LOCAL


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


def private_only() -> bool:
    return os.getenv("CENTINEL_PRIVATE_ONLY", "").strip().lower() in {"1", "true", "yes"}


def configured() -> ModelConfig | None:
    """What the environment asks for, already checked. None if there is no model."""
    name = os.getenv("CENTINEL_MODEL", "").strip()
    if not name:
        return None
    provider, colon, model = name.partition(":")
    if not colon or not provider or not model:
        raise ModelError("CENTINEL_MODEL must have the form provider:model, for example bedrock_converse:<model id>")
    url, output = os.getenv("CENTINEL_BASE_URL", "").strip(), os.getenv("CENTINEL_OUTPUT", "").strip() or "schema"
    if output not in {"schema", "text"}:
        raise ModelError("CENTINEL_OUTPUT must be 'schema' or 'text'")
    if url:
        parts = urlsplit(url)
        if parts.scheme not in {"https", "http"} or not parts.hostname:
            raise ModelError("CENTINEL_BASE_URL must be an http(s) address")
        if parts.username or parts.password:
            raise ModelError("CENTINEL_BASE_URL must not include credentials: use the provider's own variables")
        if provider not in CUSTOM_URL:
            raise ModelError(f"CENTINEL_BASE_URL is only supported with {', '.join(sorted(CUSTOM_URL))}: {provider} could ignore it. Gateways usually accept openai")
    config = ModelConfig(provider, model, url, output, private_only())
    if config.private_only and not config.private:
        raise ModelError(f"CENTINEL_PRIVATE_ONLY is on and {name} would send the code to {config.destination}. Set CENTINEL_BASE_URL or use the provider of your cloud")
    return config


def get_llm():
    if _substitute is not None:
        return _substitute
    config = configured()
    if config is None:
        return None
    if config.private_only:
        for name in ("LANGSMITH_TRACING", "LANGSMITH_TRACING_V2", "LANGCHAIN_TRACING", "LANGCHAIN_TRACING_V2"):
            os.environ[name] = "false"  # LangChain would send a copy of every prompt to an outside service
    from langchain.chat_models import init_chat_model

    # No `temperature`: current Anthropic models reject values other than the default.
    options = {"num_predict" if config.provider == "ollama" else "max_tokens": MAX_TOKENS}
    if config.url:
        options["azure_endpoint" if config.provider == "azure_openai" else "base_url"] = config.url
    try:
        return init_chat_model(config.model, model_provider=config.provider, **options)
    except ImportError as exc:
        extra = next((e for package, e in EXTRAS.items() if package in str(exc) or package.replace("_", "-") in str(exc)), None)
        raise ModelError(f"the package for {config.provider} is missing" + (f": install centinelagents[{extra}]" if extra else f" ({exc})")) from exc


def structured(llm, schema):
    """Structured output through JSON schema: forced tool calling fails on recent models."""
    if _substitute is None and os.getenv("CENTINEL_OUTPUT", "").strip() == "text":
        return _InText(llm, schema)
    return llm.with_structured_output(schema, method="json_schema")


def parse_answer(schema: type[BaseModel], text: str) -> BaseModel:
    """Reads the JSON object of an answer, also when it comes in a code block or with text around it."""
    text = re.sub(r"(?s)^\s*<think>.*?</think>", "", text).strip()
    fenced = re.fullmatch(r"(?s)```(?:json)?\s*\n(.*)\n\s*```", text)
    text = fenced.group(1) if fenced else text
    try:
        return schema.model_validate_json(text)
    except ValidationError as exc:
        lo, hi = text.find("{"), text.rfind("}")
        if exc.errors()[0]["type"] != "json_invalid" or lo < 0 or hi < lo or (lo == 0 and hi == len(text) - 1):
            raise
        return schema.model_validate_json(text[lo: hi + 1])


def explain(exc: ValidationError) -> str:
    return "; ".join(f"{'.'.join(map(str, e['loc'])) or 'JSON'}: {e['msg']}" for e in exc.errors()[:3])


class _InText:
    """Structured output for servers that do not offer it: the schema goes in the prompt and the answer is checked here."""

    def __init__(self, llm, schema: type[BaseModel]):
        self.llm, self.schema = llm, schema

    def invoke(self, messages):
        (role, system), *rest = messages
        shape = json.dumps(self.schema.model_json_schema(), ensure_ascii=False)
        messages = [(role, f"{system}\n\nAnswer only with a JSON object that follows this schema, without any other text:\n{shape}"), *rest]
        answer = text_of(self.llm.invoke(messages))
        try:
            return parse_answer(self.schema, answer)
        except ValidationError as exc:
            again = [*messages, ("ai", answer or "(empty)"), ("human", f"That answer is not valid: {explain(exc)}. Send only the corrected JSON object.")]
            return parse_answer(self.schema, text_of(self.llm.invoke(again)))


def text_of(message) -> str:
    """Text of a response, without the reasoning blocks."""
    content = message.content
    if isinstance(content, str):
        return content.strip()
    return "".join(b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text").strip()


class _Hello(BaseModel):
    ready: bool
    word: str


def try_model() -> tuple[str | None, dict[str, str]]:
    """Asks a question without any code in both formats. Returns (format that works, {format: problem})."""
    llm, problems = get_llm(), {}
    question = [("system", "You check a connection."), ("human", 'Return ready=true and word="centinel".')]
    for output, ask in (("schema", lambda: llm.with_structured_output(_Hello, method="json_schema")), ("text", lambda: _InText(llm, _Hello))):
        try:
            answer = ask().invoke(question)
            if isinstance(answer, _Hello) and answer.ready and answer.word.strip().lower() == "centinel":
                return output, problems
            problems[output] = "it answered something else"
        except Exception as exc:
            problems[output] = f"{type(exc).__name__}: {exc}"
    return None, problems
