"""
Unified LLM provider interface for CyberAegis.

Supports:
  - Claude  (Anthropic — default, the GOAT)  →  claude-opus-4-7
  - GPT     (OpenAI)                          →  gpt-4o
  - Gemini  (Google)                          →  gemini-2.0-flash

All three return the SAME Pydantic object your detector code expects,
so the rest of the app doesn't need to care which provider is active.
"""
import os
import json
from typing import Type, TypeVar
from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)


class LLMProvider:
    """Abstract base — returns a validated Pydantic instance of `schema`."""
    name: str = "base"
    model: str = ""

    def call_structured(self, system: str, user: str, schema: Type[T]) -> T:
        raise NotImplementedError


# ----------------------------------------------------------------------
# Claude (Anthropic)  — default
# ----------------------------------------------------------------------
class ClaudeProvider(LLMProvider):
    name = "claude"
    model = "claude-opus-4-7"

    def __init__(self, api_key: str | None = None):
        import anthropic
        self._client = anthropic.Anthropic(api_key=api_key) if api_key else anthropic.Anthropic()

    def call_structured(self, system: str, user: str, schema: Type[T]) -> T:
        response = self._client.messages.parse(
            model=self.model,
            max_tokens=1024,
            system=system,
            messages=[{"role": "user", "content": user}],
            output_format=schema,
        )
        return response.parsed_output


# ----------------------------------------------------------------------
# OpenAI  (GPT)
# ----------------------------------------------------------------------
class OpenAIProvider(LLMProvider):
    name = "openai"
    model = "gpt-4o-2024-08-06"  # first model with native structured outputs

    def __init__(self, api_key: str | None = None):
        from openai import OpenAI
        self._client = OpenAI(api_key=api_key) if api_key else OpenAI()

    def call_structured(self, system: str, user: str, schema: Type[T]) -> T:
        response = self._client.beta.chat.completions.parse(
            model=self.model,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            response_format=schema,
        )
        return response.choices[0].message.parsed


# ----------------------------------------------------------------------
# Gemini  (Google)
# ----------------------------------------------------------------------
class GeminiProvider(LLMProvider):
    name = "gemini"
    model = "gemini-2.0-flash"

    def __init__(self, api_key: str | None = None):
        import google.generativeai as genai
        genai.configure(api_key=api_key or os.getenv("GEMINI_API_KEY"))
        self._genai = genai

    def call_structured(self, system: str, user: str, schema: Type[T]) -> T:
        model = self._genai.GenerativeModel(
            model_name=self.model,
            system_instruction=system,
        )
        response = model.generate_content(
            user,
            generation_config={
                "response_mime_type": "application/json",
                "response_schema": schema,
            },
        )
        # Gemini returns JSON string; parse with Pydantic
        data = json.loads(response.text)
        return schema(**data)


# ----------------------------------------------------------------------
# Factory
# ----------------------------------------------------------------------
_CACHE: dict[str, LLMProvider] = {}


def get_provider(name: str | None = None) -> LLMProvider:
    """Resolve provider from name or LLM_PROVIDER env var. Caches instance."""
    name = (name or os.getenv("LLM_PROVIDER", "claude")).lower()
    if name in _CACHE:
        return _CACHE[name]

    if name == "claude":
        provider = ClaudeProvider(os.getenv("ANTHROPIC_API_KEY"))
    elif name in ("openai", "gpt"):
        provider = OpenAIProvider(os.getenv("OPENAI_API_KEY"))
    elif name == "gemini":
        provider = GeminiProvider(os.getenv("GEMINI_API_KEY"))
    else:
        raise ValueError(f"Unknown LLM provider: {name!r}  (use claude/openai/gemini)")

    _CACHE[name] = provider
    return provider
