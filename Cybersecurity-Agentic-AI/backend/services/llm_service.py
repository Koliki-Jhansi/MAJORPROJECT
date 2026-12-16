"""Configurable LLM provider abstraction with strict no-fabrication guardrails."""

import logging
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage

from config import get_settings
from security.sanitizer import sanitize_exception

logger = logging.getLogger("cybersecurity_soc.llm")

INVESTIGATION_SYSTEM_PROMPT = (
    "You are an evidence-based Tier-2 Cybersecurity Threat Investigation assistant. "
    "Analyze ONLY the structured telemetry, ML prediction metrics, historical event counts, "
    "and MITRE ATT&CK mappings provided in the user message. "
    "NEVER invent IP reputation scores, WHOIS data, geolocation, CVE IDs, or unseen packet payloads. "
    "If data is listed under unavailable_data, explicitly state that it is unavailable."
)


def _get_chat_model() -> tuple[Any | None, str]:
    """Instantiate configured LangChain chat model, or return (None, 'none')."""
    settings = get_settings()
    provider = settings.llm_provider.strip().lower()

    if provider in {"", "none", "disabled"}:
        return None, "none"

    if provider in {"openai", "openai_compatible"}:
        if not settings.llm_api_key.strip():
            logger.info("LLM_PROVIDER=%s but LLM_API_KEY is empty; using deterministic fallback.", provider)
            return None, "none"
        from langchain_openai import ChatOpenAI

        kwargs: dict[str, Any] = {
            "model": settings.llm_model,
            "api_key": settings.llm_api_key,
            "temperature": 0.1,
        }
        if settings.llm_base_url.strip():
            kwargs["base_url"] = settings.llm_base_url.strip()
        return ChatOpenAI(**kwargs), provider

    if provider == "ollama":
        from langchain_ollama import ChatOllama

        return (
            ChatOllama(
                model=settings.ollama_model,
                base_url=settings.ollama_base_url,
                temperature=0.1,
            ),
            "ollama",
        )

    logger.warning("Unknown LLM_PROVIDER '%s'; falling back to deterministic reasoning.", provider)
    return None, "none"


def generate_investigation_narrative(
    evidence_payload: dict[str, Any],
    deterministic_summary: str,
) -> tuple[str, bool, str]:
    """Generate an evidence-grounded threat summary using an LLM if configured, else deterministic."""
    model, provider = _get_chat_model()
    if model is None:
        return deterministic_summary, False, "none"

    try:
        prompt = (
            "Summarize this cybersecurity investigation in 3-5 concise, factual sentences "
            "grounded strictly in the JSON evidence below:\n\n"
            f"{evidence_payload}"
        )
        response = model.invoke(
            [
                SystemMessage(content=INVESTIGATION_SYSTEM_PROMPT),
                HumanMessage(content=prompt),
            ]
        )
        content = getattr(response, "content", "")
        if isinstance(content, str) and content.strip():
            return content.strip(), True, provider
    except Exception as exc:
        logger.warning(
            "LLM invocation failed (%s); using deterministic summary: %s",
            provider,
            sanitize_exception(exc),
        )

    return deterministic_summary, False, "none"
