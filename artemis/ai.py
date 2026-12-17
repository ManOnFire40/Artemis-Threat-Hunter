"""Optional AI assistant: draft a detection rule, or write a threat briefing, with the analyst's own AI provider.

Everything else in Artemis works without it. Nothing is sent anywhere until the analyst picks a provider and
asks for a draft or a briefing, and what is sent is shown first (the item, the IOCs, the platform name).

Providers: Claude (Anthropic), ChatGPT (OpenAI), Gemini (Google), Grok (xAI), or a local model behind an
OpenAI-compatible server (Ollama, LM Studio, llama.cpp, vLLM). Keys are kept in memory for the session or read
from environment variables; they are never written to disk, logged, or returned to the page. Only the chosen
provider, the model names and the local server address are saved (<data dir>/ai.json).

Standard library only (the project keeps its dependencies to PyYAML, pywebview and openpyxl), so each provider is
called over its documented REST API.
"""
import json
import re
from pathlib import Path

from artemis.siem.http import Client, ConnectError

AI_TIMEOUT = 300
MAX_PROMPT = 120_000

PROVIDERS = {
    "anthropic": {"label": "Claude (Anthropic)", "base": "https://api.anthropic.com",
                  "env": "ARTEMIS_ANTHROPIC_API_KEY", "model": "claude-opus-5-5",
                  "key_hint": "An API key from the Claude Console (console.anthropic.com > API keys)."},
    "openai": {"label": "ChatGPT (OpenAI)", "base": "https://api.openai.com/v1", "env": "ARTEMIS_OPENAI_API_KEY",
               "model": "", "key_hint": "An API key from platform.openai.com > API keys."},
    "gemini": {"label": "Gemini (Google)", "base": "https://generativelanguage.googleapis.com/v1beta",
               "env": "ARTEMIS_GEMINI_API_KEY", "model": "",
               "key_hint": "An API key from Google AI Studio (aistudio.google.com > Get API key)."},
    "grok": {"label": "Grok (xAI)", "base": "https://api.x.ai/v1", "env": "ARTEMIS_XAI_API_KEY", "model": "",
             "key_hint": "An API key from console.x.ai."},
    "local": {"label": "Local model (Ollama, LM Studio...)", "base": "http://localhost:11434/v1",
              "env": "ARTEMIS_LOCAL_AI_KEY", "model": "",
              "key_hint": "No key for Ollama or LM Studio. The server must speak the OpenAI chat API (…/v1)."},
}
ANTHROPIC_VERSION = "2026-10-21"
_FALLBACK_MODELS = re.compile(r"^claude-(?:fable-5-[12]|opus-5(?:-5)?|sonnet-5-5)$")


class AIError(Exception):
    """User-facing reason an AI call failed (never contains the key)."""


class _LongClient(Client):
    def _urlopen(self, req):
        import urllib.request
        return urllib.request.urlopen(req, timeout=AI_TIMEOUT, context=self._ctx)


# ------------------------------------------------------------------------------------------------ settings

def settings_path(base: Path) -> Path:
    return Path(base) / "ai.json"


def load_settings(base: Path | None) -> dict:
    raw = {}
    if base is not None:
        try:
            raw = json.loads(settings_path(base).read_text(encoding="utf-8"))
        except Exception:
            raw = {}
    provider = raw.get("provider") if raw.get("provider") in PROVIDERS else ""
    models = {k: str((raw.get("models") or {}).get(k) or PROVIDERS[k]["model"])[:120] for k in PROVIDERS}
    local_url = str(raw.get("local_url") or PROVIDERS["local"]["base"])[:300]
    return {"provider": provider, "models": models, "local_url": local_url}


def save_settings(base: Path, changes: dict) -> dict:
    cur = load_settings(base)
    if "provider" in changes:
        p = changes["provider"] or ""
        if p and p not in PROVIDERS:
            raise ValueError("unknown AI provider")
        cur["provider"] = p
    for k, v in (changes.get("models") or {}).items():
        if k not in PROVIDERS:
            raise ValueError("unknown AI provider")
        v = str(v or "").strip()
        if v and not re.fullmatch(r"[\w.:/@+-]{1,120}", v):
            raise ValueError("a model name has only letters, digits and . : / @ + - _")
        cur["models"][k] = v
    if "local_url" in changes:
        url = str(changes["local_url"] or "").strip().rstrip("/")
        try:
            from artemis.siem.http import normalize_url
            url = normalize_url(url) if url else PROVIDERS["local"]["base"]
        except ConnectError as e:
            raise ValueError(str(e)) from None
        cur["local_url"] = url
    settings_path(base).parent.mkdir(parents=True, exist_ok=True)
    settings_path(base).write_text(json.dumps(cur, indent=1), encoding="utf-8")
    return cur


# ------------------------------------------------------------------------------------------------ calls

class Assistant:
    """One provider, its model and its key (held here only, in memory)."""

    def __init__(self, provider: str, model: str, key: str = "", local_url: str = "", opener=None):
        if provider not in PROVIDERS:
            raise AIError("pick an AI provider in Settings > AI assistant (optional)")
        if provider != "local" and not key:
            raise AIError(f"enter the {PROVIDERS[provider]['label']} API key in Settings > AI assistant, "
                          f"or set {PROVIDERS[provider]['env']}")
        if any(c in key for c in "\r\n"):
            raise AIError("the key contains a line break: paste it again on one line")
        self.provider, self.model, self.key = provider, (model or "").strip(), key
        base = local_url if provider == "local" and local_url else PROVIDERS[provider]["base"]
        headers = {}
        if provider == "anthropic":
            headers = {"x-api-key": key, "anthropic-version": ANTHROPIC_VERSION}
        elif provider == "gemini":
            headers = {"x-goog-api-key": key}
        elif key:
            headers = {"Authorization": f"Bearer {key}"}
        try:
            self.client = _LongClient(base, headers, True, None, opener)
        except ConnectError as e:
            raise AIError(str(e)) from None

    def models(self) -> list[str]:
        """The provider's model names (to fill the model list in Settings)."""
        try:
            if self.provider == "gemini":
                data = self.client.get_json("/models", {"pageSize": "200"})
                return sorted(m["name"].split("/", 1)[-1] for m in (data or {}).get("models") or []
                              if "generateContent" in (m.get("supportedGenerationMethods") or []))
            data = self.client.get_json("/v1/models" if self.provider == "anthropic" else "/models")
            return sorted(str(m.get("id")) for m in (data or {}).get("data") or [] if m.get("id"))
        except ConnectError as e:
            raise AIError(_clean(str(e), self.key)) from None

    def complete(self, system: str, prompt: str, max_tokens: int = 16000) -> dict:
        """{"text", "model", "provider"}: one answer to `prompt`."""
        if not self.model:
            raise AIError("choose a model for " + PROVIDERS[self.provider]["label"] + " in Settings > AI assistant")
        prompt = prompt[:MAX_PROMPT]
        try:
            if self.provider == "anthropic":
                text = self._anthropic(system, prompt, max_tokens)
            elif self.provider == "gemini":
                text = self._gemini(system, prompt, max_tokens)
            else:
                text = self._chat(system, prompt, max_tokens)
        except ConnectError as e:
            raise AIError(_clean(str(e), self.key)) from None
        if not text.strip():
            raise AIError("the model returned no text")
        return {"text": text, "model": self.model, "provider": PROVIDERS[self.provider]["label"]}

    def _anthropic(self, system, prompt, max_tokens):
        body = {"model": self.model, "max_tokens": max_tokens, "system": system,
                "messages": [{"role": "user", "content": prompt}]}
        if _FALLBACK_MODELS.match(self.model):
            # Server-side fallback: if the model declines, the API re-runs the request on a fallback model.
            body["fallbacks"] = "default"
            self.client._headers["anthropic-beta"] = "server-side-fallback-2026-07-01"
        data = self.client.post_json("/v1/messages", body=body)
        if (data or {}).get("stop_reason") == "refusal":
            det = (data or {}).get("stop_details") or {}
            raise AIError("Claude declined this request" + (f" ({det.get('category')})" if det.get("category") else ""))
        return "".join(b.get("text", "") for b in (data or {}).get("content") or [] if b.get("type") == "text")

    def _gemini(self, system, prompt, max_tokens):
        model = self.model.split("/", 1)[-1]
        if not re.fullmatch(r"[\w.-]+", model):
            raise AIError("the Gemini model name is not valid")
        body = {"systemInstruction": {"parts": [{"text": system}]},
                "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                "generationConfig": {"maxOutputTokens": max_tokens}}
        data = self.client.post_json(f"/models/{model}:generateContent", body=body)
        cands = (data or {}).get("candidates") or []
        if not cands:
            fb = ((data or {}).get("promptFeedback") or {}).get("blockReason")
            raise AIError("Gemini returned no answer" + (f" ({fb})" if fb else ""))
        return "".join(p.get("text", "") for p in (cands[0].get("content") or {}).get("parts") or [])

    def _chat(self, system, prompt, max_tokens):
        body = {"model": self.model, "messages": [{"role": "system", "content": system},
                                                  {"role": "user", "content": prompt}]}
        if self.provider != "openai":
            body["max_tokens"] = max_tokens
        data = self.client.post_json("/chat/completions", body=body)
        choices = (data or {}).get("choices") or []
        if not choices:
            raise AIError("the model returned no answer")
        msg = choices[0].get("message") or {}
        content = msg.get("content")
        if isinstance(content, list):
            content = "".join(c.get("text", "") for c in content if isinstance(c, dict))
        return str(content or "")


def _clean(msg: str, key: str) -> str:
    return msg.replace(key, "***") if key else msg


# ------------------------------------------------------------------------------------------------ prompts

RULE_SYSTEM = (
    "You are a senior detection engineer. You write Sigma rules for Windows telemetry that a SOC can deploy. "
    "Rules must be specific: match named fields with contains, startswith or endswith, combine conditions so a "
    "single common value cannot fire the rule, add a filter selection for known good activity, and list real "
    "false positives. Never invent indicators that are not in the material. Use only the log source categories "
    "process_creation, file_event, registry_set, registry_event, network_connection, dns_query, image_load, "
    "pipe_created, create_remote_thread, process_access, ps_script and the windows services security, system and "
    "powershell. Answer with exactly one Sigma rule in a ```yaml code block, then a short section 'Why' (3 to 6 "
    "bullet points) and a section 'Tune before deploying' (2 to 4 bullet points). Use a new random UUID as id, "
    "status experimental, and ATT&CK tags.")

BRIEF_SYSTEM = (
    "You are a threat intelligence analyst writing a short morning briefing for a SOC. Be factual and concise, "
    "only use what is in the material, and say when something is uncertain. Write Markdown: a two-sentence "
    "summary, then 'Act today' (the items to patch or hunt first, each with why), 'Watch' (the rest worth knowing), "
    "and 'Hunts to run' (techniques or IOCs to hunt, by item). Keep it under 450 words.")


def rule_prompt(material: str, platform: str) -> str:
    return (f"Write a Sigma detection rule for the activity described below. The team hunts on {platform}; "
            "Artemis converts the Sigma rule to that platform's query.\n\n"
            "<material>\n" + material.strip()[:MAX_PROMPT - 2000] + "\n</material>")


def brief_prompt(material: str, environment: str) -> str:
    return ("Write today's threat briefing from these feed items (already ranked by priority for this team)."
            + (f" The team's environment: {environment}." if environment else "") +
            "\n\n<items>\n" + material.strip()[:MAX_PROMPT - 2000] + "\n</items>")


_YAML_BLOCK = re.compile(r"```(?:ya?ml|sigma)?\s*\n(.*?)```", re.S | re.I)


def extract_sigma(text: str) -> tuple[str, str]:
    """(the Sigma YAML, the rest of the answer) from a model answer."""
    m = _YAML_BLOCK.search(text or "")
    if not m:
        if re.search(r"^\s*title:", text or "", re.M) and "detection:" in (text or ""):
            return text.strip(), ""
        raise AIError("the answer has no Sigma rule in a yaml code block")
    rest = (text[:m.start()] + text[m.end():]).strip()
    return m.group(1).strip() + "\n", rest
