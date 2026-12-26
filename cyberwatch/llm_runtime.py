"""Infrastructure commune pour les appels LLM de Cyberwatch.

Le runtime centralise transport, routage par tâche, budgets, retries,
Structured Outputs et télémétrie. Les modules métier décident quand appeler le
LLM et revalident ses sorties ; ils ne doivent pas être la source de vérité du
modèle effectivement utilisé.
"""
from __future__ import annotations

import atexit
from dataclasses import asdict, dataclass, field
import json
import os
import re
from pathlib import Path
import threading
import time
from time import monotonic as _monotonic
from typing import Any

import requests

from . import llm_provider

DEFAULT_MODEL = "gpt-6-luna"
RICH_MODEL = "gpt-6.1-terra"
OPENAI_URL = "https://api.openai.com/v1/responses"
DEFAULT_TIMEOUT_SECONDS = 30
DEFAULT_MAX_RETRIES = 0
_PERMANENT_QUOTA_ERRORS = llm_provider.QUOTA_ERRORS
DEFAULT_PRICING = {
    "gpt-6-luna": {"input": 0.10, "cached_input": 0.01, "cache_write": 0.125, "output": 0.50},
    "gpt-6.1-terra": {"input": 1.00, "cached_input": 0.05, "cache_write": 1.25, "output": 5.00},
    "gpt-5-nano": {"input": 0.05, "cached_input": 0.005, "output": 0.40},
    "gpt-4o-mini": {"input": 0.15, "cached_input": 0.075, "output": 0.60},
    "gpt-5-mini": {"input": 0.25, "cached_input": 0.025, "output": 2.00},
    "gpt-4o": {"input": 2.50, "cached_input": 1.25, "output": 10.00},
}

RICH_TASK_MARKERS = ("semantic", "source_facts", "source-facts", "dedup")
DEFAULT_TASK_BUDGETS = {
    "source_facts": {"max_calls": 250, "max_cost_usd": 0.75},
    "cyberattaque_semantic": {"max_calls": 250, "max_cost_usd": 0.75},
    "editorial_semantic": {"max_calls": 250, "max_cost_usd": 0.75},
    "dedup": {"max_calls": 200, "max_cost_usd": 0.50},
    # Mapper de second niveau : une phrase et dix-sept libellés par appel.
    # Le plafond ne mord jamais en régime ; il borne une régression du
    # portillon qui appellerait sur chaque ligne au lieu des seuls trous.
    "sector_taxonomy": {"max_calls": 40, "max_cost_usd": 0.01},
    # Retry purement extractif : une citation à retrouver, au plus un appel par
    # item. Il reste sur le modèle par défaut — d'où un nom sans le marqueur
    # `source_facts`, qui l'enverrait sur le modèle riche sans raison.
    "evidence_repair": {"max_calls": 120, "max_cost_usd": 0.15},
    # Sélecteur extractif de citation du niveau 2 : une page préparée et un nom
    # d'organisation par appel, au plus un appel par organisation. Il reste sur
    # le modèle par défaut — d'où un nom sans marqueur de `RICH_TASK_MARKERS`.
    # Le registre et l'encyclopédie n'en consomment pas ; seuls les sites
    # officiels sans métier lisible en tête y passent. Un appel refusé faute de
    # budget est réessayé au run suivant, il ne vaut pas un refus.
    "activity_quote": {"max_calls": 10, "max_cost_usd": 0.01},
}


def _task_env_key(task: str) -> str:
    return "".join(ch if ch.isalnum() else "_" for ch in task.upper())


def _is_rich_task(task: str) -> bool:
    low = task.lower()
    return any(marker in low for marker in RICH_TASK_MARKERS)


def model_for_task(task: str, explicit: str | None = None) -> str:
    """Résout le modèle effectif selon une politique unique.

    Ordre : override tâche, override global, modèle explicite réellement
    spécifique, puis politique par tâche. Le cas ``explicit == DEFAULT_MODEL``
    est traité comme un ancien default métier afin qu'il ne court-circuite plus
    le routage riche. Pour forcer Luna sur une tâche riche, utiliser
    ``<TASK>_MODEL=gpt-6-luna``.
    """
    override = os.getenv(f"{_task_env_key(task)}_MODEL", "").strip()
    if override:
        return override
    global_override = os.getenv("OPENAI_MODEL", "").strip()
    if global_override:
        return global_override
    if explicit and explicit.strip() and explicit.strip() not in {DEFAULT_MODEL, "gpt-5-nano"}:
        return explicit.strip()
    return RICH_MODEL if _is_rich_task(task) else DEFAULT_MODEL


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


class LlmError(Exception):
    pass


class LlmBudgetExceeded(LlmError):
    pass


class LlmProviderUnavailable(LlmError):
    """Appel différé avant transport ; aucune tentative métier n'a eu lieu."""


@dataclass(frozen=True)
class LlmUsage:
    input_tokens: int = 0
    cached_input_tokens: int = 0
    output_tokens: int = 0
    reasoning_tokens: int = 0
    total_tokens: int = 0
    estimated_cost_usd: float = 0.0


@dataclass(frozen=True)
class LlmCallResult:
    """Résultat d'un appel, avec les trois identités de modèle distinctes.

    ``requested_model`` est ce que l'appelant a demandé, ``model`` ce que la
    politique de routage a résolu avant transport, et ``declared_model`` ce que
    la réponse dit avoir exécuté. Les confondre revenait à écrire
    ``model=gpt-5-nano`` dans le cache pour des valeurs produites par
    ``gpt-4o-mini`` — exactement ce que l'audit a relevé sur les 17 extractions
    réutilisées.
    """

    data: dict[str, Any]
    usage: LlmUsage
    duration_seconds: float
    retries: int
    model: str = ""
    requested_model: str = ""
    declared_model: str = ""


@dataclass(frozen=True)
class LlmTransportResult:
    payload: dict[str, Any]
    usage: LlmUsage
    duration_seconds: float
    retries: int
    model: str = ""
    requested_model: str = ""
    declared_model: str = ""


@dataclass
class LlmRuntimeStats:
    calls_attempted: int = 0
    calls_succeeded: int = 0
    calls_failed: int = 0
    calls_budget_blocked: int = 0
    retries: int = 0
    http_429: int = 0
    provider_error_codes: dict[str, int] = field(default_factory=dict)
    provider_error_formats: dict[str, int] = field(default_factory=dict)
    provider_retry_after_seconds: float = 0.0
    provider_blocked_reason: str = ""
    calls_provider_blocked: int = 0
    http_5xx: int = 0
    timeouts: int = 0
    input_tokens: int = 0
    cached_input_tokens: int = 0
    output_tokens: int = 0
    reasoning_tokens: int = 0
    total_tokens: int = 0
    estimated_cost_usd: float = 0.0
    duration_seconds: float = 0.0
    by_task: dict[str, dict[str, Any]] = field(default_factory=dict)


class LlmRuntime:
    def __init__(self) -> None:
        self.api_key = os.getenv("OPENAI_API_KEY", "").strip()
        self.max_calls = _env_int("LLM_MAX_CALLS_PER_RUN", 3000)
        self.max_cost_usd = _env_float("LLM_MAX_COST_USD_PER_RUN", 0.03)
        self.timeout_seconds = _env_int("LLM_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS)
        self.max_retries = _env_int("LLM_MAX_RETRIES", DEFAULT_MAX_RETRIES)
        self.stats = LlmRuntimeStats()
        self.run_id = ""
        self._consecutive_429 = 0
        self._provider_retry_at = 0.0
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    def _task_budget(self, task: str) -> tuple[int, float]:
        defaults = DEFAULT_TASK_BUDGETS.get(task, {})
        key = _task_env_key(task)
        max_calls = _env_int(
            f"LLM_{key}_MAX_CALLS_PER_RUN",
            int(defaults.get("max_calls", self.max_calls)),
        )
        max_cost = _env_float(
            f"LLM_{key}_MAX_COST_USD_PER_RUN",
            float(defaults.get("max_cost_usd", self.max_cost_usd)),
        )
        return max_calls, max_cost

    def _task_bucket(self, task: str) -> dict[str, Any]:
        max_calls, max_cost = self._task_budget(task)
        return self.stats.by_task.setdefault(
            task,
            {
                "calls_attempted": 0,
                "calls_succeeded": 0,
                "calls_failed": 0,
                "calls_budget_blocked": 0,
                "retries": 0,
                "input_tokens": 0,
                "cached_input_tokens": 0,
                "output_tokens": 0,
                "reasoning_tokens": 0,
                "total_tokens": 0,
                "estimated_cost_usd": 0.0,
                "duration_seconds": 0.0,
                "max_calls": max_calls,
                "max_cost_usd": max_cost,
                "last_model": "",
            },
        )

    def _reserve_call(self, task: str) -> None:
        with self._lock:
            bucket = self._task_bucket(task)
            global_exhausted = (
                self.stats.calls_attempted >= self.max_calls
                or self.stats.estimated_cost_usd >= self.max_cost_usd
            )
            task_exhausted = (
                int(bucket["calls_attempted"]) >= int(bucket["max_calls"])
                or float(bucket["estimated_cost_usd"]) >= float(bucket["max_cost_usd"])
            )
            if global_exhausted or task_exhausted:
                self.stats.calls_budget_blocked += 1
                bucket["calls_budget_blocked"] += 1
                scope = "global" if global_exhausted else task
                raise LlmBudgetExceeded(f"budget LLM {scope} épuisé")
            self.stats.calls_attempted += 1
            bucket["calls_attempted"] += 1

    def _record_success(
        self, task: str, model: str, usage: LlmUsage, duration: float, retries: int
    ) -> None:
        with self._lock:
            s = self.stats
            s.calls_succeeded += 1
            self._consecutive_429 = 0
            self._provider_retry_at = 0.0
            s.retries += retries
            s.input_tokens += usage.input_tokens
            s.cached_input_tokens += usage.cached_input_tokens
            s.output_tokens += usage.output_tokens
            s.reasoning_tokens += usage.reasoning_tokens
            s.total_tokens += usage.total_tokens
            s.estimated_cost_usd += usage.estimated_cost_usd
            s.duration_seconds += duration
            b = self._task_bucket(task)
            b["calls_succeeded"] += 1
            b["retries"] += retries
            b["input_tokens"] += usage.input_tokens
            b["cached_input_tokens"] += usage.cached_input_tokens
            b["output_tokens"] += usage.output_tokens
            b["reasoning_tokens"] += usage.reasoning_tokens
            b["total_tokens"] += usage.total_tokens
            b["estimated_cost_usd"] += usage.estimated_cost_usd
            b["duration_seconds"] += duration
            b["last_model"] = model

    def _record_failure(self, task: str, duration: float, retries: int) -> None:
        with self._lock:
            self.stats.calls_failed += 1
            self.stats.retries += retries
            self.stats.duration_seconds += duration
            b = self._task_bucket(task)
            b["calls_failed"] += 1
            b["retries"] += retries
            b["duration_seconds"] += duration

    def _provider_error(self, response) -> str:
        code, error_format = llm_provider.error_diagnostic(response)
        retry_after = llm_provider.retry_after_seconds(response)
        with self._lock:
            counts = self.stats.provider_error_codes
            counts[code] = counts.get(code, 0) + 1
            formats = self.stats.provider_error_formats
            formats[error_format] = formats.get(error_format, 0) + 1
            self._consecutive_429 = self._consecutive_429 + 1 if response.status_code == 429 else 0
            if response.status_code == 429:
                self.stats.provider_retry_after_seconds = retry_after
                self._provider_retry_at = _monotonic() + retry_after
            if code in _PERMANENT_QUOTA_ERRORS:
                self.stats.provider_blocked_reason = code
            elif self._consecutive_429 >= 3:
                self.stats.provider_blocked_reason = "repeated_http_429"
        return code

    def _retry_http(self, response, retries: int) -> bool:
        if self.stats.provider_blocked_reason or retries >= self.max_retries:
            return False
        if response.status_code != 429 and not 500 <= response.status_code < 600:
            return False
        delay = max(2 ** (retries + 1), llm_provider.retry_after_seconds(response))
        if delay > 30:
            return False  # Un délai long est différé, jamais raccourci.
        time.sleep(delay)
        return True

    def post_response(self, *, task: str, body: dict, api_key: str | None = None):
        key = (api_key or self.api_key or "").strip()
        if not key:
            raise LlmError("OPENAI_API_KEY absente")
        with self._lock:
            if self.stats.provider_blocked_reason or _monotonic() < self._provider_retry_at:
                self.stats.calls_provider_blocked += 1
                self._task_bucket(task)["calls_provider_blocked"] = (
                    self._task_bucket(task).get("calls_provider_blocked", 0) + 1
                )
                raise LlmProviderUnavailable(
                    "OpenAI indisponible pour ce run : "
                    + (self.stats.provider_blocked_reason or "retry_after")
                )

        request_body = dict(body)
        requested_model = str(body.get("model") or "")
        request_body["model"] = model_for_task(task, requested_model)
        model = request_body["model"]
        pricing_for(model)  # Un modèle non tarifé ne doit pas contourner le budget.
        if model.startswith("gpt-4o"):
            request_body.pop("reasoning", None)
        elif model.startswith("gpt-6") and (request_body.get("reasoning") or {}).get("effort") == "minimal":
            request_body["reasoning"] = {**request_body["reasoning"], "effort": "none"}
        self._reserve_call(task)
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        started = _monotonic()
        retries = 0
        try:
            while True:
                try:
                    response = requests.post(
                        OPENAI_URL,
                        json=request_body,
                        headers=headers,
                        timeout=self.timeout_seconds,
                    )
                except requests.Timeout as exc:
                    with self._lock:
                        self.stats.timeouts += 1
                    if retries >= self.max_retries:
                        raise LlmError("timeout OpenAI après retries") from exc
                    retries += 1
                    time.sleep(2**retries)
                    continue
                except requests.RequestException as exc:
                    if retries >= self.max_retries:
                        raise LlmError(f"réseau OpenAI: {type(exc).__name__}") from exc
                    retries += 1
                    time.sleep(2**retries)
                    continue

                if response.status_code == 200:
                    try:
                        payload = response.json()
                    except ValueError as exc:
                        raise LlmError("réponse OpenAI JSON invalide") from exc
                    usage = extract_usage(payload, model)
                    duration = _monotonic() - started
                    self._record_success(task, model, usage, duration, retries)
                    return LlmTransportResult(
                        payload, usage, duration, retries, model,
                        requested_model=requested_model,
                        declared_model=str(payload.get("model") or ""),
                    )

                if response.status_code == 429:
                    with self._lock:
                        self.stats.http_429 += 1
                elif 500 <= response.status_code < 600:
                    with self._lock:
                        self.stats.http_5xx += 1
                code = self._provider_error(response)
                if self._retry_http(response, retries):
                    retries += 1
                    continue
                raise LlmError(f"HTTP {response.status_code}: {code}")
        except Exception:
            self._record_failure(task, _monotonic() - started, retries)
            raise

    def call_json(
        self,
        *,
        task: str,
        model: str | None = None,
        system_prompt: str,
        user_content: str,
        schema_name: str,
        schema: dict,
        max_output_tokens: int,
        reasoning_effort: str = "minimal",
    ):
        chosen = model_for_task(task, model)
        body = {
            "model": chosen,
            "input": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ],
            "text": {
                "format": {
                    "type": "json_schema",
                    "name": schema_name,
                    "schema": schema,
                    "strict": True,
                }
            },
            "max_output_tokens": max_output_tokens,
        }
        if reasoning_effort and not chosen.startswith("gpt-4o"):
            body["reasoning"] = {"effort": reasoning_effort}
        t = self.post_response(task=task, body=body)
        return LlmCallResult(
            extract_output_json(t.payload), t.usage, t.duration_seconds, t.retries, t.model,
            requested_model=(model or "").strip(),
            declared_model=t.declared_model,
        )


def pricing_for(model: str) -> dict:
    name = re.sub(r"-\d{4}-\d{2}-\d{2}$", "", model)
    if name not in DEFAULT_PRICING:
        raise LlmError(f"tarif LLM inconnu pour {model}")
    return DEFAULT_PRICING[name]


def estimate_cost(model: str, input_tokens: int, output_tokens: int,
                  cached_input_tokens: int = 0, cache_write_tokens: int = 0) -> float:
    rates = pricing_for(model)
    cached = max(0, min(cached_input_tokens, input_tokens))
    written = max(0, min(cache_write_tokens, input_tokens - cached))
    return (
        (input_tokens - cached - written) / 1_000_000 * rates["input"]
        + written / 1_000_000 * rates.get("cache_write", rates["input"])
        + cached / 1_000_000 * rates["cached_input"]
        + output_tokens / 1_000_000 * rates["output"]
    )


def extract_usage(payload: dict, model: str = DEFAULT_MODEL) -> LlmUsage:
    u = payload.get("usage") or {}
    i = int(u.get("input_tokens", 0) or 0)
    details = u.get("input_tokens_details") or {}
    c = int(details.get("cached_tokens") or 0)
    written = int(details.get("cache_write_tokens") or 0)
    o = int(u.get("output_tokens", 0) or 0)
    r = int((u.get("output_tokens_details") or {}).get("reasoning_tokens", 0) or 0)
    total = int(u.get("total_tokens") or i + o)
    return LlmUsage(i, c, o, r, total, estimate_cost(model, i, o, c, written))


def ensure_response_completed(payload: dict) -> None:
    """Un JSON lisible n'est pas forcément une réponse terminée sans refus."""
    status = payload.get("status")
    # L'absence de statut reste compatible avec les anciens enregistrements.
    if status is not None and status != "completed":
        details = payload.get("incomplete_details") or payload.get("error") or {}
        raise LlmError(f"response_not_completed: status={status}, details={details}")
    for output in payload.get("output") or []:
        if not isinstance(output, dict):
            continue
        for part in output.get("content") or []:
            if isinstance(part, dict) and part.get("type") == "refusal":
                raise LlmError("response_refused")


def extract_output_json(payload: dict) -> dict:
    ensure_response_completed(payload)
    text = payload.get("output_text")
    if not isinstance(text, str) or not text.strip():
        text = ""
        for item in payload.get("output") or []:
            if not isinstance(item, dict) or item.get("type") != "message":
                continue
            for part in item.get("content") or []:
                if (
                    isinstance(part, dict)
                    and part.get("type") in {"output_text", "text"}
                    and isinstance(part.get("text"), str)
                    and part["text"].strip()
                ):
                    text = part["text"]
                    break
            if text:
                break
    if not text:
        raise LlmError(f"réponse sans texte structuré (status={payload.get('status')})")
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LlmError(f"JSON structuré invalide: {exc}") from exc
    if not isinstance(parsed, dict):
        raise LlmError("réponse structurée non objet")
    return parsed


def _stats_path() -> Path:
    raw = os.getenv("LLM_USAGE_PATH", "").strip()
    return Path(raw) if raw else Path(__file__).resolve().parents[1] / "data" / "llm_usage.json"


def _write_stats() -> None:
    runtime_ = _RUNTIME
    if not runtime_.run_id and runtime_.stats.calls_attempted == 0 and runtime_.stats.calls_budget_blocked == 0:
        return
    path = _stats_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = asdict(runtime_.stats)
        payload["run_id"] = runtime_.run_id
        payload["enabled"] = runtime_.enabled
        payload["disabled_reason"] = "" if runtime_.enabled else "API_KEY_MISSING"
        payload["routing"] = {
            "default_model": DEFAULT_MODEL,
            "rich_model": RICH_MODEL,
            "rich_task_markers": list(RICH_TASK_MARKERS),
        }
        payload["max_calls"] = runtime_.max_calls
        payload["max_cost_usd"] = runtime_.max_cost_usd
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        tmp.replace(path)
        if runtime_.run_id:
            history = path.parent / "llm_runs" / "".join(c for c in runtime_.run_id if c.isalnum() or c in "-_")
            history.mkdir(parents=True, exist_ok=True)
            (history / path.name).write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass


_RUNTIME = LlmRuntime()
atexit.register(_write_stats)


def runtime() -> LlmRuntime:
    return _RUNTIME


def begin_run(run_id: str) -> None:
    """Reset counters at the actual run boundary, never on a read-only import."""
    if _RUNTIME.run_id != run_id:
        _RUNTIME.stats = LlmRuntimeStats()
    _RUNTIME.run_id = run_id


def reset_runtime() -> None:
    """Oublie les compteurs et la provenance du run, notamment après PURGE."""
    global _RUNTIME
    _RUNTIME = LlmRuntime()


reset_runtime_for_tests = reset_runtime
