"""Extraction courante et reprise différée des faits de source."""
from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager

from . import config, source_facts, source_facts_ai, source_facts_retry, sources
from .collectors.base import RawEntry, SourceSpec
from .headline import is_publishable_for_organisation
from .model import Incident, Item


def extract(item: Item, entry: RawEntry, spec: SourceSpec, *,
            only_fields: set[str] | None = None) -> dict | None:
    semantic = None
    if item.Source_ID in source_facts_ai.TARGET_SOURCES:
        # L'appel historique à deux arguments reste la forme par défaut : les
        # adaptateurs et doublures qui remplacent `extract_semantic` continuent
        # de fonctionner tant qu'aucun périmètre n'est demandé.
        semantic = (
            source_facts_ai.extract_semantic(item, entry, only_fields=only_fields)
            if only_fields is not None
            else source_facts_ai.extract_semantic(item, entry)
        )
    return source_facts.extract_source_fact(item, entry, spec, semantic=semantic)


def retry_scope() -> set[str] | None:
    """Champs auxquels restreindre la reprise ; None pour tous.

    Permet une reprise sectorielle sans recalculer les autres champs en
    attente des mêmes dossiers, ni les retirer de la file.
    """
    raw = os.getenv("SOURCE_FACTS_RETRY_FIELDS", "").strip()
    scope = {part.strip() for part in raw.split(",") if part.strip()}
    return scope or None


def _pending_by_key(scope: set[str] | None) -> dict[str, set[str] | None]:
    """Dossiers ayant encore du travail dans le périmètre demandé.

    La valeur ``None`` signifie « tous les champs », pour les lignes écrites
    avant le suivi par champ.
    """
    pending: dict[str, set[str] | None] = {}
    for row in source_facts_retry.load():
        key = str(row.get("key") or "")
        fields = source_facts_retry.pending_for(row, scope)
        if key and fields is None:
            pending[key] = None
        elif key and fields:
            pending[key] = fields
    return pending


def current_retry_contexts(entries: list[dict], facts: list[dict]) -> list[dict]:
    """Un ancien corps d'article ne doit pas écraser ses faits plus récents."""
    hashes: dict[str, str] = {}
    for fact in facts:
        try:
            metadata = json.loads(str(fact.get("Source_Metadata_JSON") or "{}"))
        except (TypeError, ValueError):
            continue
        if isinstance(metadata, dict) and metadata.get("_source_facts_content_hash"):
            hashes[str(fact.get("Item_ID") or "")] = str(metadata["_source_facts_content_hash"])
    kept: list[dict] = []
    for record in entries:
        try:
            item, entry = source_facts_retry.restore(record)
        except (TypeError, ValueError):
            kept.append(record)
            continue
        current = hashes.get(item.Item_ID)
        if not current or current == source_facts_ai.content_hash(entry):
            kept.append(record)
    return kept


@contextmanager
def source_share(remaining_sources: int, pending: int) -> Iterator[None]:
    """Partager les appels restants et rendre le solde aux sources suivantes."""
    runtime = source_facts_ai._runtime()
    maximum = runtime.max_calls
    remaining = max(0, maximum - runtime.calls)
    reserve = min(pending, max(0, int(os.getenv("SOURCE_FACTS_RETRY_MAX_PER_RUN", "5"))),
                  remaining // 2)
    runtime.max_calls = runtime.calls + (remaining - reserve) // max(1, remaining_sources)
    try:
        yield
    finally:
        runtime.max_calls = maximum


def retry_order(entries: list[dict]) -> list[dict]:
    """Alterner ancienneté et reprise sectorielle, sans dépasser le quota commun."""
    from .sector_activity import ACTIVITY_FIELDS

    ordered = sorted(entries, key=lambda row: (
        row.get("last_attempt_at") or row.get("first_queued_at", ""), row.get("key", ""),
    ))
    sectors = iter(row for row in ordered if ACTIVITY_FIELDS.intersection(row.get("pending_fields", [])))
    seen = set()
    result = []
    for row in ordered:
        if row["key"] in seen:
            continue
        result.append(row)
        seen.add(row["key"])
        priority = next((r for r in sectors if r["key"] not in seen), None)
        if priority:
            result.append(priority)
            seen.add(priority["key"])
    return result


def retry_pending(queued_at_start: list[dict], *, fields: set[str] | None = None,
                  current_facts: list[dict] | None = None) -> tuple[list[dict], dict]:
    """Reprend quelques champs différés, même après la fenêtre de collecte."""
    retry_rows: list[dict] = []
    from .source_facts_ai_contract import RETIRED_LLM_FIELDS

    queued_count = len(queued_at_start)
    queued_at_start = current_retry_contexts(queued_at_start, current_facts or [])
    source_facts_retry.retire_fields(RETIRED_LLM_FIELDS)
    retry_limit = max(0, int(os.getenv("SOURCE_FACTS_RETRY_MAX_PER_RUN", "5")))
    attempted = 0
    scope = fields if fields is not None else retry_scope()
    # Un dossier réduit à un rejet persistant n'a plus de travail : il reste
    # visible mais ne consomme aucun des créneaux de reprise du run.
    from .sector_activity import ACTIVITY_FIELDS
    from .sector_resolution import entry_sector_decision
    for pending in queued_at_start:
        try:
            item, entry = source_facts_retry.restore(pending)
        except (TypeError, ValueError):
            continue
        if entry_sector_decision(item, entry):
            source_facts_retry.resolve(item, entry, ACTIVITY_FIELDS)
    active = _pending_by_key(scope)
    if source_facts_ai._runtime().enabled:
        for pending in retry_order([r for r in queued_at_start if r.get("key") in active]):
            key = str(pending.get("key") or "")
            if attempted >= retry_limit:
                break
            if not key or key not in active:
                continue
            try:
                pending_item, pending_entry = source_facts_retry.restore(pending)
            except (TypeError, ValueError):
                continue
            spec = sources.by_id(pending_item.Source_ID)
            if spec is None or pending_item.Source_ID not in source_facts_ai.TARGET_SOURCES:
                continue
            source_facts_retry.mark_attempt(key)
            attempted += 1
            try:
                # Sans périmètre, l'appel garde sa forme historique à trois
                # arguments : les doublures de `extract` restent compatibles.
                only = active[key]
                fact = (extract(pending_item, pending_entry, spec, only_fields=only)
                        if only is not None else extract(pending_item, pending_entry, spec))
            except Exception as exc:  # noqa: BLE001 — une reprise ne bloque pas le snapshot
                source_facts_ai._runtime().record_event(
                    item_id=pending_item.Item_ID,
                    url=pending_item.URL,
                    status="retry_failed",
                    reason=type(exc).__name__,
                )
                continue
            if fact is not None:
                retry_rows.append(fact)
            active = _pending_by_key(scope)
    return retry_rows, {
        "queued_before": queued_count,
        "superseded_contexts_skipped": queued_count - len(queued_at_start),
        "attempted": attempted,
        "facts_refreshed": len(retry_rows),
        "queued_after": len(source_facts_retry.load()),
    }


def resolve_activities(items: list[Item], facts: list[dict], incident_rows: list[dict],
                       *, offline: bool, run_id: str,
                       persist: bool) -> tuple[object | None, list[str]]:
    """Qualification d'activité complète, dans l'ordre qui la rend exploitable.

    Niveau 1 (activité BLF déjà prouvée) et niveau 2 (résolution externe
    vérifiée) s'exécutent **dans** ``blf_org_enrichment.enrich``, puis le
    rapprochement sémantique passe : c'est cet ordre qui permet au mapper
    taxonomique de voir une activité tout juste découverte. L'inverser le
    priverait de son entrée, et remonter le niveau 2 avant la sanitation
    exposerait sa preuve à un nettoyage qui ne la concerne pas.

    Rend le moteur externe — ``None`` s'il n'avait rien à faire, auquel cas
    ``enrich`` reprend exactement son chemin historique — et les Item_ID dont
    le rapprochement sémantique a changé.
    """
    from . import blf_org_enrichment, editorial_corrections, enrichment, organisation_activity_external
    from . import sector_semantic

    editorial_corrections.apply_items(items, fields={"Organisation_Raw", "Organisation_Key"})
    reference = enrichment.load_reference()
    engine = organisation_activity_external.run_stage(
        items, facts, reference, offline=offline, run_id=run_id, persist_results=False)
    blf_org_enrichment.enrich(items, facts, incident_decisions=incident_rows,
                              provider=engine)
    if engine is not None and persist:
        organisation_activity_external.persist(engine)
        organisation_activity_external.save_trace(engine.events)
    return engine, sector_semantic.annotate_source_facts(
        items, facts, reference, allow_network=not offline,
    )


def settle_sectors(rows: list[dict], incidents: list[Incident]) -> dict:
    """Clôt la reprise sectorielle une fois les décisions finales établies."""
    from .sector_activity import ACTIVITY_FIELDS
    from .sector_resolution import qualification_summary

    summary = qualification_summary(rows, incidents)
    resolved = set(summary["resolved_item_ids"])
    for pending in source_facts_retry.load():
        if (pending.get("item") or {}).get("Item_ID") not in resolved:
            continue
        try:
            item, entry = source_facts_retry.restore(pending)
        except (TypeError, ValueError):
            continue
        source_facts_retry.resolve(item, entry, ACTIVITY_FIELDS)
    return summary


def settle_published_fields(
    rows: list[dict], items: list[Item], incidents: list[Incident]
) -> None:
    """Retire les reprises sans effet lorsque la publication a déjà une valeur.

    Une tentative sémantique reste utile seulement si elle peut encore changer
    la fiche : un résumé déterministe publiable ou une menace finale connue ne
    justifient pas un nouvel appel au run suivant.
    """
    facts = {str(row.get("Item_ID") or ""): row for row in rows}
    threat_urls = {
        url.strip() for incident in incidents
        if incident.Menace and incident.Menace != config.THREAT_UNKNOWN
        for url in incident.Source_URLs.split(" | ")
    }
    items_by_id = {item.Item_ID: item for item in items}
    for pending in source_facts_retry.load():
        try:
            item, entry = source_facts_retry.restore(pending)
        except (TypeError, ValueError):
            continue
        current = items_by_id.get(item.Item_ID, item)
        fact = facts.get(item.Item_ID, {})
        resolved: set[str] = set()
        summary = str(fact.get("Summary") or "").strip()
        # Un libellé de victime « Acme (via X) » ne résume pas un incident.
        headline = re.sub(r"\s*\(via [^()]+\)$", "", summary, flags=re.I)
        if is_publishable_for_organisation(headline, current.Organisation_Raw):
            resolved.update({"summary", "incident_summary"})
        if current.URL and current.URL in threat_urls:
            resolved.add("threat_candidate")
        if current.Event_Date or str(fact.get("Attack_Date") or "").strip():
            resolved.add("attack_date")
        if resolved:
            source_facts_retry.resolve(item, entry, resolved)
