"""Pipeline quotidien : collecte, identité, enrichissement, dédup, publication."""

from __future__ import annotations

import datetime as dt
import time
import os
from collections import defaultdict
from dataclasses import dataclass, field

from . import article_body, config, dedup_ai, dedup_review, editorial_corrections, enrichment, identity, incident_dedup, incident_identity, llm_runtime, org_identity, production, runner_dedup, runner_ingestion, runner_source_facts, sector as sector_policy, sector_resolution, sector_semantic, source_facts, source_facts_ai, source_facts_retry, sources, status, store, watchlists
from .runner_support import (
    code_commit,
    repair_item_integrity,
    run_log_row,
    save_canonical_snapshot,
    save_snapshot_provenance,
)
from .collectors import get_collector
from .collectors.feed import repair_frenchbreaches_identities
from .collectors.cyberattaque_org import (
    is_negated_incident,
    is_obvious_multi,
    organisation_from_cyberattaque_entry,
    repair_existing_identities,
)
from .collectors.base import CollectResult, RawEntry, SourceSpec, Window
from .dedup import build_incidents, build_incidents_with_registry, merge_items
from .http import Budget, HttpClient
from .model import Incident, Item
from .normalize import (
    classify_location,
    searchable,
    classify_threat,
    clean_organisation,
    find_known_entity,
    looks_cyber,
    organisation_from_entry_title,
    organisation_from_title,
    organisation_key,
)

MODE_MAJ = "MAJ"
MODE_REPLAY = "REPLAY"


def _llm_totals() -> tuple[int, float]:
    """Expose le total partagé tout en gardant la frontière testable."""
    stats = llm_runtime.runtime().stats
    return stats.calls_attempted, round(stats.estimated_cost_usd, 6)


def _extract_source_fact_for_entry(item: Item, entry: RawEntry, spec: SourceSpec) -> dict | None:
    """Extract a source fact from one immutable semantic snapshot.

    Passing the snapshot is deliberate: a complete-fact cache is allowed to
    answer normal unchanged collection, but it must never hide a freshly
    validated semantic field after a schema/prompt evolution.  The semantic
    cache itself still prevents a paid request for unchanged content.
    """
    return runner_source_facts.extract(item, entry, spec)


def _local_title_names_a_victim(entry: RawEntry, organisation: str) -> bool:
    """Évite de transformer une alerte préventive en incident subi.

    Les médias locaux citent souvent une mairie parce qu'elle alerte ses
    administrés contre une arnaque. Une entité reconnue dans ce contexte n'est
    pas une victime. Pour les sources à ``require_victim``, une relation doit
    donc être visible dans le titre : cyberattaque/incident visant l'entité,
    ou formulation explicite de victime. Le corps reste disponible pour
    extraire l'organisation mais ne peut pas à lui seul inverser ce sens.
    """
    title = searchable(entry.title)
    org = searchable(organisation)
    if not title or not org:
        return False
    body = searchable(f"{entry.summary} {entry.content}")
    if org in body and any(marker in body for marker in (
        "victime d une cyberattaque", "victime d une attaque informatique",
        "a subi une cyberattaque", "a ete cyberattaque",
    )):
        return True
    warning = any(marker in title for marker in (
        "alerte", "met en garde", "faux profil", "faux numero", "escroc", "escroquer",
    ))
    incident = any(marker in title for marker in (
        "cyberattaque", "incident de cybersecurite", "attaque informatique",
        "piratage", "rancongiciel", "ransomware", "victime",
    ))
    return incident and not (warning and "victime" not in title)


@dataclass
class RunContext:
    run_id: str
    as_of: str
    target_start: str
    target_end: str
    mode: str
    layers: list[str]
    method_id: str = config.METHOD_ID

    @property
    def window(self) -> Window:
        return Window(self.target_start, self.target_end)


def make_run_context(
    mode: str,
    as_of: str | None = None,
    layers: list[str] | None = None,
) -> RunContext:
    now = (
        dt.datetime.fromisoformat(as_of)
        if as_of
        else dt.datetime.now(dt.timezone(dt.timedelta(hours=4)))
    )
    as_of_iso = now.isoformat()
    end = now.date().isoformat()

    start = (now.date() - dt.timedelta(days=config.MAJ_LOOKBACK_DAYS)).isoformat()
    run_log = store.load_run_log()
    if mode == MODE_MAJ:
        published = next((row for row in reversed(run_log)
                          if row.get("Mode") == MODE_MAJ
                          and row.get("Overall_Status") == status.OK), {})
        last_end = str(published.get("Target_End") or "")
        try:
            previous_day = dt.date.fromisoformat(last_end)
        except ValueError:
            previous_day = now.date()
        if previous_day <= now.date():
            start = min(start, previous_day.isoformat())

    base_run_id = now.strftime("RUN-%Y%m%dT%H%M%S")
    existing_run_ids = {row.get("Run_ID", "") for row in run_log}
    sequence = 1
    run_id = base_run_id
    while run_id in existing_run_ids:
        sequence += 1
        run_id = f"{base_run_id}-{sequence}"
    return RunContext(
        run_id=run_id,
        as_of=as_of_iso,
        target_start=start,
        target_end=end,
        mode=mode,
        layers=layers or config.LAYER_GROUPS["all"],
    )


def _organisation_for_entry(
    entry: RawEntry, spec: SourceSpec, known_orgs: dict[str, str]
) -> str:
    if spec.source_id == "CYBERATTAQUE_ORG":
        organisation = clean_organisation(entry.organisation)
        organisation = organisation or organisation_from_cyberattaque_entry(
            entry, known_orgs
        )
    else:
        organisation = clean_organisation(entry.organisation)
        organisation = organisation or organisation_from_title(entry.title)
    if not organisation and spec.params.get("title_is_organisation"):
        organisation = organisation_from_entry_title(entry.title)
    if not organisation and spec.source_id != "CYBERATTAQUE_ORG":
        organisation = find_known_entity(
            f"{entry.title} {entry.summary}", known_orgs
        )
    return organisation


def _ingestion_sector_and_location(
    entry: RawEntry, organisation: str, sector_hint: str,
    reference: dict[str, enrichment.Enrichment],
) -> tuple[str, str]:
    """Secteur et territoire retenus à l'ingestion, sans règle de texte libre.

    Priorité volontairement courte : référence validée, catégorie structurée de
    la source, puis règle sûre sur le nom. Sinon le secteur reste Inconnu — la
    valeur brute de la source est persistée dans source_facts et présentée plus
    tard au résolveur organisationnel.
    """
    native_sector = sector_policy.classify_source_sector(entry.sector)
    sector = config.SECTOR_UNKNOWN
    location = classify_location(given=entry.location)
    reference_sector, location = enrichment.enrich_unknowns(
        organisation, sector, location, reference
    )
    deterministic_candidate = config.SECTOR_UNKNOWN
    if sector_hint:
        deterministic_candidate = sector_policy.classify_source_sector(sector_hint)
    if deterministic_candidate == config.SECTOR_UNKNOWN:
        deterministic_candidate = sector_policy.classify_sector_name(organisation)
    if reference_sector != config.SECTOR_UNKNOWN:
        sector = reference_sector
    elif native_sector != config.SECTOR_UNKNOWN:
        sector = native_sector
    elif deterministic_candidate != config.SECTOR_UNKNOWN:
        sector = deterministic_candidate
    return sector, location


def entry_to_item(
    entry: RawEntry,
    spec: SourceSpec,
    as_of: str,
    known_orgs: dict[str, str],
    entity_index: dict,
    territories: dict[str, str] | None = None,
    reference: dict[str, enrichment.Enrichment] | None = None,
) -> Item | None:
    """Convertit une entrée brute en item normalisé, ou `None` si hors périmètre."""
    territories = territories or {}

    if not entry.published:
        return None

    text = f"{entry.title} {entry.summary}"
    if spec.params.get("include_content"):
        # Le corps principal seul : les ressources de bas de page « Annuaire
        # fuite de données » ne qualifient pas la menace d'un article qui
        # écarte explicitement toute fuite (Le Tampon, 09/09/2026).
        text = f"{text} {article_body.body(entry.content)}"

    scope_is_cyber = spec.default_threat or spec.params.get("scope_is_cyber")
    if not scope_is_cyber and not looks_cyber(text):
        return None

    if spec.source_id == "CYBERATTAQUE_ORG":
        if is_negated_incident(entry.title, entry.summary, entry.content):
            return None
        if is_obvious_multi(entry.title, entry.summary, entry.content):
            return None
    organisation = _organisation_for_entry(entry, spec, known_orgs)

    if (spec.source_id == "CYBERATTAQUE_ORG" or spec.params.get("require_victim")) and not organisation:
        return None
    if spec.params.get("require_victim") and not _local_title_names_a_victim(entry, organisation):
        return None

    sector_hint = ""
    if entry.entity:
        watched = entity_index.get(entry.entity)
        if watched is not None:
            sector_hint = watched.sector_hint

    threat = classify_threat(text, default=spec.default_threat)

    sector, location = _ingestion_sector_and_location(
        entry, organisation, sector_hint, reference or {}
    )
    if location == config.LOC_INCONNU:
        # Stabilisation Location v0.7.32 : le défaut source reste différé pour
        # laisser un match entreprise exact fournir 974/976 en priorité.
        # Dans un article long, une localité peut appartenir à un précédent
        # incident. Le lieu fin étayé reste traité par location_resolution.
        location_text = f"{entry.title} {entry.summary}" if spec.source_id == "CYBERATTAQUE_ORG" else text
        location = classify_location(
            location_text, organisation,
            entity=territories.get(searchable(organisation), ""),
        )

    key = organisation_key(organisation)

    return Item(
        Item_ID=identity.item_id(
            spec.source_id,
            entry.published,
            key,
            entry.url,
            entry.source_item_id,
        ),
        Source_ID=spec.source_id,
        Source_Item_ID=entry.source_item_id,
        Published_Date=entry.published,
        Event_Date=entry.event_date,
        Organisation_Raw=organisation,
        Organisation_Key=key,
        Threat_Raw=entry.threat,
        Threat=threat,
        Sector=sector,
        Location=location,
        Title=entry.title,
        URL=entry.url,
        Collected_As_Of=as_of,
    )



def _resolve_history_status(result: CollectResult, source_status: str, window: Window) -> tuple[str, str]:
    """Couverture historique réelle (§stabilisation pré-release), orthogonale
    à `Status`/`Coverage` : générique, ne dépend d'aucun `source_id` — ne
    devient `TRUNCATED` que si un collecteur a explicitement renseigné
    `oldest_available_date` (aujourd'hui seul `feed.py` le fait, via
    `feed_has_no_pagination`) et que celle-ci est postérieure au début de la
    fenêtre demandée malgré un `Status=OK`."""
    if not result.oldest_available_date:
        return status.HISTORY_UNKNOWN, ""
    if source_status != status.OK:
        return status.HISTORY_UNKNOWN, result.oldest_available_date
    if result.oldest_available_date > window.start:
        return status.HISTORY_TRUNCATED, result.oldest_available_date
    return status.HISTORY_COMPLETE, result.oldest_available_date


def _record_source_fact_usage(
    outcome: status.SourceOutcome, before: dict[str, object]
) -> None:
    after = source_facts_ai.runtime_stats()
    outcome.source_facts_llm_duration_seconds = round(
        max(
            0.0,
            float(after.get("total_duration_seconds", 0.0))
            - float(before.get("total_duration_seconds", 0.0)),
        ),
        3,
    )
    outcome.source_facts_llm_calls = max(
        0,
        int(after.get("calls_attempted", 0))
        - int(before.get("calls_attempted", 0)),
    )
    outcome.source_facts_llm_cost_usd = round(
        max(
            0.0,
            float(after.get("estimated_cost_usd", 0.0))
            - float(before.get("estimated_cost_usd", 0.0)),
        ),
        6,
    )


def run_source(
    client: HttpClient,
    spec: SourceSpec,
    context: RunContext,
    known_orgs: dict[str, str],
    entity_index: dict,
    territories: dict[str, str] | None = None,
    reference: dict[str, enrichment.Enrichment] | None = None,
    fact_rows: list[dict] | None = None,
) -> tuple[status.SourceOutcome, list[Item], list[dict]]:
    outcome = status.SourceOutcome(source_id=spec.source_id, layer=spec.layer)

    if not spec.active:
        outcome.status = status.SKIPPED
        outcome.coverage = 0
        outcome.reason_code = status.REASON_SOURCE_INACTIVE
        return outcome, [], []

    if spec.layer not in context.layers:
        outcome.status = status.SKIPPED
        outcome.coverage = 0
        outcome.reason_code = status.REASON_LAYER_NOT_SCHEDULED
        return outcome, [], []

    started = time.monotonic()
    collector = get_collector(spec.collector)
    collect_started = time.monotonic()

    try:
        result = collector.collect(client, spec, context.window)
    except Exception as exc:
        outcome.collect_duration_seconds = round(time.monotonic() - collect_started, 3)
        outcome.status = status.FAIL
        outcome.coverage = 0
        outcome.reason_code = status.REASON_PARSE_ERROR
        outcome.comment = f"{type(exc).__name__}: {exc}"[:300]
        outcome.duration_seconds = round(time.monotonic() - started, 1)
        return outcome, [], []

    outcome.collect_duration_seconds = round(time.monotonic() - collect_started, 3)
    processing_started = time.monotonic()
    source_facts_before = source_facts_ai.runtime_stats()

    source_fact_rows: list[dict] = []
    try:
        items, metrics = runner_ingestion.process_entries(
            result, spec, context.as_of, known_orgs, entity_index, territories,
            reference, source_fact_rows if fact_rows is not None else None,
            convert=entry_to_item, extract_fact=_extract_source_fact_for_entry,
        )
    except Exception as exc:
        outcome.status = status.FAIL
        outcome.coverage = 0
        outcome.reason_code = status.REASON_PARSE_ERROR
        outcome.comment = f"processing: {type(exc).__name__}: {exc}"[:300]
        outcome.calls = result.calls
        outcome.duration_seconds = round(time.monotonic() - started, 1)
        return outcome, [], []
    finally:
        outcome.processing_duration_seconds = round(time.monotonic() - processing_started, 3)
        _record_source_fact_usage(outcome, source_facts_before)
    if fact_rows is not None:
        fact_rows.extend(source_fact_rows)

    source_status, coverage = result.resolve()
    outcome.status = source_status
    outcome.coverage = coverage
    outcome.reason_code = result.reason_code
    outcome.history_status, outcome.oldest_available_date = _resolve_history_status(
        result, source_status, context.window
    )
    outcome.units_done = result.units_done
    outcome.units_expected = result.units_expected
    outcome.calls = result.calls
    outcome.items_seen = result.items_seen if result.items_seen is not None else len(result.entries)
    outcome.items_in_window = result.items_in_window if result.items_in_window is not None else len(result.entries)
    outcome.items_collected = len(items)
    outcome.access_method = result.access_method
    outcome.comment = result.comment
    if spec.params.get("local_media_metrics"):
        extra = (
            f"articles_cyber={metrics['articles_cyber']}; victims_identified={len(items)}; "
            f"items_created={len(items)}; articles_rejected_no_victim="
            f"{metrics['articles_rejected_no_victim']}"
        )
        outcome.comment = f"{outcome.comment}; {extra}" if outcome.comment else extra
    if spec.source_id == "CYBERATTAQUE_ORG":
        extra = (
            f"victims_identified={len(items)}; articles_rejected_no_victim="
            f"{metrics['cyberattaque_rejected_no_victim']}; articles_rejected_negated="
            f"{metrics['cyberattaque_rejected_negated']}; articles_rejected_multi="
            f"{metrics['cyberattaque_rejected_multi']}"
        )
        outcome.comment = f"{outcome.comment}; {extra}" if outcome.comment else extra
    outcome.duration_seconds = round(time.monotonic() - started, 1)
    if items:
        latest_item = max(items, key=lambda i: (i.Published_Date, i.Item_ID))
        outcome.latest_item_date = latest_item.Published_Date
        outcome.latest_item_org = latest_item.Organisation_Raw
    else:
        outcome.latest_item_date = ""
        outcome.latest_item_org = ""

    watch_rows = [dict(row, source_id=spec.source_id) for row in result.watch_rows]
    return outcome, items, watch_rows


def build_entity_watch(
    watch_rows: list[dict],
    incidents: list[Incident],
    as_of: str,
    previous: list[dict],
) -> list[dict]:
    from .normalize import searchable

    previous_by_entity = {row.get("Entity", ""): row for row in previous}
    queried = {row["entity"]: row for row in watch_rows}

    last_incident: dict[str, Incident] = {}
    for incident in incidents:
        key = searchable(incident.Organisation)
        current = last_incident.get(key)
        if current is None or incident.Date > current.Date:
            last_incident[key] = incident

    rows = []
    for entity in watchlists.ALL_ENTITIES:
        previous_row = previous_by_entity.get(entity.name, {})
        result = queried.get(entity.name)

        if result:
            last_queried = as_of
            query_status = result["status"]
            items_found = result["items_found"]
        else:
            last_queried = previous_row.get("Last_Queried", "")
            query_status = previous_row.get("Query_Status", status.SKIPPED)
            items_found = previous_row.get("Items_Found", 0)

        incident = last_incident.get(searchable(entity.name))
        for alias in entity.aliases:
            if incident is not None:
                break
            incident = last_incident.get(searchable(alias))

        rows.append({
            "Entity": entity.name,
            "Entity_Key": organisation_key(entity.name),
            "Territory": entity.territory,
            "Type": entity.kind,
            "Sector_Hint": entity.sector_hint,
            "Last_Queried": last_queried,
            "Query_Status": query_status,
            "Items_Found": items_found,
            "Last_Incident_Date": incident.Date if incident else "",
            "Last_Incident_ID": incident.Incident_ID if incident else "",
        })

    return sorted(rows, key=lambda row: (row["Territory"], row["Type"], row["Entity"]))


def pre_export_checks(
    items: list[Item],
    incidents: list[Incident],
    outcomes: list[status.SourceOutcome],
    expected_source_ids: set[str] | None = None,
    source_facts_rows: list[dict] | None = None,
) -> list[str]:
    problems: list[str] = []

    item_ids = [i.Item_ID for i in items]
    if len(item_ids) != len(set(item_ids)):
        problems.append("Item_ID dupliqué détecté dans ITEMS")

    natural_keys: dict[tuple[str, str, str, str], list[Item]] = defaultdict(list)
    for item in items:
        expected = identity.item_id(
            item.Source_ID,
            item.Published_Date,
            item.Organisation_Key,
            item.URL,
            item.Source_Item_ID,
        )
        if item.Item_ID != expected:
            problems.append(f"Item_ID invalide : {item.Item_ID}")
        natural_keys[(item.Source_ID, item.Published_Date, item.Organisation_Key, item.URL)].append(item)

    duplicate_keys = {key: entries for key, entries in natural_keys.items() if len(entries) > 1}
    for key, entries in duplicate_keys.items():
        problems.append("Clé naturelle dupliquée : " + " | ".join(key) + f" ({len(entries)} items)")

    incident_ids = [i.Incident_ID for i in incidents]
    if len(incident_ids) != len(set(incident_ids)):
        problems.append("Incident_ID dupliqué détecté dans INCIDENTS")

    for incident in incidents:
        if not incident.Sources:
            problems.append(f"Incident sans source : {incident.Incident_ID}")

    duplicated_org_dates = {
        (item.Organisation_Key, item.best_date)
        for entries in duplicate_keys.values()
        for item in entries
    }
    for incident in incidents:
        if ((organisation_key(incident.Organisation), incident.Date) in duplicated_org_dates
                and incident.Items_Count > 1):
            problems.append(f"Incident potentiellement gonflé : {incident.Incident_ID}")
            break

    seen_sources = {o.source_id for o in outcomes}
    expected_source_ids = expected_source_ids or {spec.source_id for spec in sources.ALL_SOURCES if spec.active}
    for spec in sources.ALL_SOURCES:
        if spec.source_id in expected_source_ids and spec.source_id not in seen_sources:
            problems.append(f"Source active sans ligne RUN_SOURCES : {spec.source_id}")

    for outcome in outcomes:
        if outcome.status == status.OK and outcome.coverage < 100:
            problems.append(f"Statut OK sans couverture complète : {outcome.source_id}")

    if source_facts_rows is not None:
        sector_gaps = sector_resolution.fact_transport_gaps(
            items, source_facts_rows, enrichment.load_reference()
        )
        if sector_gaps:
            problems.append("Preuves sectorielles non transmises : " + ", ".join(sector_gaps))
        gaps = source_facts.semantic_materialization_gaps(source_facts_rows)
        if gaps:
            problems.append(
                "Réponses LLM accepted non matérialisées dans SourceFacts : "
                + ", ".join(gaps[:20])
                + (" ..." if len(gaps) > 20 else "")
            )

    return problems


@dataclass
class RunReport:
    context: RunContext
    outcomes: list[status.SourceOutcome] = field(default_factory=list)
    items: list[Item] = field(default_factory=list)
    incidents: list[Incident] = field(default_factory=list)
    new_items: int = 0
    new_item_ids: set[str] = field(default_factory=set)
    new_incidents: int = 0
    items_hash: str = ""
    incidents_hash: str = ""
    overall: str = status.OK
    problems: list[str] = field(default_factory=list)
    duration: float = 0.0
    requests: int = 0
    llm_calls: int = 0
    llm_cost_usd: float = 0.0
    source_facts: list[dict] = field(default_factory=list)
    source_facts_retry_summary: dict = field(default_factory=dict)
    sector_resolution_rows: list[dict] = field(default_factory=list)
    sector_semantic_ids: list[str] = field(default_factory=list)
    #: Synthèse du niveau 2 d'activité externe. Volontairement tenue à
    #: l'écart de la télémétrie source_facts, qui mesure autre chose.
    external_activity_summary: dict = field(default_factory=dict)
    incident_id_registry: list[dict] = field(default_factory=list)
    dedup_ai_summary: dict = field(default_factory=dict)
    dedup_ai_problems: list[str] = field(default_factory=list)
    organisation_identity_rows: list[dict] = field(default_factory=list)
    incident_dedup_rows: list[dict] = field(default_factory=list)
    dedup_ai_state: dedup_ai.DedupAiRunState | None = None


def outcome_blocks_snapshot(outcome: status.SourceOutcome, spec: SourceSpec) -> bool:
    if outcome.status == status.OK:
        return False
    return not (
        outcome.status == status.PARTIAL
        and spec.params.get("publication_contract") == "live_watch"
    )


def run_daily_dedup_net(
    items: list[Item],
    new_or_updated_items: list[Item],
    source_fact_rows: list[dict],
    *,
    run_id: str,
    as_of: str,
    mode: str,
    persist: bool = True,
) -> tuple[dedup_ai.DedupAiRunState, list[str]]:
    """Filet LLM post-déterministe quotidien (§Lot 2/3/9).

    Ne modifie aucune donnée canonique. Les décisions sont renvoyées dans
    ``state`` et ne sont persistées qu'avec un snapshot final validé.

    Ne lève jamais d'exception : une panne du filet LLM ne doit jamais
    bloquer une collecte réelle (§Lot 15). ``new_or_updated_items`` vide
    (rien de neuf aujourd'hui) coûte structurellement zéro appel LLM.
    """
    state = dedup_ai.start_run(store.DATA_DIR / "dedup_ai_daily_cache.csv")
    state.run_id = run_id
    problems: list[str] = []
    state.organisation_identity_rows = store.load_organisation_identity_registry_rows()
    state.incident_dedup_rows = store.load_incident_dedup_registry()
    try:
        state.pending_rows = dedup_review.load(store.DATA_DIR / "dedup_review_queue.json")
    except (ValueError, OSError) as exc:
        problems.append(f"File de revue dédup illisible : {type(exc).__name__}")
    if new_or_updated_items or state.pending_rows:
        try:
            problems.extend(
                runner_dedup.apply_daily_decisions(
                    state, items, new_or_updated_items, source_fact_rows
                )
            )
            if persist:
                dedup_ai.save_cache(state)
        except Exception as exc:  # noqa: BLE001 — filet non bloquant (§Lot 15)
            problems.append(
                f"Filet LLM dedup quotidien en échec, ignoré : {type(exc).__name__}: {exc}"[:300]
            )

    if persist:
        store.append_dedup_ai_daily_usage(
            dedup_ai.daily_usage_row(state, run_id=run_id, as_of=as_of, mode=mode)
        )
    return state, problems


def _collect_for_run(
    report: RunReport,
    context: RunContext,
    existing_items: list[Item],
    existing_item_ids: set[str],
) -> tuple[list[Item], list[dict]]:
    run_budget = Budget(config.MAX_REQUESTS_PER_RUN, config.MAX_SECONDS_PER_RUN, "run")
    client = HttpClient(run_budget=run_budget)
    known_orgs = watchlists.known_organisations()
    entity_index = watchlists.entity_index()
    territories = watchlists.entity_territories()
    reference = enrichment.load_reference()
    collected: list[Item] = []
    watch_rows: list[dict] = []
    new_fact_rows: list[dict] = []
    queued_at_start = source_facts_retry.load()

    active_specs = sources.active_sources(context.layers)
    for spec in active_specs:
        outcome, items, rows = run_source(
            client,
            spec,
            context,
            known_orgs,
            entity_index,
            territories,
            reference,
            new_fact_rows,
        )
        report.outcomes.append(outcome)
        collected.extend(items)
        watch_rows.extend(rows)
        print(
            f"  {outcome.source_id:28} {outcome.status:8} "
            f"{outcome.coverage:3}%  items={outcome.items_collected:4} "
            f"calls={outcome.calls:4}  {outcome.reason_code}"
        )

    replacement_source_ids = {
        spec.source_id for spec in active_specs if spec.params.get("replace_snapshot")
    }
    # Une source de remplacement fournit déjà son snapshot complet et validé.
    # La retailler à la fenêtre quotidienne viderait les jours sans nouvel
    # événement puis supprimerait son historique lors du remplacement.
    collected_ids = {
        item.Item_ID
        for item in collected
        if (
            item.Source_ID in replacement_source_ids
            or context.window.contains(item.Published_Date)
        )
    }
    collected = [item for item in collected if item.Item_ID in collected_ids]
    new_fact_rows = [
        row for row in new_fact_rows if row.get("Item_ID") in collected_ids
    ]
    merge_base = [
        item for item in existing_items
        if item.Source_ID not in replacement_source_ids or item.Item_ID in collected_ids
    ]
    report.items, _ = merge_items(merge_base, collected)
    report.new_items = sum(
        item.Item_ID not in existing_item_ids for item in collected
    )
    report.new_item_ids = {
        item.Item_ID for item in collected if item.Item_ID not in existing_item_ids
    }
    for outcome in report.outcomes:
        published = [
            item for item in collected if item.Source_ID == outcome.source_id
        ]
        outcome.items_collected = len(published)
        outcome.new_items = sum(
            item.Item_ID not in existing_item_ids for item in published
        )
        if published:
            latest = max(published, key=lambda item: (item.Published_Date, item.Item_ID))
            outcome.latest_item_date = latest.Published_Date
            outcome.latest_item_org = latest.Organisation_Raw
        else:
            outcome.latest_item_date = ""
            outcome.latest_item_org = ""

    facts_base = [
        row
        for row in store.load_source_facts()
        if row.get("Source_ID") not in replacement_source_ids
    ]
    retry_rows, report.source_facts_retry_summary = runner_source_facts.retry_pending(
        queued_at_start,
        current_facts=source_facts.merge_source_facts(facts_base, new_fact_rows),
    )
    report.source_facts = source_facts.merge_source_facts(
        facts_base, new_fact_rows + retry_rows
    )
    report.requests = run_budget.requests_made
    return collected, watch_rows
def _apply_daily_dedup(
    report: RunReport,
    context: RunContext,
    collected: list[Item],
    *,
    persist: bool,
) -> None:
    daily_scope = runner_dedup.changed_items(
        report.items, report.source_facts, store.load_items(), store.load_source_facts(),
    )
    dedup_state, problems = run_daily_dedup_net(
        report.items,
        daily_scope,
        report.source_facts,
        run_id=context.run_id,
        as_of=context.as_of,
        mode=context.mode,
        persist=persist,
    )
    report.dedup_ai_summary = dedup_ai.daily_summary(dedup_state)
    report.dedup_ai_state = dedup_state
    report.dedup_ai_problems = problems
    report.organisation_identity_rows = dedup_state.organisation_identity_rows
    report.incident_dedup_rows = dedup_state.incident_dedup_rows

    if not problems:
        previous_registry = org_identity.ORGANISATION_IDENTITY_REGISTRY
        org_identity.ORGANISATION_IDENTITY_REGISTRY = {
            row["Alias_Key"]: row["Canonical_Key"]
            for row in report.organisation_identity_rows
            if row.get("Decision") == org_identity.DECISION_SAME
        }
        try:
            report.incidents, report.incident_id_registry = build_incidents_with_registry(
                report.items,
                store.load_incident_id_registry(),
                report.incident_dedup_rows,
                report.source_facts,
            )
        finally:
            org_identity.ORGANISATION_IDENTITY_REGISTRY = previous_registry

    summary = report.dedup_ai_summary
    print(
        "  Vérification LLM finale : "
        f"statut={summary['dedup_status']} "
        f"candidats={summary['dedup_candidates_generated']} "
        f"appels={summary['dedup_llm_calls']} "
        f"paires_fusionnées={summary['dedup_incident_pairs_resolved']} "
        f"coût=${summary['dedup_llm_cost_usd']:.4f}"
    )


def execute(
    context: RunContext,
    offline: bool = False,
    persist: bool = True,
) -> RunReport:
    started = time.monotonic()
    llm_runtime.begin_run(context.run_id)
    source_facts_ai._runtime().run_id = context.run_id
    report = RunReport(context=context)
    report.organisation_identity_rows = store.load_organisation_identity_registry_rows()
    report.incident_dedup_rows = store.load_incident_dedup_registry()

    previous_incidents = store.load_incidents()
    previous_ids = {i.Incident_ID for i in previous_incidents}

    excluded_ids = editorial_corrections.excluded_item_ids()
    snapshot_items = [item for item in store.load_items() if item.Item_ID not in excluded_ids]
    snapshot_items, _ = repair_existing_identities(snapshot_items, editorial_tails_only=True)
    repair_frenchbreaches_identities(snapshot_items)
    existing_items = snapshot_items
    existing_item_ids = {item.Item_ID for item in existing_items}

    collected: list[Item] = []
    watch_rows: list[dict] = []
    if offline:
        report.items = existing_items
        report.source_facts = store.load_source_facts()
    else:
        collected, watch_rows = _collect_for_run(
            report, context, existing_items, existing_item_ids
        )
    report.source_facts = [
        row for row in report.source_facts if row.get("Item_ID") not in excluded_ids
    ]
    # Upgrade historical rows too: the daily collection only refreshes its
    # publication window, while export checks cover the entire snapshot.
    report.source_facts, _ = source_facts.materialize_cached_llm_fields(
        report.source_facts, list(source_facts_ai._runtime().cache.values())
    )
    report.source_facts, _sanitized_fact_ids = source_facts.sanitize_source_facts(
        report.source_facts
    )
    # Après sanitation : activité prouvée, puis mapping, avant résolution.
    source_facts.apply_event_dates(report.items, report.source_facts)
    external_engine, report.sector_semantic_ids = runner_source_facts.resolve_activities(
        report.items, report.source_facts, report.incident_dedup_rows,
        offline=offline, run_id=context.run_id, persist=persist,
    )
    if external_engine is not None:
        report.external_activity_summary = external_engine.summary()
        print("  Activité externe (niveau 2) : " + external_engine.summary_line())
    enriched = enrichment.finalize_snapshot(
        report.items, report.source_facts, run_id=context.run_id, as_of=context.as_of,
    )
    report.sector_resolution_rows = enriched.sector_resolution_rows
    report.items = enriched.items
    report.incidents = enriched.incidents
    report.incident_id_registry = enriched.incident_id_registry

    # Dernière étape métier : le déterministe a déjà produit ses incidents.
    # Le LLM ne voit que les items du jour et les compare à toute la base pour
    # rattraper les variantes simples de nom laissées séparées. Un seul batch
    # suffit ; en cas d'échec, le résultat déterministe reste publiable.
    if not offline:
        _apply_daily_dedup(report, context, collected, persist=persist)
    report.new_incidents = len([i for i in report.incidents if i.Incident_ID not in previous_ids])
    report.items_hash = identity.items_hash(report.items)
    report.incidents_hash = identity.incidents_hash(report.incidents)
    report.overall = status.OK if offline else (
        status.OK if report.outcomes and not any(
            outcome_blocks_snapshot(outcome, sources.by_id(outcome.source_id))
            for outcome in report.outcomes
        ) else status.BROKEN
    )
    selected_source_ids = {spec.source_id for spec in sources.active_sources(context.layers)}
    report.problems = pre_export_checks(
        report.items,
        report.incidents,
        report.outcomes,
        selected_source_ids,
        report.source_facts,
    )
    sector_gaps = sector_resolution.transport_gaps(report.items, report.sector_resolution_rows)
    if sector_gaps:
        report.problems.append("Décisions sectorielles perdues : " + ", ".join(sector_gaps))
    report.problems.extend(incident_identity.validate_registry(
        report.incident_id_registry, report.items, report.incidents
    ))
    report.problems.extend(incident_dedup.validate_registry(
        report.incident_dedup_rows,
        {item.Item_ID for item in report.items if item.Item_ID},
    ))
    if offline:
        report.problems = [p for p in report.problems if "RUN_SOURCES" not in p]
    if report.problems:
        report.overall = status.BROKEN
    report.duration = round(time.monotonic() - started, 1)
    # source_facts_ai passe lui aussi par ce runtime partagé. Ses compteurs par
    # source servent au diagnostic détaillé mais ne doivent pas être ajoutés
    # une seconde fois au total global.
    report.llm_calls, report.llm_cost_usd = _llm_totals()

    if persist:
        _checkpoint_and_persist(report, watch_rows, offline)
    return report


def _checkpoint_and_persist(report: RunReport, watch_rows: list[dict], offline: bool) -> None:
    context = report.context
    publishable = report.overall == status.OK and not report.problems
    sector_summary = sector_resolution.qualification_summary(
        report.sector_resolution_rows, report.incidents
    )
    if publishable:
        source_facts_retry.save(runner_source_facts.current_retry_contexts(
            source_facts_retry.load(), report.source_facts,
        ))
        runner_source_facts.settle_sectors(report.sector_resolution_rows, report.incidents)
        runner_source_facts.settle_published_fields(
            report.source_facts, report.items, report.incidents
        )
    report.source_facts_retry_summary["queued_after"] = len(source_facts_retry.load())
    source_facts_ai._runtime().checkpoint(force=True)
    # La file est globale et sans identifiant de run : sans cette copie,
    # un rapport historique décrirait l'état courant, pas le sien.
    source_facts_retry.archive(context.run_id, sector_qualification=sector_summary)
    llm_runtime._write_stats()
    _persist(
        report,
        watch_rows if not offline else [],
        persist_snapshot=publishable,
    )


def _run_source_rows(report: RunReport) -> list[dict]:
    context = report.context
    return [
        {
            "Run_ID": context.run_id,
            "As_Of": context.as_of,
            "Source_ID": outcome.source_id,
            "Layer": outcome.layer,
            "Status": outcome.status,
            "Coverage": outcome.coverage,
            "Reason_Code": outcome.reason_code,
            "Reason": outcome.reason,
            "Calls": outcome.calls,
            "Units_Done": outcome.units_done,
            "Units_Expected": outcome.units_expected,
            "Items_seen": outcome.items_seen,
            "Items_in_window": outcome.items_in_window,
            "Items_collected": outcome.items_collected,
            "New_items": outcome.new_items,
            "Latest_item_date": outcome.latest_item_date,
            "Latest_Item_Org": outcome.latest_item_org,
            "Access_Method": outcome.access_method,
            "Duration_s": outcome.duration_seconds,
            "Comment": outcome.comment,
            "History_Status": outcome.history_status,
            "Oldest_Available_Date": outcome.oldest_available_date,
            "Collect_Duration_s": outcome.collect_duration_seconds,
            "Processing_Duration_s": outcome.processing_duration_seconds,
            "SourceFacts_LLM_Duration_s": outcome.source_facts_llm_duration_seconds,
            "SourceFacts_LLM_Calls": outcome.source_facts_llm_calls,
            "SourceFacts_LLM_Cost_USD": outcome.source_facts_llm_cost_usd,
        }
        for outcome in report.outcomes
    ]


def _persist(
    report: RunReport,
    watch_rows: list[dict],
    *,
    persist_snapshot: bool,
) -> None:
    context = report.context

    store.save_sources(sources.to_rows())

    if report.outcomes:
        store.append_run_sources(_run_source_rows(report))

        if persist_snapshot and any(
            spec.layer == config.LAYER_ENTITY_WATCH
            for spec in sources.active_sources(context.layers)
        ):
            store.save_entity_watch(
                build_entity_watch(watch_rows, report.incidents, context.as_of, store.load_entity_watch())
            )

    if not report.outcomes:
        if persist_snapshot:
            save_canonical_snapshot(report, operation="REPLAY", full=False)
        return

    counts = status.status_counts(report.outcomes)
    store.append_run_log(run_log_row(report, counts))
    store.upsert_production_metric(production.metric_row(
        run_id=context.run_id,
        as_of=context.as_of,
        trigger=os.getenv("CYBERWATCH_RUN_TRIGGER", "local"),
        overall_status=report.overall,
        published=persist_snapshot,
        items=report.items,
        incidents=report.incidents,
        duration_seconds=report.duration,
        requests=report.requests,
        llm_calls=report.llm_calls,
        llm_cost_usd=report.llm_cost_usd,
        new_items=[item for item in report.items if item.Item_ID in report.new_item_ids],
        source_facts_retry_summary=report.source_facts_retry_summary, source_facts_rows=report.source_facts,
        dedup_review_rows=(
            report.dedup_ai_state.pending_rows if report.dedup_ai_state is not None else None
        ),
        incident_decision_rows=report.incident_dedup_rows,
        organisation_identity_rows=report.organisation_identity_rows,
    ))
    if persist_snapshot:
        save_canonical_snapshot(report, operation=context.mode, full=True)
