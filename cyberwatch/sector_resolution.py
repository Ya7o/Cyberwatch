"""Résolution sectorielle sourcée ; les absences et conflits restent explicites."""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass

from . import communes, config, sector_activity, sector_memory
from . import sector as sector_policy
from .collectors.base import RawEntry
from .model import Incident, Item
from .normalize import organisation_key, searchable

SECTOR_UNKNOWN_TARGET_PCT = 10.0  # Alerte, jamais un secteur par défaut.
POLICY_VERSION = "2026-12-26.sector.13"


@dataclass(frozen=True)
class SectorDecision:
    sector: str
    status: str
    reason: str
    confidence: float
    evidence: str
    evidence_url: str = ""
    #: Secteur de la rubrique publiée par la source, retenue ou écartée.
    label_sector: str = ""


def _valid(sector: str) -> bool:
    return sector in config.SECTORS and sector != config.SECTOR_UNKNOWN


def _unknown(reason: str = "NO_ACTIVITY_EVIDENCE", evidence: str = "") -> SectorDecision:
    return SectorDecision(config.SECTOR_UNKNOWN, "unknown", reason, 0.0, evidence)


def _decision_from_facts(item: Item, fact: dict) -> SectorDecision | None:
    from .blf_org_enrichment import KEY, activity_subject, metadata
    from .organisation_activity import structured_proof
    from .organisation_activity_page import page_proof, sector_of
    from .sector_activity import supported_activity

    provenance = metadata(fact.get("Source_Metadata_JSON")).get(KEY, {})
    provenance = provenance if isinstance(provenance, dict) else {}
    activity_url = str(provenance.get("evidence_url", item.URL))
    if provenance.get("origin") == "BLF_ACTIVITY_CONFLICT":
        return _unknown("BLF_ACTIVITY_CONFLICT")
    raw = str(fact.get("Source_Sector_Raw") or "").strip()
    sector = sector_policy.classify_source_sector(raw)
    reported = (SectorDecision(sector, "reported", "SOURCE_SECTOR_RAW", 0.70, raw, item.URL)
                if _valid(sector) else None)
    activity = str(fact.get("Activity_Description") or "").strip()
    try:
        evidence = json.loads(fact.get("Evidence_JSON") or "{}")
    except (ValueError, TypeError):
        evidence = {}
    proof = str(evidence.get("Activity_Description") or "") if isinstance(evidence, dict) else ""
    matched = str(fact.get("Activity_Sector_Match") or "").strip()
    if not activity:
        return reported or (_unknown("ORPHAN_SECTOR_MATCH") if _valid(matched) else None)
    if not supported_activity(activity_subject(item, fact), activity, proof):
        return reported or _unknown("ACTIVITY_EVIDENCE_REJECTED", proof)
    # Rapprochement sémantique de second niveau, calculé en amont pendant la
    # consolidation des SourceFacts et persisté : cette fonction ne fait que le
    # LIRE. `resolve_item` est aussi appelée par `check`, par le site, par la
    # réparation et par la boucle de reprise — un appel réseau ici les rendrait
    # non déterministes, payants et dépendants d'une clé API. Promu dans
    # `matched`, le verdict hérite de tout l'aval sans rien dupliquer :
    # SEMANTIC_ACTIVITY_MATCH, confiance 0.80 et ACTIVITY_SECTOR_CONFLICT.
    if not _valid(matched):
        matched = str(fact.get("Activity_Sector_Semantic") or "").strip()
    from .sector_roles import proven_role
    role = proven_role(activity_subject(item, fact), activity, proof)
    if role:
        rule = role.sector
    else:
        rule = (sector_of(activity_subject(item, fact), activity) if page_proof(proof)
                else sector_policy.classify_sector_activity(activity))
    proof_rule = (config.SECTOR_UNKNOWN if role or structured_proof(proof)
                  else sector_policy.classify_sector_activity(proof))
    if _valid(proof_rule) and proof_rule != rule:
        reason, value = "ACTIVITY_EVIDENCE_RULE", proof_rule
    elif not role and _valid(rule) and _valid(matched) and rule != matched:
        return _unknown("ACTIVITY_SECTOR_CONFLICT", f"{rule} | {matched} : {proof}")
    elif _valid(rule):
        reason, value = "ACTIVITY_RULE", rule
    else:
        reason, value = "SEMANTIC_ACTIVITY_MATCH", matched
    if _valid(value):
        if reported and reported.sector != value:
            reason = "ACTIVITY_OVERRIDES_SOURCE_LABEL"
            proof = f"{proof} [étiquette source écartée : {raw}]"
        return SectorDecision(value, "inferred", reason, 0.80, proof, activity_url,
                              label_sector=reported.sector if reported else "")
    return reported or _unknown("ACTIVITY_TAXONOMY_UNRESOLVED", proof)


def _unresolved_source_sector(fact: dict) -> SectorDecision | None:
    """Distingue « aucune preuve », « rubrique ambiguë » et « rubrique inconnue ».

    Motif d'audit seulement : le secteur reste Inconnu, la valeur brute est
    conservée en preuve. Les deux motifs appellent des correctifs opposés — une
    rubrique composite (« Télécom & Médias » : télécom relève de Numérique /
    Technologie, médias de Culture / Médias / Loisirs) est une décision déjà
    tranchée dans ``config.STRUCTURED_SECTOR_AMBIGUOUS``, alors qu'un libellé
    inédit est un vocabulaire à compléter. Les confondre ferait signaler
    indéfiniment un trou déjà instruit. Émis en dernier ressort, après la
    décision précédente et le secteur hérité : une rubrique non résolue ne
    prime sur aucune preuve existante.
    """
    raw = str(fact.get("Source_Sector_Raw") or "").strip()
    if not raw or _valid(sector_policy.classify_source_sector(raw)):
        return None
    ambiguous = sector_policy.structured_sector_status(raw) == "EXPLICITLY_UNRESOLVED"
    return _unknown(
        "SOURCE_SECTOR_RAW_AMBIGUOUS" if ambiguous else "SOURCE_SECTOR_RAW_UNMAPPED", raw
    )


def _decision_from_reference(item: Item, reference: dict) -> SectorDecision | None:
    entry = reference.get(organisation_key(item.Organisation_Raw))
    sector = str(getattr(entry, "sector", "") or "")
    url = str(getattr(entry, "validation_url", "") or "")
    if not _valid(sector) or not url:
        return None
    return SectorDecision(sector, "referenced", "REFERENCE_EXACT", 0.90,
                          str(getattr(entry, "reason", "") or item.Organisation_Raw), url)


def _previous_decision(item: Item, previous: dict) -> SectorDecision | None:
    if previous.get("Resolved_Sector") != item.Sector:
        return None
    if previous.get("Reason") == "DEFAULT_OPERATIONAL_FALLBACK":
        return _unknown()
    if not _valid(item.Sector):
        # Préserver un secteur acquis a du sens ; préserver un motif d'audit
        # Inconnu n'en a pas. Une rubrique reconnue ambiguë depuis le run
        # précédent doit cesser d'être signalée comme vocabulaire manquant :
        # le motif est recalculé avec ce que la politique sait aujourd'hui.
        return None
    try:
        confidence = float(previous.get("Confidence") or 0)
    except (ValueError, TypeError):
        confidence = 0.0
    return SectorDecision(item.Sector, str(previous.get("Status") or "reported"),
                          str(previous.get("Reason") or "LEGACY_KNOWN_SECTOR"), confidence,
                          str(previous.get("Evidence") or ""),
                          str(previous.get("Evidence_URL") or ""))


def _article_decision(item: Item, fact: dict) -> SectorDecision | None:
    """Ce que l'article conservé dit de la victime, sans appel ni inférence.

    Rejouée à chaque run sur le texte déjà possédé : une règle ajoutée après la
    collecte d'un article lui profite donc sans attendre une nouvelle collecte.
    """
    from . import article_body
    from .blf_org_enrichment import metadata
    from .sector_roles import article_role
    from .sector_subject import expanded_name, press_or_telecom

    context = metadata(fact.get("Source_Metadata_JSON")).get("editorial_context")
    if not item.URL:
        return None
    context = context if isinstance(context, str) else ""
    # Les règles suivantes exigent un métier accolé au nom : un prestataire
    # cité ailleurs dans l'article ne peut pas les satisfaire.
    local = None if fact.get("Third_Party") else sector_activity.victim_context(item.Organisation_Raw, context)
    if local:
        value, reason, quote = local
        return SectorDecision(value, "inferred", reason, 0.80, quote, item.URL)
    body = article_body.body(context)
    role = article_role(item.Organisation_Raw, body)
    if role:
        return SectorDecision(role.sector, "inferred", "ARTICLE_ROLE", 0.80, role.evidence, item.URL)
    full_name = expanded_name(item.Organisation_Raw, body)
    named = sector_policy.classify_sector_name(full_name)
    if _valid(named):
        return SectorDecision(named, "inferred", "EXPANDED_NAME_RULE", 0.80, full_name, item.URL)
    if searchable(str(fact.get("Source_Sector_Raw") or "")) == "telecom medias":
        value, quote = press_or_telecom(item.Organisation_Raw, body)
        if _valid(value):
            return SectorDecision(value, "inferred", "SOURCE_RUBRIC_CONTEXT", 0.75, quote, item.URL)
    return None


def resolve_item(
    item: Item, fact: dict, reference: dict, previous: dict | None = None,
) -> SectorDecision:
    """Référence validée, nom institutionnel sûr, activité ; aucun repli inventé."""
    referenced = _decision_from_reference(item, reference)
    if referenced:
        return referenced
    named = sector_policy.classify_sector_name(item.Organisation_Raw)
    if _valid(named):
        return SectorDecision(named, "inferred", "ORGANISATION_NAME_RULE", 0.80,
                              item.Organisation_Raw, item.URL)
    facts = _decision_from_facts(item, fact)
    if facts and (_valid(facts.sector) or "CONFLICT" in facts.reason):
        return facts
    article = _article_decision(item, fact)
    if article:
        return article
    if facts:
        return facts
    if (previous or {}).get("Reason") in CONTEXT_REASONS:
        return _unresolved_source_sector(fact) or _unknown()
    preserved = _previous_decision(item, previous or {})
    if preserved:
        return preserved
    if _valid(item.Sector):
        return SectorDecision(item.Sector, "reported", "LEGACY_KNOWN_SECTOR", 0.50,
                              item.Sector, item.URL)
    return _unresolved_source_sector(fact) or _unknown()


def resolve_items(
    items: list[Item], source_facts: list[dict], reference: dict,
    *, run_id: str = "", as_of: str = "", previous_rows: list[dict] | None = None,
    components: list[list[Item]] | None = None,
) -> list[dict]:
    """Une décision par fiche ; ``components`` regroupe les fiches d'un même incident."""
    facts = {str(row.get("Item_ID") or ""): row for row in source_facts}
    previous = {str(row.get("Item_ID") or ""): row for row in previous_rows or []}
    municipal = communes.clustered(items)
    rows: list[dict] = []
    for item in items:
        before = item.Sector or config.SECTOR_UNKNOWN
        decision = resolve_item(item, facts.get(item.Item_ID, {}), reference,
                                previous.get(item.Item_ID))
        if not _valid(decision.sector) and "CONFLICT" not in decision.reason and item.Item_ID in municipal:
            decision = SectorDecision(
                config.SECTOR_ADMIN, "inferred", "COMMUNE_CLUSTER", 0.75,
                "Communes publiées ensemble : " + ", ".join(municipal[item.Item_ID]), item.URL)
        item.Sector = decision.sector
        item._sector_decision = decision
        rows.append({
            "Run_ID": run_id, "As_Of": as_of, "Item_ID": item.Item_ID,
            "Source_ID": item.Source_ID,
            "Organisation_Key": item.Organisation_Key or organisation_key(item.Organisation_Raw),
            "Organisation": item.Organisation_Raw, "Previous_Sector": before,
            "Resolved_Sector": decision.sector, "Status": decision.status,
            "Reason": decision.reason, "Confidence": f"{decision.confidence:.2f}",
            "Evidence": decision.evidence, "Evidence_URL": decision.evidence_url,
            "Source_Label_Sector": decision.label_sector, "Policy_Version": POLICY_VERSION,
        })
    _recall(items, rows, facts, components)
    return sorted(rows, key=lambda row: (row["Organisation_Key"], row["Item_ID"]))


def _recall(items: list[Item], rows: list[dict], facts: dict[str, dict],
            components: list[list[Item]] | None) -> None:
    """Complète les fiches sans réponse par ce que le corpus sait déjà d'elles."""
    by_id = {row["Item_ID"]: row for row in rows}
    recalled = sector_memory.recall(items, by_id, facts, component_sector_rows, components)
    for item in items:
        found = recalled.get(item.Item_ID)
        if found is None:
            continue
        item.Sector = found.sector
        item._sector_decision = SectorDecision(
            found.sector, "inferred", found.reason, found.confidence, found.evidence, found.evidence_url)
        by_id[item.Item_ID].update(
            Resolved_Sector=found.sector, Status="inferred", Reason=found.reason,
            Confidence=f"{found.confidence:.2f}", Evidence=found.evidence, Evidence_URL=found.evidence_url)


def component_sector(items: list[Item]) -> str:
    """Un désaccord entre sources ne dépend jamais de leur ordre."""
    return component_sector_rows([
        {"Resolved_Sector": item.Sector,
         "Reason": getattr(getattr(item, "_sector_decision", None), "reason", ""),
         "Source_Label_Sector": getattr(getattr(item, "_sector_decision", None), "label_sector", "")}
        for item in items
    ])


def component_sector_rows(rows: list[dict]) -> str:
    """An activity with evidence outranks an unsubstantiated source label.

    Conflicting activities remain unresolved; no voting by source count. Une
    rubrique de source ne tranche qu'entre deux activités déjà prouvées, quand
    elle en confirme une seule : elle n'introduit jamais un troisième secteur.
    The same policy is used when projecting persisted decisions to the site.
    """
    if any("CONFLICT" in str(row.get("Reason", "")) for row in rows):
        return config.SECTOR_UNKNOWN
    known = [row for row in rows if _valid(str(row.get("Resolved_Sector") or ""))]
    # Un secteur repris d'un autre incident ne départage rien : il ne sert que
    # si aucune fiche de l'incident n'a le sien.
    known = [row for row in known if row.get("Reason") not in sector_memory.REASONS] or known
    sectors = {row["Resolved_Sector"] for row in known}
    if len(sectors) > 1:
        # Une identité institutionnelle explicite (« École supérieure… »)
        # décrit mieux la victime qu'une activité sémantique fondée sur sa
        # forme juridique (« établissement public de coopération »).
        reason_rank = {
            **dict.fromkeys(CONTEXT_REASONS, 1),
            # Lus après coup dans l'article : au-dessus d'une étiquette de
            # source, jamais en conflit avec une activité déjà prouvée.
            **dict.fromkeys(ARTICLE_REASONS, 0.5),
            "REFERENCE_EXACT": 3,
            "ORGANISATION_NAME_RULE": 2,
            "ACTIVITY_RULE": 1,
            "ACTIVITY_EVIDENCE_RULE": 1,
            "SEMANTIC_ACTIVITY_MATCH": 1,
            "ACTIVITY_OVERRIDES_SOURCE_LABEL": 1,
            "SOURCE_SECTOR_RAW": 0,
            "LEGACY_KNOWN_SECTOR": 0,
        }
        best_rank = max(reason_rank.get(str(row.get("Reason") or ""), 0) for row in known)
        strongest = {
            row["Resolved_Sector"] for row in known
            if reason_rank.get(str(row.get("Reason") or ""), 0) == best_rank
        }
        if len(strongest) == 1:
            return next(iter(strongest))
        if best_rank > 0:
            labels = {str(row.get("Source_Label_Sector") or "") for row in known} | {
                row["Resolved_Sector"] for row in known if row.get("Reason") == "SOURCE_SECTOR_RAW"}
            confirmed = strongest & labels
            if len(confirmed) == 1:
                return next(iter(confirmed))
        supported = {row["Resolved_Sector"] for row in known if row.get("Reason") in {
            "REFERENCE_EXACT", "ACTIVITY_RULE", "SEMANTIC_ACTIVITY_MATCH",
            "ACTIVITY_OVERRIDES_SOURCE_LABEL", "ORGANISATION_NAME_RULE",
        }}
        weak_only = all(row["Resolved_Sector"] in supported or row.get("Reason") in {
            "SOURCE_SECTOR_RAW", "LEGACY_KNOWN_SECTOR",
        } for row in known)
        if len(supported) == 1 and weak_only:
            return next(iter(supported))
    return next(iter(sectors)) if len(sectors) == 1 else config.SECTOR_UNKNOWN


def transport_gaps(items: list[Item], rows: list[dict]) -> list[str]:
    decisions = {row.get("Item_ID"): row for row in rows}
    return [item.Item_ID for item in items if decisions.get(item.Item_ID, {}).get(
        "Resolved_Sector", item.Sector) != item.Sector]


def fact_transport_gaps(items: list[Item], facts: list[dict], reference: dict) -> list[str]:
    by_id = {row.get("Item_ID"): row for row in facts}
    gaps = []
    for item in items:
        expected = resolve_item(item, by_id.get(item.Item_ID, {}), reference)
        if _valid(expected.sector) and item.Sector != expected.sector:
            gaps.append(item.Item_ID)
    return gaps


def unknown_rate(items: list[Item]) -> float:
    unknown = sum(item.Sector == config.SECTOR_UNKNOWN for item in items)
    return round(100.0 * unknown / len(items), 2) if items else 0.0


# Une valeur héritée sans preuve n'est pas une qualification achevée.
ARTICLE_REASONS = frozenset({"ARTICLE_ROLE", "EXPANDED_NAME_RULE", "SOURCE_RUBRIC_CONTEXT", "COMMUNE_CLUSTER"})
CONTEXT_REASONS = ARTICLE_REASONS | sector_memory.REASONS | frozenset({
    "SPORTS_LEAGUE", "MUNICIPAL_VICTIM", "BATTERY_MANUFACTURER",
    "HOLIDAY_BOOKINGS", "PRECIOUS_METALS_RETAIL",
})
SUPPORTED_REASONS = CONTEXT_REASONS | frozenset({
    "REFERENCE_EXACT", "ORGANISATION_NAME_RULE", "SOURCE_SECTOR_RAW",
    "ACTIVITY_RULE", "ACTIVITY_EVIDENCE_RULE", "SEMANTIC_ACTIVITY_MATCH",
    "ACTIVITY_OVERRIDES_SOURCE_LABEL",
})


def entry_sector_decision(item: Item, entry: RawEntry) -> SectorDecision | None:
    """Preuve indépendante de la description métier, disponible avant le LLM."""
    from . import article_body, enrichment
    from .source_facts import _native_frenchbreaches_sector

    raw = entry.sector
    if item.Source_ID == "FRENCHBREACHES":
        raw = _native_frenchbreaches_sector(article_body.body(entry.content)) or raw
    decision = resolve_item(item, {"Source_Sector_Raw": raw}, enrichment.load_reference())
    return decision if decision.reason in SUPPORTED_REASONS and _valid(decision.sector) else None


def coverage(rows: list[dict], facts: list[dict], new_ids: set[str],
             *, pending: list[dict] | None = None) -> dict:
    from .blf_org_enrichment import KEY, metadata

    by_id = {f.get("Item_ID"): metadata(f.get("Source_Metadata_JSON")) for f in facts}
    deferred = {
        row.get("item", {}).get("Item_ID") for row in pending or []
        if sector_activity.ACTIVITY_FIELDS.intersection(row.get("pending_fields", []))
        and row.get("reason") in {"CALL_LIMIT", "COST_LIMIT", "BUDGET_EXHAUSTED"}
    }
    counts: Counter[str] = Counter()
    fresh: Counter[str] = Counter()
    for row in rows:
        meta = by_id.get(row["Item_ID"], {})
        status = str(meta.get(KEY, {}).get("external_status", ""))
        if _valid(row["Resolved_Sector"]):
            cause = "qualified"
        elif "CONFLICT" in row["Reason"] or "CONFLICT" in status:
            cause = "conflict"
        elif "AMBIGUOUS" in status or "HOMONYM" in status:
            cause = "ambiguous_identity"
        elif "BUDGET" in status or "LIMIT" in status or row["Item_ID"] in deferred:
            cause = "deferred"
        elif any(token in status for token in ("ERROR", "TIMEOUT", "FAILED", "UNREADABLE")):
            cause = "technical_failure"
        else:
            cause = "insufficient_evidence"
        counts[cause] += 1
        if row["Item_ID"] in new_ids:
            fresh[cause] += 1
    return {"by_outcome": dict(counts), "new_by_outcome": dict(fresh)}


def qualification_summary(rows: list[dict], incidents: list[Incident] | None = None) -> dict:
    """Couverture sectorielle distincte de la qualité d'une description métier."""
    resolved = [row["Item_ID"] for row in rows
                if _valid(str(row.get("Resolved_Sector") or ""))
                and row.get("Reason") in SUPPORTED_REASONS]
    conflicts = [row["Item_ID"] for row in rows if "CONFLICT" in str(row.get("Reason", ""))]
    unknown = [row["Item_ID"] for row in rows if row["Item_ID"] not in resolved]
    unknown_incidents = (sum(i.Secteur == config.SECTOR_UNKNOWN for i in incidents)
                         if incidents is not None else None)
    return {
        "resolved_item_ids": sorted(resolved), "unknown_item_ids": sorted(unknown),
        "conflict_item_ids": sorted(conflicts), "items": len(rows),
        "resolved": len(resolved), "unknown_incidents": unknown_incidents,
        "state": "PARTIAL" if unknown or unknown_incidents else "COMPLETE",
    }
