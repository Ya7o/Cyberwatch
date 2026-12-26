"""Référentiel manuel pour compléter prudemment les champs inconnus.

Ce module ne collecte rien et ne déduit rien : seules les lignes validées du
CSV peuvent compléter un secteur ou un territoire absent des sources.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import (
    config,
    location_resolution,
    sector_resolution,
    store,
    threat_reservation,
    watchlists,
)
from .dedup import build_incidents_with_registry, group_components, incident_decision_map
from .identity import sort_items
from .model import Incident, Item
from .normalize import classify_location, classify_threat, organisation_key, searchable


@dataclass(frozen=True)
class Enrichment:
    organisation: str
    sector: str
    location: str
    scope: str
    reason: str
    validation_url: str


def load_reference() -> dict[str, Enrichment]:
    """Charge le référentiel par clé normalisée et refuse les lignes invalides."""
    result: dict[str, Enrichment] = {}
    for row in store.read_csv(store.ENRICHMENT_REFERENCE_CSV):
        key = organisation_key(row.get("Organisation_Key", ""))
        sector = _canonical((row.get("Secteur") or "").strip(), config.SECTORS)
        location = _canonical((row.get("Localisation") or "").strip(), config.LOCATIONS)
        if not key or (row.get("Secteur") and not sector) or (row.get("Localisation") and not location):
            continue
        result[key] = Enrichment(
            organisation=(row.get("Organisation") or "").strip(),
            sector=sector,
            location=location,
            scope=(row.get("Périmètre") or "").strip(),
            reason=(row.get("Motif") or "").strip(),
            validation_url=(row.get("URL_de_validation") or "").strip(),
        )
    return result


def _canonical(value: str, choices: list[str]) -> str:
    """Accepte les libellés CSV équivalents sans inventer de valeur métier."""
    if not value:
        return ""
    # Certains environnements Windows/WSL peuvent lire un CSV UTF-8 déjà
    # décodé comme latin-1 ; réparer cette forme connue reste déterministe.
    if "Ã" in value:
        try:
            value = value.encode("latin-1").decode("utf-8")
        except UnicodeError:
            pass
    key = searchable(value)
    return next((choice for choice in choices if searchable(choice) == key), "")


def enrich_unknowns(
    organisation: str, sector: str, location: str, reference: dict[str, Enrichment]
) -> tuple[str, str]:
    """Complète uniquement les valeurs inconnues ; une source garde sa priorité."""
    entry = reference.get(organisation_key(organisation))
    if entry is None:
        return sector, location
    if sector == config.SECTOR_UNKNOWN and entry.sector:
        sector = entry.sector
    if location == config.LOC_INCONNU and entry.location:
        location = entry.location
    return sector, location


def enrich_items(
    items: list[Item],
    reference: dict[str, Enrichment],
    *,
    include_sector: bool = True,
) -> dict[str, int]:
    """Applique le référentiel aux seuls champs inconnus et compte les impacts."""
    report = {"sector": 0, "location": 0, "ocean_indian": 0, "france": 0}
    for item in items:
        before_sector, before_location = item.Sector, item.Location
        candidate_sector, item.Location = enrich_unknowns(
            item.Organisation_Raw, item.Sector, item.Location, reference
        )
        if include_sector:
            item.Sector = candidate_sector
        entry = reference.get(organisation_key(item.Organisation_Raw))
        if item.Sector != before_sector:
            report["sector"] += 1
        if item.Location != before_location:
            report["location"] += 1
        if entry and (item.Sector != before_sector or item.Location != before_location):
            report["ocean_indian" if entry.scope == "Océan Indien" else "france"] += 1
    return report


# Marqueurs volontairement courts, appliqués uniquement aux menaces encore
# inconnues. Ils couvrent les formulations où le nom de l'objet et l'action
# sont séparés ("données de 12 000 agents diffusées", par exemple).
_UNKNOWN_LEAK_MARKERS = ("fuite", "expos", "diffus", "revendiqu")


def _backfill_unknown_threat(item: Item, reservation: dict | None = None) -> str:
    threat = classify_threat(item.Title, item.Threat_Raw)
    if threat != config.THREAT_UNKNOWN:
        return threat
    title = searchable(item.Title)
    # Ce raccourci de titre n'a aucune gestion de négation : il ne doit donc
    # pas rétablir une fuite que la source a explicitement écartée.
    if threat_reservation.covers(reservation, config.THREAT_LEAK):
        return config.THREAT_UNKNOWN
    if any(marker in title for marker in _UNKNOWN_LEAK_MARKERS):
        return config.THREAT_LEAK
    return config.THREAT_UNKNOWN


def _source_location_default(source_id: str) -> str:
    # Import local pour garder l'enrichissement indépendant de
    # l'inventaire des collecteurs à l'import.
    from . import sources

    spec = sources.by_id(source_id)
    if spec and spec.location_rule in config.LOCATIONS:
        return spec.location_rule
    return ""


def backfill_unknowns(
    items: list[Item],
    reference: dict[str, Enrichment],
    reservations: dict[str, dict] | None = None,
) -> dict[str, int]:
    """Complète menace/localisation inconnues avec la même logique hors-ligne.

    Pour Location : référentiel/watchlist -> indice territorial sûr -> défaut
    de la source. Aucun appel réseau ni propagation entre organisations.
    """
    report = {
        "threat": 0,
        "location_rule": 0,
        "location_default": 0,
        "location_reused": 0,
    }
    ordered = sort_items(items)
    territories = watchlists.entity_territories()
    reservations = reservations or {}

    for item in ordered:
        # Re-evaluate historical feed defaults as well as newly collected rows.
        foreign_name = location_resolution.foreign_institution_name(
            f"{item.Organisation_Raw} {item.Title}"
        )
        if foreign_name and item.Location == _source_location_default(item.Source_ID):
            item.Location = config.LOC_INCONNU
        if item.Threat == config.THREAT_UNKNOWN:
            threat = _backfill_unknown_threat(item, reservations.get(item.Item_ID))
            if threat != config.THREAT_UNKNOWN:
                item.Threat = threat
                report["threat"] += 1

        if item.Location != config.LOC_INCONNU:
            continue

        _sector, location = enrich_unknowns(
            item.Organisation_Raw, item.Sector, item.Location, reference
        )
        if location == config.LOC_INCONNU:
            location = territories.get(searchable(item.Organisation_Raw), config.LOC_INCONNU)
            if location != config.LOC_INCONNU:
                report["location_rule"] += 1

        if location == config.LOC_INCONNU:
            location = classify_location(item.Title, item.Organisation_Raw)
            if location != config.LOC_INCONNU:
                report["location_rule"] += 1

        if location == config.LOC_INCONNU:
            default = _source_location_default(item.Source_ID)
            if default and not foreign_name:
                location = default
                report["location_default"] += 1

        if location != config.LOC_INCONNU:
            item.Location = location

    return report


@dataclass(frozen=True)
class EnrichmentReport:
    items: list[Item]
    incidents: list[Incident]
    incident_id_registry: list[dict[str, str]]
    sector_resolution_rows: list[dict]


_AUTHORITATIVE_NATIVE_THREAT_SOURCES = frozenset({"VEILLE_LLM"})
_AUTHORITATIVE_DEFAULT_THREATS = {"RANSOMWARE_LIVE": config.THREAT_RANSOMWARE}
_SOURCE_SCOPE_THREATS = {
    "FRENCHBREACHES": config.THREAT_LEAK,
    "BONJOURLAFUITE": config.THREAT_LEAK,
}
_STRONG_SOURCE_SCOPE_OVERRIDES = frozenset({
    config.THREAT_RANSOMWARE, config.THREAT_DDOS, config.THREAT_MALWARE,
    config.THREAT_LEAK, config.THREAT_PHISHING, config.THREAT_THIRD_PARTY,
})
_THREAT_SPECIFICITY = {
    config.THREAT_RANSOMWARE: 6,
    config.THREAT_DDOS: 5,
    config.THREAT_MALWARE: 5,
    config.THREAT_LEAK: 4,
    config.THREAT_PHISHING: 3,
    config.THREAT_THIRD_PARTY: 2,
    config.THREAT_INTRUSION: 1,
    config.THREAT_OTHER: 0,
    config.THREAT_UNKNOWN: -1,
    "": -1,
}


def stabilize_threats(items: list[Item], reservations: dict[str, dict] | None = None) -> int:
    """Applique les quelques contrats de menace propres aux sources.

    ``reservations`` porte, par ``Item_ID``, la décision de menace établie à
    l'extraction. Une menace explicitement réservée par la source n'est jamais
    rétablie ici : c'est ce qui empêche le défaut de flux « Fuite de données »
    de FrenchBreaches d'écraser un « Inconnu » sourcé.
    """
    reservations = reservations or {}
    changed = 0
    for item in items:
        before = item.Threat
        reservation = reservations.get(item.Item_ID)
        # Threat_Raw contient souvent le défaut du flux, pas une preuve. Le
        # relire avec le titre écrasait notamment un ransomware explicite par
        # le défaut « Fuite de données » de FrenchBreaches.
        explicit = classify_threat(item.Title)
        if (
            _THREAT_SPECIFICITY.get(explicit, -1) > _THREAT_SPECIFICITY.get(item.Threat, -1)
            and not threat_reservation.covers(reservation, explicit)
        ):
            item.Threat = explicit
        if item.Threat == config.THREAT_ACCOUNT:
            item.Threat = (
                config.THREAT_LEAK
                if item.Source_ID in _SOURCE_SCOPE_THREATS
                else config.THREAT_INTRUSION
            )
        elif item.Source_ID in _AUTHORITATIVE_NATIVE_THREAT_SOURCES:
            native = (item.Threat_Raw or "").strip()
            if native == config.THREAT_ACCOUNT:
                item.Threat = config.THREAT_INTRUSION
            elif native in config.THREATS:
                item.Threat = native
        elif item.Source_ID in _AUTHORITATIVE_DEFAULT_THREATS:
            item.Threat = _AUTHORITATIVE_DEFAULT_THREATS[item.Source_ID]
        elif item.Source_ID in _SOURCE_SCOPE_THREATS:
            scope = _SOURCE_SCOPE_THREATS[item.Source_ID]
            if (
                item.Threat not in _STRONG_SOURCE_SCOPE_OVERRIDES
                and not threat_reservation.covers(reservation, scope)
            ):
                item.Threat = scope
        # Dernière porte : une menace que l'article écarte explicitement ne peut
        # pas rester sur l'observation. Elle vient soit du périmètre d'un flux,
        # soit d'une classification de texte antérieure à ce contrat — jamais
        # d'une preuve. Les contrats natifs des sources ci-dessus, notamment les
        # revendications de ransomware.live, sont déjà tranchés et préservés ;
        # `Threat_Raw` conserve dans tous les cas la déclaration de la source.
        if (
            item.Source_ID not in _AUTHORITATIVE_NATIVE_THREAT_SOURCES
            and item.Source_ID not in _AUTHORITATIVE_DEFAULT_THREATS
            and threat_reservation.covers(reservation, item.Threat)
        ):
            item.Threat = config.THREAT_UNKNOWN
        changed += item.Threat != before
    return changed


def finalize_snapshot(
    items: list[Item], source_facts_rows: list[dict] | None = None,
    *, run_id: str = "", as_of: str = "",
    previous_sector_rows: list[dict] | None = None,
) -> EnrichmentReport:
    """Enrichit puis déduplique un snapshot sans appel externe."""
    from . import editorial_corrections
    editorial_corrections.apply_items(items, fields={"Organisation_Raw", "Organisation_Key"})
    ordered = sort_items(items)
    reference = load_reference()
    decisions = sector_resolution.resolve_items(
        ordered, source_facts_rows if source_facts_rows is not None else store.load_source_facts(),
        reference, run_id=run_id, as_of=as_of,
        previous_rows=previous_sector_rows if previous_sector_rows is not None else store.load_sector_resolution(),
        components=group_components(ordered, incident_decision_map(store.load_incident_dedup_registry())),
    )
    enrich_items(ordered, reference, include_sector=False)
    location_resolution.apply_fine_locations(ordered, source_facts_rows)
    reservations = threat_reservation.index_source_facts(
        source_facts_rows if source_facts_rows is not None else []
    )
    backfill_unknowns(ordered, reference, reservations)
    stabilize_threats(ordered, reservations)
    # Les décisions d'audit explicites s'appliquent en dernier : elles sont
    # sourcées, versionnées et ne doivent pas être réécrasées par un fallback.
    editorial_corrections.apply_items(ordered)
    incidents, registry = build_incidents_with_registry(
        ordered,
        store.load_incident_id_registry(),
        store.load_incident_dedup_registry(),
        source_facts_rows,
    )
    return EnrichmentReport(ordered, incidents, registry, decisions)
