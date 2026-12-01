"""Contrat de qualification à l'ingestion, sur des organisations fictives."""
from __future__ import annotations

import json

import pytest

from cyberwatch import config, sector_resolution, sector_semantic, source_facts, source_facts_ai, sources
from cyberwatch.collectors.base import RawEntry
from cyberwatch.model import Item
from cyberwatch.sector_roles import article_role


@pytest.mark.parametrize(("source", "name", "text", "sector"), [
    ("CYBERATTAQUE_ORG", "Aube", "Aube, l’un des principaux éditeurs de logiciels de santé, confirme une intrusion.", config.SECTOR_TECH),
    ("FRENCHBREACHES", "Onde", "Le média français spécialisé dans l’actualité sportive Onde est visé.", config.SECTOR_CULTURE),
    ("CYBERATTAQUE_ORG", "Trois Lacs", "Créée en 1991, Trois Lacs est une banque coopérative.", config.SECTOR_FINANCE),
    ("FRENCHBREACHES", "CH du Lac", "Le centre hospitalier du Lac confirme un incident.", config.SECTOR_HEALTH),
    ("CYBERATTAQUE_ORG", "Arc", "Arc est une société proposant aux professionnels du bâtiment des outils de réservation en ligne.", config.SECTOR_TECH),
    ("FRENCHBREACHES", "Luron", "Luron (LR), un institut de sondages, signale une fuite.", config.SECTOR_SERVICES),
    ("FRENCHBREACHES", "Alizé", "Alizé, une compagnie aérienne régionale, confirme une intrusion.", config.SECTOR_TRANSPORT),
    ("CYBERATTAQUE_ORG", "Solstice", "Solstice est un établissement d’enseignement supérieur.", config.SECTOR_EDUCATION),
    ("FRENCHBREACHES", "Arolle", "Arolle, une exploitation viticole, signale un incident.", config.SECTOR_AGRICULTURE),
    ("CYBERATTAQUE_ORG", "Ondine", "La mairie d’Ondine confirme un incident.", config.SECTOR_ADMIN),
])
def test_new_source_entry_carries_literal_role_through_resolution(source, name, text, sector):
    item = Item(Item_ID="article", Source_ID=source, Organisation_Raw=name, URL="https://example.org/article")
    entry = RawEntry(organisation=name, title=name, content=text, url=item.URL)
    semantic = source_facts_ai.SemanticExtraction(item.Item_ID, source_facts_ai.content_hash(entry), {}, {})
    fact = source_facts.extract_source_fact(item, entry, sources.by_id(source), semantic=semantic)
    assert fact is not None
    evidence = json.loads(fact["Evidence_JSON"])["Activity_Description"]
    assert evidence in text
    assert sector_semantic.gap(item, fact, {}) is None
    rows = sector_resolution.resolve_items([item], [fact], {})
    assert (rows[0]["Resolved_Sector"], rows[0]["Evidence"], rows[0]["Evidence_URL"]) == (
        sector, evidence, item.URL,
    )
    assert sector_resolution.component_sector_rows(rows) == sector
    again = sector_resolution.resolve_items([item], [fact], {}, previous_rows=rows)
    assert again[0]["Evidence"] == evidence
    assert again[0]["Resolved_Sector"] == sector


@pytest.mark.parametrize("text", [
    "Le prestataire de Luron, un éditeur de logiciels, confirme une fuite.",
    "LuronNord est un éditeur de logiciels.",
    "Luron utilise un gestionnaire de mots de passe.",
    "Luron, l’application mobile de son fournisseur est en panne.",
    "Si Luron est une agence de presse, sa clientèle pourrait être concernée.",
    "Luron est une banque privée ?",
    "Luron est une application mobile ou une banque privée.",
    "Luron est une agence de presse. Luron est une banque privée.",
    "Le média français Luron Services confirme une intrusion.",
    "Les mots de passe de Luron sont exposés.",
])
def test_role_needs_an_unambiguous_named_subject(text):
    assert article_role("Luron", text) is None


def test_rolling_target_counts_new_incidents_once_and_includes_exactly_ninety_percent():
    from cyberwatch.model import Incident
    from scripts.audit_sectors import _new_incident_coverage

    known = [Incident(Incident_ID=str(i), Date="2025-01-03", First_seen="2026-03-02",
                      Secteur=config.SECTOR_TECH) for i in range(9)]
    unknown = Incident(First_seen="2026-03-31", Secteur=config.SECTOR_UNKNOWN)
    old = Incident(First_seen="2026-03-01", Last_seen="2026-03-31", Secteur=config.SECTOR_UNKNOWN)
    result = _new_incident_coverage([*known, unknown, old], "2026-03-31")
    assert result == {"from": "2026-03-02", "through": "2026-03-31", "incidents": 10,
                      "qualified": 9, "qualified_pct": 90, "target_pct": 90, "target_met": True}
    assert _new_incident_coverage([old], "2026-03-31")["target_met"] is None
