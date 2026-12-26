"""Secteur repris d'un autre incident de la même organisation ou de la même marque.

Relevé sur la publication du 26 décembre : « IKEA Suisse », « Infflux » ou « La Rez »
restaient sans secteur alors qu'une autre fiche du corpus énonçait leur métier.
"""
from __future__ import annotations

import json

import pytest

from cyberwatch import config, org_identity, sector_memory, sector_resolution
from cyberwatch.enrichment import Enrichment, load_reference
from cyberwatch.model import Item
from cyberwatch.normalize import organisation_key

BANK = "Créée en 1991, Vérandis est une banque coopérative."
IKEA = "IKEA est l'un des plus grands distributeurs de meubles."


def _item(name: str, item_id: str, **values) -> Item:
    values = {"Location": config.LOC_FRANCE, "Published_Date": "2026-12-22", **values}
    return Item(Item_ID=item_id, Source_ID="CYBERATTAQUE_ORG", Organisation_Raw=name,
                Organisation_Key=organisation_key(name), URL=f"https://exemple.test/{item_id}", **values)


def _fact(item_id: str, article: str = "", website: str = "") -> dict:
    return {"Item_ID": item_id, "Victim_Website": website, "Evidence_JSON": "{}",
            "Source_Metadata_JSON": json.dumps({"editorial_context": article}, ensure_ascii=False)}


def _resolve(items, facts, reference=None, **options) -> dict[str, dict]:
    rows = sector_resolution.resolve_items(items, facts, reference or {}, **options)
    return {row["Item_ID"]: row for row in rows}


def _known(item_id: str, reason: str, evidence: str, sector: str = config.SECTOR_RETAIL) -> dict:
    return {"Item_ID": item_id, "Resolved_Sector": sector, "Status": "inferred", "Reason": reason,
            "Confidence": "0.80", "Evidence": evidence, "Evidence_URL": "https://exemple.test/preuve"}


def _recall(items, rows, facts=None, components=None):
    facts = {fact["Item_ID"]: fact for fact in facts or []}
    return sector_memory.recall(items, {row["Item_ID"]: row for row in rows}, facts,
                                sector_resolution.component_sector_rows, components)


def _unknown(item_id: str, reason: str = "NO_ACTIVITY_EVIDENCE") -> dict:
    return {**_known(item_id, reason, "", config.SECTOR_UNKNOWN), "Confidence": "0.00"}


def test_un_autre_incident_de_la_meme_organisation_donne_le_secteur():
    items = [_item("Verandis", "A"), _item("Vérandis", "B", Published_Date="2026-11-02")]
    facts = [_fact("A"), _fact("B", BANK)]
    rows = _resolve(items, facts)
    assert (rows["B"]["Resolved_Sector"], rows["B"]["Reason"]) == (config.SECTOR_FINANCE, "ARTICLE_ROLE")
    assert (rows["A"]["Resolved_Sector"], rows["A"]["Reason"]) == (config.SECTOR_FINANCE, sector_memory.SAME_ORGANISATION)
    assert rows["A"]["Evidence_URL"] == rows["B"]["Evidence_URL"] == items[1].URL
    assert items[0].Sector == config.SECTOR_FINANCE


def test_une_filiale_de_pays_suit_la_marque_que_la_preuve_nomme():
    items = [_item("IKEA Suisse", "A"), _item("IKEA France", "B")]
    # Le registre publié peut rapprocher les deux filiales : la règle se vérifie sans lui.
    with org_identity.applied_registry([]):
        found = _recall(items, [_unknown("A"), _known("B", "SEMANTIC_ACTIVITY_MATCH", IKEA)])
    assert (found["A"].sector, found["A"].reason) == (config.SECTOR_RETAIL, sector_memory.SAME_BRAND)


@pytest.mark.parametrize("name,sibling,reason,evidence", [
    # La preuve parle de la seule entité nationale, pas de la marque.
    ("Air Suisse", "Air France", "ACTIVITY_RULE", "Air France est une compagnie aérienne."),
    # Une rubrique sans phrase ne se transmet pas d'un pays à l'autre : « Adecco
    # Belgique » était rangée en Commerce.
    ("Adecco", "Adecco Belgique", "SOURCE_SECTOR_RAW", "Adecco : Commerce"),
    ("Banque de Suisse", "Banque de France", "ACTIVITY_RULE", "Banque de dépôt"),
])
def test_une_filiale_de_pays_sans_preuve_sur_la_marque_reste_inconnue(name, sibling, reason, evidence):
    items = [_item(name, "A"), _item(sibling, "B")]
    assert _recall(items, [_unknown("A"), _known("B", reason, evidence)]) == {}


def test_des_preuves_contradictoires_ne_donnent_rien():
    items = [_item("Vérandis", key) for key in "ABC"]
    rows = [_unknown("A"), _known("B", "ACTIVITY_RULE", "vente"),
            _known("C", "ACTIVITY_RULE", "hôpital", config.SECTOR_HEALTH)]
    assert _recall(items, rows) == {}


def test_une_activite_prouvee_prime_sur_une_rubrique():
    items = [_item("Vérandis", key) for key in "ABC"]
    rows = [_unknown("A"), _known("B", "ACTIVITY_RULE", "vente de montres"),
            _known("C", "SOURCE_SECTOR_RAW", "Santé", config.SECTOR_HEALTH)]
    assert _recall(items, rows)["A"].sector == config.SECTOR_RETAIL


def test_deux_sites_ou_deux_territoires_sont_des_homonymes():
    known = _known("B", "ACTIVITY_RULE", "vente de montres")
    items = [_item("Vérandis", "A"), _item("Vérandis", "B")]
    facts = [_fact("A", website="https://verandis.fr"), _fact("B", website="https://www.verandis.re/")]
    assert _recall(items, [_unknown("A"), known], facts) == {}
    same = [_fact("A", website="verandis.fr"), _fact("B", website="https://www.verandis.fr/contact")]
    assert _recall(items, [_unknown("A"), known], same)["A"].sector == config.SECTOR_RETAIL
    items[1].Location = config.LOC_REUNION
    assert _recall(items, [_unknown("A"), known]) == {}


@pytest.mark.parametrize("reason,expected", [
    ("SOURCE_SECTOR_CONFLICT", False), ("BLF_ACTIVITY_CONFLICT", True), ("NO_ACTIVITY_EVIDENCE", True)])
def test_un_conflit_propre_a_la_fiche_n_est_pas_contourne(reason, expected):
    items = [_item("Vérandis", "A"), _item("Vérandis", "B")]
    assert bool(_recall(items, [_unknown("A", reason), _known("B", "ACTIVITY_RULE", "vente de montres")])) is expected


def test_un_secteur_repris_ne_se_transmet_pas_et_ne_departage_rien():
    items = [_item("Vérandis", "A"), _item("Vérandis", "B")]
    assert _recall(items, [_unknown("A"), _known("B", sector_memory.SAME_ORGANISATION, "vente")]) == {}
    recalled = _known("A", sector_memory.SAME_ORGANISATION, "vente")
    proven = _known("B", "SOURCE_SECTOR_RAW", "Santé", config.SECTOR_HEALTH)
    assert sector_resolution.component_sector_rows([recalled, proven]) == config.SECTOR_HEALTH
    assert sector_resolution.component_sector_rows([recalled]) == config.SECTOR_RETAIL


def test_un_incident_deja_qualifie_n_est_pas_complete():
    items = [_item("Vérandis", key) for key in "ABC"]
    rows = [_unknown("A"), _known("B", "ACTIVITY_RULE", "vente de montres"), _known("C", "ACTIVITY_RULE", "vente")]
    assert _recall(items, rows, components=[items[:2], items[2:]]) == {}
    assert set(_recall(items, rows, components=[items[:1], items[1:]])) == {"A"}


def test_le_secteur_disparait_avec_la_fiche_qui_le_prouvait():
    items = [_item("Vérandis", "A"), _item("Vérandis", "B")]
    facts = [_fact("A"), _fact("B", BANK)]
    first = _resolve(items, facts)
    assert first["A"]["Resolved_Sector"] == config.SECTOR_FINANCE
    again = _resolve(items, facts, previous_rows=list(first.values()))
    assert [{**row, "Previous_Sector": ""} for row in again.values()] == [
        {**row, "Previous_Sector": ""} for row in first.values()]
    alone = _item("Vérandis", "A", Sector=config.SECTOR_FINANCE)
    assert _resolve([alone], facts[:1], previous_rows=[first["A"]])["A"]["Resolved_Sector"] == config.SECTOR_UNKNOWN


def test_la_reference_relue_prime_sur_la_memoire():
    items = [_item("Infflux", "A"), _item("Infflux", "B")]
    facts = [_fact("A"), _fact("B", "Infflux est une banque coopérative.")]
    entry = Enrichment("Infflux", config.SECTOR_TECH, "", "", "Édition de logiciels", "https://exemple.test/infflux")
    assert {row["Resolved_Sector"] for row in _resolve(items, facts, {"infflux": entry}).values()} == {config.SECTOR_TECH}


@pytest.mark.parametrize("name,sector", [
    ("Rolex", config.SECTOR_INDUSTRY), ("Apple", config.SECTOR_TECH), ("Telegram", config.SECTOR_TECH),
    ("Adecco", config.SECTOR_SERVICES), ("Adecco Group AG", config.SECTOR_SERVICES), ("Sécuritest", config.SECTOR_TRANSPORT),
])
def test_une_organisation_evidente_est_dans_le_referentiel(name, sector):
    row = _resolve([_item(name, "A")], [_fact("A")], load_reference())["A"]
    assert (row["Resolved_Sector"], row["Reason"]) == (sector, "REFERENCE_EXACT")
    assert row["Evidence_URL"].startswith("https://")


@pytest.mark.parametrize("name", ["Dijon", "Le Havre"])
def test_une_ville_n_est_jamais_une_reference_d_entreprise(name):
    assert organisation_key(name) not in load_reference()
