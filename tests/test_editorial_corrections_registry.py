import json

from cyberwatch import config, editorial_corrections, runner_ingestion
from cyberwatch.collectors.base import CollectResult, RawEntry
from cyberwatch.sources import by_id


def test_source_fact_correction_retires_un_fait_d_une_autre_victime():
    rows = [{
        "Item_ID": "ITM-x",
        "Data_Volume_Raw": "5,79 To",
        "Evidence_JSON": json.dumps({"Data_Volume_Raw": "5,79 To provenant de Berlin"}),
        "Source_Metadata_JSON": json.dumps({"rich_facts": {"data_volumes": [
            {"value": 5.79, "evidence": "5,79 To provenant de l’État de Berlin"},
            {"value": 200, "evidence": "200 Go attribués à la victime"},
        ]}}),
    }]
    corrections = {"source_facts": {"ITM-x": {
        "audit": "test",
        "reason": "autre victime",
        "clear": ["Data_Volume_Raw"],
        "rich_remove_evidence_contains": ["État de Berlin"],
    }}}
    changed = editorial_corrections.apply_source_facts(rows, corrections)
    assert changed == ["ITM-x"]
    assert rows[0]["Data_Volume_Raw"] == ""
    metadata = json.loads(rows[0]["Source_Metadata_JSON"])
    rich = metadata["rich_facts"]
    assert [entry["value"] for entry in rich["data_volumes"]] == [200]
    assert metadata["editorial_correction"]["suppressed_semantic_fields"] == []


def test_suppression_scalaire_enregistre_le_champ_semantique():
    rows = [{"Item_ID": "ITM-x", "Impact": "risque futur", "Source_Metadata_JSON": ""}]
    editorial_corrections.apply_source_facts(rows, {"source_facts": {"ITM-x": {
        "audit": "test",
        "reason": "pas un impact constaté",
        "clear": ["Impact"],
    }}})
    metadata = json.loads(rows[0]["Source_Metadata_JSON"])
    assert metadata["editorial_correction"]["suppressed_semantic_fields"] == ["impact"]


def test_item_correction_est_appliquee_apres_les_fallbacks(make_item):
    item = make_item(threat=config.THREAT_INTRUSION)
    item.Item_ID = "ITM-x"
    changed = editorial_corrections.apply_items([item], {
        "items": {"ITM-x": {"set": {"Threat": config.THREAT_LEAK}}}
    })
    assert changed == ["ITM-x"]
    assert item.Threat == config.THREAT_LEAK


def test_metadata_override_est_persiste():
    rows = [{"Item_ID": "ITM-x", "Source_Metadata_JSON": ""}]
    editorial_corrections.apply_source_facts(rows, {"source_facts": {"ITM-x": {
        "metadata_set": {"threat_override": {"value": config.THREAT_LEAK}},
    }}})
    assert json.loads(rows[0]["Source_Metadata_JSON"])["threat_override"]["value"] == config.THREAT_LEAK


def test_collection_riche_peut_etre_remplacee_par_une_correction_sourcee():
    rows = [{
        "Item_ID": "ITM-x",
        "Source_Metadata_JSON": json.dumps({"rich_facts": {"data_types": [{"value": "faux"}]}}),
    }]
    editorial_corrections.apply_source_facts(rows, {"source_facts": {"ITM-x": {
        "audit": "test",
        "reason": "preuve relue",
        "rich_set": {"data_types": [{
            "value": "adresses e-mail",
            "status": "confirmed",
            "evidence": "des adresses e-mail ont été exposées",
        }]},
    }}})
    rich = json.loads(rows[0]["Source_Metadata_JSON"])["rich_facts"]
    assert rich["data_types"] == [{
        "value": "adresses e-mail",
        "status": "confirmed",
        "evidence": "des adresses e-mail ont été exposées",
    }]


def test_une_regle_visant_une_colonne_disparue_est_signalee():
    """Une correction qui ne peut plus rien produire ne doit pas rester muette."""
    problems = editorial_corrections.validate({
        "items": {},
        "source_facts": {"ITM-x": {"set": {"Attack_Flow_JSON": "valeur"}, "clear": ["Impact"]}},
    })
    assert problems and "Attack_Flow_JSON" in problems[0]
    assert "Impact" not in problems[0]


def test_le_registre_versionne_ne_contient_aucune_regle_morte():
    assert editorial_corrections.validate() == []


def test_article_excluded_by_audit_is_not_ingested(make_item):
    article = make_item(
        source="CYBERATTAQUE_ORG", source_item_id="5831", org="Sécurité mondiale",
    )
    accepted = make_item(
        source="CYBERATTAQUE_ORG", source_item_id="other", org="Victime identifiée",
    )
    spec = by_id("CYBERATTAQUE_ORG")
    entries = [
        RawEntry(title=article.Organisation_Raw, source_item_id=article.Source_Item_ID),
        RawEntry(title=accepted.Organisation_Raw, source_item_id=accepted.Source_Item_ID),
    ]
    incoming = {item.Source_Item_ID: item for item in (article, accepted)}
    facts = []
    items, metrics = runner_ingestion.process_entries(
        CollectResult(entries=entries), spec, "2026-12-05", {}, {}, None, None, facts,
        convert=lambda entry, *args: incoming[entry.source_item_id],
        extract_fact=lambda item, *args: {"Item_ID": item.Item_ID},
    )
    assert items == [accepted]
    assert facts == [{"Item_ID": accepted.Item_ID}]
    assert metrics["cyberattaque_rejected_no_victim"] == 1
