"""La veille déposée le matin ne change rien au site avant d'être collectée."""
import json
from pathlib import Path

import pytest

from cyberwatch import dedup, identity, runner_support, site, sources, status, store


RECORD = {"organisation": "Signal régional", "date": "2026-10-06", "admission": "ACCEPTED",
          "admission_reason": "Documenté.", "synthese": "Première synthèse.", "statut": "Confirmé",
          "type_menace": "Intrusion", "score_cyberattaque": 90, "sources": ["https://press.example/a"]}


@pytest.fixture
def regional(tmp_path, monkeypatch):
    data_dir = store.DATA_DIR
    for name, value in vars(store).copy().items():
        if isinstance(value, Path) and value.parent == data_dir:
            monkeypatch.setattr(store, name, tmp_path / "data" / value.name)
    monkeypatch.setattr(store, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(store, "ROOT", tmp_path)
    monkeypatch.setattr(store, "SITE_DATA_DIR", tmp_path / "public")
    morning = tmp_path / sources.by_id("VEILLE_LLM").params["path"]
    morning.parent.mkdir(parents=True)

    def deposit(*records):
        morning.write_text(json.dumps({"records": list(records)}), encoding="utf-8")
    return deposit


def outcome(state):
    return status.SourceOutcome("VEILLE_LLM", "REGIONAL_WATCH", state)


def test_un_depot_matinal_ne_modifie_aucun_fichier_du_site(regional, make_item):
    regional(RECORD)
    runner_support.save_collected_regional_watch([outcome(status.OK)])
    item = make_item(source="VEILLE_LLM", org="Signal régional", published="2026-10-06",
                     url="https://press.example/a", location="La Réunion")
    incidents, registry = dedup.build_incidents_with_registry([item], [], source_facts_rows=[])
    store.save_items([item])
    store.save_incidents(incidents)
    store.save_incident_id_registry(registry)
    store.save_snapshot({"Items_Count": 1, "Incidents_Count": 1,
                         "Items_Hash": identity.items_hash([item]),
                         "Incidents_Hash": identity.incidents_hash(incidents)})

    def built():
        site.build()
        return {path.name: path.read_text(encoding="utf-8") for path in store.SITE_DATA_DIR.iterdir()}

    before = built()
    assert "Première synthèse." in before["reunion-mayotte.xml"]
    regional({**RECORD, "synthese": "Synthèse enrichie.", "admission": "CANDIDATE"},
             {**RECORD, "organisation": "Nouvelle victime"})
    assert built() == before

    runner_support.save_collected_regional_watch([outcome(status.PARTIAL)])
    assert built() != before


@pytest.mark.parametrize("outcomes", [[], [outcome(status.FAIL)], [outcome(status.SKIPPED)]])
def test_une_veille_non_lue_garde_la_derniere_copie_collectee(regional, outcomes):
    regional(RECORD)
    runner_support.save_collected_regional_watch([outcome(status.OK)])
    regional({**RECORD, "organisation": "Nouvelle victime"})
    runner_support.save_collected_regional_watch(outcomes)
    assert [row["organisation"] for row in store.load_regional_records()] == ["Signal régional"]


def test_sans_copie_collectee_aucun_dossier_n_est_publie(regional):
    regional(RECORD)
    assert store.load_regional_records() == []
    assert site._regional_admission_by_key() == {}
