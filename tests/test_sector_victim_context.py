import json

import pytest

from cyberwatch import config, enrichment, sector_resolution
from cyberwatch.model import Item


@pytest.mark.parametrize("name, text, sector", [
    ("LG", "Une usine a été arrêtée. Exploitée par LG Energy Solution en Pologne. LG Energy Solution, l'un des plus importants fabricants mondiaux de batteries lithium-ion, "
     "a confirmé avoir été victime d'une cyberattaque.", config.SECTOR_INDUSTRY),
    ("Antibes", "La Ville d'Antibes Juan-les-Pins confirme avoir été touchée par une cyberattaque.",
     config.SECTOR_ADMIN),
    ("Gîtes de France Savoie", "Des données de réservation compromises chez Gîtes de France Savoie, "
     "les vacanciers alertés. Gîtes de France Savoie alerte ses clients.", config.SECTOR_HOSPITALITY),
    ("Ligue Nationale de Basket", "", config.SECTOR_SPORT),
    ("LG", "Une usine du fournisseur de LG a été touchée.", config.SECTOR_UNKNOWN),
    ("Antibes", "La mairie de Nice confirme avoir été touchée à Antibes.", config.SECTOR_UNKNOWN),
    ("Devesset", "Des données ont fuité à Devesset.", config.SECTOR_UNKNOWN),
    ("Exemple", "Des données de réservation compromises chez Exemple.", config.SECTOR_UNKNOWN),
    ("Alpha", "Alpha Conseil, fabricant de batteries, est victime.", config.SECTOR_UNKNOWN),
])
def test_local_source_to_incident(name, text, sector):
    item = Item(Item_ID="ITM-test", Source_ID="CYBERATTAQUE_ORG", Organisation_Raw=name,
                Organisation_Key=name.lower(), Published_Date="2026-12-01",
                URL="https://example.org/article", Sector=config.SECTOR_UNKNOWN)
    fact = {"Item_ID": item.Item_ID, "Source_Metadata_JSON": json.dumps({"editorial_context": text})}
    result = enrichment.finalize_snapshot([item], [fact], previous_sector_rows=[])
    assert result.incidents[0].Secteur == sector
    if sector != config.SECTOR_UNKNOWN:
        row = result.sector_resolution_rows[0]
        assert row["Status"] == "inferred" and row["Evidence_URL"] == item.URL
        assert row["Evidence"] in (text or name)
        if text:
            assert sector_resolution.resolve_item(item, {"Summary": text}, {}, row).sector == config.SECTOR_UNKNOWN


def test_retry_preserves_age_and_shares_slots(tmp_path, monkeypatch):
    from cyberwatch import runner_source_facts, source_facts_retry
    from cyberwatch.collectors.base import RawEntry

    monkeypatch.setenv("SOURCE_FACTS_RETRY_QUEUE_PATH", str(tmp_path / "queue.json"))
    entry = RawEntry(title="Incident")
    item = Item(Item_ID="ITM-old")
    source_facts_retry.enqueue(item, entry, {"summary"}, "budget")
    key = source_facts_retry.load()[0]["key"]
    source_facts_retry.mark_attempt(key)
    attempted = source_facts_retry.load()[0]["last_attempt_at"]
    source_facts_retry.enqueue(item, entry, {"summary"}, "budget")
    assert source_facts_retry.load()[0]["last_attempt_at"] == attempted
    queue = [{"key": str(n), "first_queued_at": str(n),
              "pending_fields": ["summary" if n < 4 else "activity_description"]}
             for n in range(6)]
    assert [r["key"] for r in runner_source_facts.retry_order(queue)] == list("041523")


def test_outcome_counts_separate_new_and_total():
    statuses = ["EXTERNAL_ERROR", "EXTERNAL_BUDGET_EXHAUSTED",
                "EXTERNAL_IDENTITY_HOMONYM", "EXTERNAL_EVIDENCE_SECTOR_CONFLICT", ""]
    facts = [{"Item_ID": str(n), "Source_Metadata_JSON": json.dumps({
        "blf_activity": {"external_status": status},
    })} for n, status in enumerate(statuses)]
    rows = [{"Item_ID": f["Item_ID"], "Resolved_Sector": config.SECTOR_UNKNOWN,
             "Reason": "NO_ACTIVITY_EVIDENCE"} for f in facts]
    result = sector_resolution.coverage(rows, facts, {"0"})
    assert result["new_by_outcome"] == {"technical_failure": 1}
    assert result["by_outcome"] == dict.fromkeys(
        ["technical_failure", "deferred", "ambiguous_identity", "conflict", "insufficient_evidence"], 1)


def test_calls_shared_between_sources_and_backlog(monkeypatch):
    from cyberwatch import runner_source_facts, source_facts_ai

    runtime = source_facts_ai._runtime()
    monkeypatch.setattr(runtime, "max_calls", 30)
    monkeypatch.setattr(runtime, "calls", 0)
    monkeypatch.setenv("SOURCE_FACTS_RETRY_MAX_PER_RUN", "5")
    with runner_source_facts.source_share(2, 100):
        assert runtime.max_calls == 12
        runtime.calls = 10
    with runner_source_facts.source_share(1, 100):
        assert runtime.max_calls == 25
    assert runtime.max_calls == 30


def test_explicit_organisation_takes_precedence_over_provider():
    from cyberwatch.collectors.feed import explicit_frenchbreaches_victim

    text = ("Organisation : Cercle du Marais\nPrestataire : MonClub\n"
            "Une cyberattaque visant MonClub, la plateforme de gestion, touche ses clients.")
    assert explicit_frenchbreaches_victim(text) == "Cercle du Marais"


def test_application_hosting_and_tourism_are_distinct():
    from cyberwatch.sector import classify_sector_activity, classify_sector_name

    assert classify_sector_activity("Cloud et hébergement d'applications") == config.SECTOR_TECH
    assert classify_sector_name("Office de tourisme du Pays Bigouden") == config.SECTOR_HOSPITALITY
    assert classify_sector_name("Prestataire de l'office de tourisme du Pays Bigouden") != config.SECTOR_HOSPITALITY
