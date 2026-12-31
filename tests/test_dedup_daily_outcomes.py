"""Cohérence des alias et de la file avec les décisions finales du jour."""

import pytest

from cyberwatch import dedup, dedup_ai, incident_dedup, llm_runtime, org_identity, runner_dedup


def _state(tmp_path):
    return dedup_ai.DedupAiRunState(
        enabled=True, daily_enabled=True, api_key="", model="test",
        cache_path=tmp_path / "cache.csv", run_id="RUN-TEST",
    )


def _verdict(candidate, incident, confidence):
    return dedup_ai.DedupAiDecision(
        status=dedup_ai.STATUS_OK, same_organisation=dedup_ai.SAME,
        same_incident=incident, confidence=confidence,
        evidence=f"{candidate.left.Organisation_Raw} et {candidate.right.Organisation_Raw}",
    )


@pytest.mark.parametrize("confidence", [0.90, 0.95])
def test_different_ne_cree_pas_un_alias_sans_veto(make_item, tmp_path, monkeypatch, confidence):
    items = [
        make_item(source="A", org="Zorglub"),
        make_item(source="B", org="Zorglub Conseil"),
    ]
    state = _state(tmp_path)

    def batch(candidates, *_):
        return {dedup_ai.candidate_id(c): _verdict(c, dedup_ai.DIFFERENT, confidence)
                for c in candidates}

    monkeypatch.setattr(dedup_ai, "challenge_candidates_batch", batch)
    assert runner_dedup.apply_daily_decisions(state, items, items, []) == []

    if confidence < dedup_ai.DIFFERENT_CONFIDENCE_THRESHOLD:
        assert not state.organisation_identity_rows
        assert not state.incident_dedup_rows
        assert state.pending_rows[0]["status"] == "VALIDATION_REJECTED"
    else:
        assert len(state.organisation_identity_rows) == 1
        assert state.incident_dedup_rows[0]["Decision"] == incident_dedup.DIFFERENT
        assert not state.pending_rows
    with org_identity.applied_registry(state.organisation_identity_rows):
        assert len(dedup.build_incidents_with_registry(items, [], state.incident_dedup_rows)[0]) == 2


@pytest.mark.parametrize("refresh_left", [True, False])
def test_la_file_retire_les_paires_reunies_par_transitivite(
    make_item, tmp_path, monkeypatch, refresh_left,
):
    left, middle, right = items = [
        make_item(source=source, org="Zorglub", published=f"2026-12-0{day}")
        for source, day in (("A", 1), ("B", 5), ("C", 6))
    ]
    state = _state(tmp_path)
    key = incident_dedup.pair_key(left.Item_ID, right.Item_ID)
    state.pending_rows = [{
        "pair_key": key, "left": left.Item_ID, "right": right.Item_ID,
        "status": "VALIDATION_REJECTED", "first_seen": "RUN-OLD",
    }]

    def batch(candidates, *_):
        return {dedup_ai.candidate_id(c): _verdict(
            c, dedup_ai.SAME, 0.7 if dedup_ai.candidate_id(c) == key else 0.99,
        ) for c in candidates}

    monkeypatch.setattr(dedup_ai, "challenge_candidates_batch", batch)
    refreshed = [left if refresh_left else middle]
    assert runner_dedup.apply_daily_decisions(state, items, refreshed, []) == []
    assert len(dedup.build_incidents_with_registry(items, [], state.incident_dedup_rows)[0]) == 1
    assert not state.pending_rows
    assert dedup_ai.daily_summary(state)["dedup_review_required"] == 0
    if refresh_left:
        review = next(row for row in state.review_rows if row["pair_key"] == key)
        assert review["status"] == "VALIDATION_REJECTED"
        assert review["Merge_Applied"] == 1


def test_un_veto_manuel_ne_revient_pas_en_revue(make_item, tmp_path, monkeypatch):
    left = make_item(source="A", org="Zorglub")
    right = make_item(source="B", org="Zorglub Conseil")
    key = incident_dedup.pair_key(left.Item_ID, right.Item_ID)
    state = _state(tmp_path)
    state.incident_dedup_rows = [{
        "Pair_Key": key, "Left_Item_ID": left.Item_ID, "Right_Item_ID": right.Item_ID,
        "Decision": incident_dedup.DIFFERENT, "Model": incident_dedup.MANUAL_AUDIT_MODEL,
    }]
    state.pending_rows = [{
        "pair_key": key, "left": left.Item_ID, "right": right.Item_ID,
        "status": "NOT_REVIEWED_CAPACITY", "first_seen": "RUN-OLD",
    }]

    def batch(candidates, *_):
        assert not candidates
        return {}

    monkeypatch.setattr(dedup_ai, "challenge_candidates_batch", batch)
    assert runner_dedup.apply_daily_decisions(state, [left, right], [left], []) == []
    assert state.incident_dedup_rows[0]["Decision"] == incident_dedup.DIFFERENT
    assert not state.pending_rows


@pytest.mark.parametrize("repetitions", [2, 3])
def test_une_reponse_multiple_isole_seulement_la_paire_ambigue(
    make_item, tmp_path, monkeypatch, repetitions,
):
    items = [
        make_item(source=source, org=name + suffix, published=day)
        for name, day in (("Zorglub", "2026-03-01"), ("Globex", "2026-04-01"))
        for source, suffix in (("A", ""), ("B", " Conseil"))
    ]
    bad = incident_dedup.pair_key(items[0].Item_ID, items[1].Item_ID)
    good = incident_dedup.pair_key(items[2].Item_ID, items[3].Item_ID)
    state = _state(tmp_path)
    state.max_context_chars = 40000

    def batch(self, **kwargs):
        verdict = {
            "candidate_id": bad, "same_organisation": "SAME", "same_incident": "SAME",
            "confidence": 0.99, "evidence": "Zorglub et Zorglub Conseil",
        }
        return llm_runtime.LlmCallResult(
            data={"decisions": [
                {**verdict, "same_incident": "DIFFERENT"},
                {**verdict, "candidate_id": good, "evidence": "Globex et Globex Conseil"},
                *([verdict] * (repetitions - 1)),
            ]},
            usage=llm_runtime.LlmUsage(100, 0, 40, 0, 140, 0.001),
            duration_seconds=0.1, retries=0, model="test",
        )

    monkeypatch.setattr(llm_runtime.LlmRuntime, "call_json", batch)
    assert runner_dedup.apply_daily_decisions(state, items, items, []) == []
    assert set(state.rows_by_pair) == {good}
    assert [row["Pair_Key"] for row in state.incident_dedup_rows] == [good]
    assert [row["Alias_Key"] for row in state.organisation_identity_rows] == ["globex"]
    assert [row["pair_key"] for row in state.pending_rows] == [bad]
    assert state.pending_rows[0]["status"] == "ERROR"
    assert state.pending_rows[0]["attempts"] == 1
