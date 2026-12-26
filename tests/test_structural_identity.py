"""Variantes d'écriture d'un même nom : résolues sans LLM, sans deviner."""

import pytest

from cyberwatch import dedup, dedup_ai, org_identity, runner_dedup, structural_identity


@pytest.fixture(autouse=True)
def empty_registry(monkeypatch):
    monkeypatch.setattr(org_identity, "ORGANISATION_IDENTITY_REGISTRY", {})


@pytest.fixture
def pair(make_item):
    def build(left, right, *, sources=("BONJOURLAFUITE", "CYBERATTAQUE_ORG"), dates=("2026-12-18", "2026-12-19")):
        return [
            make_item(source=source, org=org, published=date, url=f"https://{source.lower()}.test/{index}")
            for index, (source, org, date) in enumerate(zip(sources, (left, right), dates))
        ]
    return build


@pytest.mark.parametrize(("left", "right"), [
    ("Isautier", "Groupe Isautier"),
    ("Le W3C", "W3C"),
    ("Max Outil", "MaxOutil"),
    ("Pass Pass", "PassPass"),
    ("Le Parti communiste français", "Parti Communiste Français"),
    ("Mairie de Drancy", "Ville de Drancy"),
])
def test_variantes_d_un_meme_nom_forment_un_seul_incident(pair, left, right):
    items = pair(left, right)
    rows, problems = structural_identity.extend_registry(items, [])
    assert problems == []
    assert [row["Origin"] for row in rows] == [org_identity.ORIGIN_DETERMINISTIC_CONFIRMED]
    with org_identity.applied_registry(rows):
        assert len(dedup.group_components(items, {})) == 1


@pytest.mark.parametrize(("left", "right"), [
    ("Lyon", "Ville de Lyon"),
    ("IKEA", "IKEA Suisse"),
    ("Ankama", "Ankama Shop"),
    ("Gîtes de France", "Gîtes de France Savoie"),
    ("Fédération Française de Tir", "Fédération Française de Voile"),
    ("Groupe", "Le Groupe"),
])
def test_un_mot_distinctif_en_plus_reste_une_question(pair, left, right):
    assert structural_identity.alias_rows(pair(left, right)) == []


def test_une_equivalence_exige_deux_sources_dans_la_fenetre(pair):
    assert structural_identity.alias_rows(
        pair("Isautier", "Groupe Isautier", sources=("FRENCHBREACHES", "FRENCHBREACHES"))) == []
    assert structural_identity.alias_rows(
        pair("Isautier", "Groupe Isautier", dates=("2026-09-01", "2026-12-19"))) == []


def test_trois_ecritures_convergent_et_le_registre_reste_stable(pair, make_item):
    items = [
        *pair("CTS", "Le CTS"),
        make_item(source="FRENCHBREACHES", org="Groupe CTS", published="2026-12-19", url="https://fb.test/3"),
    ]
    rows, problems = structural_identity.extend_registry(items, [])
    assert problems == []
    with org_identity.applied_registry(rows):
        assert len(dedup.group_components(items, {})) == 1
        assert structural_identity.extend_registry(items, rows) == (rows, [])


def _identity_row(alias, canonical):
    return {
        "Alias_Key": alias, "Canonical_Key": canonical, "Alias_Raw": alias, "Canonical_Raw": canonical,
        "Decision": org_identity.DECISION_SAME, "Origin": org_identity.ORIGIN_LLM_CONFIRMED,
        "Confidence": "0.9500", "Evidence": "Même victime.", "First_Seen": "2026-12-11",
        "Last_Validated": "2026-12-11", "Model": "m", "Prompt_Version": "p", "Input_Hash": "h",
    }


def test_un_alias_deja_connu_est_relie_au_lieu_d_entrer_en_collision():
    existing = [_identity_row("ab", "ab one")]
    proposed = [_identity_row("ab", "ab two")]
    assert org_identity.merge_organisation_identity_rows(existing, proposed)[1]

    rows, problems = org_identity.merge_organisation_identity_rows(
        existing, org_identity.converge_organisation_identity_rows(existing, proposed))
    assert problems == []
    with org_identity.applied_registry(rows):
        keys = {org_identity.effective_organisation_key(key) for key in ("ab", "ab one", "ab two")}
    assert len(keys) == 1


def test_sans_llm_les_variantes_sont_quand_meme_reunies(pair, tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "")
    state = dedup_ai.start_run(tmp_path / "cache.csv")
    items = pair("Isautier", "Groupe Isautier")
    assert runner_dedup.apply_daily_decisions(state, items, items, []) == []
    with org_identity.applied_registry(state.organisation_identity_rows):
        assert len(dedup.group_components(items, {})) == 1


def test_une_identite_refusee_n_annule_pas_les_autres_verdicts(pair, tmp_path, monkeypatch):
    """Le 11 décembre, une collision a jeté trois verdicts SAME valides."""
    monkeypatch.setenv("OPENAI_API_KEY", "")
    items = pair("Lyon", "Ville de Lyon")
    valid = _identity_row("lyon", "ville de lyon")
    refused = _identity_row("", "sans alias")
    monkeypatch.setattr(runner_dedup, "_validated_proposals", lambda *args: ([refused, valid], []))
    state = dedup_ai.start_run(tmp_path / "cache.csv")
    problems = runner_dedup.apply_daily_decisions(state, items, items, [])
    assert problems
    assert [row["Alias_Key"] for row in state.organisation_identity_rows] == ["lyon"]


def test_le_rejeu_repare_le_libelle_puis_complete_le_registre(make_item):
    from scripts import apply_editorial_corrections as script

    items = [
        make_item(source="CYBERATTAQUE_ORG", source_item_id="1", org="Bemove, filiale du groupe Figaro,",
                  published="2026-12-25", url="https://ca.test/bemove",
                  title="Bemove, filiale du groupe Figaro, touchée par une cyberattaque chez son prestataire"),
        make_item(source="FRENCHBREACHES", source_item_id="2", org="Groupe Bemove",
                  published="2026-12-25", url="https://fb.test/bemove", title="Groupe Bemove"),
    ]
    repaired, rows, problems = script._replay_identities(items, [])
    assert problems == []
    assert repaired[0].Organisation_Raw == "Bemove"
    with org_identity.applied_registry(rows):
        assert len(dedup.group_components(repaired, {})) == 1
