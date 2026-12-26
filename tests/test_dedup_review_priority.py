"""Le filet LLM traite d'abord les doublons encore visibles et encore évitables."""

import pytest

from cyberwatch import dedup_ai, dedup_ai_validation, dedup_review, duplicate_audit, org_identity
from cyberwatch.duplicate_audit import DedupAuditCandidate


@pytest.fixture(autouse=True)
def empty_registry(monkeypatch):
    monkeypatch.setattr(org_identity, "ORGANISATION_IDENTITY_REGISTRY", {})


@pytest.fixture
def items(make_item):
    def build(*rows):
        return [
            make_item(source=source, org=org, published=date, url=f"https://{source.lower()}.test/{index}")
            for index, (source, org, date) in enumerate(rows)
        ]
    return build


def _row(left, right, **values):
    return {"pair_key": "|".join(sorted((left.Item_ID, right.Item_ID))), "left": left.Item_ID,
            "right": right.Item_ID, "status": "NOT_REVIEWED_CAPACITY", "attempts": 0,
            "first_seen": "RUN-20261001T000000", **values}


def _candidate(corpus, left, right):
    return DedupAuditCandidate(
        risk_type=duplicate_audit.RISK_MISSED_DUPLICATE, left=left, right=right, days_apart=0,
        reason_code="INCIDENT_NO_DECISION",
        signals=duplicate_audit.compute_candidate_signals(
            left, right, word_frequency=duplicate_audit.organisation_word_frequency(corpus)),
    )


def test_un_mot_rare_partage_est_une_piste_un_mot_generique_non(items):
    corpus = items(
        ("CYBERATTAQUE_ORG", "Lyon", "2026-12-25"), ("FRENCHBREACHES", "Ville de Lyon", "2026-12-25"),
        *(("FRENCHBREACHES", f"Fédération {name}", "2026-12-24") for name in ("Tir", "Voile", "Golf", "Judo")),
    )
    assert _candidate(corpus, corpus[0], corpus[1]).signals.identity_lead
    assert not _candidate(corpus, corpus[2], corpus[3]).signals.distinctive_word


def test_la_paire_du_jour_passe_avant_l_arriere(items, tmp_path):
    corpus = items(
        ("CYBERATTAQUE_ORG", "Orange Services", "2026-10-14"), ("FRENCHBREACHES", "Orange Business", "2026-10-15"),
        ("CYBERATTAQUE_ORG", "Lyon", "2026-12-25"), ("FRENCHBREACHES", "Ville de Lyon", "2026-12-25"),
    )
    old, new = _candidate(corpus, *corpus[:2]), _candidate(corpus, *corpus[2:])
    state = dedup_ai.start_run(tmp_path / "cache.csv")
    state.pending_rows = [_row(*corpus[:2])]
    entries = dedup_ai._uncached_batch_entries([old, new], {}, state, {}, {})
    assert [entry[0] for entry in entries] == [new, old]

    retried = dedup_review.retry_candidates([_row(*corpus[:2]), _row(*corpus[2:])], corpus, limit=1)
    assert [(c.left.Published_Date, c.right.Published_Date) for c in retried] == [("2026-12-25", "2026-12-25")]


def test_la_file_ne_garde_que_les_paires_utiles(items):
    corpus = items(
        ("CYBERATTAQUE_ORG", "Lyon", "2026-12-25"), ("FRENCHBREACHES", "Ville de Lyon", "2026-12-25"),
        ("FRENCHBREACHES", "Lyon Habitat", "2026-10-01"),
        ("CYBERATTAQUE_ORG", "Carré Bleu", "2026-12-24"),
    )
    lyon, ville, ancien, autre = corpus
    useful = _row(lyon, ville)
    rows = [
        useful,
        _row(lyon, ancien),                                                 # plus de 14 jours d'écart
        _row(ville, autre),                                                 # aucun indice sur le nom
        _row(lyon, autre, status="VALIDATION_REJECTED", same_organisation="DIFFERENT"),
    ]
    assert [row["pair_key"] for row in dedup_review.reconcile(rows, corpus, {})] == [useful["pair_key"]]


def test_un_verdict_same_reste_visible_tant_qu_il_est_exploitable(items):
    corpus = items(("CYBERATTAQUE_ORG", "Alpha", "2026-12-20"), ("FRENCHBREACHES", "Zeta", "2026-12-24"))
    row = _row(*corpus, status="VALIDATION_REJECTED", same_organisation="SAME")
    assert len(dedup_review.reconcile([row], corpus, {})) == 1


def test_une_paire_trop_ancienne_ne_prend_ni_place_ni_appel(items):
    corpus = items(("CYBERATTAQUE_ORG", "Lyon", "2026-12-25"), ("FRENCHBREACHES", "Ville de Lyon", "2026-10-01"))
    frequency = duplicate_audit.organisation_word_frequency(corpus)
    find = duplicate_audit.find_daily_llm_candidates
    assert len(find(corpus[:1], corpus, word_frequency=frequency)) == 1
    assert find(corpus[:1], corpus, word_frequency=frequency, mergeable_only=True) == []


@pytest.mark.parametrize(("left", "right", "quoted", "grounded"), [
    ("AvantagesJeunes", "Avantages Jeunes", "Avantages Jeunes", True),
    ("Grande Pharmarcie des Halles", "Grande Pharmacie des Halles", "Grande Pharmacie des Halles", True),
    ("Lyon Habitat", "Ville de Bron", "Ville de Bron", False),
    ("IKEA Suisse", "IKEA Belgique", "IKEA Suisse", False),
])
def test_citer_une_graphie_suffit_mais_pas_un_seul_des_deux_noms(items, left, right, quoted, grounded):
    corpus = items(("CYBERATTAQUE_ORG", left, "2026-12-24"), ("FRENCHBREACHES", right, "2026-12-24"))
    decision = dedup_ai.DedupAiDecision(
        status=dedup_ai.STATUS_OK, same_organisation="SAME", confidence=0.95,
        evidence=f"{quoted} est la victime citée par la source.",
    )
    assert dedup_ai_validation._identity_evidence_covers_both(
        _candidate(corpus, *corpus), decision) is grounded


@pytest.mark.parametrize("local,national", [
    ("BRED Banque Populaire / clients à La Réunion", "BRED Banque Populaire"),
    ("Maileva / destinataires à Mayotte", "Maileva"),
    ("La Boîte à Pizza — Saint-Denis de La Réunion", "La Boîte à Pizza"),
    ("AlphaTango (DGAC) / télépilotes à La Réunion", "AlphaTango"),
])
@pytest.mark.parametrize("location", ["France métropolitaine", "Inconnu"])
def test_la_part_locale_d_un_incident_national_reste_distincte(make_item, local, national, location):
    left = make_item(source="VEILLE_LLM", org=local, published="2026-12-17", url="https://veille.test")
    right = make_item(source="FRENCHBREACHES", org=national, published="2026-12-17",
                      url="https://national.test", location=location)
    corpus = [left, right]
    assert duplicate_audit.find_daily_llm_candidates(corpus, corpus)
    assert not duplicate_audit.find_daily_llm_candidates(corpus, corpus, mergeable_only=True)
    assert dedup_review.reconcile([_row(left, right), _row(right, left, same_organisation="SAME")], corpus, {}) == []


def test_la_meme_victime_reunionnaise_reste_rapprochable(make_item):
    veille = make_item(source="VEILLE_LLM", org="Groupe Isautier", published="2026-12-18", url="https://veille.test")
    presse = make_item(source="CYBERATTAQUE_ORG", org="Rhums Isautier", published="2026-12-18",
                       url="https://presse.test", location="Inconnu")
    academie = make_item(source="VEILLE_LLM", org="Ministère de l’Éducation nationale / Académie de La Réunion",
                         published="2026-12-18", url="https://veille.test/2")
    locale = make_item(source="FRENCHBREACHES", org="Académie de La Réunion", published="2026-12-18",
                       url="https://locale.test")
    assert duplicate_audit.mergeable(veille, presse)
    assert duplicate_audit.mergeable(academie, locale)
