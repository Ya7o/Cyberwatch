"""Regression contracts from the September 6 source/sector audit."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from cyberwatch import config, dedup, duplicate_audit, sector, sector_activity, sector_resolution
from cyberwatch.collectors import feed
from cyberwatch.collectors.base import RawEntry


def test_html_comment_cannot_consume_editorial_body():
    html = ('<!-- override des <style> embarqués -->'
            '<main><article><p>Les Curistes est spécialisée dans les cures thermales.</p>'
            '</article></main><script>safe()</script>')
    text = feed.stable_frenchbreaches_detail_text(html)
    assert 'cures thermales' in text
    assert 'safe()' not in text and 'embarqués' not in text


def test_body_excludes_related_articles_and_keeps_paragraphs():
    html = ('<main><header>Navigation</header><article class="article-content">'
            '<h2>Qui est la victime ?</h2><p>Acme vend du mobilier.</p>'
            '<div><p>Deuxième paragraphe.</p></div></article>'
            '<article class="related-reading-card">Une autre victime</article></main>')
    text = feed.stable_frenchbreaches_detail_text(html)
    assert 'Acme vend du mobilier.' in text and '\n' in text
    assert 'Navigation' not in text and 'autre victime' not in text


def test_title_only_is_not_a_successful_hydration():
    entry = RawEntry(title='Acme', url='https://example.org/acme', published='2026-09-06')
    client = SimpleNamespace(fetch=lambda *_: SimpleNamespace(ok=True, text='<h1>Acme</h1>'))
    assert feed._hydrate_frenchbreaches_details(client, [entry], SimpleNamespace(exhausted=False)) == (1, 0)
    assert entry.source_metadata['detail_hydration']['status'] == 'CONTENT_INCOMPLETE'


def test_hydration_replaces_a_territory_title_with_explicit_victim():
    entry = RawEntry(title='Aveyron', url='https://example.org/aveyron', published='2026-09-06')
    html = ('<article class="article-content"><h1>Aveyron</h1>'
            '<p>Une importante fuite de données touche OnRecrute.enAveyron.fr, '
            'la plateforme dédiée à l’emploi du Département de l’Aveyron.</p></article>')
    client = SimpleNamespace(fetch=lambda *_: SimpleNamespace(ok=True, text=html))
    assert feed._hydrate_frenchbreaches_details(client, [entry], SimpleNamespace(exhausted=False)) == (1, 1)
    assert entry.organisation == 'OnRecrute.enAveyron.fr'
    activity, _ = sector_activity.activity_from_text(entry.organisation, entry.content)
    assert sector.classify_sector_activity(activity) == config.SECTOR_ADMIN


@pytest.mark.parametrize('org,text,expected', [
    ('Accent Rouge', 'Accent Rouge commercialise du mobilier, des luminaires et des portes.', config.SECTOR_RETAIL),
    ('Jouvet SAS', 'Jouvet SAS intervient dans la plomberie, le chauffage et la climatisation.', config.SECTOR_CONSTRUCTION),
    ('Répar’stores', 'Répar’stores est spécialisé dans la réparation et la modernisation de volets roulants.', config.SECTOR_CONSTRUCTION),
    ("Répar'Store", 'Répar’stores est spécialisé dans la réparation et la modernisation de volets roulants.', config.SECTOR_CONSTRUCTION),
    ('PassPass', 'Une fuite de données attribuée à Pass Pass, service de mobilité des Hauts-de-France, est revendiquée.', config.SECTOR_TRANSPORT),
    ('YouFid', 'YouFid est une plateforme de gestion de programmes de fidélité.', config.SECTOR_TECH),
    ('Les Curistes', 'Les Curistes est une plateforme spécialisée dans les cures thermales.', config.SECTOR_HOSPITALITY),
    ('OnRecrute.enAveyron.fr', 'OnRecrute.enAveyron.fr, la plateforme dédiée à l’emploi du Département de l’Aveyron, est concernée.', config.SECTOR_ADMIN),
])
def test_proven_activity_is_extracted_and_classified(org, text, expected):
    activity, proof = sector_activity.activity_from_text(org, text)
    assert activity and proof
    assert sector.classify_sector_activity(activity) == expected


def test_nonstandard_incident_prefix_still_binds_victim():
    text = 'Une importante fuite de données attribuée à Les Curistes, plateforme spécialisée dans les cures thermales, est revendiquée.'
    assert sector_activity.activity_from_text('Les Curistes', text)[0]


def test_specific_body_activity_wins_over_teaser():
    teaser = 'Accent Rouge, entreprise spécialisée dans l’aménagement intérieur haut de gamme, est touchée.'
    body = 'Accent Rouge commercialise du mobilier et des luminaires.'
    assert sector_activity.activity_from_text('Accent Rouge', teaser, body)[0] == body


@pytest.mark.parametrize('text', [
    'Le prestataire de Acme est spécialisé dans le chauffage.',
    'Acme utilise le logiciel de son fournisseur spécialisé dans le chauffage.',
    'Acme est client de Beta, une entreprise de plomberie.',
    'Acme Sud commercialise du mobilier.',
])
def test_third_party_and_homonym_do_not_supply_activity(text):
    assert sector_activity.activity_from_text('Acme', text) == ('', '')


def test_raw_sector_is_arbitrated_against_business_activity(make_item):
    item = make_item(org='Jouvet SAS', sector=config.SECTOR_UNKNOWN)
    proof = 'Jouvet SAS intervient dans la plomberie et le chauffage.'
    fact = {'Source_Sector_Raw': 'Manufacturing', 'Activity_Description': proof,
            'Evidence_JSON': json.dumps({'Activity_Description': proof})}
    result = sector_resolution.resolve_item(item, fact, {})
    assert result.sector == config.SECTOR_CONSTRUCTION
    assert result.reason == 'ACTIVITY_OVERRIDES_SOURCE_LABEL'
    assert 'Manufacturing' in result.evidence


def test_soft_time_gap_can_be_reviewed_but_not_merged_without_evidence(make_item):
    a = make_item(org='Acme', source='CYBERATTAQUE_ORG', published='2026-09-01')
    b = make_item(org='Acme', source='FRENCHBREACHES', published='2026-09-05')
    assert dedup.decide_merge(a, b).action == dedup.KEEP_SEPARATE
    assert len(duplicate_audit.find_daily_llm_candidates([b], [a, b])) == 1


def test_stylised_victim_is_corroborated_by_the_lead():
    from cyberwatch.collectors.cyberattaque_org import organisation_from_cyberattaque_entry

    for title, lead, expected in [
        ("pService confirme une cyberattaque contre son portail", "pService, éditeur, signale une intrusion.", "pService"),
        ("bébé9 : un hacker met en vente des fichiers", "bébé9, enseigne, est visée.", "bébé9"),
        ("Cyberattaque chez leSERVICE : les dossiers des clients exposés", "leSERVICE, éditeur, est touché.", "leSERVICE"),
        ("La FIFA confirme une cyberattaque : des documents revendiqués", "La Fédération internationale (FIFA) enquête.", "Fédération internationale"),
        ("Un chercheur confirme une cyberattaque chez un tiers", "Un chercheur rapporte des observations.", ""),
    ]:
        assert organisation_from_cyberattaque_entry(RawEntry(title=title, summary=lead), {}) == expected


def test_new_articles_distinguish_victims_from_warnings_and_headlines():
    from cyberwatch.collectors.cyberattaque_org import organisation_from_cyberattaque_entry

    examples = [
        ("L’ABC frappée par une cyberattaque", "L’Agence des biens culturels (ABC) a subi une intrusion.", "Agence des biens culturels"),
        ("2 milliards d’identifiants exposés : une enquête", "Une compilation a été découverte.", ""),
        ("Banques, casinos et paiements : une campagne", "Une campagne vise plusieurs dizaines d’organisations.", ""),
        ("ServicePlus alerte ses utilisateurs face aux piratages", "ServicePlus avertit les propriétaires de téléphones d’une campagne.", ""),
        ("ServicePlus alerte ses clients", "ServicePlus a détecté une intrusion sur ses serveurs.", "ServicePlus"),
    ]
    for title, summary, expected in examples:
        assert organisation_from_cyberattaque_entry(RawEntry(title=title, summary=summary), {}) == expected


def test_new_editorial_facts_separate_background_and_incident_counts():
    from cyberwatch.collectors.cyberattaque_rich import _extract_counts, _sentences
    from cyberwatch.source_facts import _parse_count_phrase

    text = ("15 600 patients pris en charge chaque année. 1 300 agents et 70 médecins. "
            "L’affaire de la société B, qui a exposé 22 millions de personnes, illustre ces risques. "
            "Le vol concerne 120 dossiers.")
    assert _parse_count_phrase(text)[:2] == ("120", "files")
    assert [row["value"] for row in _extract_counts(_sentences(text))] == [120]


def test_editorial_article_does_not_inherit_the_location_of_another_incident():
    from cyberwatch import runner, sources

    spec = sources.by_id("CYBERATTAQUE_ORG")
    entry = RawEntry(
        title="Centre hospitalier des Pins : intrusion confirmée",
        summary="Le centre hospitalier des Pins a détecté une intrusion.",
        content="Des investigations sont en cours. Un autre établissement a été attaqué en Guadeloupe.",
        published="2026-01-20", url="https://example.org/pins",
    )
    assert runner.entry_to_item(entry, spec, "2026-01-21", {}, {}).Location == "Inconnu"
    entry.summary = "Le centre hospitalier des Pins à Mayotte a détecté une intrusion."
    assert runner.entry_to_item(entry, spec, "2026-01-21", {}, {}).Location == "Mayotte"
