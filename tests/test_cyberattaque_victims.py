"""Règles déterministes de victimes Cyberattaque.org."""

import json
from pathlib import Path

import pytest

from cyberwatch import config, sources
from cyberwatch.collectors.base import RawEntry, SourceSpec
from cyberwatch.collectors.cyberattaque_org import (
    _strip_narrative,
    is_negated_incident,
    is_obvious_multi,
    organisation_from_cyberattaque_entry,
    organisation_from_title,
    repair_existing_identities,
)
from cyberwatch.runner import entry_to_item


SPEC = SourceSpec(
    "CYBERATTAQUE_ORG", config.LAYER_CORE, config.LOC_FRANCE,
    params={"scope_is_cyber": True, "include_content": True},
)
AS_OF = "2026-08-14T00:00:00+04:00"


def entry(title, summary="", content=""):
    return RawEntry(
        title=title, summary=summary, content=content, published="2026-08-12",
        url="https://www.cyberattaque.org/article/", source_item_id="9876",
    )


def fixture_entry(source_item_id: str) -> RawEntry:
    fixture = Path(__file__).parent / "fixtures/cyberattaque_org_articles_2026-08-14.json"
    payload = json.loads(fixture.read_text(encoding="utf-8"))
    article = next(article for article in payload["articles"] if article["source_item_id"] == source_item_id)
    return RawEntry(
        title=article["title"], summary=article["summary"], content=article["content"],
        published=article["published"], url=article["url"], source_item_id=article["source_item_id"],
    )


def item(raw):
    return entry_to_item(raw, SPEC, AS_OF, {}, {})


def test_prefixes_et_recidives_restent_des_victimes():
    assert organisation_from_cyberattaque_entry(entry("DGFiP : une 2ème cyberattaque"), {}) == "DGFiP"
    assert organisation_from_cyberattaque_entry(entry("Scalingo : données exposées"), {}) == "Scalingo"
    assert organisation_from_cyberattaque_entry(entry("Son-Video.com frappé une nouvelle fois par une cyberattaque"), {}) == "Son-Video.com"
    assert organisation_from_cyberattaque_entry(entry("Alinto : une fuite massive touche les entreprises"), {}) == "Alinto"


def test_ville_de_gagny_est_lue_dans_la_relation_explicite():
    raw = entry(
        "Cyberattaque à Gagny : la Ville confirme un accès non autorisé",
        "La Ville de Gagny confirme avoir subi une cyberattaque.",
    )
    assert organisation_from_cyberattaque_entry(raw, {}) == "Ville de Gagny"


def test_relation_explicite_est_un_fallback_si_titre_narratif():
    raw = entry(
        "Cyberattaque dans une collectivité",
        "La Ville de Test confirme avoir subi une cyberattaque.",
    )
    assert organisation_from_cyberattaque_entry(raw, {}) == "Ville de Test"


def test_mairie_de_drancy_est_lue_dans_le_contenu():
    raw = entry(
        "Cyberattaque à Drancy : tous les serveurs débranchés",
        content="La mairie de Drancy fait face à une importante attaque par rançongiciel.",
    )
    assert organisation_from_cyberattaque_entry(raw, {}) == "Mairie de Drancy"


def test_entite_connue_est_reconnue_dans_une_relation_du_contenu():
    raw = entry("Services perturbés", content="Le CHM a été victime d'une cyberattaque.")
    assert organisation_from_cyberattaque_entry(raw, {"chm": "CHM"}) == "CHM"


def test_mairie_eyguieres_est_extraite_sans_conserver_la_phrase():
    assert organisation_from_cyberattaque_entry(
        entry("La mairie d’Eyguières paralysée par un ransomware"), {}
    ) == "Mairie d’Eyguières"


def test_domaine_des_tournels_reste_normalise():
    assert organisation_from_cyberattaque_entry(
        entry("Le Domaine des Tournels ciblé par une cyberattaque"), {}
    ) == "Domaine des Tournels"


def test_federation_est_extraite_depuis_impact_chiffre_strict():
    raw = entry("284 461 membres de la Fédération Française de Bridge diffusés après une faille de sécurité")
    assert organisation_from_cyberattaque_entry(raw, {}) == "Fédération Française de Bridge"


def test_accroches_et_multi_victimes_ne_deviennent_pas_des_organisations():
    assert organisation_from_cyberattaque_entry(entry("Fuite de données scolaires : près de 15 000 élèves concernés"), {}) == ""
    assert organisation_from_cyberattaque_entry(entry("4 SDIS frappés : 5 000 pompiers exposés"), {}) == ""
    assert organisation_from_cyberattaque_entry(entry("Une IA d’OpenAI s’échappe de son environnement de test et pirate Hugging Face"), {}) == ""
    assert organisation_from_cyberattaque_entry(entry("Le site de Pierrefitte-sur-Loire mis hors ligne après une cyberattaque"), {}) == ""


def test_organisation_principale_du_titre_prime_sur_le_tiers_technique():
    cases = (
        ("Steam : noms, adresses et commandes de clients européens exposés après une cyberattaque", "Valve avertit des clients européens de Steam après une cyberattaque contre CEVA Logistics.", "Steam"),
        ("Spiko : pièces d’identité et selfies de clients exposés après une cyberattaque chez Onfido", "", "Spiko"),
        ("OpenAI : des données internes compromises après l’installation de la bibliothèque piégée TanStack", "Compromission supply-chain via un paquet npm TanStack.", "OpenAI"),
        ("Centres Sociaux de France : les données revendiquées après une compromission de RezoFed", "", "Centres Sociaux de France"),
        ("Toulouse FC : les abonnés exposés après une cyberattaque chez un prestataire", "", "Toulouse FC"),
        ("Lidl : les coordonnées de clients exposés après une cyberattaque chez un prestataire", "", "Lidl"),
    )
    for title, summary, expected in cases:
        assert organisation_from_cyberattaque_entry(entry(title, summary), {}) == expected


def test_dementis_explicites_ne_creent_pas_item():
    for title in (
        "École Directe : fausse alerte à la cyberattaque",
        "Association.fr : la fuite revendiquée ne correspond pas aux données du site",
    ):
        raw = entry(title)
        assert is_negated_incident(raw.title, raw.summary, raw.content)
        assert item(raw) is None


def test_dmp_sans_preuve_technique_est_rejete():
    raw = entry("Mon Espace Santé : une fuite évoquée", "Aucune preuve technique ne permet de confirmer la compromission.")
    assert is_negated_incident(raw.title, raw.summary, raw.content)
    assert item(raw) is None


def test_vrai_article_dmp_1555_est_negated_depuis_le_contenu():
    raw = fixture_entry("1555")
    assert is_negated_incident(raw.title, raw.summary, raw.content)
    assert item(raw) is None


def test_confirmations_de_victime_sont_des_relations_fortes():
    assert organisation_from_cyberattaque_entry(entry("Direction générale des Finances publiques confirme avoir été victime d'une cyberattaque"), {}) == "Direction générale des Finances publiques"
    assert organisation_from_cyberattaque_entry(entry("Ville de Test confirme être victime d'une cyberattaque"), {}) == "Ville de Test"


def test_chat_control_n_est_pas_une_organisation():
    assert organisation_from_cyberattaque_entry(entry("Chat Control : une proposition controversée"), {}) == ""


def test_organisations_numeriques_et_id_wordpress_sont_preserves():
    first = item(entry("1001Coques : victimes d'une cyberattaque"))
    second = item(entry("5doigts2pieds.fr piraté : données exposées"))
    assert first is not None and first.Organisation_Raw == "1001Coques"
    assert second is not None and second.Organisation_Raw == "5doigts2pieds.fr"
    assert second.Source_Item_ID == "9876"


def test_cyberattaque_demande_le_contenu_dans_la_requete_wordpress_existante():
    spec = sources.by_id("CYBERATTAQUE_ORG")
    assert spec.params["include_content"] is True


def test_cyberattaque_ne_contourne_pas_le_resolver_par_entite_connue():
    raw = entry(
        "Rapport technique sur un prestataire",
        "Air Austral est cité parmi plusieurs clients de la société.",
    )
    assert entry_to_item(raw, SPEC, AS_OF, {"air austral": "Air Austral"}, {}) is None


def test_fallback_entite_connue_reste_disponible_pour_les_autres_sources():
    spec = SourceSpec("TEST_SOURCE", config.LAYER_CORE, config.LOC_FRANCE,
                      params={"scope_is_cyber": True})
    raw = entry("Rapport technique sur un prestataire", "Air Austral est cité.")
    resolved = entry_to_item(raw, spec, AS_OF, {"air austral": "Air Austral"}, {})
    assert resolved is not None
    assert resolved.Organisation_Raw == "Air Austral"


def test_multi_couvre_les_groupes_explicitement_aggreges():
    assert is_obvious_multi("G7 d’Évian : plusieurs sites concernés")
    assert is_obvious_multi("Son-Video.com & EasyLounge : données exposées")
    assert is_obvious_multi("Alerte régionale", "Plusieurs ARS concernées")
    assert is_obvious_multi("Cyberattaque à Rennes", "Ville de Rennes et Rennes Métropole affectées")


def test_vrai_article_ars_276_est_multi_et_ne_cree_pas_d_item():
    raw = fixture_entry("276")
    assert is_obvious_multi(raw.title, raw.summary, raw.content)
    assert organisation_from_cyberattaque_entry(raw, {}) == ""
    assert item(raw) is None


def test_fixture_benchmark_cyberattaque_est_complete_et_figee():
    fixture = Path(__file__).parent / "fixtures/cyberattaque_org_articles_2026-08-14.json"
    payload = json.loads(fixture.read_text(encoding="utf-8"))
    assert payload["source"] == "Cyberattaque.org WordPress API"
    assert payload["article_count"] == 408
    assert len(payload["articles"]) == 408


def test_victim_corroborated_by_the_lead():
    identify = organisation_from_cyberattaque_entry
    title = "Les données d’usagers de Clermont Auvergne Métropole en fuite après une cyberattaque"
    assert identify(entry(title, "Clermont Auvergne Métropole, collectivité du Puy-de-Dôme, informe ses usagers."), {}) == "Clermont Auvergne Métropole"
    assert not identify(entry(title, "Un autre établissement informe ses clients."), {})
    assert identify(entry("Cyberattaque chez hey! (Orange) : vol de données",
                          "hey!, la marque de télécommunications, est victime d’une cyberattaque."), {}).lower() == "hey"
    assert not identify(entry("Cartes cadeaux : une vague mondiale de cyberattaques"), {})


@pytest.mark.parametrize(("title", "expected"), [
    ("Une cyberattaque chez Heymondo expose les numéros de passeport de ses clients", "Heymondo"),
    ("Une cyberattaque chez Cegid perturbe les services bancaires des entreprises", "Cegid"),
    ("Une cyberattaque chez Shelly menace la confidentialité des maisons connectées", "Shelly"),
    ("My Little Box ferme son site après une cyberattaque : les mots de passe de ses clientes compromis",
     "My Little Box"),
    ("Bemove, filiale du groupe Figaro, touchée par une cyberattaque chez son prestataire", "Bemove"),
    ("Isoskèle, filiale de La Poste, visée par une cyberattaque : 500 Go de données revendiqués", "Isoskèle"),
    ("La marque française Coucou Suzette aussi touchée par la cyberattaque Yotpo", "Coucou Suzette"),
    ("Le site de l’INRAE piraté : 1,2 Go de données revendiqués par les hackers", "INRAE"),
    ("Le laboratoire Novabio victime de deux cyberattaques : des données de santé en fuite", "Novabio"),
    ("La maison suisse de joaillerie Gübelin touchée par une cyberattaque", "Gübelin"),
    ("Gucci et Prada visés par une cyberattaque : les pirates réclament près d’un million de dollars",
     "Gucci et Prada"),
])
def test_un_reste_de_phrase_n_est_pas_un_nom(title, expected):
    assert organisation_from_title(title) == expected


@pytest.mark.parametrize("name", [
    "La Ferme des Animaux", "La Maison du Café", "La Marque Jaune", "Le Site du Zéro",
    "Clinique de la Loire", "École des Mines", "Encore", "Paris, Lyon et Marseille",
])
def test_un_nom_legitime_n_est_jamais_raccourci(name):
    assert _strip_narrative(name) == name


@pytest.mark.parametrize("title,expected", [
    ("Suisse : la ville de Lausanne visée par une revendication de cyberattaque", "Ville de Lausanne"),
    ("Suisse : l’enseigne LANDI confirme une fuite de données après une cyberattaque", "LANDI"),
])
def test_le_pays_en_tete_du_titre_ne_masque_pas_la_victime(make_item, title, expected):
    assert organisation_from_title(title) == expected
    item = make_item(source="CYBERATTAQUE_ORG", source_item_id="7061", org="Suisse", title=title)
    original_id = item.Item_ID
    repaired, count = repair_existing_identities([item], editorial_tails_only=True)
    assert count == 1
    assert repaired[0].Organisation_Raw == expected
    assert repaired[0].Item_ID == original_id
    assert repair_existing_identities(repaired, editorial_tails_only=True)[1] == 0


def test_un_pays_sans_victime_n_est_pas_une_organisation():
    assert organisation_from_title("Suisse : plusieurs incidents signalés") == ""
