"""Métier énoncé par l'article à côté du nom de la victime.

Les phrases positives viennent des articles dont la victime restait sans
secteur en décembre 2026 ; les négatives, de propositions du modèle qui
décrivaient quelqu'un d'autre et qu'aucun assouplissement ne doit laisser passer.
"""
from __future__ import annotations

import json

import pytest

from cyberwatch import communes, config, sector_repair, sector_resolution
from cyberwatch.model import Item
from cyberwatch.sector import classify_sector_name, classify_source_sector
from cyberwatch.sector_activity import supported_activity
from cyberwatch.sector_roles import article_role
from cyberwatch.sector_subject import described, expanded_name, press_or_telecom
from cyberwatch.source_facts_ai_activity import normalize_activity


def _item(name: str, key: str = "ITM-1", **values) -> Item:
    return Item(**{"Item_ID": key, "Source_ID": "CYBERATTAQUE_ORG", "Organisation_Raw": name,
                   "Organisation_Key": name.lower(), "Published_Date": "2026-12-01",
                   "URL": f"https://example.org/{key}", "Sector": config.SECTOR_UNKNOWN, **values})


def _fact(text: str = "", key: str = "ITM-1", **values) -> dict:
    return {"Item_ID": key, "Source_Metadata_JSON": json.dumps({
        "editorial_context": text, "_source_facts_content_hash": "h1"}), **values}


# --- description accolée au nom --------------------------------------------

@pytest.mark.parametrize("name, text, sector", [
    ("Screwfix", "Screwfix, enseigne britannique spécialisée dans la distribution d’outillage, "
     "alerte ses clients.", config.SECTOR_RETAIL),
    ("Birkenstock", "Un pirate revendique les données de la célèbre marque allemande de chaussures "
     "Birkenstock.", config.SECTOR_RETAIL),
    ("Bitstack", "Bitstack, l’application française spécialisée dans l’épargne et l’investissement en "
     "Bitcoin, confirme un incident.", config.SECTOR_FINANCE),
    ("SAP", "SAP, l’un des plus importants éditeurs de logiciels professionnels au monde, est cité.",
     config.SECTOR_TECH),
    ("1Password", "1Password, l’un des gestionnaires de mots de passe les plus connus, est visé.",
     config.SECTOR_TECH),
    ("L'Express", "Le magazine touché est l'hebdomadaire français L'Express.", config.SECTOR_CULTURE),
    ("Graines de Culture", "Les lecteurs du réseau de médiathèques Graines de Culture(s) sont prévenus.",
     config.SECTOR_CULTURE),
    ("Genae Écully", "La salle de sport Genae Écully figure parmi les victimes.", config.SECTOR_SPORT),
    ("Groupe Proxitel", "Proxitel, entreprise française spécialisée dans les services télécoms, est "
     "visée.", config.SECTOR_TECH),
    ("G La Dalle", "G La Dalle, enseigne française de restauration rapide, est touchée.",
     config.SECTOR_HOSPITALITY),
])
def test_le_metier_accole_au_nom_classe_la_victime(name, text, sector):
    found = described(name, text)
    assert found and found.substantive and found.text in found.evidence and found.evidence in text
    assert article_role(name, text).sector == sector
    decision = sector_resolution.resolve_item(_item(name), _fact(text), {})
    assert (decision.sector, decision.reason) == (sector, "ARTICLE_ROLE")
    assert decision.evidence in text


@pytest.mark.parametrize("name, text", [
    # Le métier est celui du prestataire, de la filiale ou du client.
    ("Orisha", "KEL, éditeur de logiciels de gestion immobilière intégré à Orisha Real Estate, est visé."),
    ("Dijon", "DiviaMobilités, le réseau de transport de Dijon, prévient ses abonnés."),
    ("Adecco", "Akkodis, filiale d’Adecco spécialisée dans l’ingénierie, confirme l’incident."),
    ("WordPress", "Polylang, une extension permettant de traduire un site WordPress, est vulnérable."),
    ("Luron", "Le prestataire de Luron, un éditeur de logiciels, a été piraté."),
    ("Acme", "La banque ou un prestataire d’Acme aurait été piraté."),
    ("Acme", "Acme, Banque Edel, Mutuelle Verte et d’autres figurent dans le fichier."),
    # Présentations sans métier.
    ("Acme", "Acme, victime d’un rançongiciel, prévient ses clients."),
    ("Acme", "Acme est une entreprise française."),
    ("Acme", "Acme, entreprise du groupe Beta, prévient ses clients."),
    # Le nom commun n'est pas la marque.
    ("Macadam", "La route en macadam, un réseau de voies de transport, est fermée."),
])
def test_un_metier_qui_n_est_pas_celui_de_la_victime_ne_la_classe_pas(name, text):
    assert described(name, text) is None
    assert article_role(name, text) is None
    assert sector_resolution.resolve_item(_item(name), _fact(text), {}).sector == config.SECTOR_UNKNOWN


def test_le_public_vise_n_est_pas_le_secteur():
    text = "Forum Pompier, plateforme communautaire consacrée aux sapeurs-pompiers, a été piraté."
    assert article_role("Forum Pompier", text) is None


def test_deux_metiers_distincts_laissent_la_victime_sans_secteur():
    text = "Acme est un hebdomadaire. Acme, fabricant de meubles, prévient ses clients."
    assert article_role("Acme", text) is None


def test_une_activite_deja_prouvee_ne_devient_pas_un_conflit():
    rows = [{"Resolved_Sector": config.SECTOR_TRANSPORT, "Reason": "ACTIVITY_RULE"},
            {"Resolved_Sector": config.SECTOR_TECH, "Reason": "ARTICLE_ROLE"},
            {"Resolved_Sector": config.SECTOR_RETAIL, "Reason": "SOURCE_SECTOR_RAW"}]
    assert sector_resolution.component_sector_rows(rows) == config.SECTOR_TRANSPORT
    assert sector_resolution.component_sector_rows(rows[1:]) == config.SECTOR_TECH


# --- validation des propositions du modèle ----------------------------------

def test_la_suite_de_la_phrase_ne_fait_plus_refuser_le_metier():
    evidence = ("La Fabrique d’écharpe, entreprise française spécialisée dans la fabrication artisanale "
                "d’écharpes, confirme que son prestataire Arobases a été piraté.")
    assert supported_activity("La Fabrique d’écharpe", "Fabrication artisanale d’écharpes", evidence)


def test_une_notification_d_incident_n_est_pas_une_activite():
    assert not supported_activity(
        "Interservices", "Interservices confirme la compromission d’une ancienne application",
        "Interservices confirme la compromission d’une ancienne application")


def test_la_proposition_mal_citee_est_rattachee_par_l_article():
    context = ("Le W3C, l’organisation internationale chargée d’élaborer les standards du Web, est visé. "
               "Elle publie ses recommandations en ligne.")
    raw = {"activity_description": {"value": "Élaboration des standards du Web.", "confidence": 0.9,
                                    "evidence": "Elle publie ses recommandations en ligne."},
           "activity_sector_match": {"value": config.SECTOR_TECH, "confidence": 0.9,
                                     "evidence": "Elle publie ses recommandations en ligne."}}
    result, _ = normalize_activity(raw, context, "Le W3C")
    assert result["activity_sector_match"]["value"] == config.SECTOR_TECH
    assert "chargée d’élaborer les standards" in result["activity_description"]["evidence"]

    hesitant = {key: {**value, "confidence": 0.2} for key, value in raw.items()}
    assert normalize_activity(hesitant, context, "Le W3C")[0] == {}
    absent = {"activity_description": None, "activity_sector_match": None}
    assert normalize_activity(absent, context, "Le W3C")[0] == {}


def test_la_reprise_des_refus_respecte_le_perimetre_et_le_contenu():
    text = "Le W3C, l’organisation internationale chargée d’élaborer les standards du Web, est visé."
    proposal = {"activity_description": {"value": "Élaboration des standards du Web.", "confidence": 0.9,
                                         "evidence": text},
                "activity_sector_match": {"value": config.SECTOR_TECH, "confidence": 0.9, "evidence": text}}
    events = [{"item_id": "ITM-1", "content_hash": "h1", "proposals": proposal}]

    def replay(scope, **values):
        cache = {"entries": {"k": {"item_id": "ITM-1", "content_hash": "h1", "fields": {}}}}
        fact = _fact(text, **values)
        return sector_repair.replay_rejected_activities([_item("Le W3C")], [fact], cache, events, scope), fact, cache

    changed, fact, cache = replay({"ITM-1"})
    assert changed == ["ITM-1"] and fact["Activity_Sector_Match"] == config.SECTOR_TECH
    assert cache["entries"]["k"]["fields"]["activity_description"]["status"] == "accepted"
    assert replay(set())[0] == []
    assert replay({"ITM-1"}, Activity_Description="Déjà connue")[0] == []


# --- rubrique « Télécom & Médias » ------------------------------------------

@pytest.mark.parametrize("name, text, sector", [
    ("TADAAM", "L’opérateur TADAAM alerte ses abonnés.", config.SECTOR_TECH),
    ("60 Millions de consommateurs", "Cyberattaque dans la presse : 60 Millions de consommateurs prévient "
     "ses abonnés.", config.SECTOR_CULTURE),
    # Les deux vocabulaires, aucun des deux, ou le seul bandeau de l'article.
    ("Acme", "Acme alerte ses abonnés, selon la presse et son opérateur.", config.SECTOR_UNKNOWN),
    ("Acme", "Acme alerte ses abonnés.", config.SECTOR_UNKNOWN),
    ("Acme", "Secteur : Télécom & Médias Organisation : Acme", config.SECTOR_UNKNOWN),
    ("Acme", "Acme alerte ses abonnés. Un autre magazine est touché.", config.SECTOR_UNKNOWN),
])
def test_la_rubrique_composite_est_tranchee_par_les_phrases_de_la_victime(name, text, sector):
    assert press_or_telecom(name, text)[0] == sector
    decision = sector_resolution.resolve_item(
        _item(name), _fact(text, Source_Sector_Raw="Télécom & Médias"), {})
    assert decision.sector == sector


def test_le_vocabulaire_ne_tranche_rien_hors_de_la_rubrique():
    text = "La presse rapporte qu’Acme alerte ses clients."
    assert sector_resolution.resolve_item(_item("Acme"), _fact(text), {}).sector == config.SECTOR_UNKNOWN


# --- noms explicites --------------------------------------------------------

@pytest.mark.parametrize("name, sector", [
    ("Direction générale de la cohésion sociale", config.SECTOR_ADMIN),
    ("Greffe du Tribunal de Paris", config.SECTOR_ADMIN),
    ("SDIS 80", config.SECTOR_ADMIN),
    ("Fédération Française de Tir", config.SECTOR_SPORT),
    ("Fédération française de pelote basque", config.SECTOR_SPORT),
    ("Institut Supérieur de Formation de l’Enseignement catholique", config.SECTOR_EDUCATION),
    ("Parti Communiste Français", config.SECTOR_ASSOCIATION),
    ("Diocèse 92", config.SECTOR_ASSOCIATION),
    ("Transports publics genevois", config.SECTOR_TRANSPORT),
    ("Le Quotidien de La Réunion", config.SECTOR_CULTURE),
    # Un mot commun en tête ne suffit pas.
    ("Direction Assistance", config.SECTOR_UNKNOWN),
    ("Parti Pris Mobilier", config.SECTOR_UNKNOWN),
    ("Tribunal", config.SECTOR_UNKNOWN),
])
def test_les_noms_qui_disent_leur_nature(name, sector):
    assert classify_sector_name(name) == sector


def test_le_sigle_est_developpe_par_l_article():
    text = "L’Agence nationale de traitement automatisé des infractions (ANTAI) alerte les usagers."
    assert expanded_name("ANTAI", text) == "Agence nationale de traitement automatisé des infractions"
    decision = sector_resolution.resolve_item(_item("ANTAI"), _fact(text), {})
    assert (decision.sector, decision.reason) == (config.SECTOR_ADMIN, "EXPANDED_NAME_RULE")
    assert expanded_name("Antai", text) == "" and expanded_name("ANTS", text) == ""


def test_la_rubrique_hospitality_est_rapprochee():
    assert classify_source_sector("Hospitality") == config.SECTOR_HOSPITALITY


# --- communes publiées ensemble ----------------------------------------------

def _cluster(*names: str, **values) -> list[Item]:
    return [_item(name, f"ITM-{index}", **values) for index, name in enumerate(names)]


def test_un_faisceau_de_communes_voisines_est_une_publication_de_collectivites():
    items = _cluster("Devesset", "Saint Agrève", "Saint Barthelemy de Vals", "Racines")
    rows = {row["Organisation"]: row for row in sector_resolution.resolve_items(items, [], {})}
    assert rows.pop("Racines")["Resolved_Sector"] == config.SECTOR_UNKNOWN
    assert {(r["Resolved_Sector"], r["Reason"]) for r in rows.values()} == {
        (config.SECTOR_ADMIN, "COMMUNE_CLUSTER")}
    assert "Devesset, Saint Agrève" in rows["Devesset"]["Evidence"]


@pytest.mark.parametrize("names", [
    ("Orange",), ("Devesset", "Saint Agrève"), ("Devesset", "Devesset", "Saint Agrève"),
    # Homonymes de régions différentes : aucun faisceau.
    ("Devesset", "Léon", "Pierrefeu"),
])
def test_un_nom_de_commune_isole_ne_prouve_rien(names):
    assert communes.clustered(_cluster(*names)) == {}


def test_un_faisceau_exige_la_meme_source_et_la_meme_date():
    items = _cluster("Devesset", "Saint Agrève", "Gravières")
    assert len(communes.clustered(items)) == 3
    items[0].Source_ID = "FRENCHBREACHES"
    assert communes.clustered(items) == {}


def test_une_commune_dont_le_faisceau_disparait_n_est_pas_figee():
    item = _cluster("Devesset")[0]
    previous = {"Item_ID": "ITM-0", "Resolved_Sector": config.SECTOR_ADMIN, "Reason": "COMMUNE_CLUSTER",
                "Status": "inferred", "Evidence": "Communes publiées ensemble : …", "Evidence_URL": item.URL,
                "Confidence": "0.75"}
    row = sector_resolution.resolve_items([item], [], {}, previous_rows=[previous])[0]
    assert row["Resolved_Sector"] == config.SECTOR_UNKNOWN
