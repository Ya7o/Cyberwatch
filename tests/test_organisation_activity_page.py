"""Preuve de page : site officiel qui ne se nomme pas, article d'encyclopédie.

Les pages sont fictives ; leur forme reprend celle des sites réellement visés.
"""
import json

import pytest

from cyberwatch import config, sector_resolution, sector_semantic
from cyberwatch import organisation_activity as oa
from cyberwatch import organisation_activity_page as page
from cyberwatch.model import Item
from cyberwatch.normalize import organisation_key
from cyberwatch.sector_activity import supported_activity

TRADE = "Fabricant de thermomètres et de densimètres depuis 1870."


def html(title="", description="", extra="", body=""):
    meta = f'<meta name="description" content="{description}">' if description else ""
    return f"<html><head><title>{title}</title>{meta}{extra}</head><body>{body}</body></html>"


def read(name, url, text):
    return page.official_site(name, organisation_key(name), url, text)


@pytest.mark.parametrize("name,url,title", [
    ("Alla Mesure", "https://autre-domaine.com/", "Alla Mesure | Accueil"),
    ("Alla Mesure", "https://www.allamesure.com/", "Bienvenue"),
    ("SAS H2O BERNARD", "https://h2o-bernard.fr/", "Accueil"),
])
def test_l_identite_vient_du_titre_ou_du_domaine(name, url, title):
    found = read(name, url, html(title, TRADE))
    assert found is not None
    assert found.descriptions[0] == TRADE.rstrip(".") or found.descriptions[0] == TRADE


@pytest.mark.parametrize("name,url,title", [
    ("Alla Mesure", "https://autre-domaine.com/", "Accueil"),
    ("Alla Mesure", "https://autre-domaine.com/", "Alla Mesure Conseil"),
    ("Alla", "https://al.fr/", "Accueil"),
])
def test_une_page_qui_ne_porte_pas_le_nom_est_refusee(name, url, title):
    assert read(name, url, html(title, TRADE)) is None


def test_les_donnees_structurees_nomment_l_organisation():
    block = json.dumps({"@graph": [{"@type": "Organization", "name": "Alla Mesure", "description": TRADE}]})
    found = read("Alla Mesure", "https://autre-domaine.com/", html(
        "Accueil", extra=f'<script type="application/ld+json">{block}</script>'))
    assert found is not None and TRADE in found.descriptions


@pytest.mark.parametrize("description,expected", [
    (TRADE, ""),
    ("Nous installons des pompes à chaleur chez les particuliers.", ""),
    ("une marque de baskets à roulettes, dont le concept permet de rouler ou de marcher", ""),
    ("Bienvenue sur notre nouveau site internet.", oa.EXTERNAL_ACTIVITY_NOT_DESCRIBED),
    ("Filiale du groupe Widget, spécialisée dans la chimie.", oa.EXTERNAL_ACTIVITY_NOT_DESCRIBED),
    ("Alla Mesure a été victime d'une cyberattaque ce lundi.", oa.EXTERNAL_QUOTE_DESCRIBES_INCIDENT),
])
def test_une_description_doit_enoncer_un_metier(description, expected):
    assert page.description_rejection("Alla Mesure", description) == expected


def test_la_preuve_est_relue_sans_reseau_et_ne_se_transfere_pas():
    quote = page.proof(page.KIND_SITE, "Alla Mesure", "allamesure.com", TRADE)
    assert oa.structured_proof(quote)
    assert supported_activity("Alla Mesure", TRADE, quote)
    assert not supported_activity("Autre Société", TRADE, quote)
    assert not supported_activity("Alla Mesure", "Éditeur de logiciels.", quote)


def _fact(name, activity, quote):
    item = Item(Item_ID="ITM-1", Source_ID="BONJOURLAFUITE", Organisation_Raw=name)
    return item, {"Item_ID": "ITM-1", "Activity_Description": activity,
                  "Evidence_JSON": json.dumps({"Activity_Description": quote})}


def test_un_metier_en_tete_de_description_donne_le_secteur():
    item, fact = _fact("Alla Mesure", TRADE, page.proof(page.KIND_SITE, "Alla Mesure", "allamesure.com", TRADE))
    decision = sector_resolution.resolve_item(item, fact, {})
    assert (decision.sector, decision.reason) == (config.SECTOR_INDUSTRY, "ACTIVITY_RULE")


def test_une_description_peut_se_nommer_elle_meme():
    text = "L'AFORMA, organisme de formation aux métiers de l'automobile, dispose de cinq centres."
    assert page.sector_of("Aforma", text) == config.SECTOR_EDUCATION


def test_un_domaine_redirige_ailleurs_n_est_plus_celui_de_la_victime():
    assert read("Alla Mesure", "https://groupe-widget.com/", html("Groupe Widget", TRADE)) is None


def test_un_mot_cle_promotionnel_passe_par_le_rapprochement_semantique():
    """« automobile » dans le slogan d'un CFA n'en fait pas un industriel."""
    slogan = "Le CFA des métiers de l'automobile en Île-de-France."
    item, fact = _fact("Aforma", slogan, page.proof(page.KIND_SITE, "Aforma", "aforma.fr", slogan))
    assert sector_resolution.resolve_item(item, fact, {}).sector == config.SECTOR_UNKNOWN
    assert sector_semantic.gap(item, fact, {}) is not None
    fact["Activity_Sector_Semantic"] = config.SECTOR_EDUCATION
    assert sector_resolution.resolve_item(item, fact, {}).sector == config.SECTOR_EDUCATION


def article(title, lead, notice=""):
    return (f"<html><body><h1>{title}</h1>{notice}<table><tr><td><p>Le logo de la marque depuis 2019.</p></td></tr>"
            f"</table><p>{lead}</p></body></html>")


def encyclopedia(name, text):
    return page.encyclopedia_article(name, organisation_key(name), page.encyclopedia_url(name), text)


@pytest.mark.parametrize("lead", [
    "Chronélis est une entreprise suisse spécialisée dans la vente de montres.",
    "<b>Chronélis SA</b> (prononcé <i>kronélis</i>) est une entreprise suisse spécialisée dans la vente de montres.",
    "Chronélis, Inc. est une entreprise suisse spécialisée dans la vente de montres.",
    "Chronélis Watch Holding est une entreprise suisse spécialisée dans la vente de montres. Elle emploie 30 personnes.",
    "Cet article est une ébauche concernant une entreprise.</p><p>Chronélis est une entreprise suisse spécialisée dans la vente de montres.",
])
def test_l_introduction_d_un_article_au_titre_exact(lead):
    found, refusal = encyclopedia("Chronélis", article("Chronélis", lead))
    assert not refusal
    assert found.descriptions == ("une entreprise suisse spécialisée dans la vente de montres",)


@pytest.mark.parametrize("title,lead,notice,expected", [
    ("Chronélis (groupe)", "Chronélis est une entreprise de montres.", "", oa.EXTERNAL_IDENTITY_UNVERIFIED),
    ("Chronélis", "Chronélis est une entreprise de vente de montres.",
     "<div>Pour les articles homonymes, voir Chronélis (homonymie).</div>", oa.EXTERNAL_IDENTITY_AMBIGUOUS_PAGE),
    # Relevé sur l'encyclopédie : « Pass Pass » y est un groupe de rap, et le
    # bandeau renvoie la carte de transport à un autre article.
    ("Chronélis", "Chronélis est une entreprise de vente de montres.",
     '<div class="bandeau-container metadata homonymie  hatnote"><p>Pour la carte, voir carte Chronélis.</p></div>',
     oa.EXTERNAL_IDENTITY_AMBIGUOUS_PAGE),
    ("Chronélis", "Chronélis est un groupe de hip-hop français, originaire de Lyon.", "", oa.EXTERNAL_ACTIVITY_NOT_DESCRIBED),
    ("Chronélis", "Les Chronélis sont des divinités de la religion yoruba.", "", oa.EXTERNAL_ACTIVITY_NOT_DESCRIBED),
])
def test_un_article_incertain_est_refuse(title, lead, notice, expected):
    assert encyclopedia("Chronélis", article(title, lead, notice)) == (None, expected)


def test_l_adresse_de_l_article_est_exacte_et_jamais_une_recherche():
    assert page.encyclopedia_url("native instruments") == "https://fr.wikipedia.org/wiki/Native_instruments"
    assert page.encyclopedia_url("Company #155") == ""
