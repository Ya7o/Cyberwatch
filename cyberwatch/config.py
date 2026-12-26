"""Constantes et tables de référence de la méthode OBS-FR-OI.

Toutes les valeurs normatives de la méthodologie sont regroupées ici afin qu'une
évolution de méthode se traduise par un diff lisible dans un seul fichier.
"""

from __future__ import annotations

METHOD_ID = "OBS-FR-OI-SIMPLE-SOURCING-10"

# --------------------------------------------------------------------------
# Périmètre géographique (§10)
# --------------------------------------------------------------------------

LOC_FRANCE = "France métropolitaine"
LOC_REUNION = "La Réunion"
LOC_MAYOTTE = "Mayotte"
LOC_MAURICE = "Maurice"
LOC_MADAGASCAR = "Madagascar"
LOC_SEYCHELLES = "Seychelles"
LOC_COMORES = "Comores"
LOC_GUADELOUPE = "Guadeloupe"
LOC_INCONNU = "Inconnu"

LOCATIONS = [
    LOC_FRANCE,
    LOC_REUNION,
    LOC_MAYOTTE,
    LOC_MAURICE,
    LOC_MADAGASCAR,
    LOC_SEYCHELLES,
    LOC_COMORES,
    LOC_GUADELOUPE,
    LOC_INCONNU,
]

# Territoires du focus « Réunion / Mayotte » du dashboard.
FOCUS_LOCATIONS = [LOC_REUNION, LOC_MAYOTTE]

#: Ensemble des territoires Océan Indien suivis, pour la vue Analyse — distinct
#: de FOCUS_LOCATIONS : Réunion/Mayotte sont des départements français, cadre
#: réglementaire distinct de Maurice/Madagascar/Seychelles/Comores pour un
#: consultant. Les deux se lisent séparément dans l'Analyse.
OCEAN_LOCATIONS = [LOC_REUNION, LOC_MAYOTTE, LOC_MAURICE, LOC_MADAGASCAR, LOC_SEYCHELLES, LOC_COMORES]

#: Libellés lisibles des sources — table unique.
#: Elle vivait auparavant en double dans `app.js` et `p2.js`, avec deux noms
#: différents pour la même source (`VEILLE_LLM` s'affichait « veillellmReYt »
#: d'un côté et « Veille IA » de l'autre). Publiée dans `status.json`, elle est
#: désormais la seule origine des noms affichés, côté Python comme côté page.
SOURCE_LABELS = {
    "FRENCHBREACHES": "FrenchBreaches",
    "BONJOURLAFUITE": "BonjourLaFuite",
    "CYBERATTAQUE_ORG": "Cyberattaque.org",
    "RANSOMWARE_LIVE": "Ransomware.live",
    "VEILLE_LLM": "Veille locale Réunion / Mayotte",
    "CERT_MU_ALERTS": "CERT-MU",
    "CIRT_MG": "CIRT Madagascar",
    "CERT_SC_ALERTS": "CERT Seychelles",
    "ZINFOS974_CYBER": "Zinfos974",
    "LINFO_CYBER": "Linfo.re",
    "REUNION_ENTITY_WATCH": "Veille entités Réunion",
    "MAURITIUS_REGIONAL_WATCH": "Veille régionale Maurice",
    "MADAGASCAR_REGIONAL_WATCH": "Veille régionale Madagascar",
    "SEYCHELLES_REGIONAL_WATCH": "Veille régionale Seychelles",
    "COMORES_REGIONAL_WATCH": "Veille régionale Comores",
    "HACKMAGEDDON": "Hackmageddon",
}


def source_label(source_id: str) -> str:
    """Nom affichable d'une source ; à défaut, son identifiant tel quel."""
    return SOURCE_LABELS.get(str(source_id or ""), str(source_id or "Source"))


#: Adresse publiée du dashboard, utilisée pour construire les identifiants
#: stables du flux Atom du périmètre prioritaire.
SITE_URL = "https://ya7o.github.io/Cyberwatch/"

# --------------------------------------------------------------------------
# Taxonomie des menaces (§8) — l'ordre de la liste EST l'ordre de priorité.
# Les motifs sont écrits sans accents : le texte est désaccentué avant test.
# --------------------------------------------------------------------------

THREAT_RANSOMWARE = "Ransomware"
THREAT_DDOS = "DDoS"
THREAT_MALWARE = "Malware"
THREAT_ACCOUNT = "Compromission de compte / messagerie"
THREAT_INTRUSION = "Intrusion"
THREAT_LEAK = "Fuite de données"
THREAT_PHISHING = "Phishing / fraude"
THREAT_THIRD_PARTY = "Incident tiers"
THREAT_OTHER = "Autre cyber"
THREAT_UNKNOWN = "Inconnu"

THREATS = [
    THREAT_RANSOMWARE,
    THREAT_DDOS,
    THREAT_MALWARE,
    THREAT_INTRUSION,
    THREAT_LEAK,
    THREAT_PHISHING,
    THREAT_THIRD_PARTY,
    THREAT_OTHER,
    THREAT_UNKNOWN,
]

# Groupes ransomware fréquemment cités : leur seule mention qualifie la menace.
RANSOMWARE_GROUPS = [
    "lockbit", "alphv", "blackcat", "clop", "cl0p", "play", "akira", "8base",
    "medusa", "rhysida", "black basta", "royal", "bianlian", "hunters",
    "qilin", "inc ransom", "ransomhub", "cactus", "noescape", "everest",
    "stormous", "trigona", "vice society", "conti", "revil", "hive",
    "blackbyte", "daixin", "dragonforce", "safepay", "brain cipher",
]

THREAT_RULES: list[tuple[str, list[str]]] = [
    (THREAT_RANSOMWARE, [
        "ransomware", "rancongiciel", "rancon", "ransom",
        "chiffrement des donnees", "donnees chiffrees",
    ] + RANSOMWARE_GROUPS),
    (THREAT_DDOS, [
        "ddos", "d dos", "deni de service", "denial of service",
        "attaque par saturation",
    ]),
    (THREAT_MALWARE, [
        "malware", "logiciel malveillant", "virus informatique", "trojan",
        "cheval de troie", "spyware", "infostealer", "rootkit", "botnet",
    ]),
    (THREAT_INTRUSION, [
        "intrusion", "acces non autorise", "compromission du systeme",
        "compromission si", "systeme d information compromis",
        "messagerie compromise", "compromission de la messagerie", "compte compromis",
        "comptes compromis", "boite mail piratee", "compte pirate", "identifiants voles",
        "unauthorized access", "piratage informatique", "cyberattaque",
        "cyber attaque", "attaque informatique", "hacking", "piratage",
        "attaque par un groupe",
    ]),
    (THREAT_LEAK, [
        "fuite de donnees", "fuite massive", "exfiltration", "data breach",
        "donnees exposees", "donnees personnelles exposees", "base de donnees exposee",
        "vol de donnees", "donnees derobees", "leak", "violation de donnees",
        "mis en vente", "mise en vente", "en vente", "donnees diffusees",
        "diffusees publiquement", "donnees revendiquees", "documents exposes",
        "comptes exposes", "utilisateurs exposes", "coordonnees exposees",
        "pieces d identite exposees",
    ]),
    (THREAT_PHISHING, [
        "phishing", "hameconnage", "fraude", "arnaque", "escroquerie",
        "scam", "smishing", "faux site", "usurpation d identite",
    ]),
    (THREAT_THIRD_PARTY, [
        "prestataire", "sous traitant", "fournisseur", "chez son hebergeur",
        "third party", "supply chain", "chaine d approvisionnement",
    ]),
]

# Vocabulaire prouvant qu'un texte parle bien de cyber (sinon : hors périmètre).
#
# Ces marqueurs doivent rester discriminants. Des termes trop généraux
# (« numérique », « données », « informatique » seuls) laisseraient entrer toute
# la rubrique Numérique d'un média local dans la base.

#: Racines de mots, testées en début de mot : « cyber » attrape « cyberattaque »,
#: « pirat » attrape « piratage », « piraté », « pirates ».
CYBER_PREFIXES = [
    "cyber", "pirat", "hack", "ransomware", "rancongiciel", "phish",
    "hameconn", "malware", "ddos", "intrusion", "exfiltr", "rgpd", "cnil",
    "spyware", "botnet", "keylogger", "cryptolock",
]

#: Vocabulaire du cambriolage et de l'effraction. « Intrusion » désigne aussi
#: bien une intrusion informatique qu'une intrusion nocturne chez un
#: commerçant : en présence de ces mots, un marqueur cyber ambigu ne suffit
#: plus, il faut un terme sans équivoque.
PHYSICAL_MARKERS = [
    "cambriolage", "cambriolages", "cambrioleur", "cambrioleurs", "cambriole",
    "effraction", "effractions", "nocturne", "nocturnes", "s introduire",
    "porte fracturee", "vitre brisee", "coffre fort", "burglary", "break in",
    "voleurs", "malfaiteurs", "domicile", "commercant",
    # Vocabulaire de fait divers relevé sur des faux positifs réels.
    "fourriere", "interpellation", "interpellations", "interpelles",
    "garde a vue", "gendarmerie", "commissariat", "degradations",
    "vol de materiel", "squat", "squatteurs", "grillage", "entrepot",
]

#: Racines dont la seule présence ne suffit pas à qualifier un contenu de cyber
#: lorsque le contexte est manifestement physique.
AMBIGUOUS_PREFIXES = ["intrusion", "hack"]

#: Expressions exactes, testées sur limites de mots.
CYBER_PHRASES = [
    "fuite de donnees", "vol de donnees", "violation de donnees",
    "donnees personnelles", "donnees exposees", "donnees volees",
    "base de donnees exposee", "data breach", "data leak",
    "incident informatique", "incident de securite", "security incident",
    "securite informatique", "securite des systemes", "attaque informatique",
    "systeme d information", "logiciel malveillant", "deni de service",
    "denial of service", "messagerie compromise", "compte compromis",
    "comptes compromis", "usurpation d identite", "identifiants voles",
    "acces non autorise", "unauthorized access", "arnaque en ligne",
    "escroquerie en ligne", "faux site",
]

# --------------------------------------------------------------------------
# Secteurs (§9) — l'ordre EST l'ordre de priorité, premier motif trouvé gagne.
# --------------------------------------------------------------------------

SECTOR_ADMIN = "Administration / Collectivité"
SECTOR_HEALTH = "Santé"
SECTOR_EDUCATION = "Éducation / Formation"
SECTOR_FINANCE = "Finance / Assurance"
SECTOR_TRANSPORT = "Transport / Logistique"
SECTOR_SPORT = "Sport"
SECTOR_RETAIL = "Commerce / Distribution"
SECTOR_TECH = "Numérique / Technologie"
SECTOR_ENERGY = "Énergie / Utilities"
#: Extensions au §9, ajoutées après mesure : elles couvrent les deux premiers
#: secteurs victimes de rançongiciel au monde, que la liste d'origine laissait
#: tomber dans « Inconnu ».
SECTOR_INDUSTRY = "Industrie / Manufacture"
SECTOR_CONSTRUCTION = "Construction / BTP"
SECTOR_SERVICES = "Services aux entreprises"
SECTOR_ASSOCIATION = "Association / Syndicat"
SECTOR_HOSPITALITY = "Hébergement / Tourisme / Restauration"
SECTOR_CULTURE = "Culture / Médias / Loisirs"
SECTOR_AGRICULTURE = "Agriculture / Agroalimentaire"
SECTOR_UNKNOWN = "Inconnu"

SECTORS = [
    SECTOR_ADMIN,
    SECTOR_HEALTH,
    SECTOR_EDUCATION,
    SECTOR_FINANCE,
    SECTOR_TRANSPORT,
    SECTOR_SPORT,
    SECTOR_RETAIL,
    SECTOR_TECH,
    SECTOR_ENERGY,
    SECTOR_INDUSTRY,
    SECTOR_CONSTRUCTION,
    SECTOR_SERVICES,
    SECTOR_ASSOCIATION,
    SECTOR_HOSPITALITY,
    SECTOR_CULTURE,
    SECTOR_AGRICULTURE,
    SECTOR_UNKNOWN,
]

#: Correspondance des libellés d'activité anglophones de ransomware.live vers
#: la taxonomie française. Couche anglophone de l'index des secteurs structurés
#: assemblé par ``sector.STRUCTURED_SECTOR_INDEX`` : elle n'est plus consultée
#: directement par la politique sectorielle. Appliquée uniquement au secteur
#: explicitement fourni par la source, jamais au texte libre d'un article. Les
#: catégories trop larges pour notre taxonomie restent volontairement Inconnu.
ACTIVITY_TO_SECTOR = {
    "manufacturing": SECTOR_INDUSTRY,
    "industrial machinery": SECTOR_INDUSTRY,
    "machinery": SECTOR_INDUSTRY,
    "metals mining": SECTOR_INDUSTRY,
    "chemicals": SECTOR_INDUSTRY,
    "automotive": SECTOR_INDUSTRY,
    "aerospace defense": SECTOR_INDUSTRY,
    "electronics": SECTOR_INDUSTRY,
    "construction": SECTOR_CONSTRUCTION,
    "real estate": SECTOR_CONSTRUCTION,
    "business services": SECTOR_SERVICES,
    "legal services": SECTOR_SERVICES,
    "law firms": SECTOR_SERVICES,
    "accounting": SECTOR_SERVICES,
    "staffing recruiting": SECTOR_SERVICES,
    "trade union": SECTOR_ASSOCIATION,
    "labor union": SECTOR_ASSOCIATION,
    "professional association": SECTOR_ASSOCIATION,
    "nonprofit organization": SECTOR_ASSOCIATION,
    "non profit organization": SECTOR_ASSOCIATION,
    "healthcare": SECTOR_HEALTH,
    "hospital health care": SECTOR_HEALTH,
    "pharmaceuticals": SECTOR_HEALTH,
    "biotechnology": SECTOR_HEALTH,
    "education": SECTOR_EDUCATION,
    "finance": SECTOR_FINANCE,
    "financial services": SECTOR_FINANCE,
    "banking": SECTOR_FINANCE,
    "insurance": SECTOR_FINANCE,
    "retail": SECTOR_RETAIL,
    "wholesale": SECTOR_RETAIL,
    "consumer goods": SECTOR_RETAIL,
    "transportation": SECTOR_TRANSPORT,
    "logistics supply chain": SECTOR_TRANSPORT,
    "shipping": SECTOR_TRANSPORT,
    "airlines aviation": SECTOR_TRANSPORT,
    "government": SECTOR_ADMIN,
    "government administration": SECTOR_ADMIN,
    "public administration": SECTOR_ADMIN,
    "government defense": SECTOR_ADMIN,
    "it services": SECTOR_TECH,
    "information technology": SECTOR_TECH,
    "software": SECTOR_TECH,
    "telecommunications": SECTOR_TECH,
    "energy utilities": SECTOR_ENERGY,
    "energy": SECTOR_ENERGY,
    "utilities": SECTOR_ENERGY,
    "oil gas": SECTOR_ENERGY,
    "sports": SECTOR_SPORT,
    "hebergement": SECTOR_HOSPITALITY,
    "hebergement restauration": SECTOR_HOSPITALITY,
    "hotellerie": SECTOR_HOSPITALITY,
    "restauration": SECTOR_HOSPITALITY,
    "tourisme": SECTOR_HOSPITALITY,
    "hospitality": SECTOR_HOSPITALITY,
    "culture": SECTOR_CULTURE,
    "culture medias loisirs": SECTOR_CULTURE,
    "media": SECTOR_CULTURE,
    "medias": SECTOR_CULTURE,
    "loisirs": SECTOR_CULTURE,
    "agriculture and food production": SECTOR_AGRICULTURE,
    # La taxonomie nomme explicitement l'agroalimentaire : deux rubriques
    # désignant la production alimentaire ne peuvent pas atterrir dans deux
    # secteurs différents. Était Industrie / Manufacture jusqu'au 12/09.
    "food beverages": SECTOR_AGRICULTURE,
}

#: Alias structurés qui ne se déduisent d'aucun libellé canonique : ni segment
#: de la taxonomie, ni vocabulaire ransomware.live. Chacun est une rubrique
#: réellement publiée par une source, et chacun doit rester auto-descriptif.
#: Couche manuelle de ``sector.STRUCTURED_SECTOR_INDEX``.
STRUCTURED_SECTOR_ALIASES = {
    # Rubriques FRENCHBREACHES désignant sans ambiguïté le service public.
    "public": SECTOR_ADMIN,
    "secteur public": SECTOR_ADMIN,
    # La taxonomie classe déjà « real estate » dans Construction / BTP.
    "immobilier": SECTOR_CONSTRUCTION,
    # Rubriques anglophones sans équivalent de segment canonique français.
    "technology": SECTOR_TECH,
    "professional services": SECTOR_SERVICES,
    "retail e commerce": SECTOR_RETAIL,
}

#: Libellés structurés volontairement laissés Inconnu, y compris lorsqu'une des
#: couches de l'index les produirait. Ce n'est pas un oubli : c'est une décision
#: tracée, que ``sector.structured_sector_status`` restitue en
#: EXPLICITLY_UNRESOLVED. Les clés sont déjà normalisées par ``searchable``.
STRUCTURED_SECTOR_AMBIGUOUS = frozenset({
    # Segment de « Commerce / Distribution », mais seul il désigne aussi bien la
    # distribution d'énergie, d'eau ou de films que le commerce de détail.
    "distribution",
    # Une prestation de service n'est pas un secteur : banque, santé et BTP en
    # vendent tous. « Services aux entreprises » complet reste, lui, reconnu.
    "services",
    "service",
    # Fourre-tout explicites d'une source qui n'a pas su classer sa victime.
    "autre",
    "autres",
    "divers",
    "other",
    "others",
    "miscellaneous",
    "non renseigne",
    "non classe",
    "inconnu",
    "unknown",
    "not found",
    "n a",
    "sans objet",
    # Désignent une taille ou un statut d'entreprise, jamais une activité.
    "entreprise",
    "entreprises",
    "prive",
    "secteur prive",
    "private",
    "private sector",
    "pme",
    "tpe",
    "grand compte",
    "particulier",
    "particuliers",
    # Revendiquent plusieurs secteurs à la fois : aucun ne peut être retenu.
    # Rubrique composite de FRENCHBREACHES : « télécom » relève de Numérique /
    # Technologie (cf. l'alias `telecommunications`) et « médias » de Culture /
    # Médias / Loisirs. Retenir l'un des deux serait un tirage au sort : c'est
    # l'activité étayée de l'article qui tranche, jamais la rubrique.
    # searchable("Télécom & Médias") == "telecom medias".
    "telecom medias",
    # Même composition que ci-dessus : « media » seul rend Culture / Médias /
    # Loisirs, et la rubrique qui le contient rendait Numérique / Technologie.
    # Le même mot donnait donc deux secteurs selon la rubrique qui le porte.
    # Retiré d'ACTIVITY_TO_SECTOR en même temps : `normalize.classify_sector`
    # interroge cette table SANS le filtre des ambigus, les deux chemins
    # divergeraient. Était Numérique / Technologie jusqu'au 12/09.
    "media internet",
    "multi sector",
    "multi sectoriel",
    "multisectoriel",
    "conglomerate",
    "holding",
})

#: Motifs autorisés sur le nom de l'organisation uniquement. Ils doivent être
#: quasi auto-descriptifs : aucun marqueur de marque générique (tech, immo,
#: formation, finance, distribution...) n'est admis ici.
SECTOR_NAME_RULES: list[tuple[str, list[str]]] = [
    (SECTOR_ADMIN, [
        "mairie de", "ville de", "ville du", "commune de", "commune du",
        "ministere de", "ministere des",
        "prefecture de", "conseil departemental", "conseil regional",
        "departement de", "police nationale", "police municipale",
        "gendarmerie nationale", "sapeurs pompiers",
        "service departemental d incendie",
    ]),
    (SECTOR_ASSOCIATION, [
        "organisation syndicale", "syndicat professionnel", "union syndicale",
        "confederation syndicale", "federation syndicale", "trade union",
        "labor union", "organisation a but non lucratif",
    ]),
    (SECTOR_HEALTH, [
        "centre hospitalier", "hopital de", "clinique de", "clinique du",
        "hospices civils",
    ]),
    (SECTOR_EDUCATION, [
        "universite de", "ecole de", "ecole superieure", "college de",
        "lycee", "academie de", "rectorat de",
    ]),
    (SECTOR_FINANCE, ["banque de", "caisse d epargne", "credit agricole"]),
    (SECTOR_SPORT, [
        "federation francaise de", "federation francaise d ",
        "federation sportive", "stade francais",
    ]),
]

# Motifs testés sur limites de mots, texte désaccentué et en minuscules. Cette
# table est réservée à une description d'activité explicite, jamais au nom seul.
SECTOR_ACTIVITY_RULES: list[tuple[str, list[str]]] = [
    # Expressions d'activité suffisamment spécifiques pour départager les
    # cas qui arrivaient historiquement sans secteur (téléconsultation, tir,
    # production végétale, livraison de repas, etc.). Ces motifs ne sont
    # jamais appliqués au nom seul : ils exigent une description métier.
    (SECTOR_AGRICULTURE, [
        "agriculture", "exploitation agricole", "production agricole",
        "agricole", "horticulture", "pepiniere", "agroalimentaire",
        "produits a base de plantes", "alimentation pour chiens et chats",
        "elevage", "viticulture",
    ]),
    (SECTOR_HOSPITALITY, [
        "hotel", "hotellerie", "hebergement", "restaurant", "restauration",
        "tourisme", "touristique", "camping", "village vacances",
        "livraison de repas", "plateforme de livraison de repas",
    ]),
    (SECTOR_CULTURE, [
        "cinema", "theatre", "spectacle", "musee", "bibliotheque",
        "mediatheque", "presse", "media", "audiovisuel", "loisirs",
    ]),
    (SECTOR_ADMIN, [
        "mairie", "ville de", "ville du", "commune", "communaute d agglomeration",
        "departement", "region", "ministere", "prefecture", "prefet",
        "collectivite", "municipalite", "conseil departemental",
        "conseil regional", "gouvernement", "government", "administration",
        "caf", "cgss", "securite sociale", "caisse d allocations",
        "mairie de", "council", "municipal",
        # Sécurité civile et forces de l'ordre, fréquentes dans la base réelle.
        "police", "gendarmerie", "pompiers", "sdis", "sapeurs pompiers",
        "service departemental d incendie", "protection civile",
        "ambassade", "consulat", "prefectorale", "agence nationale",
    ]),
    (SECTOR_HEALTH, [
        "chu", "chr", "hopital", "hospitalier", "clinique", "sante",
        "laboratoire", "ehpad", "medical", "medecine", "pharmacie",
        "hospital", "health", "ars", "teleconsultation", "teleconsultations",
        "telemedecine",
        "consultation medicale a distance",
    ]),
    (SECTOR_EDUCATION, [
        "universite", "university", "ecole", "college", "lycee",
        "enseignement", "academie", "rectorat", "formation", "campus",
        "school", "education", "institut",
    ]),
    (SECTOR_FINANCE, [
        "banque", "bank", "assurance", "insurance", "mutuelle", "courtage",
        "finance", "financier", "credit", "tresor", "impots", "fiscal",
        "douane", "revenue authority", "microfinance", "gestion de patrimoine",
        "conseil patrimonial", "metaux precieux",
    ]),
    (SECTOR_TRANSPORT, [
        "compagnie aerienne", "airlines", "airways", "aeroport", "air austral",
        "airport", "port maritime", "grand port", "portuaire", "transport",
        "transports", "entreposage", "logistique", "logistics", "fret",
        "maritime", "shipping",
    ]),
    (SECTOR_SPORT, [
        "federation francaise de", "federation francaise d ", "club sportif",
        "federation sportive", "sport", "fitness", "olympique", "football",
        "tir sportif", "federation de tir", "chronometrage sportif",
        "course de trail", "trail running",
    ]),
    (SECTOR_RETAIL, [
        "cci", "chambre de commerce", "commerce", "commerces", "distribution",
        "enseigne", "supermarche", "supermarches", "hypermarche",
        "hypermarches", "magasin", "magasins", "retail", "boutique",
        "boutiques", "e commerce", "chambre de metiers", "concession",
        "concessionnaire", "automobiles", "garage", "grande surface",
        "centre commercial", "negoce", "grossiste", "parapharmacie",
        "vente de sneakers", "vente en ligne de chaussures",
    ]),
    (SECTOR_TECH, [
        "technologies", "technology", "reseaux informatiques", "editeur de logiciels", "esn",
        "cloud", "logiciel", "software", "saas", "numerique", "telecom",
        "telecommunication", "operateur mobile", "technologie", "tech",
        "informatique", "hebergeur", "datacenter", "orange", "sfr", "zeop",
        "emtel", "telma", "airtel",
    ]),
    (SECTOR_ENERGY, [
        "energie", "energy", "electricite", "electricity", "edf", "eau",
        "water", "assainissement", "utilities", "jirama", "runeo", "cise",
        "petrole", "gaz",
    ]),
    (SECTOR_CONSTRUCTION, [
        "batiment", "btp", "travaux publics", "construction", "immobilier",
        "immobiliers", "immobiliere", "immobilieres", "agence immobiliere",
        "maconnerie", "charpente", "promoteur immobilier", "immo", "habitat",
        "logement", "hlm", "bailleur social", "foncier", "gestion fonciere",
        "donnees foncieres", "observatoire du logement",
    ]),
    (SECTOR_INDUSTRY, [
        "industrie", "industriel", "manufacture", "usine", "fonderie",
        "metallurgie", "chimie", "agroalimentaire", "automobile",
        "aeronautique", "fabricant",
    ]),
    (SECTOR_SERVICES, [
        "cabinet d avocats", "cabinet comptable", "expertise comptable",
        "notaire", "huissier", "conseil en", "interim", "recrutement",
        "nettoyage", "securite privee", "ordre des", "avocats", "groupement",
        "cooperative", "chambre syndicale",
    ]),
]

# Compatibilité pour les consommateurs historiques ; le nouveau pipeline
# appelle explicitement la table adaptée à la nature de la preuve.
SECTOR_RULES = SECTOR_ACTIVITY_RULES

# --------------------------------------------------------------------------
# Déduplication et dates (§11, §12)
# --------------------------------------------------------------------------

# Écart maximal, en jours, entre deux items successifs d'une même organisation
# pour qu'ils appartiennent au même incident.
INCIDENT_GAP_DAYS = 14

# Une MAJ ne cherche que les publications des dernières 24 heures. Les sources
# ne donnant qu'une date (sans heure), cela correspond à aujourd'hui + hier.
MAJ_LOOKBACK_DAYS = 1

DATE_BASIS_EVENT = "EVENT"
DATE_BASIS_PUBLICATION = "PUBLICATION"

# --------------------------------------------------------------------------
# Budgets et plafonds durs — garantissent qu'aucun run ne dérape (§5 du plan)
# --------------------------------------------------------------------------

HTTP_TIMEOUT_SECONDS = 20
HTTP_MAX_RETRIES = 2
#: `requests` autorise 30 redirections par défaut, ce qui est une chaîne
#: d'hôtes qu'aucun article ne justifie et autant d'occasions d'aboutir
#: ailleurs que prévu.
HTTP_MAX_REDIRECTS = 5
HTTP_POLITE_DELAY_SECONDS = 1.0
# L'API publique ransomware.live limite certains endpoints à une lecture par
# minute. Ce délai n'est employé que par son collecteur, lors d'un vrai 429 ;
# il ne modifie pas la collecte quotidienne des autres sources.
RANSOMWARE_LIVE_RATE_LIMIT_SECONDS = 65
HTTP_USER_AGENT = (
    "CyberwatchBot/1.0 (+https://github.com/Ya7o/Cyberwatch; "
    "observatoire cyber France - Océan Indien)"
)

#: Agent de repli, utilisé uniquement lorsqu'un site répond 403 à l'agent
#: ci-dessus alors que son `robots.txt` autorise le chemin demandé. Beaucoup de
#: pare-feux applicatifs refusent indistinctement tout agent qui ne commence pas
#: par « Mozilla/5.0 ». Le repli conserve l'identification du projet : on se
#: présente toujours, on ne se déguise pas en navigateur anonyme.
HTTP_USER_AGENT_FALLBACK = (
    "Mozilla/5.0 (compatible; CyberwatchBot/1.0; "
    "+https://github.com/Ya7o/Cyberwatch)"
)

#: Termes interrogés dans l'API de recherche d'un média sous WordPress.
#: Un flux RSS ne porte qu'une semaine ; l'API, elle, accepte un filtre de date
#: et rouvre tout l'historique — à condition de lui dire quoi chercher, sous
#: peine de rapatrier le journal entier. Cette liste est un filet de rappel
#: volontairement large : la pertinence est tranchée ensuite par `looks_cyber`,
#: qui reste seul juge de ce qui entre en base. Elle est fixe, donc le jeu de
#: requêtes est reproductible d'un run à l'autre (§22).
MEDIA_SEARCH_TERMS = [
    "cyberattaque",
    "piratage",
    "rançongiciel",
    "ransomware",
    "données personnelles",
    "informatique",
]

MAX_REQUESTS_PER_SOURCE = 60
MAX_PAGES_PER_SOURCE = 50
MAX_SECONDS_PER_SOURCE = 180

MAX_REQUESTS_PER_RUN = 800
MAX_SECONDS_PER_RUN = 45 * 60

# --------------------------------------------------------------------------
# Niveau 2 — qualification externe d'activité métier (§ METHODOLOGY.md)
# --------------------------------------------------------------------------
#
# Plafonds volontairement petits : le niveau 2 lit une page « à propos » par
# organisation, pas un site. Il possède son propre budget et ne peut donc
# jamais consommer celui de la collecte, dont dépend la couverture des sources.
# Le plafond doit couvrir toute la file en un run : à quinze par jour, « Rolex »
# attendait plusieurs jours derrière des fiches sans réponse possible.

EXTERNAL_ACTIVITY_MAX_ORGS_PER_RUN = 60
EXTERNAL_ACTIVITY_MAX_CANDIDATES_PER_ORG = 3
EXTERNAL_ACTIVITY_MAX_REQUESTS = 120
EXTERNAL_ACTIVITY_MAX_SECONDS = 300
EXTERNAL_ACTIVITY_TIMEOUT_SECONDS = 10
#: 1 MiB : une page éditoriale tient très largement dedans, un binaire non.
EXTERNAL_ACTIVITY_MAX_CONTENT_BYTES = 1024 * 1024
#: Une preuve vérifiée reste valable six mois ; un refus est reconsidéré plus
#: vite, parce qu'un site peut publier la page qui manquait. Une absence totale
#: de candidat est le cas le moins coûteux à réessayer.
EXTERNAL_ACTIVITY_TTL_DAYS = 180
EXTERNAL_ACTIVITY_REJECTED_TTL_DAYS = 30
EXTERNAL_ACTIVITY_UNRESOLVED_TTL_DAYS = 14
#: Un refus antérieur a été prononcé par un lecteur moins complet (description des
#: pages, homonymes d'une marque mondiale) : il ne vaut pas pour la version actuelle.
EXTERNAL_ACTIVITY_REFUSALS_SINCE = "2026-12-27"
#: Registre public français, sans clé d'API. L'hôte est épinglé par la policy
#: indépendamment de cette valeur : la changer ne permet pas d'atteindre un
#: autre service.
EXTERNAL_ACTIVITY_REGISTRY_URL = "https://recherche-entreprises.api.gouv.fr/search"
EXTERNAL_ACTIVITY_REGISTRY_HOST = "recherche-entreprises.api.gouv.fr"
#: Encyclopédie lue à l'adresse exacte du nom, jamais par son moteur de recherche.
EXTERNAL_ACTIVITY_ENCYCLOPEDIA_HOST = "fr.wikipedia.org"
#: Nombre de langues à partir duquel un article est le sens premier d'un nom que
#: d'autres sujets portent aussi. Mesuré : Apple 157, Telegram 106, Rolex 63,
#: Adecco 29, Native Instruments 16.
EXTERNAL_ACTIVITY_NOTORIETY_LANGUAGES = 40

# --------------------------------------------------------------------------
# Couches de sourcing (§2)
# --------------------------------------------------------------------------

LAYER_CORE = "CORE_DIRECT"
LAYER_LOCAL_MEDIA = "LOCAL_MEDIA_DIRECT"
LAYER_ENTITY_WATCH = "ENTITY_WATCH"
LAYER_REGIONAL_WATCH = "REGIONAL_WATCH"
LAYER_DISABLED = "CANDIDATE_DISABLED"

# Groupes de couches sélectionnables en ligne de commande (--layers).
LAYER_GROUPS = {
    "core": [LAYER_CORE],
    "local_media": [LAYER_LOCAL_MEDIA],
    "watch": [LAYER_ENTITY_WATCH, LAYER_REGIONAL_WATCH],
    "all": [LAYER_CORE, LAYER_LOCAL_MEDIA, LAYER_ENTITY_WATCH, LAYER_REGIONAL_WATCH],
}
