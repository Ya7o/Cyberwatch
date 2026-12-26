"""Politique déterministe de qualification du secteur.

Les noms d'organisation et les descriptions d'activité ne sont jamais soumis
au même vocabulaire : un mot de marque (``Tech``, ``Immo``, ``Formation``...)
ne constitue pas, à lui seul, une preuve métier.
"""

from __future__ import annotations

import re

from . import config
from .normalize import organisation_key, searchable


#: Statuts rendus par ``structured_sector_status`` : toute valeur brute connue
#: reçoit l'un d'eux, jamais rien d'implicite.
STRUCTURED_SECTOR_STATUSES = (
    "ABSENT", "CANONICAL", "MAPPED", "EXPLICITLY_UNRESOLVED", "UNMAPPED",
)


def _canonical_sector_keys() -> dict[str, str]:
    """Clé normalisée de chaque libellé canonique complet."""
    return {searchable(sector): sector
            for sector in config.SECTORS if sector != config.SECTOR_UNKNOWN}


def _derive_taxonomy_aliases() -> dict[str, str]:
    """Alias déduits des libellés canoniques eux-mêmes, segment par segment.

    « Numérique / Technologie » se lit aussi bien « Numérique » que
    « Technologie » : ce sont les deux noms que la taxonomie donne elle-même au
    secteur. Dériver ces clés évite une table parallèle à maintenir et garantit
    qu'un secteur ajouté demain apporte son vocabulaire avec lui.

    Un segment revendiqué par deux secteurs ne désigne plus rien : la
    construction échoue plutôt que de trancher au hasard.
    """
    aliases: dict[str, str] = {}
    for sector in config.SECTORS:
        if sector == config.SECTOR_UNKNOWN:
            continue
        for segment in [sector, *sector.split("/")]:
            key = searchable(segment)
            if not key:
                continue
            if aliases.get(key, sector) != sector:
                raise ValueError(
                    f"segment sectoriel ambigu {key!r} : "
                    f"{aliases[key]!r} et {sector!r}"
                )
            aliases[key] = sector
    return aliases


def _build_structured_sector_index() -> dict[str, str]:
    """Index unique des libellés structurés, assemblé une fois à l'import.

    Trois couches concordantes — taxonomie dérivée, vocabulaire anglophone de
    ransomware.live, alias manuels — dont on retire les libellés déclarés
    ambigus. Une couche qui contredirait la taxonomie est une erreur de
    politique, pas un cas à arbitrer silencieusement.
    """
    index = _derive_taxonomy_aliases()
    for layer in (config.ACTIVITY_TO_SECTOR, config.STRUCTURED_SECTOR_ALIASES):
        for key, sector in layer.items():
            if index.get(key, sector) != sector:
                raise ValueError(
                    f"alias structuré contradictoire {key!r} : "
                    f"{index[key]!r} et {sector!r}"
                )
            index[key] = sector
    return {key: sector for key, sector in index.items()
            if key not in config.STRUCTURED_SECTOR_AMBIGUOUS}


_CANONICAL_SECTOR_KEYS = _canonical_sector_keys()

#: Source unique de vérité des libellés structurés de secteur. La correspondance
#: est EXACTE après normalisation lexicale : ni sous-chaîne, ni approximation.
STRUCTURED_SECTOR_INDEX = _build_structured_sector_index()

_KNOWN_ORGANISATION_SECTORS = {
    "capgemini": config.SECTOR_SERVICES,
    "capgemini engineering": config.SECTOR_SERVICES,
    "steam": config.SECTOR_TECH,
    "afpa": config.SECTOR_EDUCATION,
}


def _contains(haystack: str, needle: str) -> bool:
    pattern = r"(?<!\w)" + re.escape(needle.strip()) + r"(?!\w)"
    return re.search(pattern, haystack) is not None


def _from_rules(text: str, rules: list[tuple[str, list[str]]]) -> str:
    blob = searchable(text)
    if not blob:
        return config.SECTOR_UNKNOWN
    for sector, patterns in rules:
        for pattern in patterns:
            if _contains(blob, pattern):
                return sector
    return config.SECTOR_UNKNOWN


def classify_source_sector(given: str = "") -> str:
    """Normalise uniquement un secteur explicitement structuré par la source.

    Réservé aux champs qu'une source renseigne explicitement : jamais un titre,
    un nom d'organisation, un résumé ou le texte libre d'un article. La casse,
    les accents, la ponctuation et les espaces sont absorbés par ``searchable``,
    mais la correspondance finale reste exacte — « technologie médicale » n'est
    pas « Technologie ».
    """
    cleaned = (given or "").strip()
    if not cleaned:
        return config.SECTOR_UNKNOWN
    return STRUCTURED_SECTOR_INDEX.get(searchable(cleaned), config.SECTOR_UNKNOWN)


def structured_sector_status(given: str = "") -> str:
    """Qualifie la décision prise sur un libellé structuré, résolue ou non.

    Distingue les trois silences que ``classify_source_sector`` confond en
    Inconnu : secteur absent, libellé volontairement laissé ambigu, libellé
    présent mais que le vocabulaire ne connaît pas encore.
    """
    cleaned = (given or "").strip()
    if not cleaned:
        return "ABSENT"
    key = searchable(cleaned)
    if not key or key in config.STRUCTURED_SECTOR_AMBIGUOUS:
        return "EXPLICITLY_UNRESOLVED"
    if key in _CANONICAL_SECTOR_KEYS:
        return "CANONICAL"
    if key in STRUCTURED_SECTOR_INDEX:
        return "MAPPED"
    return "UNMAPPED"


def structured_sector_vocabulary(facts) -> dict[str, dict[str, list[str]]]:
    """Répartit les rubriques brutes observées par décision de vocabulaire.

    Une seule lecture pour deux usages : l'audit hors ligne
    (``scripts/audit_sectors.py``) et l'alerte de santé (:mod:`production`).
    Aucune valeur ne tombe entre les mailles — chacune reçoit l'un des statuts
    de :func:`structured_sector_status`, avec les sources qui l'émettent. Ce
    qui sort en ``UNMAPPED`` est un trou de vocabulaire à combler, jamais à
    deviner : une rubrique incomprise ne devient pas un secteur.
    """
    observed: dict[str, set[str]] = {}
    for fact in facts:
        raw = str(fact.get("Source_Sector_Raw") or "").strip()
        if raw:
            observed.setdefault(raw, set()).add(str(fact.get("Source_ID") or ""))
    partition: dict[str, dict[str, list[str]]] = {
        status: {} for status in STRUCTURED_SECTOR_STATUSES
    }
    for raw, emitters in sorted(observed.items()):
        partition[structured_sector_status(raw)][raw] = sorted(emitters)
    return partition


def _watchlist_sector(organisation: str) -> str:
    """Secteur d'une entité de veille exactement reconnue, aliases inclus."""
    key = organisation_key(organisation)
    if not key:
        return config.SECTOR_UNKNOWN

    from . import watchlists

    for entity in watchlists.ALL_ENTITIES:
        if organisation_key(entity.name) == key:
            return entity.sector_hint or config.SECTOR_UNKNOWN
        if any(organisation_key(alias) == key for alias in entity.aliases):
            return entity.sector_hint or config.SECTOR_UNKNOWN
    return config.SECTOR_UNKNOWN


# Vocabulaire sportif suffisamment discriminant pour qu'une « Fédération
# française » ne soit plus automatiquement classée Sport. Cette liste couvre
# les disciplines réellement observées dans la base tout en conservant le garde
# contre les fédérations non sportives.
_SPORT_NAME_TERMS = (
    "football", "rugby", "handball", "basket", "basketball", "volley",
    "tennis", "golf", "karate", "judo", "aikido", "motocyclisme",
    "cyclisme", "danse", "voile", "escrime", "randonnee", "natation",
    "athletisme", "gymnastique", "gym", "badminton", "hockey", "chasse",
    "equitation", "bridge", "savate", "ski", "vol libre", "aeronautique",
    "escalade", "twirling", "squash", "ulm", "pagaie", "handisport",
    "tennis de table", "echecs", "speleologie", "sport automobile", "sport universitaire",
    "sport scolaire", "sport", "sports", "tir", "pelote", "taekwondo", "petanque",
    "triathlon", "boxe", "surf", "canoe kayak", "aviron", "arts martiaux",
)

_HEALTH_INSTITUTION_TERMS = (
    "agence nationale", "agence regionale", "etablissement public",
    "autorite", "office national", "institut national",
)
_HEALTH_MISSION_TERMS = (
    "sante", "sanitaire", "medical", "medicament", "pharmacie",
    "hospitalier", "prevention",
)


def _health_institution_sector(text: str) -> str:
    """Reconnaît un organisme de santé lorsque mission et statut convergent."""
    blob = searchable(text)
    if not blob:
        return config.SECTOR_UNKNOWN

    if blob.startswith("sante publique "):
        return config.SECTOR_HEALTH

    institutional = any(_contains(blob, term) for term in _HEALTH_INSTITUTION_TERMS)
    health = any(_contains(blob, term) for term in _HEALTH_MISSION_TERMS)
    if institutional and health:
        return config.SECTOR_HEALTH
    return config.SECTOR_UNKNOWN


def _safe_institutional_name_sector(organisation: str) -> str:
    blob = searchable(organisation)
    if not blob:
        return config.SECTOR_UNKNOWN

    if blob.startswith(("chambre de metiers", "chambre de commerce et d industrie")):
        return config.SECTOR_ADMIN

    health_sector = _health_institution_sector(organisation)
    if health_sector != config.SECTOR_UNKNOWN:
        return health_sector

    # Formulations sanitaires auto-descriptives observées en base.
    if blob.startswith((
        "agence regionale de sante", "chu de ", "chu d ", "chu du ",
        "centre hospitalier ", "centre d imagerie medicale ",
        "centre imagerie medicale ", "clinique ", "hopital ", "hospices civils ",
        "federation hospitaliere ", "pharmacie de ", "pharmacie du ", "pharmacie des ",
        "grande pharmacie ",
    )) or re.search(r"\bmedico sociale?s?\b|\bmedico sociaux\b", blob):
        return config.SECTOR_HEALTH

    if blob == "service public":
        return config.SECTOR_ADMIN
    if re.match(r"(?:direction (?:generale|interministerielle|departementale|regionale) (?:de|des|du|d)|"
                r"agence nationale|sdis|greffe du tribunal|tribunal) \S", blob):
        return config.SECTOR_ADMIN
    # La NAF range ensemble (division 94) syndicats, partis et organisations
    # religieuses : ce sont des organisations associatives, pas des administrations.
    if re.match(r"(?:le )?parti (?:politique|communiste|socialiste|radical\w*|democrate|ecologiste)\b|"
                r"(?:diocese|archidiocese|paroisse) \S", blob):
        return config.SECTOR_ASSOCIATION

    admin_prefixes = (
        "mairie ", "ville de ", "ville d ", "ville du ",
        "commune de ", "commune d ", "commune du ",
        "the commune of ", "ministere de ", "ministere des ", "ministry of ",
        "fr ministry of ", "prefecture de ", "metropole de ", "metropole ",
        "region ", "la region ", "departement de ", "conseil departemental ",
        "centre communal d action sociale ", "service public ", "france services",
        "communaute de communes ", "communaute d agglomeration ",
    )
    if blob.startswith(admin_prefixes):
        return config.SECTOR_ADMIN
    # Les métropoles françaises sont fréquemment nommées « X Métropole »
    # (Nantes Métropole, Rennes Métropole), et non « Métropole de X ».
    if blob.endswith(" metropole"):
        return config.SECTOR_ADMIN

    education_prefixes = (
        "universite ", "university of ", "ecole nationale ", "ecole superieure ",
        "ecole elementaire ", "ecole ", "institut superieur ", "academie de ", "rectorat de ",
        "lycee ", "college ", "campus france", "paris school of business",
        "ppa business school", "enseignement catholique", "sciences po",
    )
    if blob.startswith(education_prefixes):
        return config.SECTOR_EDUCATION
    # Une dénomination terminant explicitement par « School of Business » ou
    # « Business School » décrit l'établissement, sans généraliser le mot
    # « business » à lui seul.
    if blob.endswith((" school of business", " business school")):
        return config.SECTOR_EDUCATION

    if blob.startswith("mutuelle "):
        return config.SECTOR_FINANCE
    if blob.startswith(("transports publics ", "transports en commun ")):
        return config.SECTOR_TRANSPORT
    if re.match(r"(?:le )?(?:journal|quotidien) (?:de|du|des|d) \S", blob):
        return config.SECTOR_CULTURE

    if "stade francais" in blob:
        return config.SECTOR_SPORT
    if blob.startswith("federation sportive "):
        return config.SECTOR_SPORT
    if blob.startswith("federation "):
        if any(_contains(blob, term) for term in _SPORT_NAME_TERMS):
            return config.SECTOR_SPORT

    return config.SECTOR_UNKNOWN


def classify_sector_name(organisation: str) -> str:
    """Classe un nom uniquement avec des preuves nominatives sûres."""
    if re.fullmatch(r"office de tourisme (?:de |du |des |d )?[a-z0-9 ]+", searchable(organisation)):
        return config.SECTOR_HOSPITALITY
    if re.fullmatch(r"(?:la )?ligue francophone de (?:football|rugby|basket|handball)", searchable(organisation)):
        return config.SECTOR_SPORT
    known = _KNOWN_ORGANISATION_SECTORS.get(organisation_key(organisation))
    if known:
        return known
    sector = _watchlist_sector(organisation)
    if sector != config.SECTOR_UNKNOWN:
        return sector

    sector = _safe_institutional_name_sector(organisation)
    if sector != config.SECTOR_UNKNOWN:
        return sector

    safe_rules = [
        (sector_name, patterns)
        for sector_name, patterns in config.SECTOR_NAME_RULES
        if sector_name != config.SECTOR_SPORT
    ]
    return _from_rules(organisation, safe_rules)


_LOCATION = re.compile(r"\bdans (?:le departement|la region|la commune|la ville)\b")


def classify_sector_activity(activity_description: str) -> str:
    """Classe une description d'activité explicitement extraite de la source."""
    # « … une officine située dans le département du Nord » : un lieu n'est pas
    # un métier, et ne doit pas l'emporter sur celui que la phrase énonce.
    activity_description = _LOCATION.sub(" ", searchable(activity_description))
    blob = activity_description
    if re.search(r"\b(?:distribution|production|traitement|fourniture)\b.{0,45}\beau potable\b", blob):
        return config.SECTOR_ENERGY
    # A brokerage remains insurance even when its products include health cover.
    if re.search(r"\b(?:courtier|courtage)\b.{0,30}\bassurances?\b", blob):
        return config.SECTOR_FINANCE
    # Vendre une garantie contre les pannes relève de l'assurance, pas du commerce.
    if re.search(r"\bgaranties? (?:couvrant|contre|mecaniques?|panne)\b|\bextensions? de garantie\b", blob):
        return config.SECTOR_FINANCE
    # Software publishers keep their own activity, including when the
    # software serves hotels, hospitals or schools.
    if re.search(r"\bediteur\b.{0,40}\b(?:logiciels?|applications?)\b", blob):
        return config.SECTOR_TECH
    if re.search(r"\b(?:hebergement (?:informatique|cloud|d applications|de sites web)|solutions informatiques destinees aux)\b", blob):
        return config.SECTOR_TECH
    # Principal business, not the software used, client industry or a brand.
    if re.search(r"\b(?:commercialis\w*|vend\w*)\b", blob) and any(
        term in blob for term in ("mobilier", "luminaires", "equipements", "produits", "chaussures")
    ):
        return config.SECTOR_RETAIL
    if any(term in blob for term in ("plomberie", "installation de chauffage", "chauffage et la climatisation",
                                    "reparation et la modernisation de stores", "reparation et la modernisation de volets",
                                    "reparation de volets", "reparation de stores")):
        return config.SECTOR_CONSTRUCTION
    # La « mobilité électrique » désigne le plus souvent la recharge, pas le transport.
    if re.search(r"\bservice (?:regional )?de mobilite\b(?! electrique)|titres de transport", blob):
        return config.SECTOR_TRANSPORT
    if ("plateforme" in blob or "logiciel" in blob or "solution" in blob) and any(
        term in blob for term in ("programmes de fidelite", "fidelisation", "gestion de la relation client")
    ):
        return config.SECTOR_TECH
    if any(term in blob for term in ("cures thermales", "stations thermales", "sejours thermaux")):
        return config.SECTOR_HOSPITALITY
    if ("dispositif du departement" in blob or "service du departement" in blob or
            "plateforme dediee a l emploi du departement" in blob):
        return config.SECTOR_ADMIN
    if any(term in blob for term in ("chambre de metiers", "chambre de commerce et d industrie")):
        return config.SECTOR_ADMIN
    if any(term in blob for term in ("commercialise en ligne", "vente en ligne", "negoce",
                                    "vente de materiel", "vente d equipements")):
        return config.SECTOR_RETAIL
    if any(term in blob for term in (
        "reexpedition de colis", "plateforme d expedition", "livraison de colis entre particuliers",
    )):
        return config.SECTOR_TRANSPORT
    if "specialisee dans la chimie" in blob or "specialise dans la chimie" in blob:
        return config.SECTOR_INDUSTRY
    health_sector = _health_institution_sector(activity_description)
    if health_sector != config.SECTOR_UNKNOWN:
        return health_sector
    return _from_rules(activity_description, config.SECTOR_ACTIVITY_RULES)
