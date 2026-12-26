"""Extraction des métiers directement attribués à la victime dans un article."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache

from . import config
from .sector_subject import descriptions

# Le métier commence juste après le sujet et son déterminant. Les mots des
# compléments (clientèle, outils, lieux) ne participent pas au classement.
_SPECIALIST = r"(?:(?:entreprise|société)s? (?:françaises? )?spécialisées? dans )?"
_AUDIENCE = r"aux professionnels (?:de |du |des |de l[’'])(?:[\w’-]+ ){1,4}"
_ROLES = {
    config.SECTOR_TECH: (
        r"éditeurs? (?:de |d[’'])(?:logiciels?|applications?)",
        r"gestionnaires? de mots de passe", r"applications? mobiles?", r"services? téléphoniques?",
        r"services? de gestion de tâches(?: et de projets)?", r"hébergeurs? (?:web|cloud)",
        r"logiciels? utilisés? par (?:les|des) (?:agences|professionnels|entreprises)",
        _SPECIALIST + r"les technologies de réservation",
        r"(?:entreprise|société)s? (?:françaises? )?proposant " + _AUDIENCE
        + r"des (?:outils|logiciels) de (?:prise de rendez-vous|réservation) en ligne",
    ),
    config.SECTOR_CULTURE: (r"agences? de presse", r"guides? (?:culturels?|des sorties culturelles)",
                           r"chaînes? de télévision", r"maisons? d[’']édition"),
    config.SECTOR_SERVICES: (
        r"(?:groupes?|instituts?) (?:de sondages?(?: et d[’']études de marché)?|d[’']études de marché)",
        _SPECIALIST + r"l[’']affichage publicitaire", r"cabinets? d[’']expertise comptable",
    ),
    config.SECTOR_FINANCE: (r"banques? (?:familiales?|privées?|coopératives?)", r"compagnies? d[’']assurances?"),
    config.SECTOR_HEALTH: (r"centres? hospitaliers?", r"laboratoires? de biologie médicale"),
    config.SECTOR_TRANSPORT: (r"compagnies? (?:aériennes?|ferroviaires?)", r"transporteurs? routiers?"),
    config.SECTOR_EDUCATION: (r"établissements? d[’']enseignement (?:supérieur|secondaire)",),
    config.SECTOR_AGRICULTURE: (r"exploitations? (?:agricoles?|viticoles?)",),
    config.SECTOR_CONSTRUCTION: (
        _SPECIALIST + r"(?:le chauffage et la plomberie|la plomberie(?: et le chauffage)?)",
    ),
}
_ROLE_GROUPS = {f"s{i}": sector for i, sector in enumerate(_ROLES)}
_ROLE = "|".join(f"(?P<{group}>{'|'.join(_ROLES[sector])})"
                 for group, sector in _ROLE_GROUPS.items())
_DETERMINER = (
    r"(?:(?:l[’']un(?:e)? des|un(?:e)? des)\s+(?:(?:deux|trois)\s+)?"
    r"(?:(?:plus\s+)?(?:grands?|grandes?|importants?|importantes?|principaux|principales|dernières)\s+)?"
    r"|(?:une?|les?|la|des|célèbre)\s+|l[’'])?"
)
_BINDING = re.compile(
    r"(?:\s*\([A-Z0-9-]{2,12}\))?(?P<link>\s*,\s*|\s+(?:est|sont)\s+)"
    + _DETERMINER + "(?:" + _ROLE + r")\b", re.I,
)
_ARTICLE = r"(?:(?:les?|la)\s+|[Ll][’'])?"
# Une introduction datée (« Fondé en 1972, … ») peut précéder le sujet.
_INTRO = re.compile(r"(?:fondé|créé|lancé|développé|situé)e?\s+[^:;.!?]{1,100},\s*$", re.I)

_HEADLINE_END = re.compile(r"[a-zéèêàû-]+[.!]?")
_AFTER_APPOSITION = re.compile(
    r"[^;.!?,]{0,100},\s*(?:est|sont|a|ont|confirme|informe|signale|fait|annonce|victime|visé)\b", re.I
)


@dataclass(frozen=True)
class Role:
    activity: str
    evidence: str
    sector: str


def _name_pattern(organisation: str) -> str:
    tokens = re.split(r"[\s'’-]+", organisation.strip())
    return r"[\s'’-]+".join(re.escape(token) for token in tokens)


@lru_cache(maxsize=512)
def _subject(organisation: str) -> re.Pattern:
    return re.compile(r"(?<![\w'’-])" + _ARTICLE + _name_pattern(organisation)
                      + r"(?:\s+&\s+Cie)?(?![\w'’-])", re.I)


@lru_cache(maxsize=512)
def _prefixed_roles(organisation: str) -> list[tuple[str, re.Pattern]]:
    # Le descripteur est accolé au nom propre, jamais à une organisation
    # seulement mentionnée plus loin dans la phrase.
    name = _name_pattern(organisation)
    patterns = [
        (config.SECTOR_ADMIN, r"(?P<role>mairie) (?:de |d[’'])" + name),
        (config.SECTOR_CULTURE, r"(?P<role>média)(?: français)?(?: spécialisé dans l[’']actualité [a-zéè]+)? " + name),
    ]
    hospital = re.fullmatch(r"CH ((?:d[eu] |d[’']|des ).+)", organisation)
    if hospital:
        patterns.append((config.SECTOR_HEALTH, r"(?P<role>centre hospitalier) " + re.escape(hospital[1])))
    lab = re.fullmatch(r"(?:le )?laboratoire (.+)", organisation, re.I)
    if lab:
        patterns.append((config.SECTOR_HEALTH, r"(?P<role>laboratoire de biologie médicale) " + re.escape(lab[1])))
    return [(sector, re.compile(_ARTICLE + pattern + r"(?![\w'’-])", re.I))
            for sector, pattern in patterns]


def roles_in(organisation: str, text: str) -> Iterator[Role]:
    """Retourne des citations littérales, sujet et métier dans la même proposition."""
    if not organisation.strip() or not text:
        return
    subject = _subject(organisation)
    for sentence in re.split(r"(?<=[.!?;])\s+|\n+", text):
        sentence = sentence.strip()
        if sentence.endswith("?"):
            continue
        for sector, pattern in _prefixed_roles(organisation):
            prefix_role = pattern.match(sentence)
            if prefix_role and re.match(r"$|\s*,|\s+(?:confirme|est|a été)\b", sentence[prefix_role.end():]):
                yield Role(prefix_role["role"], prefix_role.group(), sector)
        for name in subject.finditer(sentence):
            prefix = sentence[:name.start()].strip()
            binding = _BINDING.match(sentence, name.end())
            if not binding or not binding.lastgroup:
                continue
            # RSS concatène parfois le titre et le chapô sans point. Dans ce
            # cas, exiger un nouveau sujet introduit par L’ ET son verbe après
            # l'apposition. Un complément « du client X » reste exclu.
            if prefix and not _INTRO.fullmatch(prefix) and not (
                name.group().startswith(("L’", "L'"))
                and re.match(r"[^,;.!?]{0,55},\s*(?:est visé|a été victime)\b", sentence[binding.end():], re.I)
                and not re.search(r"\b(?:de|chez|pour|avec|et|par|via|dont)\s*$", prefix, re.I)
            ):
                continue
            end = binding.end()
            tail = sentence[end:].strip()
            clause = tail.split(",", 1)[0]
            if re.search(r"\b(?:ou|et non|selon une hypothèse)\b", clause, re.I):
                continue
            if tail.strip(".!") and binding["link"].strip() == ",":
                # Une incise se ferme avant le verbe de la victime. « Acme,
                # l'application mobile de son fournisseur est en panne » ne
                # présente pas Acme comme une application.
                if not (_HEADLINE_END.fullmatch(tail) or _AFTER_APPOSITION.match(tail)):
                    continue
            yield Role(binding[binding.lastgroup], sentence[name.start():end],
                       _ROLE_GROUPS[binding.lastgroup])


def described_roles(organisation: str, text: str) -> Iterator[Role]:
    """Métiers énoncés par la description accolée au nom, classés sans inférence."""
    for found in descriptions(organisation, text):
        if found.sector != config.SECTOR_UNKNOWN:
            yield Role(found.text, found.evidence, found.sector)


def article_role(organisation: str, *texts: str) -> Role | None:
    """Métier unique énoncé par l'article ; deux métiers distincts n'en font aucun."""
    roles: list[Role] = []
    for reader in (roles_in, described_roles):
        roles = roles or [role for text in texts for role in reader(organisation, text)]
    return roles[0] if roles and len({role.sector for role in roles}) == 1 else None


def proven_role(organisation: str, activity: str, proof: str) -> Role | None:
    if not activity or activity == proof or activity not in proof:
        return None
    return next((role for reader in (roles_in, described_roles) for role in reader(organisation, proof)
                 if role.activity == activity and role.evidence == proof), None)
