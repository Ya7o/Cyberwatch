"""Fiches dont la victime n'est pas une organisation nommée.

Certaines sources publient un incident sans victime identifiable : un nom masqué
(« Company #155 »), un thème (« Cartes-cadeaux »), plusieurs enseignes à la fois
ou une périphrase (« Une filiale de Flowbird »). Aucune recherche ne leur donnera
un métier : les compter à part évite de les prendre pour un défaut de
qualification, sans jamais les retirer du total.

Règles fermées et pures, relues sur le seul nom publié et ses URL.
"""
from __future__ import annotations

import re
from collections.abc import Collection, Iterable

from . import config
from .model import Incident
from .normalize import organisation_key
from .sector_subject import fold

_PLACEHOLDER = re.compile(
    r"(?:unknown|undisclosed|unnamed|anonym(?:e|ous)|confidentiel|confidential|non divulgue|inconnue?)(?: \w+)?"
    r"|(?:company|victim|victime|entreprise|societe) ?#? ?\d+"
)
#: Un volume de données mis à la place d'un nom : « 2 milliards d'identifiants ».
_VOLUME = re.compile(r"\d[\d., ]*(?:milliers?|millions?|milliards?)?\s*(?:de |d')\s*\w+.*\bexpose")
_PERIPHRASIS = re.compile(
    r"(?:une?|des|plusieurs|l'une? des)\s+(?:\w+\s+)?(?:filiale|prestataire|fournisseur|client|sous-traitant|partenaire|"
    r"entreprise|societe|commune|collectivite|etablissement|hopital|organisation)s?(?!\w)"
)
#: Thèmes éditoriaux déjà rencontrés à la place d'un nom. Liste fermée : un nom
#: commun peut aussi être une marque.
_THEMES = frozenset({"cartes-cadeaux", "cartes cadeaux", "telepeage", "franc-maconnerie"})
_PLURAL_VICTIMS = r"(?:vises|visees|touches|touchees|pirates|piratees|victimes|cibles|ciblees|concernes|concernees)"


def _several(name: str, folded: str, urls: str, known: Collection[str]) -> bool:
    """Plusieurs organisations énumérées, et non une raison sociale composée."""
    if folded.count(",") >= 2:
        return True
    parts = re.split(r"\s+et\s+", name)
    if len(parts) != 2 or not all(part[:1].isupper() for part in parts):
        return False
    # « Nature et Découvertes » est une marque : il faut que l'une des deux
    # moitiés soit elle-même connue, ou que le titre les accorde au pluriel.
    if any(organisation_key(part) in known for part in parts):
        return True
    slug = "-".join(re.findall(r"[a-z0-9]+", folded))
    return bool(re.search(rf"/{re.escape(slug)}-{_PLURAL_VICTIMS}(?![a-z])", urls))


def unidentifiable(organisation: str, urls: str = "", known: Collection[str] = ()) -> bool:
    """Vrai si le nom publié ne désigne pas une organisation unique."""
    name = organisation.strip()
    folded = fold(name)
    return bool(
        not name
        or folded in _THEMES
        or _PLACEHOLDER.fullmatch(folded)
        or _VOLUME.match(folded)
        or _PERIPHRASIS.match(folded)
        or _several(name, folded, fold(urls), known)
    )


def unknown_without_victim(incidents: Iterable[Incident], known: Collection[str] = ()) -> int:
    """Incidents au secteur inconnu parce que leur victime n'est pas nommée."""
    rows = list(incidents)
    names = {organisation_key(row.Organisation) for row in rows} | set(known)
    return sum(
        row.Secteur == config.SECTOR_UNKNOWN and unidentifiable(row.Organisation, row.Source_URLs, names)
        for row in rows
    )
