"""Équivalences d'organisation prouvées par la seule structure du libellé.

« Groupe Isautier » / « Isautier », « Le W3C » / « W3C », « Max Outil » /
« Maxoutil » ou « CHU de Bordeaux » / « chu-bordeaux » portent exactement les
mêmes mots distinctifs. Les confier au LLM consommait sa capacité pour des cas
sans ambiguïté, et les laissait publiés en double dès qu'elle manquait.

Rien n'est approximatif : deux libellés ne sont équivalents que si leurs formes
canoniques sont strictement identiques. Un mot distinctif en plus (« Ville de
Lyon » / « Lyon », « Ankama Shop » / « Ankama », « IKEA Suisse » / « IKEA »)
reste une ambiguïté, donc une paire pour le filet LLM.

L'équivalence n'est constatée qu'entre deux sources qui publient à moins de
``INCIDENT_GAP_DAYS`` l'une de l'autre. Elle alimente le registre d'identité
(origine ``DETERMINISTIC_CONFIRMED``), jamais une fusion : `dedup.decide_merge`
garde ses vetos et sa fenêtre temporelle.
"""

from __future__ import annotations

import datetime as dt
from collections import defaultdict
from collections.abc import Iterable
from itertools import combinations

from . import config
from .model import Item
from .normalize import date_or_empty, organisation_key
from .org_identity import (
    DECISION_SAME,
    ORIGIN_DETERMINISTIC_CONFIRMED,
    converge_organisation_identity_rows,
    merge_organisation_identity_rows,
    territorial_organisation_key,
)

#: Mots de liaison et marqueurs de groupe : leur présence ne distingue pas
#: deux organisations qui partagent par ailleurs tous leurs mots.
_NON_DISTINCTIVE = frozenset({
    "le", "la", "les", "l", "de", "du", "des", "d", "a", "au", "aux", "en", "et",
    "groupe", "group", "cie",
})
#: La commune, sa ville et sa mairie sont la même collectivité.
_MUNICIPAL = frozenset({"ville", "mairie", "commune", "municipalite"})
#: En dessous, une forme réduite (« sa », « ca ») ne porte plus d'identité.
_MIN_FORM_LENGTH = 3


def structural_forms(key: str) -> frozenset[str]:
    """Formes canoniques d'une clé : recollée telle quelle, et réduite."""
    words = key.split()
    distinctive = [word for word in words if word not in _NON_DISTINCTIVE]
    if len(distinctive) > 1 and distinctive[0] in _MUNICIPAL:
        distinctive[0] = "ville"
    # « Groupe » ou « Ville » seuls ne nomment personne.
    if not distinctive or (len(distinctive) == 1 and distinctive[0] in _MUNICIPAL):
        return frozenset()
    forms = {"".join(words), "".join(distinctive)}
    return frozenset(form for form in forms if len(form) >= _MIN_FORM_LENGTH)


def same_structure(left_key: str, right_key: str) -> bool:
    return bool(structural_forms(left_key) & structural_forms(right_key))


def _corroborated(left: Iterable[Item], right: Iterable[Item]) -> bool:
    """Deux sources distinctes, dans la fenêtre où un incident est comparable."""
    for first in left:
        first_date = date_or_empty(first.Published_Date)
        for second in right:
            second_date = date_or_empty(second.Published_Date)
            if (
                first.Source_ID != second.Source_ID
                and first_date is not None and second_date is not None
                and abs((first_date - second_date).days) <= config.INCIDENT_GAP_DAYS
            ):
                return True
    return False


def alias_rows(items: Iterable[Item], *, now: str = "") -> list[dict[str, str]]:
    """Lignes de registre pour toutes les équivalences structurelles du corpus."""
    by_key: dict[str, list[Item]] = defaultdict(list)
    for item in items:
        key = organisation_key(item.Organisation_Raw) or item.Organisation_Key
        if key and not territorial_organisation_key(key):
            by_key[key].append(item)

    by_form: dict[str, list[str]] = defaultdict(list)
    for key in by_key:
        for form in structural_forms(key):
            by_form[form].append(key)

    stamp = now or dt.datetime.now(dt.UTC).isoformat()
    rows: dict[tuple[str, str], dict[str, str]] = {}
    for form, keys in sorted(by_form.items()):
        # Même convention que les verdicts LLM : la clé la plus courte est l'alias.
        ordered = sorted(keys, key=lambda key: (len(key.split()), len(key), key))
        for alias, canonical in combinations(ordered, 2):
            if (alias, canonical) in rows or not _corroborated(by_key[alias], by_key[canonical]):
                continue
            alias_raw, canonical_raw = (by_key[key][0].Organisation_Raw for key in (alias, canonical))
            rows[alias, canonical] = {
                "Alias_Key": alias,
                "Canonical_Key": canonical,
                "Alias_Raw": alias_raw,
                "Canonical_Raw": canonical_raw,
                "Decision": DECISION_SAME,
                "Origin": ORIGIN_DETERMINISTIC_CONFIRMED,
                "Confidence": "1.0000",
                "Evidence": f"« {alias_raw} » et « {canonical_raw} » : mêmes mots distinctifs ({form}).",
                "First_Seen": stamp,
                "Last_Validated": stamp,
                "Model": "",
                "Prompt_Version": "",
                "Input_Hash": "",
            }
    return list(rows.values())


def extend_registry(
    items: Iterable[Item], registry_rows: list[dict[str, str]],
) -> tuple[list[dict[str, str]], list[str]]:
    """Ajoute au registre les équivalences structurelles qu'il ne connaît pas.

    Une équivalence déjà acquise n'est pas réécrite : le registre reste
    identique d'un run à l'autre tant que le corpus n'apporte rien de neuf.
    """
    known = {row["Alias_Key"]: row["Canonical_Key"] for row in registry_rows
             if row.get("Decision") == DECISION_SAME}
    new_rows = [row for row in alias_rows(items)
                if known.get(row["Alias_Key"], row["Alias_Key"])
                != known.get(row["Canonical_Key"], row["Canonical_Key"])]
    return merge_organisation_identity_rows(
        registry_rows, converge_organisation_identity_rows(registry_rows, new_rows),
    )
