"""Communes françaises reconnues dans une publication groupée.

Un nom de commune ne prouve rien à lui seul : Orange, Léon ou Pierrefeu sont
aussi des entreprises de la base. Mais lorsqu'une source publie le même jour
plusieurs victimes qui portent toutes le nom d'une commune de la même région,
il s'agit d'un prestataire de collectivités. C'est ce faisceau qui est reconnu.
"""
from __future__ import annotations

from collections import defaultdict
from functools import lru_cache
from pathlib import Path

from .model import Item
from .normalize import searchable

REGISTRY_PATH = Path(__file__).resolve().parents[1] / "data" / "communes_fr.tsv"
MIN_CLUSTER = 3


@lru_cache(maxsize=1)
def _regions() -> dict[str, frozenset[str]]:
    """Nom normalisé → régions INSEE où une commune porte ce nom."""
    regions: defaultdict[str, set[str]] = defaultdict(set)
    try:
        lines = REGISTRY_PATH.read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}
    for line in lines:
        region, separator, names = line.partition("\t")
        if separator and not line.startswith("#"):
            for name in names.split("|"):
                regions[name].add(region)
    return {name: frozenset(codes) for name, codes in regions.items()}


def clustered(items: list[Item]) -> dict[str, list[str]]:
    """``Item_ID`` → communes publiées ensemble, pour chaque faisceau reconnu."""
    groups: defaultdict[tuple[str, str, str], dict[str, list[Item]]] = defaultdict(dict)
    for item in items:
        name = searchable(item.Organisation_Raw)
        for region in _regions().get(name, ()):
            groups[(item.Source_ID, item.best_date, region)].setdefault(name, []).append(item)
    found: dict[str, list[str]] = {}
    for (_, day, _), members in groups.items():
        if day and len(members) >= MIN_CLUSTER:
            names = sorted(group[0].Organisation_Raw for group in members.values())
            found.update({item.Item_ID: names for group in members.values() for item in group})
    return found
