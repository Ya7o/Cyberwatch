"""Secteur déjà établi pour la même organisation, sur un autre incident.

Une fiche se qualifiait jusqu'ici avec ses seules preuves. « Infflux » restait donc
sans secteur le jour où un second article ne rappelait pas son métier, alors que
le premier le disait. Ce module relit les décisions du corpus, sans réseau :

* même organisation — l'identité canonique est exactement la même. Le secteur est
  celui que la politique d'incident tirerait de toutes ses fiches ensemble : une
  activité prouvée prime sur une rubrique, un désaccord entre preuves reste
  sans réponse ;
* même marque dans un autre pays — « IKEA Suisse » suit « IKEA France », mais
  seulement si la preuve parle de la marque seule. « Air France est une compagnie
  aérienne » ne dit rien d'« Air Suisse ».

Un secteur repris n'est jamais une preuve : il ne sert ni à en reprendre un autre,
ni à contredire une fiche qui a la sienne. Il est recalculé à chaque run.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

from . import config
from .model import Item
from .normalize import searchable
from .org_identity import effective_organisation_key
from .victim_identity import unidentifiable

SAME_ORGANISATION = "SAME_ORGANISATION"
SAME_BRAND = "SAME_BRAND_OTHER_COUNTRY"
REASONS = frozenset({SAME_ORGANISATION, SAME_BRAND})

_LABEL = "SOURCE_SECTOR_RAW"
#: Un secteur hérité n'a plus de preuve à montrer : il ne se transmet pas.
_WITHOUT_PROOF = REASONS | {"LEGACY_KNOWN_SECTOR"}
#: Désaccord entre deux fiches de la même organisation, et non au sein d'une seule.
_CROSS_CONFLICT = "BLF_ACTIVITY_CONFLICT"
_COUNTRIES = (
    "france|belgique|suisse|luxembourg|allemagne|espagne|italie|portugal|pays bas|royaume uni|irlande|autriche|"
    "pologne|roumanie|maroc|tunisie|algerie|canada|etats unis|usa|uk|japon|chine|inde|bresil|europe|international"
)
_BRANCH = re.compile(rf"(?P<brand>.+) (?:{_COUNTRIES})")
#: « Banque de France » n'est pas la filiale française d'une marque « Banque de ».
_OPEN_ENDED = re.compile(r"(?:^| )(?:de|du|des|d|la|le|les|l|en|au|aux|et|pour|sur|of|the)$")
_MIN_BRAND_CHARS = 3


@dataclass(frozen=True)
class Recalled:
    sector: str
    reason: str
    confidence: float
    evidence: str
    evidence_url: str


def brand(key: str) -> str:
    """Marque sans son pays, ou chaîne vide si le nom n'est pas construit ainsi."""
    found = _BRANCH.fullmatch(key)
    name = found.group("brand") if found else ""
    return name if len(name) >= _MIN_BRAND_CHARS and not _OPEN_ENDED.search(name) else ""


def _names_brand_alone(name: str, evidence: str) -> bool:
    return bool(re.search(rf"\b{re.escape(name)}\b(?! (?:{_COUNTRIES})\b)", searchable(evidence)))


def _host(url: str) -> str:
    try:
        return (urlsplit(url if "//" in url else f"//{url}").hostname or "").removeprefix("www.")
    except ValueError:
        return ""


def _homonyms(left: Item, right: Item, hosts: dict[str, str]) -> bool:
    """Deux sites, ou un territoire ultramarin et un autre, désignent deux entités."""
    sites = {hosts.get(left.Item_ID, ""), hosts.get(right.Item_ID, "")} - {""}
    places = {left.Location, right.Location} - {"", config.LOC_INCONNU}
    return len(sites) > 1 or (len(places) > 1 and bool(places & set(config.OCEAN_LOCATIONS)))


def recall(items: list[Item], rows: dict[str, dict], facts: dict[str, dict],
           policy: Callable[[list[dict]], str],
           components: list[list[Item]] | None = None) -> dict[str, Recalled]:
    """``Item_ID`` → secteur repris, pour les seules fiches restées sans réponse.

    ``components`` (les fiches regroupées par incident) limite la reprise aux
    incidents dont aucune fiche n'établit le secteur : les autres n'en ont pas besoin.
    """
    settled = {item.Item_ID for group in components or []
               if policy([rows[item.Item_ID] for item in group]) != config.SECTOR_UNKNOWN for item in group}
    hosts = {key: _host(str(fact.get("Victim_Website") or "")) for key, fact in facts.items()}
    keys = {item.Item_ID: effective_organisation_key(item.Organisation_Raw, item.Organisation_Key)
            for item in items}
    proven: defaultdict[str, list[Item]] = defaultdict(list)
    branches: defaultdict[str, list[Item]] = defaultdict(list)
    pending = []
    for item in items:
        row, key = rows[item.Item_ID], keys[item.Item_ID]
        reason = str(row["Reason"])
        if row["Resolved_Sector"] != config.SECTOR_UNKNOWN:
            if key and reason not in _WITHOUT_PROOF:
                proven[key].append(item)
                name = brand(key) or key
                if reason != _LABEL and _names_brand_alone(name, str(row["Evidence"])):
                    branches[name].append(item)
        elif (key and item.Item_ID not in settled and ("CONFLICT" not in reason or reason == _CROSS_CONFLICT)
              and not unidentifiable(item.Organisation_Raw)):
            pending.append(item)

    def decide(item: Item, known: list[Item], reason: str) -> Recalled | None:
        known = [other for other in known if not _homonyms(item, other, hosts)]
        sector = policy([rows[other.Item_ID] for other in known])
        if sector == config.SECTOR_UNKNOWN:
            return None
        best = max((other for other in known if rows[other.Item_ID]["Resolved_Sector"] == sector),
                   key=lambda other: (float(rows[other.Item_ID]["Confidence"]), other.Published_Date, other.Item_ID))
        row = rows[best.Item_ID]
        return Recalled(sector, reason, 0.60 if row["Reason"] == _LABEL else 0.70,
                        f"{best.Organisation_Raw} : {row['Evidence']}", str(row["Evidence_URL"]))

    found = {}
    for item in pending:
        key = keys[item.Item_ID]
        name = brand(key) or key
        result = (decide(item, proven.get(key, []), SAME_ORGANISATION)
                  or decide(item, branches.get(name, []), SAME_BRAND))
        if result:
            found[item.Item_ID] = result
    return found
