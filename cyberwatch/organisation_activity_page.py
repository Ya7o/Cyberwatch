"""Lecture d'une page qui présente l'organisation sans la nommer dans sa phrase.

Un site officiel écrit rarement « Acme est une entreprise de… ». Il donne son nom
dans le titre et son métier dans la description de la page : « Acme | Fabricant
de thermomètres ». Une encyclopédie fait de même avec un titre d'article et une
phrase d'introduction. Le chemin prose, qui exige le nom et le métier dans la même
phrase, refuse donc ces pages par construction.

Ce module ajoute une preuve **structurée** : un objet JSON qui conserve, tels
quels, le nom affiché, l'hôte et la description. L'identité y tient à deux faits
vérifiables à la relecture, sans réseau :

* site officiel — l'hôte vient d'une source du projet (``Victim_Website``), et le
  nom affiché ou le nom de domaine est celui de la victime ;
* encyclopédie — le titre de l'article est exactement le nom de la victime, et
  l'article ne signale aucun homonyme.

Un mot-clé isolé d'un texte promotionnel ne classe rien : seul un métier énoncé en
tête de description vaut une règle, le reste revient au rapprochement sémantique.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import quote as url_quote
from urllib.parse import urlsplit

from . import config
from .normalize import searchable
from .organisation_activity import (
    EXTERNAL_ACTIVITY_NOT_DESCRIBED,
    EXTERNAL_ACTIVITY_THIRD_PARTY,
    EXTERNAL_IDENTITY_AMBIGUOUS_PAGE,
    EXTERNAL_IDENTITY_UNVERIFIED,
    EXTERNAL_NO_TEXT,
    EXTERNAL_QUOTE_DESCRIBES_INCIDENT,
    EXTERNAL_QUOTE_NOT_GROUNDED,
    canonical_name_key,
    identity_rejection,
)

#: Valeurs du champ ``source``, format de persistance comme ``REGISTRY_SOURCE``.
KIND_SITE = "site-officiel"
KIND_ENCYCLOPEDIA = "encyclopedie"
_KINDS = frozenset({KIND_SITE, KIND_ENCYCLOPEDIA})
_MARKERS = tuple(f'"source":"{kind}"' for kind in sorted(_KINDS))
_FIELDS = ("description", "name", "site", "source")

MAX_DESCRIPTION_CHARS = 300
_MIN_DESCRIPTION_CHARS = 15
_MIN_HOST_CHARS = 4
_MAX_NAMES = 6


def page_proof(evidence: str) -> bool:
    """Discriminant disjoint de la prose et de la fiche de registre."""
    text = str(evidence or "").lstrip()
    return text.startswith("{") and any(marker in text for marker in _MARKERS)


def _payload(evidence: str) -> dict[str, str] | None:
    try:
        raw = json.loads(str(evidence or ""))
    except (ValueError, TypeError):
        return None
    if not isinstance(raw, dict) or set(raw) != set(_FIELDS):
        return None
    payload = {name: str(raw[name] or "").strip() for name in _FIELDS}
    return payload if payload["source"] in _KINDS and payload["description"] and payload["site"] else None


def proof(kind: str, name: str, host: str, description: str) -> str:
    """Fragment canonique, reproductible d'un run à l'autre."""
    return json.dumps({"description": description, "name": name, "site": host, "source": kind},
                      ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _compact(value: str) -> str:
    return searchable(value).replace(" ", "")


def host_names(host: str, organisation: str, organisation_key: str) -> bool:
    """Le nom de domaine, sans son extension, est le nom de la victime."""
    label = re.sub(r"[^a-z0-9]", "", host.lower().removeprefix("www.").rpartition(".")[0])
    names = {_compact(organisation_key), _compact(canonical_name_key(organisation)), _compact(organisation)}
    return len(label) >= _MIN_HOST_CHARS and label in names


def _identity(kind: str, name: str, host: str, organisation: str, organisation_key: str) -> str:
    if kind == KIND_ENCYCLOPEDIA:
        exact = canonical_name_key(name) in {organisation_key, canonical_name_key(organisation)}
        return "" if exact and host == config.EXTERNAL_ACTIVITY_ENCYCLOPEDIA_HOST else EXTERNAL_IDENTITY_UNVERIFIED
    if host_names(host, organisation, organisation_key):
        return ""
    return identity_rejection(organisation, organisation_key, name)


#: Sur sa propre page, une organisation dit son métier à la première personne ou
#: par une rubrique. Ce vocabulaire resterait trop large dans un article.
_PAGE_TRADE = re.compile(
    r"\b(?:nous|notre equipe) (?:\w+ ){0,2}?(?:install|entret|concev|realis|constru|fourni|propos|intervien|cre)\w*"
    r"|\b(?:conception|installation|maintenance|ingenierie|travaux|metiers? d\w*|expertise|expert|ecole|cfa|"
    r"apprentissage|soins?|theatre|usinage|chaudronnerie|resines?|energies?)\b"
)


def description_rejection(organisation: str, description: str) -> str:
    """Ce qui empêche une description d'énoncer le métier de la victime."""
    from .sector_activity import describes_incident, names_third_party, states_membership, states_trade

    if not _MIN_DESCRIPTION_CHARS <= len(description) <= MAX_DESCRIPTION_CHARS:
        return EXTERNAL_ACTIVITY_NOT_DESCRIBED
    if describes_incident(description):
        return EXTERNAL_QUOTE_DESCRIBES_INCIDENT
    if names_third_party(organisation, description):
        return EXTERNAL_ACTIVITY_THIRD_PARTY
    if states_membership(description) or not (
            states_trade(description) or _PAGE_TRADE.search(searchable(description))):
        return EXTERNAL_ACTIVITY_NOT_DESCRIBED
    return ""


def verify(organisation: str, organisation_key: str, activity: str, evidence: str) -> str:
    """Porte pure de la preuve de page, rejouée à chaque lecture du cache."""
    payload = _payload(evidence)
    if payload is None or payload["description"] != activity.strip():
        return EXTERNAL_QUOTE_NOT_GROUNDED
    return (_identity(payload["source"], payload["name"], payload["site"], organisation, organisation_key)
            or description_rejection(organisation, payload["description"]))


def sector_of(organisation: str, activity: str) -> str:
    """Secteur du métier énoncé en tête de description, sinon ``Inconnu``."""
    from .sector_subject import Description, described

    # « L'Acme, organisme de formation… » : la description peut se nommer.
    named = described(organisation, activity)
    return (named or Description(activity, activity, True)).sector


# ---------------------------------------------------------------------------
# Site officiel
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Page:
    """Nom affiché et descriptions littérales, de la plus à la moins explicite."""

    kind: str
    name: str
    host: str
    descriptions: tuple[str, ...]


class _Head(HTMLParser):
    """Titre, balises meta et données structurées ; rien du corps de page."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.titles: list[str] = []
        self.metas: dict[str, str] = {}
        self.structured: list[str] = []
        self._sink: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: value or "" for name, value in attrs}
        if tag == "title" and not self.titles:
            self._sink = self.titles
        elif tag == "script" and values.get("type", "").lower() == "application/ld+json":
            self._sink = self.structured
        elif tag == "meta":
            name = (values.get("name") or values.get("property") or "").lower()
            if name and values.get("content"):
                self.metas.setdefault(name, values["content"])

    def handle_endtag(self, tag: str) -> None:
        if tag in {"title", "script"}:
            self._sink = None

    def handle_data(self, data: str) -> None:
        if self._sink is not None:
            self._sink.append(data)


def _structured_values(blocks: list[str], field: str) -> list[str]:
    """Valeurs d'un champ des blocs JSON-LD qui décrivent une organisation."""
    found: list[str] = []
    pending: list[object] = []
    for block in blocks:
        try:
            pending.append(json.loads(block))
        except (ValueError, TypeError):
            continue
    while pending:
        node = pending.pop(0)
        if isinstance(node, list):
            pending.extend(node)
        elif isinstance(node, dict):
            pending.extend(value for value in node.values() if isinstance(value, (dict, list)))
            kinds = node.get("@type")
            named = " ".join(kinds) if isinstance(kinds, list) else str(kinds or "")
            if re.search(r"Organi[sz]ation|Business|Corporation|Store|WebSite|School", named) and isinstance(
                    node.get(field), str):
                found.append(node[field])
    return found


def _clean(value: str) -> str:
    return " ".join(value.split()).strip(" -–—|•·:")


def _shorten(value: str) -> str:
    """Premières phrases entières, dans la limite d'une citation."""
    if len(value) <= MAX_DESCRIPTION_CHARS:
        return value
    kept = ""
    for sentence in re.split(r"(?<=[.!?])\s+", value):
        if len(kept) + len(sentence) + 1 > MAX_DESCRIPTION_CHARS:
            break
        kept = f"{kept} {sentence}".strip()
    return kept


def official_site(organisation: str, organisation_key: str, url: str, html: str) -> Page | None:
    """Ce que la page déclare d'elle-même, si elle est bien celle de la victime."""
    head = _Head()
    head.feed(html or "")
    title = _clean("".join(head.titles))
    names = [head.metas.get("og:site_name", ""), *_structured_values(head.structured, "name"),
             title, head.metas.get("og:title", "")][:_MAX_NAMES]
    host = (urlsplit(url).hostname or "").lower()
    name = next((_clean(value) for value in names if value.strip() and not _identity(
        KIND_SITE, _clean(value), host, organisation, organisation_key)), "")
    if not name:
        return None
    parts = [part for part in re.split(r"\s+[-–—:]\s+|\s*[|•·]\s*", title)
             if identity_rejection(organisation, organisation_key, part)]
    descriptions = [head.metas.get("description", ""), head.metas.get("og:description", ""),
                    *_structured_values(head.structured, "description"), *parts]
    kept = tuple(dict.fromkeys(filter(None, (_shorten(_clean(value)) for value in descriptions))))
    return Page(KIND_SITE, name[:MAX_DESCRIPTION_CHARS], host, kept)


# ---------------------------------------------------------------------------
# Encyclopédie
# ---------------------------------------------------------------------------

def encyclopedia_url(organisation: str) -> str:
    """Adresse de l'article portant exactement ce nom. Aucune recherche."""
    name = "_".join(organisation.split())
    if not name or re.search(r"[#<>\[\]{}|/?]", name):
        return ""
    return f"https://{config.EXTERNAL_ACTIVITY_ENCYCLOPEDIA_HOST}/wiki/{url_quote(name[:1].upper() + name[1:])}"


class _Article(HTMLParser):
    """Titre de l'article et texte des paragraphes, hors encadrés et notes."""

    _VOID = frozenset({"br", "img", "link", "meta", "input", "hr", "wbr", "source", "col", "area"})
    _IGNORED = frozenset({"table", "sup", "style", "script", "figure"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.paragraphs: list[str] = []
        self._ignored = 0
        self._heading = False
        self._paragraph = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in self._VOID:
            return
        if tag in self._IGNORED:
            self._ignored += 1
        elif tag == "h1":
            self._heading = True
        elif tag == "p" and not self._ignored:
            self._paragraph = True
            self.paragraphs.append("")

    def handle_endtag(self, tag: str) -> None:
        if tag in self._IGNORED:
            self._ignored = max(0, self._ignored - 1)
        elif tag == "h1":
            self._heading = False
        elif tag == "p":
            self._paragraph = False

    def handle_data(self, data: str) -> None:
        if self._heading:
            self.title += data
        elif self._paragraph and not self._ignored:
            self.paragraphs[-1] += data


#: Bandeau d'homonymie, de paronymie ou « cet article concerne… » : l'encyclopédie
#: les balise tous ainsi. Le texte sert de filet si la balise venait à changer.
_HATNOTE = re.compile(
    r"class=\"[^\"]*\b(?:homonymie|hatnote)\b|page d[’']homonymie|articles? homonymes?, voir|cet article concerne ", re.I)
#: Un groupe, une marque ou un site peuvent aussi être une œuvre ou des artistes.
_ARTISTS = re.compile(
    r"\bgroupes? (?:\w+ )?(?:music\w+|vocal\w*|de (?:\w+ )?(?:musique|hip hop|rap|rock|pop|metal|punk|jazz|reggae|electro|"
    r"chanteu\w+|musiciens))\b|\b(?:film|album|chanson|roman|serie televisee|personnage)\b"
)


def _lead(organisation: str, paragraphs: list[str]) -> str:
    """Prédicat de la phrase d'introduction : « est une manufacture de montres »."""
    from .sector_subject import fold

    name = r"[\W_]{0,3}".join(re.escape(token) for token in re.findall(r"[a-z0-9]+", fold(organisation)))
    # Le nom complet peut suivre l'enseigne : « Acme Software Synthesis GmbH ».
    subject = re.compile(rf"(?:(?:le|la|les)\s+|l')?{name}(?P<rest>(?:,?\s+[\w.&'-]+){{0,5}}?)\s+(?:est|sont)\s+")
    for paragraph in paragraphs:
        text = " ".join(re.sub(r"\s*\([^()]*\)", "", " ".join(paragraph.split())).split())
        found = subject.match(fold(text)) if name else None
        if found is None:
            continue
        rest = text[found.start("rest"):found.end("rest")]
        if any(word[0].islower() for word in re.findall(r"\w+", rest)):
            continue
        return re.split(r"(?<=[.!?])\s", text[found.end():], maxsplit=1)[0]
    return ""


def encyclopedia_article(organisation: str, organisation_key: str, url: str,
                         html: str) -> tuple[Page | None, str]:
    """Introduction d'un article sans homonyme, ou motif d'abstention."""
    from .sector_subject import opens_on_organisation

    article = _Article()
    article.feed(html or "")
    title = _clean(article.title)
    if not title:
        return None, EXTERNAL_NO_TEXT
    host = (urlsplit(url).hostname or "").lower()
    refusal = _identity(KIND_ENCYCLOPEDIA, title, host, organisation, organisation_key)
    if refusal:
        return None, refusal
    # Le même nom porté par un autre sujet rend l'article inutilisable : rien
    # d'autre que le nom ne relie la fiche à cette page.
    if _HATNOTE.search(html):
        return None, EXTERNAL_IDENTITY_AMBIGUOUS_PAGE
    description = _lead(organisation, article.paragraphs)
    if len(description) > MAX_DESCRIPTION_CHARS:
        description = description[:MAX_DESCRIPTION_CHARS].rpartition(" ")[0]
    description = description.strip(" ,;.")
    if not opens_on_organisation(description) or _ARTISTS.search(searchable(description)):
        return None, EXTERNAL_ACTIVITY_NOT_DESCRIBED
    return Page(KIND_ENCYCLOPEDIA, title, host, (description,)), ""
