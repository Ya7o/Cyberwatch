"""Détection conservatrice des cas de déduplication à examiner.

Ce module ne modifie jamais les items et ne rapproche aucune identité : il
produit uniquement des candidats étayés par des indices reproductibles. La
menace et la catégorie de l'organisation ne servent pas de filtre d'identité :
deux sources peuvent qualifier différemment le même événement, et les victimes
institutionnelles doivent rester auditables comme les autres.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from difflib import SequenceMatcher
import json
import re

from . import config, incident_dedup
from .dedup import MERGE, NO_DECISION, PREFERRED_ENRICHMENT_SOURCE, decide_merge
from .model import Item
from .normalize import date_or_empty, organisation_acronym, organisation_key, searchable
from .org_identity import different_branches, effective_organisation_key


DUPLICATE_CANDIDATE_NAME_CONTAINMENT = "DUPLICATE_CANDIDATE_NAME_CONTAINMENT"
#: Concaténation exacte : « france casse » vs « francecasse » (mêmes lettres,
#: espace en moins, un nombre de mots différent).
DUPLICATE_CANDIDATE_CONCATENATION = "DUPLICATE_CANDIDATE_CONCATENATION"
#: Permutation exacte des mêmes mots : « cravero motoculture » vs
#: « motoculture cravero » (mêmes mots, même nombre, ordre différent).
DUPLICATE_CANDIDATE_PERMUTATION = "DUPLICATE_CANDIDATE_PERMUTATION"
#: Deux identités textuelles distinctes résolues par le registre vers le même
#: identifiant d'entreprise. C'est une preuve d'identité, pas de même incident.
DUPLICATE_CANDIDATE_SHARED_COMPANY_ID = "DUPLICATE_CANDIDATE_SHARED_COMPANY_ID"

MERGE_REVIEW_WEAK_CANONICAL_NAME = "MERGE_REVIEW_WEAK_CANONICAL_NAME"
MERGE_REVIEW_WEAK_ALIAS = "MERGE_REVIEW_WEAK_ALIAS"
MERGE_REVIEW_RANSOMWARE_CORROBORATION = "MERGE_REVIEW_RANSOMWARE_CORROBORATION"

#: Candidat détecté par le filet quotidien LLM (§Lot 1/2) : un nouvel item
#: comparé au corpus historique, avec des signaux plus larges (fuzzy compris)
#: que les motifs stricts ci-dessus. Sert uniquement à sélectionner des paires
#: à soumettre au LLM : aucun de ces signaux, fuzzy inclus, n'autorise une
#: fusion, un alias ou une modification d'Organisation_Key par lui-même.
DUPLICATE_CANDIDATE_DAILY_LLM = "DUPLICATE_CANDIDATE_DAILY_LLM"

RISK_MISSED_DUPLICATE = "POSSIBLE_MISSED_DUPLICATE"
RISK_FALSE_MERGE = "POSSIBLE_FALSE_MERGE"

#: Signaux "haute confiance" (§Lot 4, gate qualité) : correspondance EXACTE
#: sur l'ensemble des mots — rien en plus, rien en moins, juste réarrangés ou
#: recollés. Contrairement à l'inclusion, volontairement large et non
#: bloquante (des victimes institutionnelles légitimement distinctes s'y
#: recoupent, cf. tests), ces deux signaux n'ont pas de faux positif connu :
#: exiger l'ensemble exact des mots exclut structurellement les sous-entités
#: (« City Pro » / « City Pro Marionneau » ne matche ni l'un ni l'autre).
HIGH_CONFIDENCE_REASON_CODES = frozenset({
    DUPLICATE_CANDIDATE_CONCATENATION,
    DUPLICATE_CANDIDATE_PERMUTATION,
})


@dataclass(frozen=True)
class DuplicateCandidate:
    """Deux items proches, mais volontairement non fusionnés."""

    short: Item
    long: Item
    days_apart: int
    reason_code: str = DUPLICATE_CANDIDATE_NAME_CONTAINMENT


@dataclass(frozen=True)
class CandidateSignals:
    """Indices de génération de candidat, purement descriptifs.

    Aucun de ces signaux, individuellement ou combiné, n'autorise une fusion,
    un alias ou une réécriture d'``Organisation_Key`` : ils servent uniquement
    à sélectionner et classer les paires soumises au LLM (§Lot 1). Seule une
    décision LLM validée (confiance forte, absence de conflit déterministe) et
    persistée dans le registre d'identité peut influencer
    ``effective_organisation_key``.
    """

    exact_key: bool = False
    compact_match: bool = False
    token_permutation: bool = False
    containment: bool = False
    acronym_match: bool = False
    shared_company_id: bool = False
    shared_victim_domain: bool = False
    fuzzy_score: float = 0.0
    organisation_exact: bool = False
    organisation_similarity: float = 0.0
    publication_days_apart: int = -1
    event_date_match: str = "MISSING"
    threat_match: str = "MISSING"
    threat_actor_match: str = "MISSING"
    affected_count_match: str = "MISSING"
    data_type_overlap: float = 0.0
    data_type_match: str = "MISSING"
    source_pair: str = ""
    source_native_id_match: str = "MISSING"
    distinctive_word: bool = False

    @property
    def strong_signal_count(self) -> int:
        return sum([
            self.compact_match,
            self.token_permutation,
            self.containment,
            self.acronym_match,
            self.shared_company_id,
            self.shared_victim_domain,
        ])

    @property
    def any_signal(self) -> bool:
        return (
            self.strong_signal_count > 0
            or self.distinctive_word
            or self.fuzzy_score > DAILY_LLM_FUZZY_THRESHOLD
        )

    @property
    def identity_lead(self) -> bool:
        """Un indice porte sur le nom lui-même, pas sur une ressemblance de lettres.

        Seules ces paires méritent d'attendre un prochain run. Sous ce seuil, le
        filet a rendu 507 DIFFERENT pour 8 SAME : les mettre en file a fait
        attendre des mois les doublons évidents (audit du 26 décembre 2026).
        """
        return (
            self.strong_signal_count > 0
            or self.organisation_exact
            or self.distinctive_word
            or self.organisation_similarity >= IDENTITY_LEAD_SIMILARITY
        )


#: Seuil minimal de similarité pour qu'une paire sans signal structurel entre
#: dans le périmètre du filet quotidien. Un score neutre de 0,5 faisait entrer
#: des noms sans rapport (cas réel Printemps / SAD'S Interim) et permettait au
#: LLM de créer un alias persistant sans aucun indice d'identité positif.
DAILY_LLM_FUZZY_THRESHOLD = 0.5

#: Similarité à partir de laquelle une simple proximité de lettres vaut une
#: piste d'identité (coquilles : « Fritchi » / « Frichti »).
IDENTITY_LEAD_SIMILARITY = 0.8

#: Un mot porté par trois organisations au plus du corpus distingue une victime
#: (« Cadillac », « Texinfine ») ; au-delà il est générique (« fédération »).
DISTINCTIVE_WORD_MAX_ORGANISATIONS = 3
DISTINCTIVE_WORD_MIN_LENGTH = 4

#: Nombre maximal de candidats historiques conservés par nouvel item, après
#: classement déterministe (§Lot 1). Limite le bruit envoyé au batch LLM.
DAILY_LLM_MAX_CANDIDATES_PER_ITEM = 5


@dataclass(frozen=True)
class DedupAuditCandidate:
    """Paire à challenger sans modifier la déduplication de production."""

    risk_type: str
    left: Item
    right: Item
    days_apart: int
    reason_code: str
    company_id: str = ""
    signals: CandidateSignals | None = None


def _contains_word_sequence(long_key: str, short_key: str) -> bool:
    long_words = long_key.split()
    short_words = short_key.split()
    if not short_words or len(short_words) >= len(long_words):
        return False
    width = len(short_words)
    return any(
        long_words[index:index + width] == short_words
        for index in range(len(long_words) - width + 1)
    )


def _same_concatenated(a_key: str, b_key: str) -> bool:
    """Vrai si les deux clés ne diffèrent que par la présence d'espaces."""
    a_tokens, b_tokens = a_key.split(), b_key.split()
    if len(a_tokens) == len(b_tokens):
        return False
    return "".join(a_tokens) == "".join(b_tokens)


def _same_permutation(a_key: str, b_key: str) -> bool:
    """Vrai si les deux clés partagent exactement les mêmes mots, dans un
    ordre différent."""
    a_tokens, b_tokens = a_key.split(), b_key.split()
    return a_key != b_key and len(a_tokens) > 1 and sorted(a_tokens) == sorted(b_tokens)


def _effective_key(item: Item) -> str:
    """Clé d'organisation actuelle, aliases compris, sans réécrire l'item."""
    return effective_organisation_key(item.Organisation_Raw, item.Organisation_Key)


def _ordered_pair(left: Item, right: Item) -> tuple[Item, Item]:
    return tuple(sorted(
        (left, right),
        key=lambda item: (
            item.best_date,
            item.Source_ID,
            item.Source_Item_ID,
            item.Item_ID,
            item.URL,
        ),
    ))  # type: ignore[return-value]


def _days_apart(left: Item, right: Item) -> int | None:
    left_event = date_or_empty(left.Event_Date)
    right_event = date_or_empty(right.Event_Date)
    if left_event and right_event:
        left_date, right_date = left_event, right_event
    else:
        left_date = date_or_empty(left.Published_Date)
        right_date = date_or_empty(right.Published_Date)
    if left_date is None or right_date is None:
        return None
    return abs((left_date - right_date).days)


def _company_id(item: Item, company_ids: dict[str, str]) -> str:
    """Résout l'identifiant déjà validé dans le cache d'enrichissement."""
    return (
        company_ids.get(item.Organisation_Key, "")
        or company_ids.get(_effective_key(item), "")
    )


def find_duplicate_candidates(
    items: list[Item],
    max_days: int = config.INCIDENT_GAP_DAYS,
) -> list[DuplicateCandidate]:
    """Retourne des candidats d'audit sans jamais ordonner leur fusion.

    Critères strictement déterministes : sources distinctes, dates à moins de
    `max_days` et inclusion d'une séquence entière de mots d'organisation. La
    menace n'est pas un critère d'identité et aucun mot générique (agence,
    fédération, université, ville...) n'est exclu : ces cas doivent précisément
    rester visibles dans l'audit.

    La fenêtre d'audit suit la fenêtre maximale de la méthode (14 jours par
    défaut), tandis que la fusion automatique faible reste limitée à 3 jours
    dans ``dedup.decide_merge``. Entre J+4 et J+14, on observe sans fusionner.
    """
    candidates: list[DuplicateCandidate] = []
    ordered = sorted(
        items,
        key=lambda item: (
            item.Published_Date,
            item.Source_ID,
            item.Item_ID,
            item.URL,
        ),
    )

    for index, left in enumerate(ordered):
        left_date = date_or_empty(left.Published_Date)
        if not left.Organisation_Key or not left_date:
            continue

        for right in ordered[index + 1:]:
            if left.Source_ID == right.Source_ID:
                continue

            right_date = date_or_empty(right.Published_Date)
            if not right.Organisation_Key or not right_date:
                continue

            days_apart = _days_apart(left, right)
            if days_apart is None:
                continue
            if days_apart > max_days:
                continue

            short, long = sorted(
                (left, right),
                key=lambda item: (
                    len(item.Organisation_Key.split()),
                    len(item.Organisation_Key),
                    item.Organisation_Key,
                ),
            )
            if _contains_word_sequence(long.Organisation_Key, short.Organisation_Key):
                candidates.append(DuplicateCandidate(short, long, days_apart))
            elif _same_concatenated(short.Organisation_Key, long.Organisation_Key):
                candidates.append(DuplicateCandidate(
                    short, long, days_apart, DUPLICATE_CANDIDATE_CONCATENATION
                ))
            elif _same_permutation(short.Organisation_Key, long.Organisation_Key):
                candidates.append(DuplicateCandidate(
                    short, long, days_apart, DUPLICATE_CANDIDATE_PERMUTATION
                ))

    return sorted(
        candidates,
        key=lambda candidate: (
            candidate.short.Organisation_Key,
            candidate.long.Organisation_Key,
            candidate.days_apart,
            candidate.short.Source_ID,
            candidate.long.Source_ID,
        ),
    )


def _add_audit_candidate(
    candidates: dict[tuple[str, str, str], DedupAuditCandidate],
    candidate: DedupAuditCandidate,
) -> None:
    left, right = _ordered_pair(candidate.left, candidate.right)
    normalized = DedupAuditCandidate(
        candidate.risk_type, left, right, candidate.days_apart,
        candidate.reason_code, candidate.company_id,
    )
    key = (normalized.risk_type, left.Item_ID, right.Item_ID)
    existing = candidates.get(key)
    if existing and existing.reason_code == DUPLICATE_CANDIDATE_SHARED_COMPANY_ID:
        return
    candidates[key] = normalized


def _add_lexical_audit_candidates(
    candidates: dict[tuple[str, str, str], DedupAuditCandidate],
    items: list[Item], max_days: int,
) -> None:
    for lexical in find_duplicate_candidates(items, max_days=max_days):
        if _effective_key(lexical.short) == _effective_key(lexical.long):
            continue
        if decide_merge(lexical.short, lexical.long).action != NO_DECISION:
            continue
        _add_audit_candidate(candidates, DedupAuditCandidate(
            RISK_MISSED_DUPLICATE,
            lexical.short,
            lexical.long,
            lexical.days_apart,
            lexical.reason_code,
        ))


def _weak_merge_reason(reason_code: str) -> str:
    return {
        "INCIDENT_MERGE_CANONICAL_NAME": MERGE_REVIEW_WEAK_CANONICAL_NAME,
        "INCIDENT_MERGE_ALIAS": MERGE_REVIEW_WEAK_ALIAS,
        "INCIDENT_MERGE_RANSOMWARE_CORROBORATION": MERGE_REVIEW_RANSOMWARE_CORROBORATION,
    }.get(reason_code, "")


def _add_pair_audit_candidates(
    candidates: dict[tuple[str, str, str], DedupAuditCandidate],
    items: list[Item], company_ids: dict[str, str], max_days: int,
) -> None:
    ordered = sorted(
        items,
        key=lambda item: (
            item.best_date,
            item.Source_ID,
            item.Source_Item_ID,
            item.Item_ID,
            item.URL,
        ),
    )
    for index, left in enumerate(ordered):
        if not left.best_date:
            continue
        for right in ordered[index + 1:]:
            days_apart = _days_apart(left, right)
            if days_apart is None or days_apart > max_days:
                continue

            decision = decide_merge(left, right)
            if (company_ids and decision.action == NO_DECISION
                    and _effective_key(left) != _effective_key(right)):
                left_company = _company_id(left, company_ids)
                right_company = _company_id(right, company_ids)
                if left_company and left_company == right_company:
                    _add_audit_candidate(candidates, DedupAuditCandidate(
                        RISK_MISSED_DUPLICATE,
                        left,
                        right,
                        days_apart,
                        DUPLICATE_CANDIDATE_SHARED_COMPANY_ID,
                        left_company,
                    ))
                continue

            if decision.action != MERGE:
                continue
            if left.Source_ID == right.Source_ID and left.URL and left.URL == right.URL:
                continue
            reason_code = _weak_merge_reason(decision.reason_code)
            if not reason_code:
                continue
            _add_audit_candidate(candidates, DedupAuditCandidate(
                RISK_FALSE_MERGE,
                left,
                right,
                days_apart,
                reason_code,
            ))


def find_audit_candidates(
    items: list[Item],
    company_ids: dict[str, str] | None = None,
    max_days: int = config.INCIDENT_GAP_DAYS,
) -> list[DedupAuditCandidate]:
    """Retourne les risques de doublon manqué ou de fusion faible à revoir.

    ``Company_ID`` reste un signal d'identité d'organisation : il ne suffit
    jamais à affirmer que deux observations décrivent le même incident.
    """
    candidates: dict[tuple[str, str, str], DedupAuditCandidate] = {}
    company_ids = company_ids or {}
    _add_lexical_audit_candidates(candidates, items, max_days)
    _add_pair_audit_candidates(candidates, items, company_ids, max_days)

    return sorted(
        candidates.values(),
        key=lambda candidate: (
            candidate.risk_type,
            candidate.left.best_date,
            candidate.left.Organisation_Key,
            candidate.right.Organisation_Key,
            candidate.left.Source_ID,
            candidate.right.Source_ID,
            candidate.left.Item_ID,
            candidate.right.Item_ID,
        ),
    )


# --------------------------------------------------------------------------
# Filet quotidien LLM (§Lot 1/2) : périmètre restreint, signaux explicites
# --------------------------------------------------------------------------


def _compact(key: str) -> str:
    return key.replace(" ", "")


def _fuzzy_ratio(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    return round(SequenceMatcher(None, a, b).ratio(), 4)


def _comparison(left: str, right: str) -> str:
    left, right = str(left or "").strip(), str(right or "").strip()
    if not left or not right:
        return "MISSING"
    return "MATCH" if searchable(left) == searchable(right) else "CONFLICT"


def _affected_count_comparison(left: dict, right: dict) -> str:
    left_value = str(left.get("Affected_Count") or "").strip()
    right_value = str(right.get("Affected_Count") or "").strip()
    if not left_value or not right_value:
        return "MISSING"
    left_unit = searchable(str(left.get("Affected_Unit") or ""))
    right_unit = searchable(str(right.get("Affected_Unit") or ""))
    if not left_unit or not right_unit:
        return "INCOMPARABLE"
    if left_unit != right_unit:
        return "INCOMPARABLE"
    try:
        left_number, right_number = int(left_value), int(right_value)
    except ValueError:
        return "MATCH" if left_value == right_value else "CONFLICT"
    if left_number == right_number:
        return "MATCH"
    largest = max(abs(left_number), abs(right_number))
    return "MATCH" if largest and abs(left_number - right_number) / largest <= 0.05 else "CONFLICT"


def _data_type_overlap(left: dict, right: dict) -> tuple[float, str]:
    def values(row: dict) -> set[str]:
        try:
            raw = json.loads(row.get("Data_Types_JSON") or "[]")
        except (TypeError, ValueError):
            return set()
        if not isinstance(raw, list):
            return set()
        return {searchable(str(value)) for value in raw if searchable(str(value))}

    left_values, right_values = values(left), values(right)
    if not left_values or not right_values:
        return 0.0, "MISSING"
    overlap = len(left_values & right_values) / len(left_values | right_values)
    # Deux listes disjointes peuvent simplement refléter des articles
    # complémentaires ; l'absence de recouvrement n'est pas une contradiction.
    return round(overlap, 4), "MATCH" if overlap else "INCOMPARABLE"


def fact_comparison(signals: CandidateSignals) -> dict[str, list[str]]:
    """Classe les signaux par sémantique pour le prompt et l'audit."""
    fields = {
        "event_date": signals.event_date_match,
        "threat": signals.threat_match,
        "threat_actor": signals.threat_actor_match,
        "affected_count": signals.affected_count_match,
        "data_types": signals.data_type_match,
        "source_native_id": signals.source_native_id_match,
    }
    return {
        "matched_facts": [name for name, status in fields.items() if status == "MATCH"],
        "conflicting_facts": [name for name, status in fields.items() if status == "CONFLICT"],
        "missing_facts": [name for name, status in fields.items() if status == "MISSING"],
        "incomparable_facts": [name for name, status in fields.items() if status == "INCOMPARABLE"],
    }


def organisation_word_frequency(items: Iterable[Item]) -> Counter[str]:
    """Nombre d'organisations distinctes du corpus qui portent chaque mot."""
    keys = {organisation_key(item.Organisation_Raw) or item.Organisation_Key for item in items}
    return Counter(word for key in keys for word in set(key.split()))


def _shares_distinctive_word(
    left_words: set[str], right_words: set[str], frequency: Mapping[str, int],
) -> bool:
    return any(
        len(word) >= DISTINCTIVE_WORD_MIN_LENGTH
        and 0 < frequency.get(word, 0) <= DISTINCTIVE_WORD_MAX_ORGANISATIONS
        for word in left_words & right_words
    )


def _abbreviated_name(short: str, long_key: str, title: str, initials: str) -> bool:
    """Sigle explicite ou initiales suivies du début du dernier mot."""
    # « Vos Démarches Éco Energy (VD2E) » précise le sigle dans le titre.
    if 3 <= len(short) <= 10 and "(" in title:
        name, _, rest = title.partition("(")
        acronym, closing, _ = rest.partition(")")
        if (closing and acronym.isupper() and acronym.strip().casefold() == short
                and organisation_key(name) == long_key):
            return True
    # « Fédération Française de la randonnée » donne « FFRandonnée »,
    # « Fédération Française de Motocyclisme » donne « FFMOTO ».
    last = long_key.rsplit(" ", 1)[-1]
    prefix = initials[:-1]
    return (len(prefix) >= 2 and len(short) >= len(prefix) + 4
            and (prefix + last).startswith(short))


def compute_candidate_signals(
    left: Item,
    right: Item,
    *,
    company_ids: dict[str, str] | None = None,
    victim_websites: dict[str, str] | None = None,
    facts_by_item: dict[str, dict] | None = None,
    word_frequency: Mapping[str, int] | None = None,
) -> CandidateSignals:
    """Calcule les indices de rapprochement d'une paire, sans autoriser de fusion.

    Le fuzzy est comparé à la fois entre les deux formes compactes et entre
    chaque forme compacte et l'acronyme déterministe de l'autre libellé : cela
    permet de retrouver des cas réels (« DGFiP » vs le nom complet) où la
    similarité brute des deux chaînes serait trop faible pour être utile,
    sans jamais transformer ce score en preuve d'identité.
    """
    company_ids = company_ids or {}
    victim_websites = victim_websites or {}
    facts_by_item = facts_by_item or {}

    left_key = organisation_key(left.Organisation_Raw) or left.Organisation_Key
    right_key = organisation_key(right.Organisation_Raw) or right.Organisation_Key
    left_compact, right_compact = _compact(left_key), _compact(right_key)
    left_acronym = organisation_acronym(left.Organisation_Raw).lower()
    right_acronym = organisation_acronym(right.Organisation_Raw).lower()

    exact_key = bool(left_key) and left_key == right_key
    compact_match = _same_concatenated(left_key, right_key)
    token_permutation = _same_permutation(left_key, right_key)
    short, long = sorted((left_key, right_key), key=len)
    containment = _contains_word_sequence(long, short)
    left_tokens = set(left_key.split())
    right_tokens = set(right_key.split())
    acronym_match = bool(left_acronym and right_acronym) and (
        left_compact == right_acronym
        or right_compact == left_acronym
        or (3 <= len(right_acronym) <= 10 and right_acronym in left_tokens)
        or (3 <= len(left_acronym) <= 10 and left_acronym in right_tokens)
        or _abbreviated_name(left_compact, right_key, right.Title, right_acronym)
        or _abbreviated_name(right_compact, left_key, left.Title, left_acronym)
    )

    left_company = company_ids.get(left.Organisation_Key, "") or company_ids.get(left_key, "")
    right_company = company_ids.get(right.Organisation_Key, "") or company_ids.get(right_key, "")
    shared_company_id = bool(left_company) and left_company == right_company

    left_site = (victim_websites.get(left.Item_ID, "") or "").strip().lower()
    right_site = (victim_websites.get(right.Item_ID, "") or "").strip().lower()
    shared_victim_domain = bool(left_site) and left_site == right_site

    fuzzy_score = max(
        _fuzzy_ratio(left_compact, right_compact),
        _fuzzy_ratio(left_compact, right_acronym),
        _fuzzy_ratio(right_compact, left_acronym),
    )
    organisation_similarity = _fuzzy_ratio(left_compact, right_compact)
    left_published = date_or_empty(left.Published_Date)
    right_published = date_or_empty(right.Published_Date)
    publication_days = (
        abs((left_published - right_published).days)
        if left_published is not None and right_published is not None else None
    )
    left_facts = facts_by_item.get(left.Item_ID, {})
    right_facts = facts_by_item.get(right.Item_ID, {})
    event_date_match = _comparison(left.Event_Date, right.Event_Date)
    known_threats = {"", config.THREAT_UNKNOWN}
    threat_match = (
        "MISSING" if left.Threat in known_threats or right.Threat in known_threats
        else "MATCH" if left.Threat == right.Threat else "CONFLICT"
    )
    threat_actor_match = _comparison(
        str(left_facts.get("Threat_Actor") or ""),
        str(right_facts.get("Threat_Actor") or ""),
    )
    data_type_overlap, data_type_match = _data_type_overlap(left_facts, right_facts)
    native_match = "MISSING"
    if left.Source_ID == right.Source_ID and left.Source_Item_ID and right.Source_Item_ID:
        native_match = "MATCH" if left.Source_Item_ID == right.Source_Item_ID else "CONFLICT"

    return CandidateSignals(
        exact_key=exact_key,
        compact_match=compact_match,
        token_permutation=token_permutation,
        containment=containment,
        acronym_match=acronym_match,
        shared_company_id=shared_company_id,
        shared_victim_domain=shared_victim_domain,
        fuzzy_score=fuzzy_score,
        organisation_exact=exact_key,
        organisation_similarity=organisation_similarity,
        publication_days_apart=publication_days if publication_days is not None else -1,
        event_date_match=event_date_match,
        threat_match=threat_match,
        threat_actor_match=threat_actor_match,
        affected_count_match=_affected_count_comparison(left_facts, right_facts),
        data_type_overlap=data_type_overlap,
        data_type_match=data_type_match,
        source_pair="|".join(sorted((left.Source_ID, right.Source_ID))),
        source_native_id_match=native_match,
        distinctive_word=_shares_distinctive_word(left_tokens, right_tokens, word_frequency or {}),
    )


def signal_rank(signals: CandidateSignals) -> tuple:
    """Identité étayée, puis piste sur le nom, puis simple ressemblance de lettres."""
    identity = any((signals.organisation_exact, signals.compact_match,
                    signals.token_permutation, signals.shared_company_id,
                    signals.shared_victim_domain, signals.organisation_similarity >= 0.95))
    tier = 0 if identity else 1 if signals.identity_lead else 2
    return (tier, -signals.strong_signal_count, -signals.fuzzy_score)


def mergeable_in_time(left: Item, right: Item) -> bool:
    """Vrai si un verdict SAME pourrait encore réunir ces deux observations.

    `dedup_ai_validation` refuse toute fusion au-delà de cette fenêtre : payer
    une revue pour une telle paire ne peut supprimer aucun doublon.
    """
    days = _days_apart(left, right)
    return days is not None and days <= config.INCIDENT_GAP_DAYS


#: « BRED Banque Populaire / clients à La Réunion » : la veille régionale nomme
#: après un séparateur la part locale d'un incident national.
_LOCAL_SHARE = re.compile(r"\s[/—–-]\s.*\b(?:réunion|mayotte|974|976)\b", re.IGNORECASE)
_REGIONAL_LOCATIONS = frozenset({config.LOC_REUNION, config.LOC_MAYOTTE})


def local_share_of_national(left: Item, right: Item) -> bool:
    """Vrai si l'une des fiches suit la part locale de l'incident que l'autre décrit.

    Les réunir publierait l'incident national comme un incident confirmé à La
    Réunion ou à Mayotte et ferait disparaître la réserve de la veille.
    """
    return any(
        local.Source_ID == PREFERRED_ENRICHMENT_SOURCE != other.Source_ID
        and other.Location not in _REGIONAL_LOCATIONS
        and _LOCAL_SHARE.search(local.Organisation_Raw or "")
        for local, other in ((left, right), (right, left))
    )


def distinct_scopes(left: Item, right: Item) -> bool:
    """Les volets territoriaux d'un même événement restent des fiches distinctes."""
    return local_share_of_national(left, right) or different_branches(
        left.Organisation_Key, right.Organisation_Key,
    )


def mergeable(left: Item, right: Item) -> bool:
    """Vrai si un verdict SAME peut et doit réunir ces deux observations."""
    return mergeable_in_time(left, right) and not distinct_scopes(left, right)


def worth_waiting(left: Item, right: Item, signals: CandidateSignals | None) -> bool:
    """Vrai si une paire non revue mérite de rester en file jusqu'au prochain run."""
    return mergeable(left, right) and (signals is None or signals.identity_lead)


def recency(candidate: DedupAuditCandidate) -> int:
    """Jour de la publication la plus récente de la paire, comparable entre paires."""
    published = (date_or_empty(item.Published_Date) for item in (candidate.left, candidate.right))
    return max((day.toordinal() for day in published if day is not None), default=0)


def find_daily_llm_candidates(
    new_or_updated_items: list[Item],
    historical_items: list[Item],
    *,
    company_ids: dict[str, str] | None = None,
    victim_websites: dict[str, str] | None = None,
    facts_by_item: dict[str, dict] | None = None,
    max_candidates_per_item: int = DAILY_LLM_MAX_CANDIDATES_PER_ITEM,
    deferred: list[DedupAuditCandidate] | None = None,
    word_frequency: Mapping[str, int] | None = None,
    mergeable_only: bool = False,
    excluded_pairs: set[str] | None = None,
) -> list[DedupAuditCandidate]:
    """Périmètre quotidien restreint (§Lot 2) : nouveaux/rafraîchis × historique.

    Le LLM intervient uniquement après le déterministe, sur les paires que ce
    dernier a laissées séparées. Il ne recontrôle donc pas les fusions déjà
    faites. La fonction ne compare jamais toute la base à elle-même : seulement
    le petit ensemble d'items nouveaux ou rafraîchis dans la fenêtre MAJ contre
    le corpus existant (et entre eux). Le classement est déterministe et borné
    à ``max_candidates_per_item`` candidats par nouvel item. Avec
    ``mergeable_only``, on écarte avant le classement les paires hors fenêtre,
    les périmètres territoriaux distincts et les noms sans piste d'identité.
    """
    company_ids = company_ids or {}
    victim_websites = victim_websites or {}

    scope_ids = {item.Item_ID for item in new_or_updated_items if item.Item_ID}
    corpus = {item.Item_ID: item for item in historical_items if item.Item_ID}
    corpus.update({item.Item_ID: item for item in new_or_updated_items if item.Item_ID})
    if word_frequency is None:
        word_frequency = organisation_word_frequency(corpus.values())

    scope_ordered = sorted(
        (item for item in new_or_updated_items if item.Item_ID),
        key=lambda item: item.Item_ID,
    )
    seen_pairs: set[tuple[str, str]] = set()
    selected: list[DedupAuditCandidate] = []

    for scope_item in scope_ordered:
        ranked: list[tuple[tuple, DedupAuditCandidate]] = []
        for other_id, other in corpus.items():
            if other_id == scope_item.Item_ID:
                continue
            # Une paire de deux items du périmètre du jour n'est évaluée qu'une
            # fois, quel que soit l'ordre de traitement.
            if other_id in scope_ids and other_id < scope_item.Item_ID:
                continue
            pair_key = tuple(sorted((scope_item.Item_ID, other_id)))
            if pair_key in seen_pairs:
                continue
            if excluded_pairs and incident_dedup.pair_key(*pair_key) in excluded_pairs:
                continue
            left, right = _ordered_pair(scope_item, other)
            if mergeable_only and not mergeable(left, right):
                continue
            deterministic = decide_merge(left, right)
            if deterministic.action != NO_DECISION and deterministic.reason_code != "INCIDENT_KEEP_TIME_GAP":
                # Une fusion ou un veto déjà tranché reste déterministe. Le LLM
                # sert seulement de filet pour les doublons non détectés.
                continue
            signals = compute_candidate_signals(
                left, right, company_ids=company_ids, victim_websites=victim_websites,
                facts_by_item=facts_by_item, word_frequency=word_frequency,
            )
            if not signals.any_signal or (mergeable_only and not signals.identity_lead):
                continue
            days = _days_apart(left, right)
            if (deterministic.reason_code == "INCIDENT_KEEP_TIME_GAP"
                    and days is not None and days > config.INCIDENT_GAP_DAYS):
                continue
            candidate = DedupAuditCandidate(
                RISK_MISSED_DUPLICATE,
                left,
                right,
                days if days is not None else -1,
                DUPLICATE_CANDIDATE_DAILY_LLM,
                company_ids.get(left.Organisation_Key, "") or company_ids.get(right.Organisation_Key, ""),
                signals,
            )
            ranked.append((
                signal_rank(signals)
                + (abs(candidate.days_apart), left.Item_ID, right.Item_ID),
                candidate,
            ))

        ranked.sort(key=lambda pair: pair[0])
        if deferred is not None:
            deferred.extend(candidate for _, candidate in ranked[max_candidates_per_item:])
        for _, candidate in ranked[:max_candidates_per_item]:
            pair_key = tuple(sorted((candidate.left.Item_ID, candidate.right.Item_ID)))
            if pair_key in seen_pairs:
                continue
            seen_pairs.add(pair_key)
            selected.append(candidate)

    return sorted(
        selected,
        key=lambda candidate: (candidate.left.Item_ID, candidate.right.Item_ID),
    )


def dedup_identity_benchmark(cases: list[dict]) -> dict:
    """Mesure `known_duplicate_recall` / `known_nonduplicate_false_merge_count`
    sur le corpus de régression (§Lot 0/16), sans aucun appel réseau.

    Chaque cas est un nom d'organisation seul (``left``/``right``), pas un
    item réel : ce benchmark qualifie la couverture du moteur déterministe
    (aliases, identités territoriales, registre) et de la génération de
    candidats, indépendamment de toute décision LLM effective. Pour une
    paire positive, la « couverture » est satisfaite si le moteur
    déterministe unifie déjà les deux libellés, ou si le filet quotidien
    produirait au moins un candidat à challenger (c'est-à-dire que le
    système *peut* la résoudre, même sans avoir encore appelé le LLM). Pour
    une paire négative, tout rapprochement déterministe déjà effectif est un
    faux positif d'identité — la seule mesure exigée bloquante (§Lot 16) :
    ``known_nonduplicate_false_merge_count == 0``.
    """
    from .org_identity import effective_organisation_key

    recall_hits = 0
    recall_total = 0
    false_merges: list[str] = []

    for case in cases:
        left_raw, right_raw = case.get("left", ""), case.get("right", "")
        case_id = case.get("case_id", f"{left_raw}|{right_raw}")
        left_key = effective_organisation_key(left_raw)
        right_key = effective_organisation_key(right_raw)
        already_unified = bool(left_key) and left_key == right_key

        if case.get("same_organisation"):
            recall_total += 1
            if already_unified:
                recall_hits += 1
            else:
                left_item = Item(Item_ID="BENCH-L", Organisation_Raw=left_raw, Organisation_Key=organisation_key(left_raw))
                right_item = Item(Item_ID="BENCH-R", Organisation_Raw=right_raw, Organisation_Key=organisation_key(right_raw))
                if find_daily_llm_candidates([left_item], [left_item, right_item]):
                    recall_hits += 1
        elif already_unified:
            false_merges.append(case_id)

    return {
        "candidate_coverage_hits": recall_hits,
        "candidate_coverage_total": recall_total,
        "candidate_coverage_pct": round(100.0 * recall_hits / recall_total, 2) if recall_total else 100.0,
        "metric_scope": "candidate_generation_only_not_completed_merges",
        "known_duplicate_recall_hits": recall_hits,
        "known_duplicate_recall_total": recall_total,
        "known_duplicate_recall_pct": (
            round(100.0 * recall_hits / recall_total, 2) if recall_total else 100.0
        ),
        "known_nonduplicate_false_merge_count": len(false_merges),
        "known_nonduplicate_false_merge_cases": sorted(false_merges),
    }
