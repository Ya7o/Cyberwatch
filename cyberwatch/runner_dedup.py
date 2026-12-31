"""Application des décisions du filet de déduplication quotidien."""

from __future__ import annotations

import json

from . import (
    dedup,
    dedup_ai,
    dedup_review,
    duplicate_audit,
    incident_dedup,
    org_identity,
    structural_identity,
)
from .model import Item


def changed_items(
    items: list[Item], facts: list[dict], previous_items: list[Item], previous_facts: list[dict],
) -> list[Item]:
    """Ignore une simple relecture du snapshot, conserve tout changement métier."""
    def item_values(item: Item) -> dict:
        return {key: value for key, value in item.to_row().items() if key != "Collected_As_Of"}

    def fact_values(row: dict) -> dict:
        values = {key: value for key, value in row.items()
                  if key not in {"Extraction_Method", "Extraction_Version", "Source_Metadata_JSON"}}
        try:
            metadata = json.loads(str(row.get("Source_Metadata_JSON") or "{}"))
        except (TypeError, ValueError):
            metadata = {}
        if isinstance(metadata, dict):
            values["metadata"] = {key: metadata.get(key) for key in (
                "rich_facts", "threat_tentative", "_source_facts_content_hash",
            )}
        return values

    old_items = {item.Item_ID: item_values(item) for item in previous_items}
    old_facts = {str(row.get("Item_ID") or ""): fact_values(row) for row in previous_facts}
    current_facts = {str(row.get("Item_ID") or ""): fact_values(row) for row in facts}
    return [item for item in items if (
        old_items.get(item.Item_ID) != item_values(item)
        or old_facts.get(item.Item_ID) != current_facts.get(item.Item_ID)
    )]


def _fact_indexes(source_fact_rows: list[dict]) -> tuple[dict[str, dict], dict[str, str]]:
    facts_by_item: dict[str, dict] = {}
    victim_websites: dict[str, str] = {}
    for row in source_fact_rows:
        item_id = (row.get("Item_ID") or "").strip()
        if not item_id:
            continue
        facts_by_item[item_id] = row
        website = (row.get("Victim_Website") or "").strip()
        if website:
            victim_websites[item_id] = website
    return facts_by_item, victim_websites


def _validated_proposals(
    candidates: list,
    decisions: dict,
    state: dedup_ai.DedupAiRunState,
) -> tuple[list[dict], list[dict]]:
    candidates_by_id = {dedup_ai.candidate_id(candidate): candidate for candidate in candidates}
    organisation_proposals: list[dict] = []
    incident_proposals: list[dict] = []
    for pair_key, decision in decisions.items():
        candidate = candidates_by_id.get(pair_key)
        if candidate is None:
            continue
        cached_row = state.rows_by_pair.get(pair_key, {})
        input_hash = cached_row.get("Input_Hash", "")
        proposal = dedup_ai.validate_ai_dedup_decision(
            candidate, decision, model=cached_row.get("Model") or state.model, input_hash=input_hash
        )
        incident_proposal = dedup_ai.validate_ai_incident_decision(
            candidate, decision, model=cached_row.get("Model") or state.model, input_hash=input_hash
        )
        # Un alias peut réunir les incidents par leur nom seul. En cas de
        # DIFFERENT, il faut donc que le veto soit lui aussi validé. Une
        # abstention sur l'incident n'autorise toujours aucun nouvel alias.
        if proposal is not None and (
            decision.same_incident == dedup_ai.SAME or incident_proposal is not None
        ):
            organisation_proposals.append(proposal)
        if incident_proposal is not None:
            incident_proposals.append(incident_proposal)
    return organisation_proposals, incident_proposals


def _alias_keys(rows: list[dict[str, str]]) -> set[str]:
    return {
        row.get("Alias_Key", "") for row in rows
        if row.get("Decision") == org_identity.DECISION_SAME
    }


def _daily_candidates(
    state: dedup_ai.DedupAiRunState,
    items: list[Item],
    new_or_updated_items: list[Item],
    facts_by_item: dict[str, dict],
    victim_websites: dict[str, str],
) -> list[duplicate_audit.DedupAuditCandidate]:
    """Paires du jour et reprises de la file, celle-ci étant remise à jour."""
    # Un verdict éditorial DIFFERENT est définitif. Un nouvel avis du
    # modèle ne pourrait que rouvrir la file ou introduire un alias indu.
    manual_vetoes = incident_dedup.decision_map(
        row for row in state.incident_dedup_rows
        if row.get("Model") == incident_dedup.MANUAL_AUDIT_MODEL
        and row.get("Decision") == incident_dedup.DIFFERENT
    )
    state.pending_rows = dedup_review.reconcile(
        state.pending_rows,
        items,
        incident_dedup.decision_map(state.incident_dedup_rows),
        facts_by_item=facts_by_item,
        victim_websites=victim_websites,
    )
    deferred: list[duplicate_audit.DedupAuditCandidate] = []
    candidates = duplicate_audit.find_daily_llm_candidates(
        new_or_updated_items,
        items,
        company_ids={},
        victim_websites=victim_websites,
        facts_by_item=facts_by_item,
        deferred=deferred,
        word_frequency=duplicate_audit.organisation_word_frequency(items),
        mergeable_only=True,
        excluded_pairs=set(manual_vetoes),
    )
    candidate_map = {dedup_ai.candidate_id(c): c for c in candidates}
    for candidate in dedup_review.retry_candidates(
        state.pending_rows, items, limit=state.daily_max_candidates,
        facts_by_item=facts_by_item, victim_websites=victim_websites,
    ):
        candidate_map.setdefault(dedup_ai.candidate_id(candidate), candidate)
    pending = {row["pair_key"]: row for row in state.pending_rows}
    for candidate in deferred:
        key = dedup_ai.candidate_id(candidate)
        if key not in candidate_map and duplicate_audit.worth_waiting(
            candidate.left, candidate.right, candidate.signals,
        ):
            pending.setdefault(key, {"pair_key": key, "left": candidate.left.Item_ID,
                                    "right": candidate.right.Item_ID, "status": "TOP_K_DEFERRED",
                                    "attempts": 0, "first_seen": state.run_id})
    state.pending_rows = list(pending.values())
    return list(candidate_map.values())


def apply_daily_decisions(
    state: dedup_ai.DedupAiRunState,
    items: list[Item],
    new_or_updated_items: list[Item],
    source_fact_rows: list[dict],
) -> list[str]:
    """Challenge, valide puis fusionne les propositions sans persister.

    Les problèmes renvoyés sont à journaliser. Une identité refusée n'écarte
    qu'elle-même : les autres verdicts du jour s'appliquent. Seul un registre
    d'incidents incohérent suspend l'application.
    """
    facts_by_item, victim_websites = _fact_indexes(source_fact_rows)
    known_aliases = _alias_keys(state.organisation_identity_rows)
    # Les variantes d'écriture d'un même nom se résolvent sans LLM : elles ne
    # dépendent donc ni de sa disponibilité, ni de sa capacité.
    state.organisation_identity_rows, problems = structural_identity.extend_registry(
        items, state.organisation_identity_rows
    )
    state.organisation_identity_rows_applied = len(
        _alias_keys(state.organisation_identity_rows) - known_aliases
    )
    with org_identity.applied_registry(state.organisation_identity_rows):
        candidates = _daily_candidates(
            state, items, new_or_updated_items, facts_by_item, victim_websites
        )
        decisions = dedup_ai.challenge_candidates_batch(candidates, facts_by_item, state, {})
        organisation_proposals, incident_proposals = _validated_proposals(
            candidates, decisions, state
        )

    merged_rows, organisation_problems = org_identity.merge_organisation_identity_rows(
        state.organisation_identity_rows,
        org_identity.converge_organisation_identity_rows(
            state.organisation_identity_rows, organisation_proposals
        ),
    )
    problems.extend(organisation_problems)
    existing_incident_rows = state.incident_dedup_rows
    merged_incident_rows, incident_problems = incident_dedup.merge_rows(
        existing_incident_rows,
        incident_proposals,
        current_item_ids={item.Item_ID for item in items if item.Item_ID},
    )
    if incident_problems:
        return [*problems, *incident_problems]

    previous_incidents = {
        row.get("Pair_Key", ""): row for row in existing_incident_rows
    }
    state.organisation_identity_rows_applied = len(_alias_keys(merged_rows) - known_aliases)
    state.incident_decision_rows_applied = sum(
        previous_incidents.get(row["Pair_Key"]) != row for row in merged_incident_rows
    )
    state.organisation_identity_rows = merged_rows
    state.incident_dedup_rows = merged_incident_rows
    with org_identity.applied_registry(merged_rows):
        applied_decisions = incident_dedup.decision_map(merged_incident_rows)
        grouped = {item.Item_ID: n for n, component in enumerate(dedup.group_components(
            items, applied_decisions)) for item in component}
        dedup_review.outcomes(
            state,
            candidates,
            decisions,
            incident_proposals,
            grouped,
            items=items,
            incident_decisions=applied_decisions,
        )
    return problems
