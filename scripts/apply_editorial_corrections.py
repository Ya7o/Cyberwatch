"""Applique le registre de corrections éditoriales puis reconstruit le site.

Deux modes, un seul chemin de finalisation :

* sans ``--items``, le comportement historique — tout le registre est appliqué,
  le snapshot est recalculé et, avec ``--write``, écrit ;
* avec ``--items``, une **reprise ciblée** : seules les observations nommées, leurs
  faits et leurs incidents peuvent changer. Toute autre observation ou tout autre
  incident qui bougerait sémantiquement fait échouer l'écriture.

La simulation est le défaut dans les deux cas : ``--write`` est explicite. La
reprise ciblée n'utilise pas ``repair_qualifications.py``, qui interdit tout
changement d'identifiant d'incident : une fusion en demande précisément un.

``--identities`` rejoue en plus les passes d'identité déterministes du run
quotidien : libellés réparés, équivalences structurelles et file de revue. Les
doublons déjà publiés se résolvent ainsi sans attendre une collecte.
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cyberwatch import (  # noqa: E402
    dedup, dedup_review, editorial_corrections, enrichment, identity, incident_dedup, org_identity,
    production, site, source_facts, store, structural_identity,
)
from cyberwatch.collectors.cyberattaque_org import repair_existing_identities  # noqa: E402

#: Journal de la réparation, distinct des journaux du run historique : ceux-ci
#: décrivent une collecte, celui-ci décrit une intervention sur son résultat.
REPAIR_REPORT_PATH = store.DATA_DIR / "editorial_repair_report.json"

DEDUP_REVIEW_QUEUE_PATH = store.DATA_DIR / "dedup_review_queue.json"


def _item_rows(items) -> dict[str, dict]:
    return {item.Item_ID: item.to_row() for item in items}


def _incident_rows(incidents) -> dict[str, dict]:
    return {incident.Incident_ID: incident.to_row() for incident in incidents}


def _fact_rows(rows: list[dict]) -> dict[str, dict]:
    return {str(row.get("Item_ID") or ""): dict(row) for row in rows}


def _diff(before: dict[str, dict], after: dict[str, dict]) -> dict[str, dict]:
    """Différences champ par champ, par identifiant, dans les deux sens."""
    out: dict[str, dict] = {}
    for key in sorted(set(before) | set(after)):
        old, new = before.get(key), after.get(key)
        if old == new:
            continue
        if old is None:
            out[key] = {"added": new}
        elif new is None:
            out[key] = {"removed": old}
        else:
            out[key] = {
                field: {"before": old.get(field, ""), "after": new.get(field, "")}
                for field in sorted(set(old) | set(new))
                if old.get(field, "") != new.get(field, "")
            }
    return out


def _scoped_incidents(incidents, scope: set[str], items_by_incident: dict[str, set[str]]) -> set[str]:
    """Incidents dont au moins une observation appartient au périmètre."""
    return {
        incident.Incident_ID
        for incident in incidents
        if items_by_incident.get(incident.Incident_ID, set()) & scope
    }


def _items_by_incident(items, incidents) -> dict[str, set[str]]:
    """Rattache chaque observation à son incident par ses URL de sources."""
    item_by_url = {item.URL: item.Item_ID for item in items if item.URL}
    out: dict[str, set[str]] = {}
    for incident in incidents:
        members = {
            item_by_url[url.strip()]
            for url in str(incident.Source_URLs or "").split(" | ")
            if url.strip() in item_by_url
        }
        out[incident.Incident_ID] = members
    return out


def _redirects(registry: list[dict]) -> dict[str, str]:
    return {
        str(row.get("Incident_ID") or ""): str(row.get("Redirect_To") or "")
        for row in registry
        if str(row.get("Redirect_To") or "")
    }


def _reconcile_dedup_queue(groups: list[set[str]], excluded: set[str]) -> list[str]:
    """Retire de la file de revue les paires que la fusion vient de résoudre.

    Les demandes réellement non résolues sont conservées : une reprise ciblée
    ne vide pas la file, elle en retire seulement ce qu'elle a traité.
    """
    try:
        rows = json.loads(DEDUP_REVIEW_QUEUE_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return []
    if not isinstance(rows, list):
        return []
    membership = {item: index for index, group in enumerate(groups) for item in group}

    def settled(left: str, right: str) -> bool:
        if left in excluded or right in excluded:
            return True
        return left in membership and membership[left] == membership.get(right)

    resolved = [
        row for row in rows
        if isinstance(row, dict)
        and settled(row.get("left", ""), row.get("right", ""))
    ]
    if not resolved:
        return []
    kept = [row for row in rows if row not in resolved]
    temporary = DEDUP_REVIEW_QUEUE_PATH.with_suffix(".tmp")
    temporary.write_text(json.dumps(kept, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(DEDUP_REVIEW_QUEUE_PATH)
    return [str(row.get("pair_key") or "") for row in resolved]


def _parse_scope(values: list[str] | None) -> set[str]:
    scope: set[str] = set()
    for value in values or ():
        scope.update(token.strip() for token in value.split(",") if token.strip())
    return scope


def _guard(summary: dict, scope: set[str], out_of_scope: dict) -> list[str]:
    problems: list[str] = []
    if out_of_scope["items"]:
        problems.append(
            "observations hors périmètre modifiées : "
            + ", ".join(sorted(out_of_scope["items"]))
        )
    if out_of_scope["incidents"]:
        problems.append(
            "incidents hors périmètre modifiés : "
            + ", ".join(sorted(out_of_scope["incidents"]))
        )
    missing = sorted(scope - set(summary["known_items"]) - editorial_corrections.excluded_item_ids())
    if missing:
        problems.append("observations absentes du snapshot : " + ", ".join(missing))
    return problems


def _replay_identities(items, rows: list[dict]) -> tuple[list, list[dict], list[str]]:
    """Répare les libellés puis complète le registre, dans l'ordre du run quotidien."""
    repaired, _ = repair_existing_identities(items, editorial_tails_only=True)
    editorial_corrections.apply_items(repaired, fields={"Organisation_Raw", "Organisation_Key"})
    rows, problems = structural_identity.extend_registry(repaired, rows)
    return repaired, rows, problems


def _purge_dedup_queue(items, decisions: dict[str, str], facts: list[dict]) -> int:
    """Remet la file aux critères courants ; renvoie le nombre de paires retirées."""
    rows = dedup_review.load(DEDUP_REVIEW_QUEUE_PATH)
    kept = dedup_review.reconcile(
        rows, items, decisions,
        facts_by_item={row["Item_ID"]: row for row in facts},
        victim_websites={row["Item_ID"]: row["Victim_Website"] for row in facts
                         if row.get("Victim_Website")},
    )
    temporary = DEDUP_REVIEW_QUEUE_PATH.with_suffix(".tmp")
    temporary.write_text(json.dumps(kept, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(DEDUP_REVIEW_QUEUE_PATH)
    return len(rows) - len(kept)


def _write_snapshot(
    report, facts: list[dict], identity_rows: list[dict], snapshot: dict, summary: dict,
    *, registry_before: list[dict], scope: set[str], excluded: set[str], identities: bool,
) -> None:
    """Écrit le snapshot, réconcilie la file de revue et reconstruit le site."""
    store.save_source_facts(facts)
    store.save_items(report.items)
    store.save_incidents(report.incidents)
    store.save_incident_id_registry(report.incident_id_registry)
    # Une reprise du même run conserve le secteur antérieur à la collecte.
    previous = {row["Item_ID"]: row for row in store.load_sector_resolution()}
    for row in report.sector_resolution_rows:
        old = previous.get(row["Item_ID"])
        if old and old["Run_ID"] == row["Run_ID"]:
            row["Previous_Sector"] = old["Previous_Sector"]
    store.save_sector_resolution(report.sector_resolution_rows)
    if identities:
        store.save_organisation_identity_registry_rows(identity_rows)
    snapshot.update(
        Items_Count=len(report.items),
        Incidents_Count=len(report.incidents),
        Items_Hash=identity.items_hash(report.items),
        Incidents_Hash=identity.incidents_hash(report.incidents),
    )
    decisions = incident_dedup.decision_map(store.load_incident_dedup_registry())
    touched = scope or set(summary["changes"]["items"]) | {
        row["Anchor_Item_ID"] for row in registry_before if row["Incident_ID"] in summary["new_redirects"]
    }
    groups = [
        {item.Item_ID for item in group}
        for group in dedup.group_components(report.items, decisions)
        if any(item.Item_ID in touched for item in group)
    ]
    summary["dedup_pairs_reconciled"] = _reconcile_dedup_queue(groups, excluded)
    if identities:
        summary["dedup_pairs_purged"] = _purge_dedup_queue(report.items, decisions, facts)
    # La télémétrie de la collecte reste historique. Mémoriser les compteurs
    # recalculés évite de relancer l’audit des paires à chaque build du site.
    queue = (json.loads(DEDUP_REVIEW_QUEUE_PATH.read_text(encoding="utf-8"))
             if DEDUP_REVIEW_QUEUE_PATH.exists() else [])
    snapshot["Editorial_Dedup"] = production.dedup_quality_counts(
        report.items, dedup_review_rows=queue,
        incident_decision_rows=store.load_incident_dedup_registry(),
    )
    store.save_snapshot(snapshot)
    site.build()
    summary["written"] = True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true",
                        help="Écrit le snapshot et le site après validation")
    parser.add_argument("--items", action="append", default=[],
                        help="Périmètre explicite d'Item_ID (répétable ou séparé par des virgules)")
    parser.add_argument("--report", default="",
                        help="Chemin du rapport détaillé ; par défaut data/editorial_repair_report.json")
    parser.add_argument("--identities", action="store_true",
                        help="Rejoue aussi les passes d'identité déterministes du run quotidien")
    args = parser.parse_args(argv)
    scope = _parse_scope(args.items)
    if scope and args.identities:
        parser.error("--identities porte sur tout le corpus : incompatible avec --items")

    # --- état de départ -----------------------------------------------------
    items_before = store.load_items()
    incidents_before = store.load_incidents()
    facts_before = store.load_source_facts()
    registry_before = store.load_incident_id_registry()
    snapshot = store.load_snapshot()

    before = {
        "items": _item_rows(items_before),
        "incidents": _incident_rows(incidents_before),
        "facts": _fact_rows(facts_before),
        "redirects": _redirects(registry_before),
    }

    # --- application des corrections ciblées --------------------------------
    excluded = editorial_corrections.excluded_item_ids() & set(before["items"])
    retained = [item for item in items_before if item.Item_ID not in excluded]
    retained_facts = [row for row in facts_before if row.get("Item_ID") not in excluded]
    facts, corrected_facts = source_facts.sanitize_source_facts(copy.deepcopy(retained_facts))
    items = copy.deepcopy(retained)
    identity_rows = store.load_organisation_identity_registry_rows()
    identity_problems: list[str] = []
    if args.identities:
        items, identity_rows, identity_problems = _replay_identities(items, identity_rows)
    with org_identity.applied_registry(identity_rows):
        report = enrichment.finalize_snapshot(
            items,
            facts,
            run_id=str(snapshot.get("Run_ID") or "EDITORIAL-CORRECTION"),
            as_of=str(snapshot.get("As_Of") or snapshot.get("as_of")
                      or dt.datetime.now(dt.UTC).isoformat()),
        )

    after = {
        "items": _item_rows(report.items),
        "incidents": _incident_rows(report.incidents),
        "facts": _fact_rows(facts),
        "redirects": _redirects(report.incident_id_registry),
    }

    changes = {section: _diff(before[section], after[section])
               for section in ("items", "incidents", "facts")}
    new_redirects = {
        incident: target for incident, target in after["redirects"].items()
        if before["redirects"].get(incident) != target
    }

    summary = {
        "scope": sorted(scope),
        "known_items": sorted(before["items"]),
        "corrected_source_facts": corrected_facts,
        "items_before": len(items_before),
        "items_after": len(report.items),
        "incidents_before": len(incidents_before),
        "incidents_after": len(report.incidents),
        "changed_items": sorted(changes["items"]),
        "changed_incidents": sorted(changes["incidents"]),
        "changed_source_facts": sorted(changes["facts"]),
        "new_redirects": new_redirects,
        "identity_problems": identity_problems,
        "changes": changes,
    }

    problems: list[str] = []
    if scope:
        members = _items_by_incident(items_before, incidents_before)
        # Une URL peut être citée par plusieurs observations, ou être masquée
        # dans la publication. Les ancres attestent aussi de l'appartenance.
        for row in registry_before:
            members.setdefault(row["Incident_ID"], set()).add(row["Anchor_Item_ID"])
        scoped_incidents = _scoped_incidents(incidents_before, scope, members)
        # Un incident qui disparaît en redirigeant vers un incident du périmètre
        # est le résultat attendu d'une fusion, pas une dérive hors périmètre.
        allowed_incidents = scoped_incidents | set(new_redirects) | set(new_redirects.values())
        out_of_scope = {
            "items": set(changes["items"]) - scope,
            "incidents": set(changes["incidents"]) - allowed_incidents,
        }
        problems = _guard(summary, scope, out_of_scope)
        summary["out_of_scope"] = {key: sorted(value) for key, value in out_of_scope.items()}

    summary["problems"] = problems
    summary["written"] = False

    if problems:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        print("ÉCRITURE REFUSÉE : " + " ; ".join(problems), file=sys.stderr)
        return 1

    if args.write:
        with org_identity.applied_registry(identity_rows):
            _write_snapshot(
                report, facts, identity_rows, snapshot, summary,
                registry_before=registry_before, scope=scope, excluded=excluded,
                identities=args.identities,
            )

    path = Path(args.report) if args.report else REPAIR_REPORT_PATH
    store.write_json(path, {
        "generated_at": dt.datetime.now(dt.UTC).isoformat(),
        "run_id": str(snapshot.get("Run_ID") or ""),
        **{key: value for key, value in summary.items() if key != "known_items"},
    })
    printable = {key: value for key, value in summary.items()
                 if key not in {"changes", "known_items"}}
    print(json.dumps(printable, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
