"""Une alerte renommée reste identifiable sans rapprocher toutes ses victimes."""

from itertools import permutations

import pytest

from cyberwatch.dedup import KEEP_SEPARATE, build_incidents_with_registry, decide_merge, group_components
from cyberwatch.incident_dedup import DIFFERENT, pair_key


def _alert(make_item, org, slug, date, suffix="mx2jcr5p46n2djyvzks"):
    url = f"https://frenchbreaches.test/alertes/{slug}-{suffix}"
    return make_item(source="FRENCHBREACHES", org=org, published=date, url=url, source_item_id=url)


def test_renommage_conserve_toutes_les_sources_et_le_registre(make_item):
    before = _alert(make_item, "MonSiteAssuré", "monsiteassur-entoria", "2026-11-30")
    after = _alert(make_item, "Entoria", "entoria-monsiteassur", "2026-12-01")
    items = [
        before, after,
        make_item(source="BONJOURLAFUITE", org="Entoria", published="2026-11-30", url="https://a"),
        make_item(source="CYBERATTAQUE_ORG", org="Entoria", published="2026-11-30", url="https://b"),
    ]
    assert decide_merge(before, after).reason_code == "INCIDENT_MERGE_SOURCE_ALERT_ID"
    first, registry = build_incidents_with_registry(items)
    assert len(first) == 1
    assert first[0].Organisation == "Entoria"
    assert first[0].Items_Count == 4
    assert set(first[0].Source_URLs.split(" | ")) == {item.URL for item in items}
    for order in permutations(items):
        assert build_incidents_with_registry(list(order), registry) == (first, registry)


def test_renommage_tardif_ne_ponte_pas_deux_incidents(make_item):
    initial = _alert(make_item, "Alpha", "ancien", "2026-11-01")
    update = _alert(make_item, "Beta", "nouveau", "2026-11-16")
    report = make_item(source="CYBERATTAQUE_ORG", org="Alpha", published="2026-11-01")
    assert decide_merge(initial, update).action == KEEP_SEPARATE
    assert sorted(map(len, group_components([report, update, initial]))) == [1, 2]


@pytest.mark.parametrize("conflict", ["event_date", "different"])
def test_renommage_respecte_les_vetos_entre_les_deux_groupes(make_item, conflict):
    before = _alert(make_item, "Alpha", "ancien", "2026-11-01")
    after = _alert(make_item, "Beta", "nouveau", "2026-11-01")
    left = make_item(source="A", org="Alpha", published="2026-11-02", event="2026-10-28")
    right = make_item(source="B", org="Beta", published="2026-11-02")
    decisions = {}
    if conflict == "event_date":
        right.Event_Date = "2026-10-29"
    else:
        decisions[pair_key(left.Item_ID, right.Item_ID)] = DIFFERENT
    components = group_components([before, after, left, right], decisions)
    assert [{item.Item_ID for item in group} for group in components] == [
        {before.Item_ID, left.Item_ID}, {after.Item_ID, right.Item_ID},
    ]


def test_un_mot_long_en_fin_de_slug_ne_vaut_pas_identifiant(make_item):
    left = _alert(make_item, "Alpha", "ancien", "2026-11-01", "cyberattaque")
    right = _alert(make_item, "Alpha", "nouveau", "2026-11-01", "cyberattaque")
    assert decide_merge(left, right).action == KEEP_SEPARATE
    assert len(group_components([left, right])) == 2
