from dataclasses import replace

from cyberwatch import dedup, editorial_corrections, enrichment, identity, runner, store


def test_recollect_renamed_observations(tmp_path):
    ids = {"ITM-" + suffix for suffix in (
        "18fa26b228629d47", "cc1c89953d80ce72", "981ed8132fb2c910",
        "2716311794ed2ab4", "dd19a47b52e8b06f",
    )}
    items = [i for i in store.load_items() if i.Item_ID in ids]
    assert len(items) == 5 and sum(bool(i.Source_Item_ID) for i in items) == 1
    rules = editorial_corrections.load()["items"]
    original = []
    for item in items:
        key = rules[item.Item_ID].get("source_organisation_key", "click outils")
        uid = identity.item_id(item.Source_ID, item.Published_Date, key, item.URL, item.Source_Item_ID)
        original.append(replace(item, Item_ID=uid, Organisation_Raw=item.Title, Organisation_Key=key))
    path = tmp_path / "items.csv"
    store.save_items(items, path)
    for _ in range(2):
        merged, added = dedup.merge_items(store.load_items(path), [replace(i) for i in original])
        assert added == 0
        snapshot = enrichment.finalize_snapshot(merged, [])
        assert not runner.pre_export_checks(snapshot.items, snapshot.incidents, [], {"fixture"})
        store.save_items(snapshot.items, path)
        assert {i.Item_ID: i.Organisation_Key for i in store.load_items(path)} == {
            i.Item_ID: i.Organisation_Key for i in items
        }
    raw = next(i for i in items if not i.Source_Item_ID)
    assert identity.check_source_ids([replace(raw, Organisation_Key="incorrect")])[0]
    assert identity.check_source_ids([replace(raw, URL="https://invalid.example")])[0]
