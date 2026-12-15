from backend.app.windows_tests.system_inventory import list_tests, get_test_definition
from backend.app.windows_tests.extended_categories import TEST_DEFINITIONS, RUNNERS

EXPECTED = {"NET":20,"PER":12,"MAL":15,"WEB":12,"COM":8,"MEM":9,"SVC":10,"SEC":14,"TL":10,"EVD":10}

def test_all_remaining_category_counts():
    for category, count in EXPECTED.items():
        rows=[x for x in TEST_DEFINITIONS if x["category"] == category]
        assert len(rows) == count

def test_every_extended_test_has_runner():
    assert len(RUNNERS) == 120
    assert set(RUNNERS) == {x["test_id"] for x in TEST_DEFINITIONS}

def test_ids_are_unique_and_categories_are_read_only():
    ids=[x["test_id"] for x in TEST_DEFINITIONS]
    assert len(ids) == len(set(ids))
    assert all(x["risk"] == "read_only" for x in TEST_DEFINITIONS)

def test_complete_registry_includes_usb_and_all_remaining_categories():
    all_tests=list_tests()
    assert len(all_tests) == 229
    assert {x["category"] for x in all_tests} == {"SYS","ACC","PROC","FILE","REG","EVT","USB",*EXPECTED.keys()}
    assert get_test_definition("EVD-010") is not None
