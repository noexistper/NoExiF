from backend.app.routers.system_info import collect_system_information


def test_system_information_has_required_sections():
    result = collect_system_information()
    assert set(result) == {"collection", "host", "storage", "limitations"}
    assert result["collection"]["status"] == "completed"
    assert result["collection"]["collected_at_utc"].endswith("+00:00")
    assert result["host"]["hostname"]
    assert isinstance(result["storage"]["logical_drives"], list)
    assert result["limitations"]


def test_collector_does_not_claim_forensic_acquisition():
    result = collect_system_information()
    limitations = " ".join(result["limitations"]).lower()
    assert "not a forensic image" in limitations
    assert "prove that files were transferred" in limitations
