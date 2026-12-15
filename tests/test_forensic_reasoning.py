import unittest

from backend.app.forensic_reasoning import (
    assess_ai_report,
    collect_unique_evidence_references,
    validate_coverage,
)


class ForensicReasoningTests(unittest.TestCase):
    def setUp(self):
        self.ref = {
            "event_id": 4663,
            "event_record_id": "2306881",
            "time_created": "2026-12-10T12:50:48Z",
            "event_xml_sha256": "a" * 64,
        }

    def test_duplicate_evidence_references_are_removed(self):
        observations = [
            {"evidence": [self.ref]},
            {"evidence": [self.ref]},
        ]
        refs, duplicates = collect_unique_evidence_references(observations)
        self.assertEqual(len(refs), 1)
        self.assertEqual(duplicates, 1)

    def test_coverage_statuses_must_match(self):
        collection = {"event_id_status": [{"event_id": 4663, "status": "FOUND"}]}
        analysis = {"event_coverage": [{"event_id": 4663, "status": "NOT_FOUND"}]}
        result = validate_coverage(collection, analysis)
        self.assertEqual(result["status"], "review_required")
        self.assertEqual(result["mismatches"][0]["event_id"], "4663")

    def test_unverified_record_id_is_flagged(self):
        reply = "## Executive Summary\n## Observed Facts\n## Interpretation\n## Alternative Explanations / Gaps\n## Limitations\n## Recommended Next Checks\nEvent Record ID: 9999999"
        result = assess_ai_report(
            reply, "stop", [self.ref], {"status": "consistent"}, 1, 1
        )
        self.assertEqual(result["status"], "review_required")
        self.assertEqual(result["unverified_record_ids_mentioned"], ["9999999"])

    def test_length_finish_reason_marks_report_incomplete(self):
        reply = "## Executive Summary\n## Observed Facts\n## Interpretation\n## Alternative Explanations / Gaps\n## Limitations\n## Recommended Next Checks"
        result = assess_ai_report(
            reply, "length", [self.ref], {"status": "consistent"}, 1, 1
        )
        self.assertEqual(result["completion"], "incomplete")
        self.assertEqual(result["status"], "review_required")

    def test_complete_consistent_report_passes_structural_checks(self):
        reply = "## Executive Summary\n## Observed Facts\n## Interpretation\n## Alternative Explanations / Gaps\n## Limitations\n## Recommended Next Checks\nRecord ID: 2306881"
        result = assess_ai_report(
            reply, "stop", [self.ref], {"status": "consistent"}, 1, 1
        )
        self.assertEqual(result["status"], "checks_passed")
        self.assertEqual(result["unverified_record_ids_mentioned"], [])

    def test_unsupported_cause_for_not_found_is_flagged(self):
        reply = "The absence of Event 4660 is attributable to disabled auditing."
        result = assess_ai_report(
            reply, "stop", [self.ref], {"status": "consistent"}, 1, 1
        )
        self.assertTrue(result["unsupported_absence_causation_flag"])
        self.assertEqual(result["status"], "review_required")

    def test_event_6416_sacl_misattribution_is_flagged(self):
        reply = "Event 6416 was not found because the SACL was not configured."
        result = assess_ai_report(
            reply, "stop", [self.ref], {"status": "consistent"}, 1, 1
        )
        self.assertTrue(result["pnp_sacl_misattribution_flag"])
        self.assertEqual(result["status"], "review_required")


if __name__ == "__main__":
    unittest.main()
