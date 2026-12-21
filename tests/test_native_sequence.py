"""Regression checks for complete native schedules and explicit acquisition gaps."""
import copy
import unittest
from research.native_reconciliation import reconcile_native_evidence
from research.native_sequence import audit_native_sequence


def snapshot(identifier, status="COMPLIANT"):
    """Build a synthetic verified projection for ledger tests.

    Inputs:
        identifier: Synthetic scheduled sample identifier.
        status: Config status used to distinguish the two synthetic source panels.
    Outputs:
        dict: Label-free projection with a recomputed panel; no live or encrypted evidence.
    """
    rows = [{"source": "config", "target": "S3.5", "status": status,
             "clock_disposition": "within_window", "evidence_sha256": "a"*64}]
    return {"sample_id": identifier, "archive_sha256": "b"*64, "normalized": {},
            "source_clock_audit": rows, "native_reconciliation": reconcile_native_evidence(rows)}


class SequenceTests(unittest.TestCase):
    """Protect scheduled population accounting and diagnostic provenance."""

    def test_mixed_schedule_preserves_gaps_and_order_without_carry_forward(self):
        """Keep failed/skipped slots between successes without borrowing earlier evidence.

        Inputs:
            self: Test case with reversed successful-input order and two acquisition gaps.
        Outputs:
            None: Asserts reviewed ordering, immutable inputs, explicit gaps and closed gates.
        """
        snapshots = [snapshot("end", "NON_COMPLIANT"), snapshot("anchor")]
        original = copy.deepcopy(snapshots)
        result = audit_native_sequence(["anchor", "failed", "skipped", "end"], snapshots, ["failed"], ["skipped"])
        self.assertEqual([s["outcome"] for s in result["slots"]],
                         ["verified_snapshot", "collector_failed", "sample_skipped", "verified_snapshot"])
        self.assertEqual(result["counts"], dict(planned_slots=4, verified_snapshots=2, collector_failed=1, sample_skipped=1))
        self.assertTrue(all(result["slots"][i]["controls"] is None for i in [1, 2]))
        self.assertNotEqual(result["slots"][0]["reconciliation_sha256"], result["slots"][3]["reconciliation_sha256"])
        self.assertEqual(snapshots, original)
        self.assertEqual(result, audit_native_sequence(["anchor", "failed", "skipped", "end"], snapshots, ["failed"], ["skipped"]))
        self.assertIsNone(result["fused_prediction"])
        for flag in ["source_freshness_verified", "trigger_verified", "provider_delivery_verified",
                     "paired_monitoring_validated", "ml_ready", "formal_trial_authorized", "independent_ground_truth_used"]:
            self.assertIs(result[flag], False)
        gaps = audit_native_sequence(["failed", "skipped"], [], ["failed"], ["skipped"])
        self.assertTrue(all(slot["controls"] is None for slot in gaps["slots"]))

    def test_missing_duplicate_extra_and_overlapping_outcomes_are_rejected(self):
        """Reject dropped or multiplied schedule slots before reporting a ledger.

        Inputs:
            self: Test case with incomplete, duplicate, unscheduled and overlapping outcomes.
        Outputs:
            None: Asserts ValueError for every invalid schedule partition.
        """
        for planned, snapshots, failed, skipped in [
            (["a", "b"], [snapshot("a")], [], []), (["a"], [snapshot("a"), snapshot("a")], [], []),
            (["a"], [snapshot("a")], ["a"], []), (["a"], [], ["a"], ["a"]),
            (["a"], [snapshot("extra")], [], []), (["a", "a"], [snapshot("a")], [], []),
            (["a"], [], ["a", "a"], []), ([], [], [], []), ([False], [], [], [])]:
            with self.assertRaises(ValueError):
                audit_native_sequence(planned, snapshots, failed, skipped)

    def test_changed_panel_flags_hashes_or_projection_are_rejected(self):
        """Bind summary controls and flags to recomputed source diagnostics.

        Inputs:
            self: Test case with independently changed panels, hashes or extra label fields.
        Outputs:
            None: Asserts forged conclusions and unexpected data cannot enter a ledger.
        """
        for field, value in [("ml_ready", True), ("fused_prediction", "compliant"), ("controls", [])]:
            changed = snapshot("a")
            changed["native_reconciliation"][field] = value
            with self.assertRaises(ValueError):
                audit_native_sequence(["a"], [changed], [], [])
        for changed in [{**snapshot("a"), "archive_sha256": "bad"},
                        {**snapshot("a"), "ground_truth": "compliant"}]:
            with self.assertRaises(ValueError):
                audit_native_sequence(["a"], [changed], [], [])
