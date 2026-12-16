"""Offline evidence-integrity regressions for native source reconciliation."""
import copy
import unittest
from research.native_reconciliation import reconcile_native_evidence


def row(source="config", status="COMPLIANT", clock="within_window", target="S3.5"):
    """Create a minimal synthetic audited source row without cloud identifiers or labels.

    Inputs:
        source: Config or Security Hub CSPM source name.
        status: Native provider status, including nondecision or missing values.
        clock: Existing native clock-audit disposition.
        target: Selected development control.
    Outputs:
        dict: Synthetic diagnostic input; never a live observation.
    """
    return {"source": source, "target": target, "status": status,
            "clock_disposition": clock, "evidence_sha256": "a"*64}


class ReconciliationTests(unittest.TestCase):
    """Preserve unresolved evidence and false readiness gates in native agreement reporting."""

    def test_agreement_disagreement_and_duplicate_rows_do_not_promote_readiness(self):
        """Expose source agreements and conflicts without inventing a fused prediction.

        Inputs:
            self: Test case using compliant, noncompliant and opposing native source statuses.
        Outputs:
            None: Asserts deterministic results, duplicate accounting, input immutability and closed gates.
        """
        for config, cspm, expected in [("COMPLIANT", "PASSED", "sources_agree_compliant"),
                                      ("NON_COMPLIANT", "FAILED", "sources_agree_noncompliant"),
                                      ("COMPLIANT", "FAILED", "sources_disagree")]:
            rows = [row(status=config), row(status=config), row("securityhub_cspm", cspm)]
            original = copy.deepcopy(rows)
            result = reconcile_native_evidence(rows)
            self.assertEqual(result, reconcile_native_evidence(rows))
            self.assertEqual(rows, original)
            control = result["controls"][0]
            self.assertEqual(control["agreement"], expected)
            self.assertEqual(control["sources"]["config"]["duplicate_row_count"], 1)
            self.assertEqual(control["sources"]["config"]["unique_row_count"], 1)
            self.assertIsNone(result["fused_prediction"])
            for flag in ("paired_monitoring_validated", "source_freshness_verified", "trigger_verified",
                         "provider_delivery_verified", "ml_ready", "formal_trial_authorized", "independent_ground_truth_used"):
                self.assertFalse(result[flag])

    def test_missing_stale_nondecision_and_conflicting_rows_remain_explicit(self):
        """Prevent incomplete or conflicting evidence from silently becoming a determination.

        Inputs:
            self: Test case covering absent sources, all excluded clock reasons, unknown statuses
                and both Config outcomes within one source.
        Outputs:
            None: Asserts explicit reason counts and no agreement for insufficient source evidence.
        """
        for clock in ("source_before_window", "late_receipt", "missing_clock", "invalid_clock", "inconsistent_clocks"):
            result = reconcile_native_evidence([row(clock=clock), row("securityhub_cspm", "PASSED")])
            control = result["controls"][0]
            self.assertEqual(control["agreement"], "incomplete_source_evidence")
            self.assertEqual(control["sources"]["config"]["excluded_clock_counts"], {clock: 1})
        for status in ("WARNING", "NOT_AVAILABLE", None, "unsupported"):
            result = reconcile_native_evidence([row(), row("securityhub_cspm", "PASSED"), row("securityhub_cspm", status)])
            self.assertEqual(result["controls"][0]["sources"]["securityhub_cspm"]["disposition"], "nondecision_status_present")
            self.assertEqual(result["controls"][0]["agreement"], "incomplete_source_evidence")
        result = reconcile_native_evidence([row(), row(status="NON_COMPLIANT"), row("securityhub_cspm", "PASSED")])
        self.assertEqual(result["controls"][0]["sources"]["config"]["disposition"], "conflicting_timely_statuses")
        empty = reconcile_native_evidence([])
        self.assertTrue(all(c["agreement"] == "incomplete_source_evidence" for c in empty["controls"]))
        self.assertEqual(empty["controls"][0]["sources"]["config"]["disposition"], "no_rows")

    def test_unreviewed_scopes_or_missing_clock_audit_are_rejected(self):
        """Refuse malformed diagnostic inputs before any control reconciliation.

        Inputs:
            self: Test case with unsupported source/control, missing audit or invalid evidence hash.
        Outputs:
            None: Asserts invalid input raises ValueError without a partial report.
        """
        for changed in [row(source="other"), row(target="S3.99"), row(clock="unchecked"),
                        {**row(), "evidence_sha256": "invalid"}, {**row(), "status": True}, {**row(), "ground_truth": "compliant"}]:
            with self.assertRaises(ValueError):
                reconcile_native_evidence([changed])
        with self.assertRaises(ValueError):
            reconcile_native_evidence(None)
