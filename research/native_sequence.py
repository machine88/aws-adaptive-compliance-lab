"""Preserve every planned development sample in a native evidence review ledger."""
from research.catalog import canonical_sha256
from research.native_reconciliation import reconcile_native_evidence
from research.timing import require_sha256


def audit_native_sequence(planned_sample_ids, verified_snapshots, failed_samples, skipped_samples):
    """Account for the whole schedule without carrying source determinations across gaps.

    Inputs:
        planned_sample_ids: Unique sample identifiers in independently reviewed schedule order.
        verified_snapshots: Successful archive-verified snapshots with audited source rows and panels.
        failed_samples: Identifiers whose retained journal evidence records collector failure.
        skipped_samples: Identifiers whose retained journal evidence records a missed start deadline.
    Outputs:
        dict: Ordered per-sample diagnostic panels, archive/panel hashes and slot counts.
            Rejects missing, extra, duplicate or overlapping outcomes and changed panels.
            Performs no IO, ground-truth join, inference, fusion or readiness promotion.
            Caller must first verify the journal, archives and source clocks.
    """
    # Exact accounting prevents failed or skipped slots vanishing from the review population.
    groups = [planned_sample_ids, failed_samples, skipped_samples]
    for identifiers in groups:
        if not isinstance(identifiers, list) or any(not isinstance(value, str) or not value for value in identifiers):
            raise ValueError("Sample identifier lists required")
        if len(set(identifiers)) != len(identifiers):
            raise ValueError("Duplicate sample identifier")
    if not planned_sample_ids or not isinstance(verified_snapshots, list):
        raise ValueError("Nonempty reviewed schedule and snapshot list required")
    successful = {}
    for snapshot in verified_snapshots:
        if not isinstance(snapshot, dict) or set(snapshot) != {"sample_id", "archive_sha256", "normalized", "source_clock_audit", "native_reconciliation"}:
            raise ValueError("Exact verified snapshot projection required")
        identifier = snapshot["sample_id"]
        if not isinstance(identifier, str) or not identifier or identifier in successful:
            raise ValueError("Invalid or duplicate successful sample")
        require_sha256(snapshot["archive_sha256"])
        # Recompute the panel rather than accepting altered conclusions or promoted flags.
        panel = reconcile_native_evidence(snapshot["source_clock_audit"])
        if canonical_sha256(panel) != canonical_sha256(snapshot["native_reconciliation"]):
            raise ValueError("Snapshot reconciliation differs from audited source rows")
        successful[identifier] = (snapshot["archive_sha256"], panel)
    outcomes = list(successful) + failed_samples + skipped_samples
    if len(set(outcomes)) != len(outcomes) or set(outcomes) != set(planned_sample_ids):
        raise ValueError("Each planned sample requires exactly one verified outcome")

    slots = []
    for identifier in planned_sample_ids:
        if identifier in successful:
            archive_hash, panel = successful[identifier]
            slots.append({"sample_id": identifier, "outcome": "verified_snapshot",
                          "archive_sha256": archive_hash, "reconciliation_sha256": canonical_sha256(panel),
                          "controls": panel["controls"]})
        else:
            # Gaps have no substitute controls, including no previous successful reading.
            outcome = "collector_failed" if identifier in failed_samples else "sample_skipped"
            slots.append({"sample_id": identifier, "outcome": outcome, "archive_sha256": None,
                          "reconciliation_sha256": None, "controls": None})
    return {"version": "development-native-sequence-v0.1", "phase": "development",
            "schedule_sha256": canonical_sha256(planned_sample_ids), "slots": slots,
            "counts": {"planned_slots": len(slots), "verified_snapshots": len(successful),
                       "collector_failed": len(failed_samples), "sample_skipped": len(skipped_samples)},
            "count_unit": "scheduled_acquisition_slot_not_independent_experimental_unit",
            "baseline_fusion": "unresolved", "fused_prediction": None,
            "source_freshness_verified": False, "trigger_verified": False,
            "provider_delivery_verified": False, "paired_monitoring_validated": False,
            "ml_ready": False, "formal_trial_authorized": False, "independent_ground_truth_used": False}
