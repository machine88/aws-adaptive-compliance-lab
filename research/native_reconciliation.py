"""Reconcile scoped native evidence for development review without choosing a baseline fusion policy."""
from collections import Counter
from research.catalog import canonical_sha256
from research.timing import require_sha256

# Inputs are normalized source statuses; outputs describe agreement, never research classifications.
DECISIONS = {"config": {"COMPLIANT": "compliant", "NON_COMPLIANT": "noncompliant"},
             "securityhub_cspm": {"PASSED": "compliant", "FAILED": "noncompliant"}}
CONTROLS = ("S3.5", "S3.8")
CLOCK_DISPOSITIONS = {"within_window", "source_before_window", "late_receipt", "missing_clock",
                      "invalid_clock", "inconsistent_clocks"}


def reconcile_native_evidence(audited_rows):
    """Expose source agreement, missingness and conflicts after scoped archive and clock checks.

    Inputs:
        audited_rows: Label-free source_clock_audit rows from verified native snapshots.
            The caller must verify archive scope and clocks before passing this projection.
    Outputs:
        dict: Per-control/source status counts, excluded-clock reasons, duplicate counts,
            evidence hashes and agreement diagnostics. Writes nothing, makes no AWS call,
            selects no newest row, joins no ground truth and never releases a fused prediction.
    """
    if not isinstance(audited_rows, list):
        raise ValueError("Audited native row list required")
    permitted = {"source", "target", "status", "clock_disposition", "evidence_sha256",
                 "source_observed_at", "detected_at", "provider_updated_at", "recorded_at"}
    groups = {(control, source): [] for control in CONTROLS for source in DECISIONS}
    for row in audited_rows:
        if not isinstance(row, dict) or row.get("source") not in DECISIONS or row.get("target") not in CONTROLS:
            raise ValueError("Unsupported native source or control")
        if "status" not in row or set(row) - permitted:
            raise ValueError("Unexpected native row fields or missing status")
        if row.get("clock_disposition") not in CLOCK_DISPOSITIONS:
            raise ValueError("Native clock audit disposition required")
        if row.get("status") is not None and not isinstance(row["status"], str):
            raise ValueError("Native status must be a string or missing")
        require_sha256(row.get("evidence_sha256"))
        groups[(row["target"], row["source"])].append(row)

    controls = []
    for control in CONTROLS:
        sources, meanings = {}, []
        for source, allowed in DECISIONS.items():
            rows = groups[(control, source)]
            # Exact duplicate rows remain counted but cannot multiply the evidence considered.
            unique = {canonical_sha256(row): row for row in rows}
            timely = [row for row in unique.values() if row["clock_disposition"] == "within_window"]
            counts = Counter(row["status"] for row in timely)
            known = {allowed[status] for status in counts if status in allowed}
            if not rows:
                disposition = "no_rows"
            elif not timely:
                disposition = "no_timely_rows"
            elif any(status not in allowed for status in counts):
                disposition = "nondecision_status_present"
            elif len(known) != 1:
                disposition = "conflicting_timely_statuses"
            else:
                disposition = "consistent_timely_status"
            # Missing or nondecision statuses never become an implicit compliant response.
            meaning = next(iter(known)) if disposition == "consistent_timely_status" else None
            meanings.append(meaning)
            sources[source] = {"disposition": disposition, "row_count": len(rows),
                "unique_row_count": len(unique), "duplicate_row_count": len(rows)-len(unique),
                "timely_status_counts": [{"status": status, "count": counts[status]}
                                          for status in sorted(counts, key=lambda value: (value is not None, value or ""))],
                "excluded_clock_counts": dict(sorted(Counter(row["clock_disposition"] for row in unique.values()
                    if row["clock_disposition"] != "within_window").items())),
                "evidence_sha256": sorted({row["evidence_sha256"] for row in rows})}
        if any(value is None for value in meanings):
            agreement = "incomplete_source_evidence"
        elif len(set(meanings)) != 1:
            agreement = "sources_disagree"
        else:
            agreement = "sources_agree_" + meanings[0]
        controls.append({"target": control, "sources": sources, "agreement": agreement})
    return {"version": "development-native-reconciliation-v0.1", "phase": "development",
            "input_sha256": canonical_sha256(audited_rows), "controls": controls,
            "baseline_fusion": "unresolved", "fused_prediction": None,
            "paired_monitoring_validated": False, "source_freshness_verified": False,
            "trigger_verified": False, "provider_delivery_verified": False,
            "ml_ready": False, "formal_trial_authorized": False, "independent_ground_truth_used": False}
