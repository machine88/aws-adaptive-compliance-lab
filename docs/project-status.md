# Project status and remaining work

One approved live development experiment has completed and passed independent local evidence review. It demonstrated a controlled versioning change, a fixed observation window and verified restoration in a dedicated development environment. The implementation had passed 250 Python tests before the live run. Tests and development observations are separate from study results.

## Verified engineering milestone

The expected Enabled → Suspended → Suspended at the window end → Enabled sequence was observed. A full post-state check matched the protected baseline. Independent offline verification checked 72 encrypted records from this one case. Record counts are audit artifacts, not independent experimental units. Point observations do not prove continuous state throughout the interval.

No AI-versus-native comparison was performed. No study model was trained, and pilot and confirmatory research trials remain zero. The result supports the feasibility of the experimental instrument; it does not establish better compliance detection. Private evidence and its review remain outside the public repository. Completion does not authorize another experiment.

## Eight work packages remain open

| Work package | Progress | Remaining work |
| --- | --- | --- |
| Safe experiment runner | One development cycle verified | Closure review, broader integration and instrument validation |
| Monitoring and telemetry | Collection components and offline native clock audit implemented | Validate paired monitoring, attribution and completeness |
| Scenario catalog and protocol | Draft S3 cases and separate expected answers | Six-service coverage, viable learning groups, independent review and freeze |
| Study ML pipeline | Isolation Forest, bounded adaptation and deterministic mapping tested with synthetic inputs | Validate real features, partitions and study-model provenance |
| Statistical design | Proposal requirements traced | R power simulations, justified sample size and analysis verification |
| Pilot | Development findings available | Separately approved instrument-validation pilot |
| Confirmatory study | No collection | Frozen design, approved paired collection and prespecified inference |
| Reporting | Verified development outcome available | Review progress paper; later report comparative findings and limitations |

The next step is a concrete reviewed plan for monitoring validation, alongside catalog, feature and statistical-design work. These packages are unequal and are not a percentage-complete estimate. No final sample size or defensible completion date is established yet. See the [development result](development-versioning-experiment.md) and [proposal traceability](proposal-traceability.md).

The native archive verifier now screens scoped Config and CSPM rows against the declared development window. It preserves pre-window evidence, late receipts, and missing or inconsistent clocks with their dispositions. This is a timing diagnostic. Trigger verification, causal attribution, baseline fusion, and live paired validation remain open.

## Page acquisition timing improvement

The native snapshot collector now records `page_acquisition_started_at` immediately before each SDK paginator advance and `collector_recorded_at` when that advance returns or raises a service error. This interval includes SDK retries and paginator processing; it is not an HTTP wire timestamp, provider evaluation time or proof of detection. Encryption of the preceding page occurs before the next page boundary. Existing non-paginated `request_started_at` semantics and page/item caps are unchanged.

The native verifier checks optional page starts against the enclosing collector invocation and page receipt. Legacy archives without this field remain readable; missing historical clocks are not inferred. Focused offline regression coverage uses a real stubbed SDK paginator for two-page success and a second-page denial, checks the no-extra-fetch page cap, and verifies encrypted capsules with valid and invalid page clocks. These are instrument checks, not new live study observations. All scientific readiness gates remain closed.
