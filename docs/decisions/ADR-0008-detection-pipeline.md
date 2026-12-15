# ADR-0008: Detection pipeline

- Status: Accepted (design); implementation from M6
- Date: 2026-12-15
- Details: docs/architecture/DETECTION_PIPELINE.md

## Decision
Ten stages (ingestion → normalisation → validation → enrichment → correlation → detection → confidence →
evidence → alert → optional response), each with a typed contract, bounded queues and explicit,
counted failure behaviour. Findings are evidence-referenced; alerts are aggregated assessments with an
explanation. Response is policy-gated, default "alert only", graduated and audited.

## Alternatives
Rules directly on raw events (no enrichment/correlation) — simpler but cannot express lineage or
multi-signal ransomware logic. Off-host analytics — contradicts local-first and privacy goals.

## Consequences
More types up front; each stage independently testable and benchmarkable.
