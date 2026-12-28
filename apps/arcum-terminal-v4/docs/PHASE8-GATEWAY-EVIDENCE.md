# Phase 8 Gateway facade

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The Gateway routes provide scoped provider registration in the existing
Ship registry, db-vault credential resolution, current canonical AMF
catalogue projection, explicit declared health-operation test, invoke
using the existing upstream and AI Pilot approval, and exact Master
disable. The legacy local connector is disabled by construction: no
parallel direct provider execution or alternative router is introduced.
Canonical AMF registration and authority are not inferred from the
application binding; absent signed catalogue/health operation, missing
credential, stale pin or denied upstream fails closed.

Dedicated target job_71a767f7399a passed 76 arcum-control tests (2 opt-in
ignored), including exact provider/service/operation and current
catalogue fencing. Actual external provider health/invoke remains
unqualified until the platform supplies the canonical provider and
scoped binding. No live configuration or service modified.
