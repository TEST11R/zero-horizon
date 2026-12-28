# Atomic Phase 8 enrollment and event retention

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The signed device claim, capacity spend, identity/generation, immutable
request intent and normal Ship event now share one native allocator-fenced
commit. A varied-key replay of an existing request is explicitly rejected,
including in the local durable compatibility adapter that does not enforce
logical key uniqueness. Event actor records the issuing current human
Master, with the signed device source, resource, connector and read-only
initial scope explicit; no secret or token is stored in the event.
The event uses the existing 100-entry monotonic sequence retention and
recycles the oldest row under the same fence; exact status readback does
not append another event or spend another token.

Actual ERA job_83adb98c828b: one durable fixture, 40 store tests, 77 control
tests passed (2 ignored). Job_a23029f1d3ce: both durable fixtures passed,
including enrollment at full 100-event retention (36.43s), newest exact
event, oldest evicted, no duplicate upon status readback; distinct Ship,
varied-key request replay, read-only authority and revocation verified.
No canonical GRID qualification or live deployment.
