# Optional signed root-filesystem Monitoring tile
AI work, NOT RELEASE, not independently reviewed by a human specialist.

Exact parent efcc0faeb26574462f7a75a0d011ae9cad6b83ed.
Source 8e09ccb934aef02a10e4314dda5e248171edff3d
tree 4d8d09ed8e496dab662ea710985a040675394ef4.

Existing verified AgentHeartbeat disk fields are optional Sample.disk:
total_bytes and available_bytes, signed with the exact observation and
accepted via current Ship/resource/device/generation authority. Agent
measurement uses fixed statvfs("/") only. No measurement, endpoint, probe,
mount selector, binding, signature, freshness, policy or authority changed.
The renderer now shows "Root filesystem (/)" available/total GiB only in
the existing fresh signed observation grid. Missing/malformed/unsafe
integer/zero total/negative or over-total availability returns
"Unavailable"; valid zero free remains a measured zero. Existing earliest
sample/visibility/enrollment expiry removes the whole stale grid. Not /data,
all disks, physical/billable capacity, or a new telemetry source.

Actual focused V8 DOM-stub execution of exact extracted renderer functions
passed five scenario groups: fresh, nine malformed/absent variants,
legitimate zero free, timer expiration removes prior value, and
visibility/enrollment expiry/future denial. Whole renderer asset SHA256
0e299996f787d328998128d3b1f2a510fa079a7ab86d9779edd4ac8110ac77d6;
exact 3101-byte snippet SHA256
444a7b9baad04835253a4de3c6441832e0727cd59590d8738fcf70cc1c84b08f
verified again in V8 before actual execution and on ERA after. The
complete extracted function body, V8 harness/result and source hashes
are preserved. Existing Node bridge-read-test.mjs extended with matching
renderer tests; full Node fixture was NOT run (no JS runtime installed
on ERA). No browser, live service or real hardware measurement claimed.
git diff --check passed; no heavy build.

Private evidence .rootfs-tile-evidence four-member manifest SHA256
d8918cef7ede6cb654951c3df04ad2e3b5aa18197e6d800b3a4242408d100b23.
Separate local source only; no merge, selected signing branch change,
main, publication, deployment, production ANP or live access.
