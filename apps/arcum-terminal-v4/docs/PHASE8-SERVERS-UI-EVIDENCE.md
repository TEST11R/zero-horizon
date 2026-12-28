# Bulk enrollment UI and private installer prompt

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Actual ERA Chromium job_9ac62cb870d3 passed using the available lab cached
browser executable and intercepted synthetic API responses. The new bulk
control appears only in Servers/Inventory for a Master. It validates count
1–100, offers a bounded TTL, expects the current Ship, keeps the token
separate from the HTTPS installer command, and clears credentials on page
change, close, expiry, or session reload. Pilot and Marketplace/Gateway
controls cannot issue via this UI; the server independently validates
current role and expected Ship. Old per-device enrollment is preserved.

The installer now accepts the interactive token on stdin with terminal echo
temporarily disabled and restored, or the existing noninteractive stdin.
Actual job_f2e5cd760da9 passed native control 77 tests (3 ignored) and
the opt-in actual artifact HTTP and shell syntax fixture. These are browser
fixture and native route checks, not real TLS enrollment or timer proof.
