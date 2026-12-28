# Actual independent Arcum Auth and Zero Horizon owner IPC — 2026-12-28

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Zero Horizon base: 31212d84776c2332ebb199574eb5171119b37106.
Mini Horizon V2 pinned to 74595c696b7f85d6a5d31eb18ebefcb93e0baa21
(tree 9e9520e5d6ab9c3198699abf7972a76192d3b4d0).
Standalone Arcum Auth source: 0d425816ea4fe4eeb42d7f67c44417faf472eb4c.
Exact Auth executable SHA-256:
ddffdfaac49504ba8a27614df8a2bcbb0881a8011e8b0bc19831dece9846606b.
Pinned native SSDB executable SHA-256:
ce5cd4d24075b15bf8ed31f5d31f8fbb276b654d89f3cbecfeb65867f7ab5174.

The six AMF, ANP and R2D2 integration manifest/lock pins were updated
together. The actual independent Auth mode extends only the disposable
native test runner. It requires a separately built exact Auth executable
and a new entirely separate native Auth rack. Existing synthetic and
native-in-process modes retain their selectors. The actual Auth process
opens its own owner-provisioned private TLS endpoint and native storage
while the stock Zero Horizon runtime serves its own signed ZHIP owner
and application client routes. No new runtime endpoint or authority was
introduced. No real customer data, production secret or live service used.

## Actual ERA verification

- job_b93730d8316e, exit 0, actual native two-rack fixture 37.17s:
  tenant operator/member and exact real PKCE registration; stock runtime
  Host OS-mode startup, owner login, wrong state/pin refusal, signed
  catalogue, logout, another login, exact current membership revocation
  and logout. No provider execution in this isolated actual Auth gate.
- job_67076337cbbe, exit 0: both AMF external-auth feature variants
  (11 regular tests, four opt-in ignored per variant) and strict all-target
  Clippy passed with the actual Auth fixture included.
- job_337491fb66c0, exit 0: ANP four tests, R2D2 one test/two opt-in
  ignored, strict Clippy. ANP production readiness remains false.
- job_54d66c69238d, exit 0, the same six V2 pins before adding the opt-in
  actual Auth fixture; exact consolidated-source rerun job_b071b44306f4
  also exited 0 (144.92s): real native Zero/SSDB, both actual Terminal
  host client calls, native metric mean4, actual local CPU model eight
  tokens and 27 bytes/receipt, replay refusal, actual Chromium owner
  controls and independent CLI readback, three revision pairs and logout
  clears, signed owner startup candidate staged. The HTTPS issuer in
  this particular combined AI/browser regression remains synthetic.

Commands: existing scripts/test-platform-native.sh in integrations/amf-upstream,
with AMF_PLATFORM_EXTERNAL_STARTUP=1, AMF_PLATFORM_ACTUAL_AUTH=1,
AMF_PLATFORM_AUTH_RACK=1, AMF_PLATFORM_OWNER_TRUST=1,
AMF_PLATFORM_TEST_PROFILE=release, exact independent Auth/SSDB/worker pins.
Rust1.89 offline locked release tests and strict Clippy.
Separate actual Auth + actual Terminal provider execution is the next gate.
Host OS mode remains explicitly not fully Zero-activated; no protected
Zero mode, production signing, activation, installed deployment or
hardware qualification claimed.
