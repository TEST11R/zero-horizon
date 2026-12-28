# Owner-local AMF/AI preference staging

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The existing panel stores advisory preferences. The new explicit owner-local
startup binary command accepts only three owner-private files and their exact
observed SHA-256 digests:

```
mini-horizon-runtime-amf --trusted-amf-config PRIVATE_CONFIG \
  --stage-amf-preferences PRIVATE_FABRIC_INTENT PRIVATE_AI_INTENT \
  CONFIG_SHA FABRIC_SHA AI_SHA /absolute/owner-private/name.candidate.json
```

No panel credential or path can supply a new provider artifact, grant, model
path, policy revision, secret, remote master or transport authority. The only
supported fabric profile is local standalone with the endpoint requested;
endpoint disable remains the existing native owner control. Only the exact
already-pinned local GGUF filename, 512 context tokens and one thread qualify
for the CPU provider; blank model selects disabled. R2D2 supports embedded or
disabled only. ANP, peer/federated, remote inference and standalone R2D2
preferences are refused until their canonical qualification exists.

The original typed config and all three private files undergo exact digest and
identity checks. The actual existing startup preflight verifies native signed
catalogue, publisher trust, already-pinned artifacts and independent metric
governance. The operation checks the inputs again and creates a new private
candidate with exclusive creation and file/directory sync. It does not start
a listener, update installed configuration, sign, restart, mint grants or
activate. It reports only the candidate SHA. A failed or uncertain candidate
must not be activated. Existing files are never overwritten.

## Evidence, ERA, 2026-12-28

- Focused startup tests job_e93423d79384: four passed in each of the two
  external-auth feature modes, strict optimized Clippy passed.
- Separate actual native test job_1a8b751411b2: current signed native catalogue
  preflight, real local owner CLI, exact pinned local candidate, unchanged
  original config, wrong digest/remote refusal, no overwrite, actual candidate
  preflight, CPU and R2D2 direct results and logout; passed in 131.39 s.
- Final combined actual runtime job_0ecbf718b9d4: same staging operation, actual
  Terminal V4 host factory on both CPU and durable native R2D2, replay refused,
  real Chromium owner panel exact three revision pairs/independent CLI readback,
  canonical logout clears signed observation; passed in 141.70 s on the
  same disposable actual runtime with synthetic external authority.
- Final exact job_1338c7f38353: 11 optimized tests passed, four native opt-ins
  ignored in default run; four external-auth-only startup tests passed; strict
  all-target optimized Clippy passed for both feature modes.

Exact V2 pin 860730bcbc04c9da29f9540f6034c2b61342864e; all three
integrations aligned. Browser Chromium 158.0.8127.0 SHA-256
4926a4a8e1dd3bc5c6498235f9beb59136e32ef1005e4d100fe97e1993cd231a,
Playwright 1.57.0, Python 3.12, browser sandbox enabled. No installed service
or browser profile was changed.

Production independent witness, qualified ANP remote execution, installed
external authorization authority, Zero OS protected execution, release signing,
and live panel deployment remain separate unqualified gates. ANP_READY=false.
