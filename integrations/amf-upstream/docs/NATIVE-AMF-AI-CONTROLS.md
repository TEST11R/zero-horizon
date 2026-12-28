# Native AMF and AI owner controls

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Parent 6e6bba408ef858192b30e822ed6ab19347bdc5d3. The existing runtime owns durable independent CAS enable/disable controls for its AMF endpoint, Local LLM and R2D2. The trusted backend declares what is actually bound this boot; a preference cannot bind an absent provider. Host OS qualification only, Zero OS unready fails closed. Control revisions fence in-flight inference and later result readback, with independent per-provider revision and shared endpoint revision. The existing app admission, canonical current session, signed connector/Guard and destination authorization remain independent and mandatory. Enabling cannot mint grants, clear governance revocation, or reopen old results. No new listener, router or execution authority.

Existing runtime owner peer-only local_amf_status/local_amf_toggle and the existing mini-horizon-local-pair CLI deliver exact bound/enabled/effective/revision readback. The 39443 panel source uses that same owner command, authenticated existing HTTP session, strict JSON CSRF header and CAS. Intent-only model/network preferences remain explicitly separate. No ANP_READY or ZeroProtected claim.

ERA evidence:
- Final real combined native SSDB fixture job_f7fb30e60621 (41.89s): R2D2 disabled -> exact pre-granted fresh nonce blocked; stale CAS denied; re-enable allowed same nonce with existing grant; independently revoked governance still denied. Local CPU unaffected by other-provider gate and returned actual 8 tokens/27 bytes; async submit17ms, result12546ms, exact durable result digest. Local disable/re-enable denied old result and endpoint off denied AMF status, on restored binding. Actual HostManaged receipt, not Zero protection.
- Final real persistent Arcum Auth / local CPU job_4b850d8bee9f: submission15ms, result15236ms, 30.56s whole fixture, actual 8 tokens, durable proof, post-policy-removal result denied; no deadline/quota expanded. Independent prior Auth and R2D2 proof retained.
- Full Mini Horizon suite236 passed/2 ignored, strict Clippy/optimized release, integration default5/optional7 strict/optimized; job_149410a5482a. Native combined feature7 strict/optimized job_dd35ccdd0ac3. Focused durable restart and ZeroNative unbound + 5 actual IPC tests job_21e80a821116, including disable/re-enable while worker pending -> zero effect and withheld outcome.
- Three offline panel unit cases pass (invalid target/type, CSRF no command, stale revision, malformed readback; existing owner CLI command shape); offline Node syntax passed using existing trusted lab Node. No live panel/browser or new port. Runtime full tests and actual native fixtures do not constitute a live dashboard deployment.

Remaining: qualify remote ANP through existing canonical review gates, trusted launch configuration and actual live panel/browser integration; production signing, deploy and independent review open.
