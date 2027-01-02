// Phase 8 provider hub is an application facade over the existing canonical
// AMF upstream. No local HTTP/LLM execution or second transport is installed.
use super::*;
use arcum_domain::connectors::{ConnectorRecord, ConnectorSource, ConnectorTransport, SecretKind};
use arcum_store::ship_authority::connectors::{GatewayProviderBinding, GatewayProviderKind};
use serde_json::{Value, json};

fn exact_origin(state: &NativeBridge, headers: &HeaderMap) -> Result<(), StatusCode> {
    let (_, origin) = state
        .install_tokens
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let mut values = headers.get_all(header::ORIGIN).iter();
    if values.next().and_then(|v| v.to_str().ok()) != Some(origin.as_str())
        || values.next().is_some()
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}
fn current(
    state: &NativeBridge,
    a: &VerifiedAccount,
) -> Result<arcum_domain::ship::ShipContext, StatusCode> {
    let ctx = state.registry.select_member(a.user).map_err(status)?;
    if now().is_none_or(|n| n >= a.expires)
        || a.active_ship_id != Some(ctx.ship_id())
        || !a.ships.contains(&ctx.ship_id())
        || a.user != ctx.user_id()
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(ctx)
}
fn error(e: AmfUpstreamError) -> Response {
    let (status, outcome) = match e {
        AmfUpstreamError::InvalidRequest => (StatusCode::BAD_REQUEST, "invalid"),
        AmfUpstreamError::Denied => (StatusCode::FORBIDDEN, "refused"),
        AmfUpstreamError::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        AmfUpstreamError::OutcomeUnknown => (StatusCode::CONFLICT, "unknown"),
    };
    let mut response = (status, Json(json!({"outcome":outcome,"retryable":false}))).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}
fn upstream(
    state: &NativeBridge,
    a: &VerifiedAccount,
    ctx: &arcum_domain::ship::ShipContext,
    method: &str,
    params: Value,
) -> Result<Value, AmfUpstreamError> {
    let pin = a.session_pin.as_ref().ok_or(AmfUpstreamError::Denied)?;
    let caller = state
        .amf_upstream
        .as_ref()
        .ok_or(AmfUpstreamError::Unavailable)?;
    let result = caller(
        pin,
        &ctx.ship_id().to_string(),
        &ctx.user_id().to_string(),
        a.expires,
        method,
        params,
    )?;
    if now().is_none_or(|n| n >= a.expires) {
        return Err(if method == "amf/call" {
            AmfUpstreamError::OutcomeUnknown
        } else {
            AmfUpstreamError::Denied
        });
    }
    Ok(result)
}
fn catalogue_current(c: &Value, n: u64) -> bool {
    c["revision"].as_u64().is_some_and(|v| v > 0)
        && c["digest"].as_str().is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        })
        && c["expires"].as_u64().is_some_and(|exp| exp > n)
        && c["guard"] == "required_per_call"
        && c["anp_ready"].is_boolean()
        && c["services"].as_array().is_some_and(|services| {
            services.len() <= 128
                && services.iter().all(|p| {
                    p["service"]
                        .as_str()
                        .is_some_and(|s| !s.is_empty() && s.len() <= 256)
                        && p["provider"]
                            .as_str()
                            .is_some_and(|s| !s.is_empty() && s.len() <= 256)
                        && p["operations"].as_array().is_some_and(|ops| {
                            ops.len() <= 128
                                && ops.iter().all(|op| {
                                    op.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 256)
                                })
                        })
                })
        })
}
fn matching_service(c: &Value, b: &GatewayProviderBinding, p: &Value, n: u64) -> bool {
    b.enabled
        && catalogue_current(c, n)
        && p["revision"] == c["revision"]
        && p["digest"] == c["digest"]
        && p["expires"]
            .as_u64()
            .is_some_and(|t| t > n && t <= c["expires"].as_u64().unwrap_or(0))
        && c["services"].as_array().is_some_and(|services| {
            // The upstream call routes by service and operation. An existential
            // provider match cannot disambiguate two destinations.
            let mut routes = services.iter().filter(|s| {
                s["service"] == p["service"]
                    && s["operations"]
                        .as_array()
                        .is_some_and(|ops| ops.iter().any(|op| op == &p["operation"]))
            });
            routes
                .next()
                .is_some_and(|s| s["provider"] == b.kind.canonical_provider())
                && routes.next().is_none()
        })
}
pub(super) async fn catalog(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result=tokio::task::spawn_blocking(move||{
        let ctx=current(&s,&a)?;
        let store=s.connectors.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let bindings=store.list_gateway_providers(&ctx).map_err(status)?;
        let mut registered=Vec::new();
        for binding in bindings {
            let record=store.get_connector(&ctx,binding.id).map_err(status)?.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
            registered.push(json!({"binding":binding,"name":record.name,"provider":record.provider,"has_vault_secret":record.secret_ref_id.is_some()}));
        }
        let canonical=upstream(&s,&a,&ctx,"amf/status",json!({})).ok().filter(|c|now().is_some_and(|n|catalogue_current(c,n)));
        if now().is_none_or(|n|n>=a.expires){return Err(StatusCode::UNAUTHORIZED);}
        let mut response=json!({"ship":ctx.ship_id(),"pilot":ctx.user_id(),"registered":registered,"templates":arcum_domain::connectors::builtin_connector_templates(),"platform_status":if canonical.is_some(){"current"}else{"unavailable"},"platform":canonical});
        #[cfg(unix)]
        if s.vault_custody.is_some() {
            response["lab_vault_custody"] = json!(true);
        }
        Ok::<_,StatusCode>(response)
    }).await.map_err(|_|StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProviderRequest {
    expected_ship: Option<Uuid>,
    expected_pilot: Option<Uuid>,
    name: String,
    provider: GatewayProviderKind,
    secret_value: Option<String>,
}
pub(super) async fn register(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(mut q): Json<ProviderRequest>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    exact_origin(&s, &headers)?;
    let result=tokio::task::spawn_blocking(move||{
        let ctx=current(&s,&a)?;
        if ctx.role()!=ShipRole::Master{return Err(StatusCode::FORBIDDEN);}
        if q.expected_ship.is_some_and(|id| id != ctx.ship_id()) || q.expected_pilot.is_some_and(|id| id != ctx.user_id()){return Err(StatusCode::CONFLICT);}
        let n=now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let store=s.connectors.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let (source,transport,endpoint)=match q.provider {
            GatewayProviderKind::OpenAi=>(ConnectorSource::Template{template_id:"openai-api".into()},ConnectorTransport::OpenAiCompatible,"https://api.openai.com/v1"),
            GatewayProviderKind::HuggingFace=>(ConnectorSource::Template{template_id:"huggingface".into()},ConnectorTransport::HttpApi,"https://api-inference.huggingface.co"),
            GatewayProviderKind::LocalLlm=>(ConnectorSource::Custom,ConnectorTransport::NativeServer,"amf://ai.local-inference"),
        };
        let mut record=ConnectorRecord{id:Uuid::new_v4(),ship_id:ctx.ship_id(),name:q.name.trim().into(),source,provider:q.provider.provider().into(),transport,endpoint_url:endpoint.into(),secret_ref_id:None,enabled:false,created_at:n,updated_at:n};
        if record.validate().is_err()||(!q.provider.requires_secret()&&q.secret_value.is_some()){return Err(StatusCode::BAD_REQUEST);}
        let entitlement = s.commercial.as_ref().map(|c|c.check_inventory_allowance(1)).transpose().map_err(status)?;
        if let Some(secret)=q.secret_value.take() {
            if secret.is_empty()||secret.len()>4096{return Err(StatusCode::BAD_REQUEST);}
            let vault=s.vault.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
            let mut raw=secret.into_bytes();
            let outcome=vault.put_secret(ctx.ship_id(),format!("{} credential",record.name),SecretKind::ApiKey,&raw,n);
            raw.fill(0);
            record.secret_ref_id=Some(outcome.map_err(status)?.secret_id);
        }
        let binding=store.register_gateway_provider(&ctx,&record,q.provider).map_err(status)?;
        if let (Some(c),Some(e))=(s.commercial.as_ref(),entitlement){let _=c.set_inventory_used(e.inventory_used.saturating_add(1),n);}
        Ok::<_,StatusCode>(json!({"binding":binding,"name":record.name,"has_vault_secret":record.secret_ref_id.is_some(),"canonical_activation":"not_granted_by_registration"}))
    }).await.map_err(|_|StatusCode::SERVICE_UNAVAILABLE)??;
    let mut response = (StatusCode::CREATED, Json(result)).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedBinding {
    ship: Uuid,
    pilot: Uuid,
    revision: u64,
}
fn check_scope(
    expected: Option<&ExpectedBinding>,
    ctx: &arcum_domain::ship::ShipContext,
    binding: &GatewayProviderBinding,
) -> Result<(), StatusCode> {
    if expected.is_some_and(|e| {
        e.ship != ctx.ship_id() || e.pilot != ctx.user_id() || e.revision != binding.revision
    }) {
        return Err(StatusCode::CONFLICT);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InvokeRequest {
    expected: Option<ExpectedBinding>,
    provider_id: Uuid,
    params: Value,
    approval_id: Option<Uuid>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TestRequest {
    expected: Option<ExpectedBinding>,
    probe: Option<Value>,
}
fn bound_record(
    s: &NativeBridge,
    ctx: &arcum_domain::ship::ShipContext,
    id: Uuid,
) -> Result<(GatewayProviderBinding, ConnectorRecord), StatusCode> {
    let store = s
        .connectors
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let binding = store
        .gateway_provider(ctx, id)
        .map_err(status)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let record = store
        .get_connector(ctx, id)
        .map_err(status)?
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if binding.id != id
        || binding.ship != ctx.ship_id()
        || record.id != id
        || record.ship_id != binding.ship
        || !binding.enabled
        || record.enabled
        || record.provider != binding.kind.provider()
        || (!binding.kind.requires_secret() && record.secret_ref_id.is_some())
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if binding.kind.requires_secret() {
        let secret = record
            .secret_ref_id
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let vault = s.vault.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if !vault
            .check_secret_available(ctx.ship_id(), secret)
            .map_err(status)?
        {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    Ok((binding, record))
}
// AI work, NOT RELEASE, not independently reviewed by a human specialist.
// Application contribution to the canonical ProviderRequest payload only.
// No HTTP receipt decoder, grant constructor, secret bytes or dispatch method.
#[derive(Clone, Copy, PartialEq, Eq)]
enum VaultAction {
    Test,
    Invoke,
}

#[derive(PartialEq, Eq)]
struct VaultIntent([u8; 32]);

impl VaultIntent {
    fn bind(
        action: VaultAction,
        pilot: Uuid,
        binding: &GatewayProviderBinding,
        record: &ConnectorRecord,
        params: &Value,
        at: u64,
    ) -> Result<Self, AmfUpstreamError> {
        use sha2::{Digest, Sha256};

        let credential = record.secret_ref_id.ok_or(AmfUpstreamError::Denied)?;
        let operation = params["operation"].as_str().ok_or(AmfUpstreamError::Denied)?;
        let expiry = params["expires"].as_u64().ok_or(AmfUpstreamError::Denied)?;
        if [binding.ship, pilot, binding.id, credential].iter().any(Uuid::is_nil)
            || !binding.enabled
            || binding.revision == 0
            || !binding.kind.requires_secret()
            || binding.id != record.id
            || binding.ship != record.ship_id
            || record.enabled
            || record.provider != binding.kind.provider()
            || record.endpoint_url.is_empty()
            || record.endpoint_url.len() > 2048
            || expiry <= at
            || expiry.checked_mul(1000).is_none()
            || operation.is_empty()
            || operation.len() > 256
            || (matches!(action, VaultAction::Test)
                && !matches!(operation, "health" | "provider.health"))
        {
            return Err(AmfUpstreamError::Denied);
        }
        // Bound serialization even if a caller supplies oversized nested params.
        // The validated catalogue pins and operation are included verbatim.
        let mut buf = vec![0u8; 65_536];
        let mut writer = std::io::Cursor::new(buf.as_mut_slice());
        serde_json::to_writer(&mut writer, params).map_err(|_| AmfUpstreamError::InvalidRequest)?;
        let len = writer.position() as usize;
        let mut hash = Sha256::new();
        hash.update(b"zero-horizon/gateway/v1/vault-intent");
        hash.update([match action {
            VaultAction::Test => 1u8,
            VaultAction::Invoke => 2,
        }]);
        for id in [binding.ship, pilot, binding.id, credential] {
            hash.update(id.as_bytes());
        }
        hash.update(binding.revision.to_be_bytes());
        for part in [
            binding.kind.canonical_provider().as_bytes(),
            record.endpoint_url.as_bytes(),
            &buf[..len],
        ] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part);
        }
        Ok(Self(hash.finalize().into()))
    }

    // ssdb-grid cbcd25f0 reconcile_vault_provider_pending returns Blocked.
    // Only the authority can bind the actual credential version, policy,
    // placement, independently witnessed nonce and isolated DROID closure.
    // Never accept a pending digest (even an exact match) as consumption.
    fn refusal(&self, pending: Option<&Self>) -> AmfUpstreamError {
        match pending {
            Some(other) if other != self => AmfUpstreamError::Denied,
            _ => AmfUpstreamError::Unavailable,
        }
    }
}

// Private projection of the existing AMF Request. No payload, URL, bearer,
// Debug or wire decoder. Only the platform may resolve the Rack and version.
// No canonical provider-use destination or supervised DROID effect exists yet.
#[derive(PartialEq, Eq)]
struct VaultEnvelope {
    action: VaultAction,
    ship: Uuid,
    pilot: Uuid,
    provider: Uuid,
    credential: Uuid,
    binding_revision: u64,
    service: String,
    operation: String,
    revision: u64,
    digest: String,
    nonce: [u8; 16],
    expires: u64,
    intent: VaultIntent,
}

impl VaultEnvelope {
    fn validate(
        action: VaultAction,
        principal: (Uuid, Uuid, u64),
        binding: &GatewayProviderBinding,
        record: &ConnectorRecord,
        catalogue: &Value,
        params: &Value,
        at: u64,
    ) -> Result<Self, AmfUpstreamError> {
        use AmfUpstreamError::{Denied, InvalidRequest};
        let (ship, pilot, session_end) = principal;
        if ship != binding.ship || !matching_service(catalogue, binding, params, at) {
            return Err(Denied);
        }
        let intent = VaultIntent::bind(action, pilot, binding, record, params, at)?;
        // Match the upstream deny_unknown_fields Request without retaining its bytes.
        let expires = params["expires"].as_u64().ok_or(InvalidRequest)?;
        if expires > session_end {
            return Err(Denied);
        }
        let payload = params["payload"].as_array().ok_or(InvalidRequest)?;
        if params.as_object().map(|o| o.len()) != Some(7)
            || payload.iter().any(|v| v.as_u64().is_none_or(|n| n > 255))
        {
            return Err(InvalidRequest);
        }
        let nonce: [u8; 16] =
            serde_json::from_value(params["nonce"].clone()).map_err(|_| InvalidRequest)?;
        if nonce == [0; 16] {
            return Err(InvalidRequest);
        }
        Ok(Self {
            action,
            ship,
            pilot,
            provider: binding.id,
            credential: record.secret_ref_id.ok_or(Denied)?,
            binding_revision: binding.revision,
            service: params["service"].as_str().ok_or(InvalidRequest)?.into(),
            operation: params["operation"].as_str().ok_or(InvalidRequest)?.into(),
            revision: params["revision"].as_u64().ok_or(InvalidRequest)?,
            digest: params["digest"].as_str().ok_or(InvalidRequest)?.into(),
            nonce,
            expires,
            intent,
        })
    }

    // Equality is not a replay fence. Even an identical repeat cannot dispatch.
    fn refusal(&self, pending: Option<&Self>) -> AmfUpstreamError {
        if pending.is_some_and(|other| other != self) {
            return AmfUpstreamError::Denied;
        }
        self.intent.refusal(pending.map(|other| &other.intent))
    }
}

pub(super) async fn invoke(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(q): Json<InvokeRequest>,
) -> Result<Response, StatusCode> {
    let audit_account = auth.as_ref().map(|Extension(a)| a.clone());
    let provider = q.provider_id;
    let started = std::time::Instant::now();
    let result = invoke_inner(State(s.clone()), auth, headers, Json(q)).await;
    audit_gateway_request(s, audit_account, provider, "gateway.invoke", started, result).await
}
async fn invoke_inner(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(q): Json<InvokeRequest>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    exact_origin(&s, &headers)?;
    tokio::task::spawn_blocking(move || {
        let ctx = current(&s, &a)?;
        let (binding, record) = bound_record(&s, &ctx, q.provider_id)?;
        check_scope(q.expected.as_ref(), &ctx, &binding)?;
        let canonical = match upstream(&s, &a, &ctx, "amf/status", json!({})) {
            Ok(v) => v,
            Err(e) => return Ok(error(e)),
        };
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if !matching_service(&canonical, &binding, &q.params, n) {
            return Err(StatusCode::FORBIDDEN);
        }
        // Avoid spending a Pilot approval on a call this transport cannot make.
        if binding.kind.requires_secret() {
            let intent = VaultEnvelope::validate(
                VaultAction::Invoke, (ctx.ship_id(), ctx.user_id(), a.expires),
                &binding, &record, &canonical, &q.params, n,
            );
            #[cfg(unix)]
            if let (Some(_), Ok(request)) = (s.vault_custody.as_ref(), intent.as_ref()) {
                let payload = json!({"provider_id":q.provider_id,"params":q.params});
                if let Err(reason) = automation::gate_ai(
                    &s, &ctx, "gateway.invoke", binding.kind.canonical_provider(),
                    payload, q.approval_id, n,
                ) {
                    return Ok((StatusCode::FORBIDDEN, Json(reason)).into_response());
                }
                if let Some(response) = dispatch_vault_custody(
                    &s, &a, &ctx, &binding, &record, request, &q.params,
                ) {
                    return Ok(response);
                }
            }
            return Ok(error(match intent {
                Ok(request) => request.refusal(None),
                Err(e) => e,
            }));
        }
        let payload = json!({"provider_id":q.provider_id,"params":q.params});
        match automation::gate_ai(
            &s,
            &ctx,
            "gateway.invoke",
            binding.kind.canonical_provider(),
            payload,
            q.approval_id,
            n,
        ) {
            Ok(_) => {}
            Err(reason) => return Ok((StatusCode::FORBIDDEN, Json(reason)).into_response()),
        }
        // Recheck the exact current Ship membership and provider record
        // after any approval wait/consumption and before releasing results.
        let deadline = q.params["expires"]
            .as_u64()
            .ok_or(StatusCode::BAD_REQUEST)?;
        let result = fenced_provider_call(
            binding.kind,
            || provider_current(&s, &a, &ctx, &binding, &record, deadline),
            || upstream(&s, &a, &ctx, "amf/call", q.params),
        );
        Ok(match result {
            Ok(value) => private(value),
            Err(e) => error(e),
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
}
// Persist only non-secret metadata for authenticated current Ship members.
// The existing /v4/ship/mcp/logs route exposes these Ship-scoped records.
// Unauthenticated requests do not create persistent rows.
async fn audit_gateway_request(
    s: Arc<NativeBridge>,
    auth: Option<VerifiedAccount>,
    provider: Uuid,
    operation: &'static str,
    started: std::time::Instant,
    result: Result<Response, StatusCode>,
) -> Result<Response, StatusCode> {
    let Some(a) = auth else { return result };
    let code = match &result {
        Ok(response) => response.status(),
        Err(code) => *code,
    };
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let recorded = tokio::task::spawn_blocking(move || {
        let Ok(ctx) = current(&s, &a) else { return false };
        let Some(store) = s.connectors.as_ref() else { return false };
        let Some(n) = now() else { return false };
        let state = if code.is_success() {
            "ok"
        } else if matches!(
            code,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND | StatusCode::CONFLICT
        ) {
            "denied"
        } else {
            "error"
        };
        let log = arcum_domain::connectors::ConnectorInvocationLog {
            id: Uuid::new_v4(),
            ship_id: ctx.ship_id(),
            pilot_id: ctx.user_id(),
            pilot_kind: ctx.pilot_kind(),
            connector_id: provider,
            tool_name: format!("{operation}.http_{}", code.as_u16()),
            status: state.into(),
            latency_ms,
            request_count: 0,
            tokens_used: 0,
            spend_cents: 0,
            created_at: n,
        };
        store.record_invocation_log(&ctx, &log).is_ok()
    })
    .await
    .unwrap_or(false);
    if !recorded {
        eprintln!("native bridge: Gateway audit record was not persisted for {operation}");
        if code.is_success() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    result
}

fn same_provider_binding(
    a: &GatewayProviderBinding,
    b: &GatewayProviderBinding,
    initial: &ConnectorRecord,
    fresh: &ConnectorRecord,
) -> bool {
    a.id == b.id
        && a.ship == b.ship
        && a.kind == b.kind
        && a.revision == b.revision
        && a.enabled
        && b.enabled
        && initial == fresh
}

fn provider_current(
    s: &NativeBridge,
    a: &VerifiedAccount,
    ctx: &ShipContext,
    binding: &GatewayProviderBinding,
    record: &ConnectorRecord,
    deadline: u64,
) -> bool {
    let valid = current(s, a).and_then(|live| {
        let (fresh, fresh_record) = bound_record(s, &live, binding.id)?;
        Ok(live == *ctx && same_provider_binding(binding, &fresh, record, &fresh_record))
    });
    valid == Ok(true) && now().is_some_and(|at| at < deadline)
}

#[cfg(unix)]
fn dispatch_vault_custody(
    s: &NativeBridge,
    a: &VerifiedAccount,
    ctx: &ShipContext,
    binding: &GatewayProviderBinding,
    record: &ConnectorRecord,
    envelope: &VaultEnvelope,
    params: &Value,
) -> Option<Response> {
    use arcum_domain::vault_custody::{VaultCustodyAction, VaultCustodyError, VaultCustodyRequest};
    let client = s.vault_custody.as_ref()?;
    if !provider_current(s, a, ctx, binding, record, envelope.expires) {
        return Some(error(AmfUpstreamError::Denied));
    }
    let payload: Vec<u8> = match serde_json::from_value(params["payload"].clone()) {
        Ok(v) => v,
        Err(_) => return Some(error(AmfUpstreamError::InvalidRequest)),
    };
    let request = VaultCustodyRequest {
        version: 1,
        action: match envelope.action {
            VaultAction::Test => VaultCustodyAction::Test,
            VaultAction::Invoke => VaultCustodyAction::Invoke,
        },
        ship: envelope.ship.simple().to_string(),
        pilot: envelope.pilot.simple().to_string(),
        provider: envelope.provider.simple().to_string(),
        credential: envelope.credential.simple().to_string(),
        binding_revision: envelope.binding_revision,
        operation: envelope.operation.clone(),
        nonce: envelope.nonce,
        // Gateway sessions use seconds; the broker protocol uses milliseconds.
        expires: match envelope.expires.checked_mul(1000) {
            Some(v) => v,
            None => return Some(error(AmfUpstreamError::Denied)),
        },
        intent: envelope.intent.0,
        payload,
    };
    Some(match client.execute(&request) {
        Ok(result) => {
            if provider_current(s, a, ctx, binding, record, envelope.expires) {
                private(result)
            } else {
                error(AmfUpstreamError::OutcomeUnknown)
            }
        }
        Err(VaultCustodyError::Denied) => error(AmfUpstreamError::Denied),
        Err(VaultCustodyError::Unavailable) => error(AmfUpstreamError::Unavailable),
        Err(VaultCustodyError::Unknown) => error(AmfUpstreamError::OutcomeUnknown),
    })
}

// A Vault MAC, catalogue match or RECORDER pending reservation cannot
// substitute for witnessed consumption, isolated use and verified closure.
// Generic AMF has no such response contract. Keep new kinds closed by default.
fn generic_provider_route(kind: GatewayProviderKind) -> Result<(), AmfUpstreamError> {
    if kind == GatewayProviderKind::LocalLlm && !kind.requires_secret() {
        Ok(())
    } else {
        Err(AmfUpstreamError::Unavailable)
    }
}

// A provider test crosses the existing canonical execution boundary too.
// Check current local custody immediately before dispatch and independently
// before disclosing the result. A denied/uncertain call is never retried.
fn fenced_provider_call(
    kind: GatewayProviderKind,
    mut current: impl FnMut() -> bool,
    call: impl FnOnce() -> Result<Value, AmfUpstreamError>,
) -> Result<Value, AmfUpstreamError> {
    generic_provider_route(kind)?;
    if !current() {
        return Err(AmfUpstreamError::Denied);
    }
    let value = call()?;
    if !current() {
        return Err(AmfUpstreamError::OutcomeUnknown);
    }
    Ok(value)
}
pub(super) async fn test_provider(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    Json(q): Json<TestRequest>,
) -> Result<Response, StatusCode> {
    let audit_account = auth.as_ref().map(|Extension(a)| a.clone());
    let started = std::time::Instant::now();
    let result = test_provider_inner(State(s.clone()), auth, headers, axum::extract::Path(id), Json(q)).await;
    audit_gateway_request(s, audit_account, id, "gateway.provider_test", started, result).await
}
async fn test_provider_inner(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    Json(q): Json<TestRequest>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    exact_origin(&s, &headers)?;
    tokio::task::spawn_blocking(move || {
        let ctx = current(&s, &a)?;
        if ctx.role() != ShipRole::Master {
            return Err(StatusCode::FORBIDDEN);
        }
        let (binding, record) = bound_record(&s, &ctx, id)?;
        check_scope(q.expected.as_ref(), &ctx, &binding)?;
        let canonical = match upstream(&s, &a, &ctx, "amf/status", json!({})) {
            Ok(v) => v,
            Err(e) => return Ok(error(e)),
        };
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let still_current = |deadline: u64| provider_current(&s, &a, &ctx, &binding, &record, deadline);
        let Some(probe) = q.probe else {
            // Configuration-only response is not healthy, and must not
            // disclose a revoked binding after the canonical observation.
            if !still_current(a.expires) {
                return Err(StatusCode::FORBIDDEN);
            }
            return Ok((StatusCode::SERVICE_UNAVAILABLE, Json(json!({"health":"unqualified","configuration_resolved":true,"canonical_provider":binding.kind.canonical_provider(),"reason":"explicit signed canonical health operation required"}))).into_response());
        };
        if !matches!(probe["operation"].as_str(), Some("health" | "provider.health"))
            || !matching_service(&canonical, &binding, &probe, n)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        if binding.kind.requires_secret() {
            let intent = VaultEnvelope::validate(
                VaultAction::Test, (ctx.ship_id(), ctx.user_id(), a.expires),
                &binding, &record, &canonical, &probe, n,
            );
            #[cfg(unix)]
            if let Ok(request) = intent.as_ref() {
                if let Some(response) = dispatch_vault_custody(
                    &s, &a, &ctx, &binding, &record, request, &probe,
                ) {
                    return Ok(response);
                }
            }
            return Ok(error(match intent {
                Ok(request) => request.refusal(None),
                Err(e) => e,
            }));
        }
        let deadline = probe["expires"].as_u64().ok_or(StatusCode::BAD_REQUEST)?;
        let result = fenced_provider_call(
            binding.kind,
            || still_current(deadline),
            || upstream(&s, &a, &ctx, "amf/call", probe),
        );
        Ok(match result {
            Ok(value) => private(value),
            Err(e) => error(e),
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
}
pub(super) async fn remove(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    exact_origin(&s, &headers)?;
    tokio::task::spawn_blocking(move || {
        let ctx = current(&s, &a)?;
        if ctx.role() != ShipRole::Master {
            return Err(StatusCode::FORBIDDEN);
        }
        s.connectors
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
            .disable_gateway_provider(&ctx, id)
            .map_err(status)?;
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn current_catalogue_and_exact_provider_service_scope() {
        let c = json!({"revision":7,"digest":"ab".repeat(32),"expires":100,"guard":"required_per_call","anp_ready":false,"services":[{"service":"ai.local-inference","provider":"ai.local-llm","operations":["ai.infer"]}]});
        let b = GatewayProviderBinding {
            id: Uuid::new_v4(),
            ship: Uuid::new_v4(),
            kind: GatewayProviderKind::LocalLlm,
            enabled: true,
            revision: 1,
        };
        let mut p = json!({"revision":7,"digest":"ab".repeat(32),"expires":90,"service":"ai.local-inference","operation":"ai.infer"});
        assert!(matching_service(&c, &b, &p, 50));
        p["service"] = json!("other");
        assert!(!matching_service(&c, &b, &p, 50));
        p["service"] = json!("ai.local-inference");
        assert!(!matching_service(&c, &b, &p, 100));
        p["digest"] = json!("cd".repeat(32));
        assert!(!matching_service(&c, &b, &p, 50));
    }

    #[test]
    fn catalogue_match_cannot_authorize_generic_vault_dispatch() {
        for kind in [GatewayProviderKind::OpenAi, GatewayProviderKind::HuggingFace] {
            let mut binding = GatewayProviderBinding {
                id: Uuid::new_v4(),
                ship: Uuid::new_v4(),
                kind,
                enabled: true,
                revision: 1,
            };
            for operation in ["health", "provider.health", "ai.infer"] {
                let mut catalogue = json!({
                    "revision":7, "digest":"ab".repeat(32), "expires":100,
                    "guard":"required_per_call", "anp_ready":false,
                    "services":[{"service":"example", "provider":kind.canonical_provider(),
                                 "operations":[operation]}]
                });
                let params = json!({"revision":7, "digest":"ab".repeat(32), "expires":90,
                                    "service":"example", "operation":operation});
                assert!(matching_service(&catalogue, &binding, &params, 50));
                assert_eq!(
                    fenced_provider_call(kind, || true, || panic!("unexpected dispatch")),
                    Err(AmfUpstreamError::Unavailable)
                );
                catalogue["services"].as_array_mut().unwrap().push(json!({
                    "service":"example", "provider":"ai.local-llm", "operations":[operation]
                }));
                binding.kind = GatewayProviderKind::LocalLlm;
                assert!(!matching_service(&catalogue, &binding, &params, 50));
                binding.kind = kind;
            }
        }
    }

    #[test]
    fn probe_never_dispatches_or_discloses_on_lost_current_custody() {
        use std::cell::Cell;
        for (checks, call_error, expected, expected_calls) in [
            ([false, true], None, Err(AmfUpstreamError::Denied), 0),
            (
                [true, false],
                None,
                Err(AmfUpstreamError::OutcomeUnknown),
                1,
            ),
            (
                [true, true],
                Some(AmfUpstreamError::OutcomeUnknown),
                Err(AmfUpstreamError::OutcomeUnknown),
                1,
            ),
            ([true, true], None, Ok(json!({"probe":"result"})), 1),
        ] {
            let observed = Cell::new(0);
            let calls = Cell::new(0);
            let result = fenced_provider_call(
                GatewayProviderKind::LocalLlm,
                || {
                    let n = observed.get();
                    observed.set(n + 1);
                    checks[n]
                },
                || {
                    calls.set(calls.get() + 1);
                    call_error.map_or_else(|| Ok(json!({"probe":"result"})), Err)
                },
            );
            assert_eq!(result, expected);
            assert_eq!(calls.get(), expected_calls);
            assert_eq!(
                observed.get(),
                if expected_calls == 1 && call_error.is_none() {
                    2
                } else {
                    1
                }
            );
        }
    }

    fn vault_fixture() -> (GatewayProviderBinding, ConnectorRecord) {
        let b = GatewayProviderBinding {
            id: Uuid::new_v4(),
            ship: Uuid::new_v4(),
            kind: GatewayProviderKind::OpenAi,
            enabled: true,
            revision: 1,
        };
        let r = ConnectorRecord {
            id: b.id,
            ship_id: b.ship,
            name: "lab".into(),
            source: ConnectorSource::Custom,
            provider: "openai".into(),
            transport: ConnectorTransport::OpenAiCompatible,
            endpoint_url: "https://api.openai.com/v1".into(),
            secret_ref_id: Some(Uuid::new_v4()),
            enabled: false,
            created_at: 1,
            updated_at: 1,
        };
        (b, r)
    }

    #[tokio::test]
    async fn vault_envelope_refuses_repeats_and_crossed_scope_without_dispatch() {
        let (b, r) = vault_fixture();
        let pilot = Uuid::new_v4();
        let catalogue = json!({
            "revision":7, "digest":"ab".repeat(32), "expires":100,
            "guard":"required_per_call", "anp_ready":false,
            "services":[{"service":"fixture","provider":b.kind.canonical_provider(),
                         "operations":["health"]}]
        });
        let p = json!({
            "service":"fixture", "operation":"health", "expires":90,
            "revision":7, "digest":"ab".repeat(32), "nonce":vec![1u8; 16],
            "payload":b"fixture-private-marker".to_vec()
        });
        let bind = |action, principal, params: &Value| {
            VaultEnvelope::validate(action, principal, &b, &r, &catalogue, params, 50)
        };
        let principal = (b.ship, pilot, 95);
        for action in [VaultAction::Test, VaultAction::Invoke] {
            let first = bind(action, principal, &p).unwrap();
            let repeat = bind(action, principal, &p).unwrap();
            assert_eq!(first.refusal(None), AmfUpstreamError::Unavailable);
            assert_eq!(repeat.refusal(Some(&first)), AmfUpstreamError::Unavailable);
            let response = error(first.refusal(None));
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let body = axum::body::to_bytes(response.into_body(), 128).await.unwrap();
            let result: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(result, json!({"outcome":"unavailable","retryable":false}));
            let other = bind(action, (b.ship, Uuid::new_v4(), 95), &p).unwrap();
            assert_eq!(first.refusal(Some(&other)), AmfUpstreamError::Denied);
            let mut changed = p.clone();
            changed["payload"] = json!([42]);
            let different = bind(action, principal, &changed).unwrap();
            assert_eq!(first.refusal(Some(&different)), AmfUpstreamError::Denied);
            assert!(bind(action, (Uuid::new_v4(), pilot, 95), &p).is_err());
            assert!(bind(action, (b.ship, pilot, 89), &p).is_err());
            for (key, value) in [
                ("revision", json!(6)),
                ("expires", json!(50)),
                ("digest", Value::Null),
                ("digest", json!("cd".repeat(32))),
                ("nonce", json!(vec![0u8; 16])),
                ("nonce", json!([1])),
                ("payload", json!([256])),
                ("extra", json!(true)),
            ] {
                let mut bad = p.clone();
                bad[key] = value;
                assert!(bind(action, principal, &bad).is_err());
            }
            let mut crossed = catalogue.clone();
            crossed["services"][0]["provider"] = json!("another");
            assert!(VaultEnvelope::validate(action, principal, &b, &r, &crossed, &p, 50).is_err());
        }
    }

    #[test]
    fn vault_intent_never_promotes_matching_or_crossed_pending_use() {
        let (b, r) = vault_fixture();
        let pilot = Uuid::new_v4();
        let p = json!({"operation":"health","expires":90,"revision":7,"digest":"ab".repeat(32)});
        let bind = |action, user, record: &ConnectorRecord, params: &Value| {
            VaultIntent::bind(action, user, &b, record, params, 50)
        };
        let original = bind(VaultAction::Test, pilot, &r, &p).unwrap();
        assert_eq!(original.refusal(None), AmfUpstreamError::Unavailable);
        assert_eq!(original.refusal(Some(&original)), AmfUpstreamError::Unavailable);
        let mut rotated = r.clone();
        rotated.secret_ref_id = Some(Uuid::new_v4());
        let mut redirected = r.clone();
        redirected.endpoint_url.push_str("/other");
        let mut changed = p.clone();
        changed["revision"] = json!(8);
        for other in [
            bind(VaultAction::Invoke, pilot, &r, &p),
            bind(VaultAction::Test, Uuid::new_v4(), &r, &p),
            bind(VaultAction::Test, pilot, &rotated, &p),
            bind(VaultAction::Test, pilot, &redirected, &p),
            bind(VaultAction::Test, pilot, &r, &changed),
        ] {
            assert_eq!(original.refusal(Some(&other.unwrap())), AmfUpstreamError::Denied);
        }
        let mut crossed = r.clone();
        crossed.ship_id = Uuid::new_v4();
        assert!(bind(VaultAction::Test, pilot, &crossed, &p).is_err());
        crossed.ship_id = b.ship;
        crossed.secret_ref_id = None;
        assert!(bind(VaultAction::Test, pilot, &crossed, &p).is_err());
        assert!(VaultIntent::bind(VaultAction::Test, pilot, &b, &r, &p, 90).is_err());
        changed["operation"] = json!("ai.infer");
        assert!(bind(VaultAction::Test, pilot, &r, &changed).is_err());
        changed["payload"] = json!("x".repeat(65_536));
        assert!(matches!(
            bind(VaultAction::Invoke, pilot, &r, &changed),
            Err(AmfUpstreamError::InvalidRequest)
        ));
    }

    #[test]
    fn probe_requires_exact_unchanged_binding_and_connector_record() {
        let b = GatewayProviderBinding {
            id: Uuid::new_v4(),
            ship: Uuid::new_v4(),
            kind: GatewayProviderKind::OpenAi,
            enabled: true,
            revision: 1,
        };
        let r = ConnectorRecord {
            id: b.id,
            ship_id: b.ship,
            name: "lab".into(),
            source: ConnectorSource::Custom,
            provider: "openai".into(),
            transport: ConnectorTransport::OpenAiCompatible,
            endpoint_url: "https://api.openai.com/v1".into(),
            secret_ref_id: Some(Uuid::new_v4()),
            enabled: false,
            created_at: 1,
            updated_at: 1,
        };
        assert!(same_provider_binding(&b, &b, &r, &r));
        let mut stale = b.clone();
        stale.revision += 1;
        assert!(!same_provider_binding(&b, &stale, &r, &r));
        stale = b.clone();
        stale.enabled = false;
        assert!(!same_provider_binding(&b, &stale, &r, &r));
        stale = b.clone();
        stale.ship = Uuid::new_v4();
        assert!(!same_provider_binding(&b, &stale, &r, &r));
        let mut changed = r.clone();
        changed.secret_ref_id = Some(Uuid::new_v4());
        assert!(!same_provider_binding(&b, &b, &r, &changed));
    }
}
