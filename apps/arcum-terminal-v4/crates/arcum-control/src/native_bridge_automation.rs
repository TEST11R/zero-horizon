//! Phase 6 authenticated Bridge API: events, outbound webhooks, approvals and transfers.
use super::*;
use arcum_domain::{
    automation::*,
    entitlements::{ExecutorMode, ShipEntitlements},
};
use arcum_store::ship_authority::automation::{
    AutomationError, ShipAutomationStore, TransferInput, require_human_master,
};
use axum::{body::Bytes, extract::Path, http::Method};
use serde_json::{Value, json};

type ApiResult<T> = Result<T, Response>;

fn reply(code: StatusCode, body: Value) -> Response {
    (
        code,
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(body),
    )
        .into_response()
}

fn error(code: StatusCode, key: &str, message: &str) -> Response {
    reply(code, json!({"error": key, "message": message}))
}

fn level3() -> Response {
    error(
        StatusCode::FORBIDDEN,
        "Level3Required",
        "This Ship's plan only allows LocalDirect transfers. Upgrade to Level3Pro50G in Terminal (Marketplace for Servers) to use the Level 3 backend executor.",
    )
}

fn fail(e: AutomationError) -> Response {
    match e {
        AutomationError::Invalid(m) => error(StatusCode::BAD_REQUEST, "invalid_request", m),
        AutomationError::Level3Required => level3(),
        AutomationError::Expired => error(
            StatusCode::CONFLICT,
            "approval_expired",
            "This approval request has expired.",
        ),
        AutomationError::Store(StoreError::Missing) => error(
            StatusCode::NOT_FOUND,
            "not_found",
            "Record not found on this Ship.",
        ),
        AutomationError::Store(StoreError::Denied) => error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "This operation is not permitted for the current Pilot.",
        ),
        AutomationError::Store(StoreError::Conflict) => error(
            StatusCode::CONFLICT,
            "conflict",
            "The record changed or this action was already decided. Refresh and try again.",
        ),
        AutomationError::Store(StoreError::Limit) => error(
            StatusCode::INSUFFICIENT_STORAGE,
            "limit",
            "The Ship record limit was reached.",
        ),
        AutomationError::Store(e) => error(
            status(e),
            "storage_unavailable",
            "The Ship storage is temporarily unavailable.",
        ),
    }
}

fn store(s: &NativeBridge) -> ApiResult<ShipAutomationStore> {
    s.connectors
        .as_ref()
        .map(|c| c.automation())
        .ok_or_else(|| {
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "Ship storage is not mounted.",
            )
        })
}

fn entitlement(s: &NativeBridge, ctx: &ShipContext) -> ApiResult<ShipEntitlements> {
    let c = s.commercial.as_ref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "commercial_unavailable",
            "Commercial entitlements are not mounted.",
        )
    })?;
    c.read_entitlements(ctx).map_err(|e| fail(e.into()))
}

async fn run<F>(
    state: Arc<NativeBridge>,
    auth: Option<Extension<VerifiedAccount>>,
    f: F,
) -> Response
where
    F: FnOnce(&Arc<NativeBridge>, &ShipAutomationStore, &ShipContext, u64) -> ApiResult<Response>
        + Send
        + 'static,
{
    let a = match account(auth) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    tokio::task::spawn_blocking(move || {
        let ctx = state
            .registry
            .select_member(a.user())
            .map_err(|e| status(e).into_response())?;
        let n = now().ok_or_else(|| StatusCode::SERVICE_UNAVAILABLE.into_response())?;
        if n >= a.expires() {
            return Err(StatusCode::UNAUTHORIZED.into_response());
        }
        let st = store(&state)?;
        f(&state, &st, &ctx, n)
    })
    .await
    .unwrap_or_else(|_| Err(StatusCode::SERVICE_UNAVAILABLE.into_response()))
    .unwrap_or_else(|e| e)
}

fn parse<T: serde::de::DeserializeOwned>(body: &Bytes) -> ApiResult<T> {
    serde_json::from_slice(body).map_err(|_| {
        error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Invalid JSON request body.",
        )
    })
}

fn json_content(headers: &HeaderMap) -> ApiResult<()> {
    let ok = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
        });
    if ok {
        Ok(())
    } else {
        Err(error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "json_required",
            "Send Content-Type: application/json.",
        ))
    }
}

pub(super) fn routes(r: Router<Arc<NativeBridge>>) -> Router<Arc<NativeBridge>> {
    r.route("/v4/events", get(events))
        .route("/v4/webhooks", get(webhooks).post(create_webhook))
        .route("/v4/webhooks/deliveries", get(deliveries))
        .route(
            "/v4/webhooks/{id}",
            axum::routing::delete(delete_webhook).put(update_webhook),
        )
        .route("/v4/webhooks/{id}/toggle", post(toggle_webhook))
        .route("/v4/webhooks/{id}/test", post(test_webhook))
        .route("/v4/approvals", get(approvals).post(create_approval))
        .route("/v4/approvals/{id}/approve", post(approve))
        .route("/v4/approvals/{id}/deny", post(deny))
        .route("/v4/transfers", get(transfers).post(create_transfer))
        .route("/v4/transfers/{id}/execute", post(execute_transfer))
}

#[derive(Deserialize, Default)]
struct EventQuery {
    topic: Option<String>,
}

async fn events(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Query(q): Query<EventQuery>,
) -> Response {
    run(s, auth, move |_, st, ctx, _| {
        let mut list = st.list_events(ctx, usize::MAX).map_err(fail)?;
        if let Some(t) = q.topic.filter(|t| !t.is_empty()) {
            list.retain(|e| e.topic == t);
        }
        Ok(private(json!({"ship": ctx.ship_id(), "events": list})))
    })
    .await
}

async fn webhooks(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Response {
    run(s, auth, |s, st, ctx, _| {
        let list = st.list_webhooks(ctx).map_err(fail)?;
        let secrets = match s.vault.as_ref() {
            Some(v) => v
                .list_secret_metadata(ctx.ship_id())
                .map_err(|e| fail(e.into()))?
                .into_iter()
                .filter(|m| m.kind == arcum_domain::connectors::SecretKind::WebhookSecret)
                .map(|m| json!({"secret_id": m.secret_id, "label": m.label}))
                .collect::<Vec<_>>(),
            None => Vec::new(),
        };
        Ok(private(json!({
            "ship": ctx.ship_id(),
            "webhooks": list,
            "webhook_secrets": secrets,
            "vault_ready": s.vault.is_some(),
        })))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebhookInput {
    name: String,
    url: String,
    #[serde(default = "all_topics")]
    topics: Vec<String>,
    #[serde(default)]
    secret_ref: Option<Uuid>,
    #[serde(default)]
    secret_value: Option<String>,
    #[serde(default)]
    generate_secret: bool,
    #[serde(default = "enabled")]
    enabled: bool,
}
fn all_topics() -> Vec<String> {
    vec!["*".into()]
}
fn enabled() -> bool {
    true
}

fn public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_broadcast()
                || v.is_documentation()
                || v.is_unspecified()
                || v.is_multicast()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)))
        }
        std::net::IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                return public_ip(std::net::IpAddr::V4(v4));
            }
            let s = v.segments();
            // Only global unicast 2000::/3; excludes loopback, unique-local and link-local.
            (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8) && !(s[0] == 0x2002)
        }
    }
}

fn validate_destination(url: &str) -> ApiResult<()> {
    let u = parse_webhook_url(url).ok_or_else(|| {
        error(
            StatusCode::BAD_REQUEST,
            "invalid_url",
            "Webhook URL must be an HTTP or HTTPS URL without embedded credentials.",
        )
    })?;
    let host = u.host.trim_end_matches('.').to_ascii_lowercase();
    let blocked = host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| !public_ip(ip));
    if blocked {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "blocked_destination",
            "Webhook destinations must be public addresses; loopback, private and link-local addresses are not allowed.",
        ));
    }
    Ok(())
}

async fn create_webhook(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    run(s, auth, move |s, st, ctx, n| {
        require_human_master(&ctx).map_err(fail)?;
        json_content(&headers)?;
        let input: WebhookInput = parse(&body)?;
        validate_destination(input.url.trim())?;
        let mut generated = None;
        if input.generate_secret {
            if input.secret_ref.is_some()
                || input.secret_value.as_ref().is_some_and(|v| !v.is_empty())
            {
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "Choose only one webhook signing option.",
                ));
            }
            // Two independent random UUIDs provide 244 random bits.
            generated = Some(format!(
                "{}{}",
                Uuid::new_v4().simple(),
                Uuid::new_v4().simple()
            ));
        }
        let secret = generated
            .as_deref()
            .or(input.secret_value.as_deref().filter(|v| !v.is_empty()));
        let w = WebhookSubscription {
            id: Uuid::new_v4(),
            ship_id: ctx.ship_id(),
            name: input.name.trim().into(),
            url: input.url.trim().into(),
            topics: input
                .topics
                .into_iter()
                .map(|t| t.trim().to_string())
                .collect(),
            secret_ref: input.secret_ref,
            enabled: input.enabled,
            created_at: n,
        };
        let (saved, event) = st
            .create_webhook(ctx, s.vault.as_ref(), w, secret.map(str::as_bytes))
            .map_err(fail)?;
        dispatch(s, ctx, vec![event]);
        let mut out = json!(saved);
        if let Some(g) = generated {
            out["generated_secret"] = json!(g);
        }
        Ok(reply(StatusCode::CREATED, out))
    })
    .await
}

async fn update_webhook(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    run(s, auth, move |s, st, ctx, n| {
        require_human_master(&ctx).map_err(fail)?;
        json_content(&headers)?;
        let input: WebhookInput = parse(&body)?;
        validate_destination(input.url.trim())?;
        if input.generate_secret || input.secret_value.is_some() {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Use an existing secret_ref when updating a webhook.",
            ));
        }
        let w = WebhookSubscription {
            id,
            ship_id: ctx.ship_id(),
            name: input.name.trim().into(),
            url: input.url.trim().into(),
            topics: input.topics,
            secret_ref: input.secret_ref,
            enabled: input.enabled,
            created_at: n,
        };
        let (saved, event) = st
            .update_webhook(ctx, s.vault.as_ref(), w, n)
            .map_err(fail)?;
        dispatch(s, ctx, vec![event]);
        Ok(private(saved))
    })
    .await
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ToggleInput {
    enabled: Option<bool>,
}

async fn toggle_webhook(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    run(s, auth, move |s, st, ctx, n| {
        require_human_master(&ctx).map_err(fail)?;
        let input: ToggleInput = if body.is_empty() {
            ToggleInput::default()
        } else {
            json_content(&headers)?;
            parse(&body)?
        };
        let (saved, event) = st.toggle_webhook(ctx, id, input.enabled, n).map_err(fail)?;
        dispatch(s, ctx, vec![event]);
        Ok(private(saved))
    })
    .await
}

async fn delete_webhook(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Path(id): Path<Uuid>,
) -> Response {
    run(s, auth, move |s, st, ctx, n| {
        let event = st.delete_webhook(ctx, id, n).map_err(fail)?;
        dispatch(s, ctx, vec![event]);
        Ok(private(json!({"deleted": id})))
    })
    .await
}

async fn deliveries(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Response {
    run(s, auth, |_, st, ctx, _| {
        let list = st.list_deliveries(ctx).map_err(fail)?;
        Ok(private(json!({"ship": ctx.ship_id(), "deliveries": list})))
    })
    .await
}

async fn test_webhook(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Path(id): Path<Uuid>,
) -> Response {
    run(s, auth, move |s, st, ctx, n| {
        require_human_master(&ctx).map_err(fail)?;
        let w = st
            .delivery_subscription(ctx, id)
            .map_err(fail)?
            .ok_or_else(|| {
                error(
                    StatusCode::CONFLICT,
                    "webhook_disabled",
                    "Enable this webhook before sending a test event.",
                )
            })?;
        let event = st
            .append_event(
                ctx,
                "webhook.test",
                "Webhook test event",
                json!({"subscription_id": id}),
                n,
            )
            .map_err(fail)?;
        let d = deliver(s, st, ctx, &w, &event).map_err(fail)?;
        Ok(private(d))
    })
    .await
}

fn hmac(key: &[u8], message: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let h = Sha256::digest(key);
        block[..32].copy_from_slice(&h);
    } else {
        block[..key.len()].copy_from_slice(&key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(message);
    let digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(digest);
    hex::encode(outer.finalize())
}

struct SendError {
    message: String,
    http: Option<u16>,
    retry: bool,
}

fn send_once(
    w: &WebhookSubscription,
    event: &ShipEvent,
    delivery: Uuid,
    body: &[u8],
    secret: Option<&[u8]>,
) -> Result<u16, SendError> {
    use std::io::Write;
    use std::net::ToSocketAddrs;
    use std::process::{Command, Stdio};

    let fatal = |m: &str| SendError {
        message: m.into(),
        http: None,
        retry: false,
    };
    let u = parse_webhook_url(&w.url).ok_or_else(|| fatal("invalid webhook URL"))?;
    let addresses: Vec<_> = (u.host.as_str(), u.port)
        .to_socket_addrs()
        .map_err(|_| SendError {
            message: "webhook DNS resolution failed".into(),
            http: None,
            retry: true,
        })?
        .collect();
    if addresses.is_empty() || addresses.iter().any(|a| !public_ip(a.ip())) {
        return Err(fatal(
            "webhook destination resolved to a blocked or empty address",
        ));
    }
    let ip = addresses[0].ip();
    let pinned = match ip {
        std::net::IpAddr::V4(v) => v.to_string(),
        std::net::IpAddr::V6(v) => format!("[{v}]"),
    };
    let timestamp = now().unwrap_or(event.created_at).to_string();
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.arg("-q")
        .args([
            "--silent",
            "--show-error",
            "--noproxy",
            "*",
            "--proto",
            "=http,https",
            "--max-redirs",
            "0",
            "--connect-timeout",
            "3",
            "--max-time",
            "8",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "--request",
            "POST",
            "--data-binary",
            "@-",
            "--header",
            "Content-Type: application/json",
            "--header",
            "User-Agent: Arcum-Terminal-Webhook/4",
        ])
        .arg("--resolve")
        .arg(format!("{}:{}:{}", u.host, u.port, pinned))
        .arg("--header")
        .arg(format!("X-Arcum-Event: {}", event.topic))
        .arg("--header")
        .arg(format!("X-Arcum-Event-Id: {}", event.id))
        .arg("--header")
        .arg(format!("X-Arcum-Delivery: {delivery}"))
        .arg("--header")
        .arg(format!("X-Arcum-Timestamp: {timestamp}"));
    if let Some(key) = secret {
        let mut signed = timestamp.as_bytes().to_vec();
        signed.push(b'.');
        signed.extend_from_slice(body);
        cmd.arg("--header")
            .arg(format!("X-Arcum-Signature: sha256={}", hmac(key, &signed)));
    }
    cmd.arg("--url")
        .arg(&w.url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd
        .spawn()
        .map_err(|_| fatal("webhook HTTP client could not start"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(body);
    }
    let out = child.wait_with_output().map_err(|_| SendError {
        message: "webhook HTTP client failed".into(),
        http: None,
        retry: true,
    })?;
    let code = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|c| *c > 0);
    if out.status.success() && code.is_some_and(|c| (200..300).contains(&c)) {
        return Ok(code.unwrap());
    }
    Err(SendError {
        message: match code {
            Some(c) => format!("webhook receiver returned HTTP {c}"),
            None => "webhook connection failed or timed out".into(),
        },
        http: code,
        retry: code.is_none_or(|c| c == 408 || c == 429 || c >= 500),
    })
}

fn deliver(
    s: &NativeBridge,
    st: &ShipAutomationStore,
    ctx: &ShipContext,
    w: &WebhookSubscription,
    event: &ShipEvent,
) -> Result<WebhookDelivery, AutomationError> {
    let mut d = WebhookDelivery {
        id: Uuid::new_v4(),
        subscription_id: w.id,
        event_id: event.id,
        status: WebhookDeliveryStatus::Pending,
        http_status: None,
        attempts: 0,
        last_error: None,
        created_at: now().unwrap_or(event.created_at),
    };
    st.record_delivery(ctx, &d)?;
    let body = serde_json::to_vec(event).unwrap_or_default();
    for attempt in 1..=3 {
        let current = match st.delivery_subscription(ctx, w.id) {
            Ok(Some(c)) => c,
            _ => {
                d.last_error = Some("webhook was disabled or deleted before delivery".into());
                break;
            }
        };
        let secret = match current.secret_ref {
            Some(id) => {
                let resolved = s.vault.as_ref().and_then(|v| {
                    let meta = v.get_secret_metadata(ctx.ship_id(), id).ok()??;
                    if meta.kind != arcum_domain::connectors::SecretKind::WebhookSecret {
                        return None;
                    }
                    v.resolve_secret(ctx.ship_id(), id).ok()
                });
                match resolved {
                    Some(v) => Some(v),
                    None => {
                        d.last_error = Some("webhook signing secret is unavailable".into());
                        break;
                    }
                }
            }
            None => None,
        };
        d.attempts = attempt;
        match send_once(&current, event, d.id, &body, secret.as_deref()) {
            Ok(code) => {
                d.status = WebhookDeliveryStatus::Delivered;
                d.http_status = Some(code);
                d.last_error = None;
                break;
            }
            Err(e) => {
                d.http_status = e.http;
                d.last_error = Some(e.message);
                if !e.retry {
                    break;
                }
                if attempt < 3 {
                    std::thread::sleep(std::time::Duration::from_millis(300 * u64::from(attempt)));
                }
            }
        }
    }
    if d.status != WebhookDeliveryStatus::Delivered {
        d.status = WebhookDeliveryStatus::Failed;
    }
    st.record_delivery(ctx, &d)
}

type DeliveryTask = (Arc<NativeBridge>, ShipContext, Vec<ShipEvent>);

pub(super) fn dispatch(s: &Arc<NativeBridge>, ctx: &ShipContext, events: Vec<ShipEvent>) {
    if events.is_empty() {
        return;
    }
    static QUEUE: std::sync::OnceLock<std::sync::mpsc::SyncSender<DeliveryTask>> =
        std::sync::OnceLock::new();
    let q = QUEUE.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<DeliveryTask>(128);
        std::thread::spawn(move || {
            while let Ok((s, ctx, events)) = rx.recv() {
                let Ok(st) = store(&s) else { continue };
                for event in events {
                    if let Ok(hooks) = st.matching_webhooks(&ctx, &event.topic) {
                        for w in hooks {
                            if deliver(&s, &st, &ctx, &w, &event).is_err() {
                                eprintln!(
                                    "native bridge: webhook delivery record could not be saved"
                                );
                            }
                        }
                    }
                }
            }
        });
        tx
    });
    if q.try_send((s.clone(), *ctx, events)).is_err() {
        eprintln!("native bridge: webhook delivery queue is full; event remains in Ship event log");
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalInput {
    action_kind: String,
    target_summary: String,
    #[serde(default = "default_payload")]
    payload_json: Value,
    #[serde(default)]
    simulate_ai: bool,
}

async fn approvals(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Response {
    run(s, auth, |_, st, ctx, n| {
        let list = st.list_approvals(ctx, n).map_err(fail)?;
        Ok(private(json!({
            "ship": ctx.ship_id(),
            "can_decide": require_human_master(&ctx).is_ok(),
            "approvals": list,
        })))
    })
    .await
}

async fn create_approval(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    run(s, auth, move |s, st, ctx, n| {
        json_content(&headers)?;
        let input: ApprovalInput = parse(&body)?;
        if input.action_kind == "transfer.execute" {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "use_transfers",
                "Create transfer approvals through POST /v4/transfers.",
            ));
        }
        let radio = s.radio.as_ref().ok_or_else(|| {
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "radio_unavailable",
                "Radio is unavailable; the Master cannot be notified.",
            )
        })?;
        let (a, e) = st
            .create_approval(
                ctx,
                radio,
                input.action_kind.trim(),
                input.target_summary.trim(),
                input.payload_json,
                input.simulate_ai,
                n,
            )
            .map_err(fail)?;
        dispatch(s, ctx, vec![e]);
        Ok(reply(StatusCode::CREATED, json!(a)))
    })
    .await
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct DecisionInput {
    #[serde(default, alias = "note")]
    decision_note: Option<String>,
}

async fn decide(
    s: Arc<NativeBridge>,
    auth: Option<Extension<VerifiedAccount>>,
    id: Uuid,
    headers: HeaderMap,
    body: Bytes,
    approved: bool,
) -> Response {
    run(s, auth, move |s, st, ctx, n| {
        require_human_master(&ctx).map_err(fail)?;
        let input: DecisionInput = if body.is_empty() {
            DecisionInput::default()
        } else {
            json_content(&headers)?;
            parse(&body)?
        };
        let ent = if approved {
            match s.commercial.as_ref() {
                Some(c) => Some(c.read_entitlements(ctx).map_err(|e| fail(e.into()))?),
                None => None,
            }
        } else {
            None
        };
        let out = st
            .decide_approval(ctx, id, approved, input.decision_note, ent.as_ref(), n)
            .map_err(fail)?;
        dispatch(s, ctx, out.events.clone());
        if out
            .transfer
            .as_ref()
            .is_some_and(|t| t.status == TransferStatus::BlockedByTier)
        {
            return Ok(reply(
                StatusCode::FORBIDDEN,
                json!({
                    "error": "Level3Required",
                    "message": "The approval was recorded, but the Ship no longer has Level 3. Upgrade to Level3Pro50G.",
                    "approval": out.approval,
                    "transfer": out.transfer,
                }),
            ));
        }
        Ok(private(out))
    })
    .await
}

async fn approve(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    decide(s, auth, id, headers, body, true).await
}
async fn deny(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    decide(s, auth, id, headers, body, false).await
}

fn mode<'de, D: serde::Deserializer<'de>>(d: D) -> Result<ExecutorMode, D::Error> {
    let s = String::deserialize(d)?;
    match s.as_str() {
        "local_direct" | "LocalDirect" => Ok(ExecutorMode::LocalDirect),
        "level3_backend_executor" | "Level3BackendExecutor" => {
            Ok(ExecutorMode::Level3BackendExecutor)
        }
        _ => Err(serde::de::Error::custom("unknown executor mode")),
    }
}
fn local_mode() -> ExecutorMode {
    ExecutorMode::LocalDirect
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferRequest {
    source_server_id: Uuid,
    dest_server_id: Uuid,
    source_path: String,
    dest_path: String,
    #[serde(default = "local_mode", deserialize_with = "mode")]
    executor_mode: ExecutorMode,
    #[serde(default)]
    simulate_ai: bool,
}

async fn transfers(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Response {
    run(s, auth, |s, st, ctx, _| {
        let e = entitlement(s, ctx)?;
        let list = st.list_transfers(ctx).map_err(fail)?;
        let servers = st.transfer_servers(ctx).map_err(fail)?;
        Ok(private(json!({
            "ship": ctx.ship_id(),
            "plan_tier": e.plan_tier,
            "executor_mode_allowed": e.executor_mode_allowed,
            "level3_available": transfer_allowed(&e, ExecutorMode::Level3BackendExecutor),
            "can_execute": require_human_master(&ctx).is_ok(),
            "servers": servers,
            "transfers": list,
        })))
    })
    .await
}

async fn create_transfer(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    run(s, auth, move |s, st, ctx, n| {
        json_content(&headers)?;
        let input: TransferRequest = parse(&body)?;
        let e = entitlement(s, ctx)?;
        let out = st
            .create_transfer(
                ctx,
                s.radio.as_ref(),
                &e,
                TransferInput {
                    source_server_id: input.source_server_id,
                    dest_server_id: input.dest_server_id,
                    source_path: input.source_path,
                    dest_path: input.dest_path,
                    executor_mode: input.executor_mode,
                    simulate_ai: input.simulate_ai,
                },
                n,
            )
            .map_err(fail)?;
        dispatch(s, ctx, out.events.clone());
        match out.transfer.status {
            TransferStatus::BlockedByTier => Ok(reply(
                StatusCode::FORBIDDEN,
                json!({
                    "error": "Level3Required",
                    "message": "This Ship's plan only allows LocalDirect transfers. Upgrade to Level3Pro50G in Terminal (Marketplace for Servers) to use the Level 3 backend executor.",
                    "transfer": out.transfer,
                }),
            )),
            TransferStatus::PendingApproval => Ok(reply(StatusCode::ACCEPTED, json!(out))),
            _ => Ok(reply(StatusCode::CREATED, json!(out))),
        }
    })
    .await
}

fn discover_endpoint(
    s: &NativeBridge,
    a: &VerifiedAccount,
    resource: Uuid,
    path: &str,
    kind: arcum_domain::typed_read::ReadKind,
) -> Option<CopyEndpoint> {
    let n = now()?;
    let (grants, _, _) = s
        .registry
        .access_store()
        .own_grants_for_member(a.user(), n)
        .ok()?;
    for g in grants {
        if g.capability != arcum_domain::execution_authority::Capability::InventoryRead
            || g.expires <= n
        {
            continue;
        }
        if let Ok((_, ws)) =
            s.registry
                .workspace_with_member(a.user(), &s.catalog(), g.id, resource, n)
        {
            for t in ws.tools {
                if t.operation == kind
                    && matches!(
                        t.availability,
                        arcum_store::ship_authority::workspace::Availability::Candidate
                    )
                {
                    if let Some(grant) = t.grants.first() {
                        return Some(CopyEndpoint {
                            resource,
                            visibility: g.id,
                            tool: t.id,
                            grant: *grant,
                            path: path.into(),
                        });
                    }
                }
            }
        }
    }
    None
}

async fn execute_transfer(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    let a = match account(auth) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let s2 = s.clone();
    let a2 = a.clone();
    let prepared = tokio::task::spawn_blocking(move || -> ApiResult<_> {
        let ctx = s2
            .registry
            .select_member(a2.user())
            .map_err(|e| status(e).into_response())?;
        require_human_master(&ctx).map_err(fail)?;
        let st = store(&s2)?;
        let e = entitlement(&s2, &ctx)?;
        let job = st
            .list_transfers(&ctx)
            .map_err(fail)?
            .into_iter()
            .find(|t| t.id == id)
            .ok_or_else(|| fail(StoreError::Missing.into()))?;
        if job.executor_mode != ExecutorMode::Level3BackendExecutor {
            return Err(error(
                StatusCode::CONFLICT,
                "local_direct",
                "LocalDirect transfers run directly between servers; the backend does not relay them.",
            ));
        }
        if !transfer_allowed(&e, job.executor_mode) {
            return Err(level3());
        }
        if job.status != TransferStatus::Queued {
            return Err(fail(StoreError::Conflict.into()));
        }
        let mount = s2.files.as_ref().ok_or_else(|| {
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "file_runtime_unavailable",
                "The server file runtime is unavailable; the transfer remains queued.",
            )
        })?;
        if !same_file_origin(&headers, &mount.origin) {
            return Err(error(
                StatusCode::FORBIDDEN,
                "forbidden",
                "A same-origin request is required to execute a transfer.",
            ));
        }
        use arcum_domain::typed_read::ReadKind;
        let source = discover_endpoint(
            &s2,
            &a2,
            job.source_server_id,
            &job.source_path,
            ReadKind::FileRead,
        );
        let destination = discover_endpoint(
            &s2,
            &a2,
            job.dest_server_id,
            &job.dest_path,
            ReadKind::FileCreate,
        );
        let (Some(source), Some(destination)) = (source, destination) else {
            return Err(error(
                StatusCode::FORBIDDEN,
                "file_grants_required",
                "Active file read and file create grants are required on the enrolled source and destination servers. The transfer remains queued.",
            ));
        };
        if job.source_server_id == job.dest_server_id {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "same_server",
                "Backend execution requires two different servers.",
            ));
        }
        let n = now().ok_or_else(|| StatusCode::SERVICE_UNAVAILABLE.into_response())?;
        let (_, event) = st.start_transfer(&ctx, id, &e, n).map_err(fail)?;
        dispatch(&s2, &ctx, vec![event]);
        Ok((ctx, st, CopyFileBody { source, destination }, headers))
    })
    .await;
    let (ctx, st, request, headers) = match prepared {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return e,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };

    // Run completion independently so a disconnected client does not leave the job running.
    tokio::spawn(async move {
        let response = transfer_file(s.clone(), a, headers, request, None).await;
        let result = match response {
            Ok(r) => {
                let bytes = axum::body::to_bytes(r.into_body(), 64 * 1024).await;
                match bytes
                    .ok()
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                    .and_then(|v| v["copied_bytes"].as_u64())
                {
                    Some(n) => Ok(n),
                    None => Err("transfer result could not be confirmed".to_string()),
                }
            }
            Err(code) => Err(format!(
                "server file operation returned HTTP {}",
                code.as_u16()
            )),
        };
        tokio::task::spawn_blocking(move || {
            let n = now().unwrap_or(1);
            match st.finish_transfer(&ctx, id, result, n) {
                Ok((job, event)) => {
                    dispatch(&s, &ctx, vec![event]);
                    private(json!({"transfer": job}))
                }
                Err(e) => fail(e),
            }
        })
        .await
        .unwrap_or_else(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())
    })
    .await
    .unwrap_or_else(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())
}

/// Record successful existing Bridge mutations and gate high-risk AI mutations.
pub(super) async fn record_existing_mutations(
    State(s): State<Arc<NativeBridge>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let topic = if method == Method::GET || method == Method::HEAD || method == Method::OPTIONS {
        None
    } else {
        match path.as_str() {
            "/v4/ship/connectors" => Some("connector.created"),
            p if p.starts_with("/v4/ship/connectors/") && p.ends_with("/tools") => {
                Some("connector.tool_registered")
            }
            "/v4/ship/connector-grants" => Some("connector.grant_updated"),
            "/v4/ship/files" => Some("file.operation"),
            "/v4/ship/files/copy" => Some("file.copied"),
            "/v4/ship/files/move" => Some("file.moved"),
            "/v4/ship/blobs" => Some("blob.uploaded"),
            "/v4/ship/install-token" | "/v4/enroll/tokens" => Some("server.enrollment_requested"),
            "/v4/enroll/revoke" => Some("server.enrollment_revoked"),
            "/v4/gateway/providers" => Some("connector.gateway_provider_registered"),
            "/v4/ship/console/open" => Some("server.console_opened"),
            "/v4/radio/timeline" => Some("radio.timeline_posted"),
            "/v4/radio/chats" => Some("radio.chat_posted"),
            _ => None,
        }
    };
    let acct = req.extensions().get::<VerifiedAccount>().cloned();
    let (Some(topic), Some(a)) = (topic, acct) else {
        return next.run(req).await;
    };

    let high_risk = matches!(
        topic,
        "connector.created"
            | "connector.tool_registered"
            | "connector.grant_updated"
            | "file.operation"
            | "file.copied"
            | "file.moved"
            | "server.enrollment_requested"
            | "server.console_opened"
    );
    let mut req = req;
    let mut authorized = None;
    let mut file_mutation = false;
    if high_risk {
        let s2 = s.clone();
        let user = a.user();
        let ctx = tokio::task::spawn_blocking(move || s2.registry.select_member(user))
            .await
            .ok()
            .and_then(Result::ok);
        let Some(ctx) = ctx else {
            return StatusCode::FORBIDDEN.into_response();
        };
        if ctx.pilot_kind() == PilotKind::AiAgent {
            let (parts, body) = req.into_parts();
            let bytes = match axum::body::to_bytes(body, 1024 * 1024).await {
                Ok(b) => b,
                Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
            };
            let operation = serde_json::from_slice::<Value>(&bytes)
                .ok()
                .and_then(|v| v.get("operation").cloned())
                .and_then(|o| {
                    o.get("operation")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .unwrap_or_default();
            let read_only_file = topic == "file.operation"
                && matches!(
                    operation.as_str(),
                    "file_read"
                        | "file_stat"
                        | "directory_list"
                        | "host_facts"
                        | "server_metrics"
                        | "server_describe"
                        | "service_status"
                );
            file_mutation = topic == "file.operation" && !read_only_file;
            let header_value = parts
                .headers
                .get("x-arcum-approval")
                .map(|h| h.to_str().ok().and_then(|v| Uuid::parse_str(v).ok()));
            if matches!(header_value, Some(None)) {
                return error(
                    StatusCode::BAD_REQUEST,
                    "invalid_approval",
                    "Invalid approval ID.",
                );
            }
            let approval_id = header_value.flatten();
            if !read_only_file {
                use sha2::{Digest, Sha256};
                let digest = hex::encode(Sha256::digest(&bytes));
                let action = if topic.starts_with("connector.") {
                    "connector.mutate"
                } else if topic == "file.moved" || topic == "file.copied" {
                    "file.transfer"
                } else if operation == "file_remove" {
                    "file.delete"
                } else {
                    "server.mutate"
                };
                let payload = json!({
                    "method": method.as_str(),
                    "path": path,
                    "body_sha256": digest,
                });
                let s2 = s.clone();
                let target = if operation.is_empty() {
                    format!("{} {}", method, path)
                } else {
                    format!("{} {} ({})", method, path, operation)
                };
                let gated = tokio::task::spawn_blocking(move || {
                    let n = now().unwrap_or(1);
                    gate_ai(&s2, &ctx, action, &target, payload, approval_id, n)
                })
                .await;
                match gated {
                    Ok(Ok(m)) => authorized = m,
                    Ok(Err(v)) => {
                        let code = if v["error"] == "approval_required" {
                            StatusCode::ACCEPTED
                        } else {
                            StatusCode::FORBIDDEN
                        };
                        return reply(code, v);
                    }
                    Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
                }
            }
            req = axum::extract::Request::from_parts(parts, axum::body::Body::from(bytes));
        }
    }

    let response = next.run(req).await;
    if response.status().is_success() && (topic != "file.operation" || file_mutation) {
        let _ = tokio::task::spawn_blocking(move || {
            if let (Ok(st), Ok(ctx), Some(n)) =
                (store(&s), s.registry.select_member(a.user()), now())
            {
                if authorized.is_some() {
                    // The approval.consumed event already records dual attribution.
                    return;
                }
                match st.append_event(&ctx, topic, topic, json!({"path": path}), n) {
                    Ok(e) => dispatch(&s, &ctx, vec![e]),
                    Err(_) => eprintln!("native bridge: could not record Ship event {topic}"),
                }
            }
        })
        .await;
    }
    response
}

/// Gate AI connector mutations and destructive MCP tool calls behind a single-use Master approval.
pub(super) fn gate_ai(
    s: &Arc<NativeBridge>,
    ctx: &ShipContext,
    action: &str,
    target: &str,
    payload: Value,
    approval_id: Option<Uuid>,
    n: u64,
) -> Result<Option<Uuid>, Value> {
    if !requires_master_approval(ctx.pilot_kind(), action) {
        return Ok(None);
    }
    let st = store(s).map_err(|_| json!({"error":"storage_unavailable"}))?;
    if let Some(id) = approval_id {
        let (a, e) = st
            .consume_approval(ctx, id, action, &payload, n)
            .map_err(|_| {
                json!({
                    "error":"approval_invalid",
                    "message":"The approval is missing, expired, already used, or does not match this action."
                })
            })?;
        dispatch(s, ctx, vec![e]);
        return Ok(a.authorized_by_master_id);
    }
    let radio = s.radio.as_ref().ok_or_else(|| {
        json!({"error":"radio_unavailable","message":"Master approval is required, but Radio is unavailable."})
    })?;
    let target = arcum_store::ship_authority::automation::truncate(target, 300);
    let (a, e) = st
        .create_approval(ctx, radio, action, &target, payload, false, n)
        .map_err(|_| json!({"error":"approval_unavailable","message":"Could not create an approval request."}))?;
    dispatch(s, ctx, vec![e]);
    Err(json!({
        "error":"approval_required",
        "message":"This AI Pilot action requires approval by the Ship's human Master.",
        "approval_id": a.id,
        "approval": a,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn webhook_signing_and_destination_checks() {
        // RFC 4231 test case 2.
        assert_eq!(
            hmac(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert!(validate_destination("https://hooks.example.com/a").is_ok());
        for u in [
            "http://127.0.0.1/",
            "http://localhost/",
            "http://169.254.169.254/",
            "http://10.0.0.1/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
        ] {
            assert!(validate_destination(u).is_err(), "{u}");
        }
    }
}
