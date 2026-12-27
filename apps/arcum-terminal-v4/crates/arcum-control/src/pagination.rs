//! HTTP pagination for authorized list responses.
//! The handler runs first, so authentication and tenant filtering are unchanged.
use axum::{
    body::{to_bytes, Body},
    extract::{MatchedPath, Request},
    http::{header, Method, StatusCode, Uri},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::{json, Value};

pub(crate) const DEFAULT_PAGE: usize = 100;
pub(crate) const MAX_PAGE: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PageQuery {
    offset: usize,
    limit: usize,
}

fn fields(path: &str) -> Option<&'static [&'static str]> {
    Some(match path {
        "/v4/ship/inventory" => &["resources", "relations"],
        "/v4/ship/grants" | "/v4/ship/bootstrap" => &["grants"],
        "/v4/ship/jobs" | "/v1/user/jobs" => &["jobs"],
        "/v4/ship/connectors" | "/v4/connectors" => &["connectors"],
        "/v4/ship/connectors/{id}/tools" => &["tools"],
        "/v4/ship/connector-grants" => &["grants"],
        "/v4/ship/mcp/logs" => &["logs"],
        "/v4/radio/timeline" => &["posts"],
        "/v4/radio/chats" => &["messages"],
        "/v4/radio/inbox" => &["items"],
        "/v4/ship/blobs" => &["blobs"],
        "/v4/terminal/orders" => &["orders"],
        "/v4/events" => &["events"],
        "/v4/webhooks" => &["webhooks", "webhook_secrets"],
        "/v4/webhooks/deliveries" => &["deliveries"],
        "/v4/approvals" => &["approvals"],
        "/v4/transfers" => &["transfers", "servers"],
        "/v1/user/invoices" => &["invoices"],
        _ => return None,
    })
}

fn decode_key(key: &str) -> String {
    let bytes = key.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(part) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(part, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn number(value: &str) -> Result<usize, ()> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    value.parse().map_err(|_| ())
}

fn parse(query: &str) -> (Result<PageQuery, ()>, String) {
    let mut cursor = None;
    let mut after = None;
    let mut limit = None;
    let mut invalid = false;
    let mut rest = Vec::new();
    for part in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = part.split_once('=').unwrap_or((part, ""));
        let slot = match decode_key(key).as_str() {
            "cursor" => &mut cursor,
            "after" => &mut after,
            "limit" => &mut limit,
            _ => {
                rest.push(part);
                continue;
            }
        };
        if slot.is_some() {
            invalid = true;
        }
        match number(value) {
            Ok(n) => *slot = Some(n),
            Err(()) => {
                invalid = true;
                *slot = Some(0);
            }
        }
    }
    if cursor.is_some() && after.is_some() && cursor != after {
        invalid = true;
    }
    let limit = limit.unwrap_or(DEFAULT_PAGE);
    if !(1..=MAX_PAGE).contains(&limit) {
        invalid = true;
    }
    let result = if invalid {
        Err(())
    } else {
        Ok(PageQuery {
            offset: cursor.or(after).unwrap_or(0),
            limit,
        })
    };
    (result, rest.join("&"))
}

fn paginate(value: &mut Value, keys: &[&str], query: PageQuery) -> bool {
    let Some(object) = value.as_object_mut() else {
        return false;
    };
    let mut total = 0;
    let mut applied = Vec::new();
    for key in keys {
        if let Some(Value::Array(items)) = object.get_mut(*key) {
            total = total.max(items.len());
            let start = query.offset.min(items.len());
            let end = start.saturating_add(query.limit).min(items.len());
            *items = items.drain(start..end).collect();
            applied.push((*key).to_string());
        }
    }
    if applied.is_empty() {
        return false;
    }
    let end = query.offset.saturating_add(query.limit);
    let more = end < total;
    object.insert(
        "next_cursor".into(),
        if more {
            Value::String(end.to_string())
        } else {
            Value::Null
        },
    );
    object.insert("has_more".into(), Value::Bool(more));
    object.insert("total".into(), json!(total));
    object.insert("limit".into(), json!(query.limit));
    object.insert("paginated_fields".into(), json!(applied));
    true
}

pub(crate) async fn paginate_lists(mut request: Request, next: Next) -> Response {
    if request.method() != Method::GET {
        return next.run(request).await;
    }
    let path = request
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_else(|| request.uri().path().to_owned());
    let Some(keys) = fields(&path) else {
        return next.run(request).await;
    };
    let (query, rest) = parse(request.uri().query().unwrap_or(""));
    if request.uri().query().is_some() {
        let mut parts = request.uri().clone().into_parts();
        let mut target = request.uri().path().to_owned();
        if !rest.is_empty() {
            target.push('?');
            target.push_str(&rest);
        }
        let Ok(parsed) = target.parse() else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        parts.path_and_query = Some(parsed);
        let Ok(uri) = Uri::from_parts(parts) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        *request.uri_mut() = uri;
    }
    let response = next.run(request).await;
    if !response.status().is_success() {
        return response;
    }
    let is_json = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    if !is_json {
        return response;
    }
    let Ok(query) = query else {
        let mut bad = (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({
                "error": "invalid_pagination",
                "message": "Use a non-negative cursor or after value and a limit from 1 to 256."
            })),
        )
            .into_response();
        bad.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("private, no-store"),
        );
        return bad;
    };
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = to_bytes(body, usize::MAX).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Ok(mut value) = serde_json::from_slice::<Value>(&bytes) else {
        return Response::from_parts(parts, Body::from(bytes));
    };
    if !paginate(&mut value, keys, query) {
        return Response::from_parts(parts, Body::from(bytes));
    }
    let Ok(encoded) = serde_json::to_vec(&value) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(encoded))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::get, Router};
    use tower::ServiceExt;

    #[test]
    fn paginated_response_traverses_more_than_300_items() {
        let mut seen = Vec::new();
        let mut query = String::from("limit=128");
        let mut pages = 0;
        loop {
            let (parsed, _) = parse(&query);
            let mut value = json!({"events": (0..321).collect::<Vec<_>>()});
            assert!(paginate(&mut value, &["events"], parsed.unwrap()));
            let items = value["events"].as_array().unwrap();
            assert!(items.len() <= 128);
            seen.extend(items.iter().map(|v| v.as_u64().unwrap()));
            pages += 1;
            if value["has_more"] == false {
                assert!(value["next_cursor"].is_null());
                break;
            }
            query = format!(
                "limit=128&cursor={}",
                value["next_cursor"].as_str().unwrap()
            );
        }
        assert_eq!(pages, 3);
        assert_eq!(seen, (0..321).collect::<Vec<u64>>());
    }

    #[test]
    fn pagination_query_validation_and_filter_preservation() {
        let (q, rest) = parse("scope=ship&after=5&limit=256");
        assert_eq!(
            q,
            Ok(PageQuery {
                offset: 5,
                limit: 256
            })
        );
        assert_eq!(rest, "scope=ship");
        assert_eq!(parse("").0.unwrap().limit, DEFAULT_PAGE);
        for bad in [
            "limit=0",
            "limit=257",
            "cursor=-1",
            "cursor=x",
            "cursor=1&cursor=2",
            "cursor=1&after=2",
        ] {
            assert!(parse(bad).0.is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn middleware_preserves_filters_and_authentication() {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Q {
            scope: Option<String>,
        }
        let app = Router::new()
            .route(
                "/v4/radio/timeline",
                get(
                    |axum::extract::Query(q): axum::extract::Query<Q>,
                     headers: axum::http::HeaderMap| async move {
                        if !headers.contains_key("x-test-auth") {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        axum::Json(json!({"scope": q.scope, "posts": (0..305).collect::<Vec<_>>() }))
                            .into_response()
                    },
                ),
            )
            .route_layer(axum::middleware::from_fn(paginate_lists));
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v4/radio/timeline?scope=ship&cursor=300&limit=100")
                    .header("x-test-auth", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["scope"], "ship");
        assert_eq!(value["posts"], json!([300, 301, 302, 303, 304]));
        assert_eq!(value["has_more"], false);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v4/radio/timeline?limit=0")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
