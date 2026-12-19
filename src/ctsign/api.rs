use crate::{
    activity::{Call, Channel},
    ctsign::{
        approval::{self, Operation},
        model::{Response, SignHashRequest, SignPdfRequest},
        signing::SigningState,
    },
};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware,
    response::{IntoResponse, Response as HttpResponse},
    routing::any,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::atomic::Ordering;
use tower_http::cors::{Any, CorsLayer};

pub const ADDRESS: &str = "127.0.0.1:32001";

pub fn router(state: SigningState, port: u16) -> Router {
    Router::new()
        .fallback(any(dispatch))
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
                .allow_headers(Any),
        )
        .layer(middleware::map_response(
            |mut response: HttpResponse| async move {
                if response.headers().get(header::CONTENT_TYPE)
                    == Some(&HeaderValue::from_static("application/json"))
                {
                    response.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json; charset=utf-8"),
                    );
                }
                // Chrome Private Network Access: a public https page (Digicore Web)
                // may reach this loopback service only if the preflight allows it.
                response.headers_mut().insert(
                    "access-control-allow-private-network",
                    HeaderValue::from_static("true"),
                );
                if response.status() == StatusCode::NOT_FOUND {
                    response
                        .headers_mut()
                        .remove(header::ACCESS_CONTROL_ALLOW_ORIGIN);
                }
                response
            },
        ))
        .layer(middleware::from_fn(record_call))
        // Origin stays open for the legacy invoice portals, so the local API is
        // guarded against DNS rebinding instead: a browser reaches this server by
        // 127.0.0.1/localhost, whereas a rebound attacker domain still sends its own
        // name in Host. Foreign hosts are rejected before any routing or approval.
        // Requests without a Host header are refused too; every HTTP/1.1 client,
        // including the legacy portals, sends one.
        .layer(middleware::from_fn(
            move |request: Request, next: middleware::Next| async move {
                // Exactly one loopback Host of this listener, and never the
                // opaque "null" origin a sandboxed frame or file:// page sends.
                // Both checks run before routing or approval.
                if is_local_host_header(request.headers(), port)
                    && !has_null_origin(request.headers())
                {
                    next.run(request).await
                } else {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({"status": 403, "message": "Host hoặc Origin không được phép"})),
                    )
                        .into_response()
                }
            },
        ))
}

/// True only for exactly one `Host` header naming this listener's loopback port.
/// Duplicate Host headers are a request-smuggling and rebinding signal, not a
/// legitimate client.
fn is_local_host_header(headers: &HeaderMap, port: u16) -> bool {
    let mut values = headers.get_all(header::HOST).iter();
    let Some(value) = values.next().and_then(|value| value.to_str().ok()) else {
        return false;
    };
    values.next().is_none() && is_local_host(Some(value), port)
}

/// `Origin: null` identifies a sandboxed frame, a `file://` page or a redirected
/// form. No supported portal sends it, so it is refused.
fn has_null_origin(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ORIGIN)
        .iter()
        .any(|value| value.as_bytes().eq_ignore_ascii_case(b"null"))
}

/// Signing requests must be JSON. A cross-site HTML form can only send
/// form/text/plain, so this blocks that class of request while every supported
/// portal (which posts JSON) keeps working.
fn is_json_content_type(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(value) = values.next().and_then(|value| value.to_str().ok()) else {
        return false;
    };
    values.next().is_none()
        && value
            .split(';')
            .next()
            .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
}

/// Accepts only the loopback names of this listener's port. Host names are
/// case-insensitive and may carry the port the client connected to.
fn is_local_host(value: Option<&str>, port: u16) -> bool {
    let Some(value) = value else { return false };
    let value = value.trim();
    ["127.0.0.1", "localhost", "[::1]"]
        .iter()
        .any(|host| value.eq_ignore_ascii_case(&format!("{host}:{port}")))
}

const MAX_BODY: usize = 1024 * 1024;

/// Records each API call in the activity history: endpoint, origin, certificate
/// serial and the API status. Hashes, PDF data and images are not kept.
async fn record_call(request: Request, next: middleware::Next) -> HttpResponse {
    if request.method() == Method::OPTIONS
        || request
            .uri()
            .path()
            .trim_matches('/')
            .eq_ignore_ascii_case("api/digicore/ping")
    {
        // The web page polls ping to detect the tool; keep it out of the history.
        return next.run(request).await;
    }
    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let path = request.uri().path().trim_matches('/');
    let action = path
        .strip_prefix("api/")
        .or_else(|| path.strip_prefix("API/"))
        .unwrap_or(path)
        .to_owned();
    let lower = action.to_ascii_lowercase();
    let signing = lower == "hubclient/signhash" || lower == "hubclient/signpdf";
    let call = Call::start(
        Channel::Ctsign,
        format!("{} {action}", request.method()),
        origin,
    )
    .signing(signing);
    let (parts, body) = request.into_parts();
    let Ok(body) = axum::body::to_bytes(body, MAX_BODY).await else {
        call.finish(false, "413", "Yêu cầu vượt quá 1 MB");
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let input: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let text = |key: &str| {
        input
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let target = match (
        text("filePath"),
        input.get("hash").and_then(Value::as_array),
    ) {
        (path, _) if !path.is_empty() => path,
        (_, Some(hashes)) => format!("{} hash {}", hashes.len(), text("requestId"))
            .trim()
            .to_owned(),
        _ => text("requestId"),
    };
    let call = call.certificate(text("serinumber")).target(target);

    let response = next.run(Request::from_parts(parts, Body::from(body))).await;
    let http = response.status();
    let (parts, body) = response.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX)
        .await
        .unwrap_or_default();
    let output: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let message = output
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    match output.get("status").and_then(Value::as_i64) {
        Some(200) => call.finish(true, "200", message),
        Some(0) => call.finish(false, "0", "Không có chứng thư nào"),
        Some(code) => call.finish(false, code.to_string(), message),
        None => call.finish(http.is_success(), http.as_u16().to_string(), ""),
    }
    HttpResponse::from_parts(parts, Body::from(body))
}

async fn dispatch(
    State(state): State<SigningState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> HttpResponse {
    if method != Method::GET && method != Method::POST {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let parts = uri
        .path()
        .trim_matches('/')
        .split('/')
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>();
    if !(parts.len() == 3 || parts.len() == 4) || parts[0] != "api" {
        return StatusCode::NOT_FOUND.into_response();
    }
    match (parts[1].as_str(), parts[2].as_str()) {
        ("digicore", "ping") => Json(json!({
            "status": 200,
            "message": "SUCCESS",
            "data": {
                "app": "Digicore Signing Tool",
                "version": env!("CARGO_PKG_VERSION"),
                "apiSigning": state.api_signing_enabled.load(Ordering::SeqCst),
                // This origin may send the token PIN with a signing request.
                "webPin": state.api_approval.as_deref().is_some_and(|approval| {
                    headers
                        .get(header::ORIGIN)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|origin| approval.trusts_page_pin(origin))
                }),
            }
        }))
        .into_response(),
        ("info", "getinfocert") => Json(json!("1")).into_response(),
        ("signhash", "version") => Json(json!("3333333333333333")).into_response(),
        ("hubclient", "getcert") => {
            // Any web page can call this loopback API, so the certificates (names,
            // tax codes, e-mail addresses) are only listed while the user has
            // enabled API signing. Otherwise the reply is the contract's own
            // "no certificate" answer, which reveals neither the token nor the toggle.
            if !state.api_signing_enabled.load(Ordering::SeqCst) {
                return Json(Response::<Value> {
                    status: 0,
                    data: None,
                    message: None,
                })
                .into_response();
            }
            // Reading the tokens blocks (PKCS#11), so it runs off the async runtime.
            let listing = state.clone();
            let listed = tokio::task::spawn_blocking(move || listing.listed_certificates())
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!(e)));
            let result = match listed {
                Ok(certs) if certs.is_empty() => Response {
                    status: 0,
                    data: None,
                    message: None,
                },
                Ok(certs) => Response::success(certs, "SUCCESS"),
                Err(e) => Response::error(500, e.to_string()),
            };
            Json(result).into_response()
        }
        ("hubclient", "signhash") => {
            if !is_json_content_type(&headers) {
                return (
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    Json(json!({"status": 415, "message": "Yêu cầu ký phải dùng Content-Type: application/json"})),
                )
                    .into_response();
            }
            if !state.api_signing_enabled.load(Ordering::SeqCst) {
                return Json(Response::<Value>::error(
                    403,
                    "Chưa cho phép ký hash qua API trong ứng dụng desktop",
                ))
                .into_response();
            }
            let mut request = match serde_json::from_slice::<SignHashRequest>(&body) {
                Ok(request) => request,
                Err(e) => {
                    return Json(Response::<Value>::error(
                        500,
                        format!("Invalid SignHash request: {e}"),
                    ))
                    .into_response();
                }
            };
            let pin = request.pin.take().filter(|pin| !pin.expose().is_empty());
            // The body holds the PIN, so bind the request to its digests instead.
            let digests = request
                .hash
                .iter()
                .map(|h| h.digest.as_str())
                .collect::<Vec<_>>()
                .join(",");
            let consent = approval_request(
                Operation::SignHash,
                &headers,
                if pin.is_some() {
                    digests.as_bytes()
                } else {
                    &body
                },
                &request.serinumber,
                request.hash.len(),
            );
            match tokio::task::spawn_blocking(move || match pin {
                Some(pin) => {
                    approved_with_pin(&state, &consent, pin.expose(), || state.sign_hash(request))
                }
                None => approved(&state, &consent, || state.sign_hash(request)),
            })
            .await
            {
                Ok(response) => Json(response).into_response(),
                Err(e) => Json(Response::<Value>::error(500, e.to_string())).into_response(),
            }
        }
        ("hubclient", "getfilelocal") => Json(Response::<String>::error(
            501,
            "Native file selection requires desktop build",
        ))
        .into_response(),
        ("hubclient", "signpdf") => {
            if !is_json_content_type(&headers) {
                return (
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    Json(json!({"status": 415, "message": "Yêu cầu ký phải dùng Content-Type: application/json"})),
                )
                    .into_response();
            }
            if !state.api_signing_enabled.load(Ordering::SeqCst) {
                return Json(Response::<Value>::error(
                    403,
                    "Chưa cho phép ký qua API trong ứng dụng desktop",
                ))
                .into_response();
            }
            let request = match serde_json::from_slice::<SignPdfRequest>(&body) {
                Ok(request) => request,
                Err(e) => {
                    return Json(Response::<Value>::error(
                        500,
                        format!("Lỗi không xác định:{e}"),
                    ))
                    .into_response();
                }
            };
            let consent = approval_request(
                Operation::SignPdf,
                &headers,
                &body,
                &request.serinumber,
                request.sig.len(),
            );
            match tokio::task::spawn_blocking(move || {
                approved(&state, &consent, || state.sign_pdf(request))
            })
            .await
            {
                Ok(response) => Json(response).into_response(),
                Err(e) => Json(Response::<Value>::error(500, e.to_string())).into_response(),
            }
        }
        ("hubclient", "signxml" | "signooxml") => Json(Response::<Value>::error(
            501,
            "Chức năng ký tài liệu chưa được triển khai; không có tài liệu nào được ký",
        ))
        .into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

fn approval_request(
    operation: Operation,
    headers: &HeaderMap,
    body: &[u8],
    serial: &str,
    count: usize,
) -> approval::Request {
    approval::Request {
        operation,
        origin: headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("Ứng dụng cục bộ (không có Origin)")
            .to_owned(),
        serial: serial.to_owned(),
        count,
        fingerprint: hex::encode(Sha256::digest(body)),
    }
}

fn approved<T>(
    state: &SigningState,
    request: &approval::Request,
    sign: impl FnOnce() -> Response<T>,
) -> Response<T> {
    let Some(approval) = state.api_approval.as_deref() else {
        return Response::error(403, "Cần ứng dụng desktop duyệt từng yêu cầu ký");
    };
    match approval::run(approval, request, || {
        if state.api_signing_enabled.load(Ordering::SeqCst) {
            sign()
        } else {
            Response::error(403, "Quyền yêu cầu ký qua API đã được tắt")
        }
    }) {
        Ok(response) => response,
        Err(_) => Response::error(403, "Người dùng chưa chấp thuận hoặc yêu cầu đã hết hạn"),
    }
}

/// Signing with a PIN typed on the web page. Refused unless the user trusted this origin
/// in the app settings; the error is reported as is (a wrong PIN must not look like a
/// declined dialog, and the caller must not retry blindly: tokens lock after a few tries).
fn approved_with_pin<T>(
    state: &SigningState,
    request: &approval::Request,
    pin: &str,
    sign: impl FnOnce() -> Response<T>,
) -> Response<T> {
    let Some(approval) = state.api_approval.as_deref() else {
        return Response::error(403, "Cần ứng dụng desktop duyệt từng yêu cầu ký");
    };
    if !approval.trusts_page_pin(&request.origin) {
        return Response::error(
            403,
            "Website này chưa được tin cậy để nhập PIN trên web. Thêm vào Digicore Signing Tool (Dịch vụ → Digicore Web → Website được nhập PIN) hoặc để trống PIN rồi nhập trong Tool.",
        );
    }
    let mut sign = Some(sign);
    let mut result = None;
    let outcome = approval.with_page_pin(request, pin, &mut || {
        let sign = sign.take().ok_or("Yêu cầu ký đã được xử lý")?;
        result = Some(if state.api_signing_enabled.load(Ordering::SeqCst) {
            sign()
        } else {
            Response::error(403, "Quyền yêu cầu ký qua API đã được tắt")
        });
        Ok(())
    });
    match (outcome, result) {
        (Ok(()), Some(response)) => response,
        (Err(message), _) => Response::error(401, message),
        (Ok(()), None) => Response::error(403, "Yêu cầu ký không được xử lý"),
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_static(value));
        }
        map
    }

    #[test]
    fn only_loopback_hosts_of_the_listening_port_are_accepted() {
        assert!(is_local_host(Some("127.0.0.1:32001"), 32001));
        assert!(is_local_host(Some("LOCALHOST:32001"), 32001));
        assert!(is_local_host(Some("[::1]:32001"), 32001));
        // DNS rebinding: the browser reaches 127.0.0.1 but keeps the attacker name.
        assert!(!is_local_host(Some("attacker.example:32001"), 32001));
        assert!(!is_local_host(Some("127.0.0.1:32002"), 32001));
        assert!(!is_local_host(Some("127.0.0.1"), 32001));
        assert!(!is_local_host(None, 32001));
    }

    #[test]
    fn a_duplicated_host_header_is_refused() {
        assert!(is_local_host_header(
            &headers(&[("host", "127.0.0.1:32001")]),
            32001
        ));
        assert!(!is_local_host_header(
            &headers(&[("host", "127.0.0.1:32001"), ("host", "attacker.example")]),
            32001
        ));
        assert!(!is_local_host_header(&headers(&[]), 32001));
    }

    #[test]
    fn a_null_origin_is_refused() {
        assert!(has_null_origin(&headers(&[("origin", "null")])));
        assert!(has_null_origin(&headers(&[("origin", "NULL")])));
        assert!(!has_null_origin(&headers(&[(
            "origin",
            "https://thuedientu.gdt.gov.vn"
        )])));
        assert!(!has_null_origin(&headers(&[])));
    }

    #[test]
    fn signing_requests_require_a_single_json_content_type() {
        assert!(is_json_content_type(&headers(&[(
            "content-type",
            "application/json"
        )])));
        assert!(is_json_content_type(&headers(&[(
            "content-type",
            "Application/JSON; charset=utf-8"
        )])));
        // A cross-site HTML form can send these but not application/json.
        for value in ["text/plain", "application/x-www-form-urlencoded"] {
            assert!(!is_json_content_type(&headers(&[("content-type", value)])));
        }
        assert!(!is_json_content_type(&headers(&[])));
        assert!(!is_json_content_type(&headers(&[
            ("content-type", "application/json"),
            ("content-type", "text/plain"),
        ])));
    }
}
