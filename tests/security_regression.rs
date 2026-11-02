// M6-D security regression: the localhost surfaces must refuse the classes of
// request that DNS rebinding, CSRF, an opaque origin or a malicious page can
// produce — and the native provider must never accept a PIN or claim a
// certificate it cannot read.
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use digicore_signing::{
    ctsign::{
        api, approval,
        signing::{Identity, SigningState},
    },
    esign::bridge::KeyRequest,
    token::provider::{
        CapabilityState, DeviceDescriptor, DeviceId, NativeBlocker, NativeStatus, ProviderKind,
        registry::{self, SelectionPolicy},
    },
};
use http_body_util::BodyExt;
use rsa::{RsaPrivateKey, pkcs8::DecodePrivateKey};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex, atomic::Ordering};
use tower::ServiceExt;

const PORT: u16 = 32001;

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/ctsign/dotnet-vector.json")).unwrap()
}

fn state() -> SigningState {
    let state = SigningState::default();
    state
        .add(vec![
            Identity::software(
                include_bytes!("fixtures/ctsign/certificate.der").to_vec(),
                RsaPrivateKey::from_pkcs8_pem(include_str!("fixtures/ctsign/private-key.fixture"))
                    .unwrap(),
            )
            .unwrap(),
        ])
        .unwrap();
    state
}

async fn send(
    state: SigningState,
    method: &str,
    path: &str,
    headers: &[(&'static str, &'static str)],
    body: Option<&Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let payload = body.map(Value::to_string).unwrap_or_default();
    let response = api::router(state, PORT)
        .oneshot(builder.body(Body::from(payload)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn loopback() -> Vec<(&'static str, &'static str)> {
    vec![
        ("host", "127.0.0.1:32001"),
        ("content-type", "application/json"),
        ("origin", "https://thuedientu.gdt.gov.vn"),
    ]
}

#[tokio::test]
async fn foreign_duplicate_and_missing_hosts_are_refused() {
    for headers in [
        vec![("host", "attacker.example:32001")],
        vec![("host", "127.0.0.1:32002")],
        vec![
            ("host", "127.0.0.1:32001"),
            ("host", "attacker.example:32001"),
        ],
        vec![],
    ] {
        let (status, body) = send(state(), "GET", "/api/Info/GetInfoCert", &headers, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{headers:?}");
        assert_eq!(body["status"], 403);
    }
}

#[tokio::test]
async fn a_null_origin_is_refused_even_on_a_read_route() {
    let (status, _) = send(
        state(),
        "GET",
        "/api/Info/GetInfoCert",
        &[("host", "127.0.0.1:32001"), ("origin", "null")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = send(state(), "GET", "/api/Info/GetInfoCert", &loopback(), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!("1"));
}

#[tokio::test]
async fn signing_requires_json_and_a_non_browser_form_is_refused() {
    let body = json!({"serinumber": "00", "hash": []});
    for (path, payload) in [
        ("/api/HubClient/SignHash", &body),
        (
            "/api/HubClient/SignPDF",
            &json!({"serinumber": "00", "sig": []}),
        ),
    ] {
        for content_type in ["text/plain", "application/x-www-form-urlencoded", ""] {
            let mut headers = vec![("host", "127.0.0.1:32001")];
            if !content_type.is_empty() {
                headers.push(("content-type", content_type));
            }
            let (status, _) = send(state(), "POST", path, &headers, Some(payload)).await;
            assert_eq!(
                status,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "{path} with {content_type:?}"
            );
        }
    }
    // JSON passes the media-type gate; with API signing disabled it must then be
    // refused for authorization, not because of the transport.
    let (status, body) = send(
        state(),
        "POST",
        "/api/HubClient/SignHash",
        &loopback(),
        Some(&body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], 403);
}

#[derive(Clone, Debug)]
struct Observed {
    operation: &'static str,
    origin: String,
    serial: String,
    count: usize,
    fingerprint: String,
}

struct Capture(Arc<Mutex<Vec<Observed>>>);

impl approval::Approval for Capture {
    fn with_approval(
        &self,
        request: &approval::Request,
        sign: &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<(), String> {
        self.0.lock().unwrap().push(Observed {
            operation: match request.operation {
                approval::Operation::SignHash => "sign_hash",
                approval::Operation::SignPdf => "sign_pdf",
            },
            origin: request.origin.clone(),
            serial: request.serial.clone(),
            count: request.count,
            fingerprint: request.fingerprint.clone(),
        });
        sign()
    }
}

#[tokio::test]
async fn approval_is_bound_to_the_exact_signed_bytes() {
    let observed = Arc::new(Mutex::new(Vec::new()));
    let mut state = state();
    state.api_approval = Some(Arc::new(Capture(observed.clone())));
    state.api_signing_enabled.store(true, Ordering::SeqCst);

    let vector = fixture();
    let digest = vector["digest"].as_str().unwrap().to_owned();
    let mut other = STANDARD.decode(&digest).unwrap();
    other[0] ^= 1;
    let other = STANDARD.encode(&other);
    assert_ne!(digest, other);

    for value in [digest.clone(), other] {
        let payload = json!({
            "requestId": "security",
            "serinumber": vector["serial"],
            "hash": [{"Ma": "one", "DLieuHash": value}],
        });
        let (status, body) = send(
            state.clone(),
            "POST",
            "/api/HubClient/SignHash",
            &loopback(),
            Some(&payload),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], 200, "{body}");
    }

    let observed = observed.lock().unwrap();
    assert_eq!(observed.len(), 2);
    for entry in observed.iter() {
        assert_eq!(entry.operation, "sign_hash");
        assert_eq!(entry.origin, "https://thuedientu.gdt.gov.vn");
        assert_eq!(entry.count, 1);
        assert!(!entry.serial.is_empty());
        assert_eq!(entry.fingerprint.len(), 64);
    }
    // The two requests carried different digests, so their approvals differ.
    assert_ne!(observed[0].fingerprint, observed[1].fingerprint);
}

#[tokio::test]
async fn no_apdu_surface_exists_on_the_localhost_api() {
    for path in [
        "/api/HubClient/RawApdu",
        "/api/HubClient/Transmit",
        "/api/APDU",
        "/api/HubClient/SelectApplication",
    ] {
        for method in ["GET", "POST"] {
            let (status, _) = send(state(), method, path, &loopback(), None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
        }
    }
}

fn epass() -> DeviceDescriptor {
    DeviceDescriptor {
        id: DeviceId::new(ProviderKind::NativePcsc, "FT ePass2003Auto 0"),
        label: "FTCOS/ePass2003 ATR candidate".into(),
        reader: Some("FT ePass2003Auto 0".into()),
        atr_hex: Some("3B9F958131FE9F006646530510523971DF00001500006D".into()),
        slot: None,
        module: None,
        present: true,
        states: vec![
            CapabilityState::DeviceDetected,
            CapabilityState::ProtocolCandidate,
        ],
        native: NativeStatus::unavailable(NativeBlocker::ApplicationUnconfirmed),
        metadata: Value::Null,
    }
}

#[test]
fn native_capability_is_never_inferred_from_detection() {
    let product = &registry::assess(&[epass()], true, SelectionPolicy::product())[0];
    assert!(
        !product
            .states
            .contains(&CapabilityState::NativeCertificateAvailable)
    );
    assert!(
        !product
            .states
            .contains(&CapabilityState::NativeSigningAvailable)
    );
    assert_eq!(product.selected, Some(ProviderKind::VendorPkcs11));
    assert!(product.fallback_used);

    let diagnostic = &registry::assess(&[epass()], true, SelectionPolicy::native_only())[0];
    assert!(
        diagnostic.selected.is_none(),
        "native-only must not fall back"
    );
    assert!(diagnostic.policy_refusal.is_some());
}

#[test]
fn a_web_page_cannot_supply_a_pin() {
    let input = json!({
        "CODE": "ONLINE_XML_CER_001",
        "PIN_CODE": "123456",
        "SERIAL_NUMBER": "1",
        "CHECK_CERT_SERIAL": "true",
    });
    let request = KeyRequest::from_input(&input, "https://thuedientu.gdt.gov.vn");
    assert!(request.page_pin_present);
    assert_eq!(request.serials, vec!["1".to_string()]);
    // There is no accessor that returns the page PIN: KeyRequest stores only the
    // boolean above, so a token login can only receive a PIN typed in the app.
}
