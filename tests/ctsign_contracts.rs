use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use digicore_signing::ctsign::{
    api, approval, certificate,
    model::{HashInfo, Response, SignHashRequest},
    signing::{self, Identity, SigningState},
};
use http_body_util::BodyExt;
use rsa::{RsaPrivateKey, pkcs8::DecodePrivateKey};
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{Arc, atomic::Ordering},
};
use tower::ServiceExt;

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/ctsign/dotnet-vector.json")).unwrap()
}
fn state() -> SigningState {
    // Explicit TEST ONLY approval host for synthetic contract signatures.
    let state = SigningState {
        api_approval: Some(Arc::new(FixtureApproval)),
        ..Default::default()
    };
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
struct FixtureApproval;
impl approval::Approval for FixtureApproval {
    fn with_approval(
        &self,
        _: &approval::Request,
        sign: &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<(), String> {
        sign()
    }
}
fn request(digest: &str) -> SignHashRequest {
    serde_json::from_value(json!({ "requestId": "test", "serinumber": fixture()["serial"], "hash": [{"Ma": "one", "DLieuHash": digest}] })).unwrap()
}

#[test]
fn matches_independent_dotnet_signature_byte_for_byte() {
    let vector = fixture();
    let response = state().sign_hash(request(vector["digest"].as_str().unwrap()));
    assert_eq!(response.status, 200);
    let signed = response.data.unwrap();
    assert_eq!(signed[0].signature.as_deref(), vector["signature"].as_str());
    assert_eq!(signed[0].ma.as_deref(), Some("one"));
    assert_eq!(signed[0].digest, vector["digest"]);
}

#[test]
fn imports_dotnet_pkcs12_and_rejects_wrong_password() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ctsign/pkcs12.fixture");
    assert!(signing::load_pkcs12(&path, "wrong-password").is_err());
    let loaded = signing::load_pkcs12(&path, "test-only").unwrap();
    let state = SigningState::default();
    state.add(loaded).unwrap();
    assert_eq!(
        state
            .sign_hash(request(fixture()["digest"].as_str().unwrap()))
            .data
            .unwrap()[0]
            .signature
            .as_deref(),
        fixture()["signature"].as_str()
    );
}

#[test]
fn imports_pem_and_rejects_mismatched_key() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ctsign");
    assert_eq!(
        signing::load_pem(
            &root.join("certificate.der"),
            &root.join("private-key.fixture")
        )
        .unwrap()
        .len(),
        1
    );
    let other_key = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
    assert!(
        Identity::software(
            include_bytes!("fixtures/ctsign/certificate.der").to_vec(),
            other_key
        )
        .is_err()
    );
}

#[test]
fn rejects_malformed_digest_batches_and_preserves_missing_certificate_error() {
    let state = state();
    for digest in ["!not-base64", "", "YWJj"] {
        let response = state.sign_hash(request(digest));
        assert_eq!(response.status, 500);
        assert!(response.data.is_none());
    }
    let mut batch = request(fixture()["digest"].as_str().unwrap());
    batch.hash.push(HashInfo {
        ma: None,
        digest: "bad".into(),
        signature: None,
    });
    assert!(state.sign_hash(batch).data.is_none());
    let mut missing = request("invalid");
    missing.serinumber = "FFFF".into();
    let result = state.sign_hash(missing);
    assert_eq!(result.status, 404);
    assert_eq!(
        result.message.as_deref(),
        Some("Không tìm thấy CTS có serinumber FFFF")
    );
}

#[test]
fn serial_comparison_and_identity_replacement_are_consistent() {
    assert_eq!(certificate::normalize_serial(" 00ab cd ").unwrap(), "ABCD");
    assert!(certificate::normalize_serial("x").is_err());
    let state = state();
    let loaded = signing::load_pem(
        Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/ctsign/certificate.der"
        )),
        Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/ctsign/private-key.fixture"
        )),
    )
    .unwrap();
    assert_eq!(state.add(loaded).unwrap(), 1);
    state.api_signing_enabled.store(true, Ordering::SeqCst);
    state.clear().unwrap();
    assert!(state.certificates().unwrap().is_empty());
    assert!(!state.api_signing_enabled.load(Ordering::SeqCst));
}

async fn call(state: SigningState, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
    // A real client always sends Host; the router refuses non-loopback names.
    let response = api::router(state, 32001)
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, "127.0.0.1:32001")
                .header("Content-Type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn original_probe_and_empty_store_contracts() {
    for method in ["GET", "POST"] {
        assert_eq!(
            call(
                SigningState::default(),
                method,
                "/API/Info/GetInfoCert",
                Value::Null
            )
            .await,
            (StatusCode::OK, json!("1"))
        );
        assert_eq!(
            call(
                SigningState::default(),
                method,
                "/api/SignHash/Version/id",
                Value::Null
            )
            .await
            .1,
            json!("3333333333333333")
        );
        assert_eq!(
            call(
                SigningState::default(),
                method,
                "/api/HubClient/GetCert",
                Value::Null
            )
            .await
            .1,
            json!({"status":0,"data":null,"message":null})
        );
    }
}

#[tokio::test]
async fn signhash_http_contract_and_explicit_api_enable() {
    let state = state();
    let vector = fixture();
    let body =
        json!({"serinumber":vector["serial"],"hash":[{"Ma":"one","DLieuHash":vector["digest"]}]});
    assert_eq!(
        call(
            state.clone(),
            "POST",
            "/api/HubClient/SignHash",
            body.clone()
        )
        .await
        .1["status"],
        403
    );
    state.api_signing_enabled.store(true, Ordering::SeqCst);
    let (status, response) = call(state, "POST", "/api/HubClient/SignHash", body).await;
    assert_eq!(status, StatusCode::OK);
    let response: Response<Vec<HashInfo>> = serde_json::from_value(response).unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(
        response.data.unwrap()[0].signature.as_deref(),
        vector["signature"].as_str()
    );
}

#[tokio::test]
async fn enabling_api_without_an_interactive_approval_host_never_signs() {
    let mut state = state();
    state.api_approval = None;
    state.api_signing_enabled.store(true, Ordering::SeqCst);
    let body = json!({"serinumber":fixture()["serial"],"hash":[{"DLieuHash":fixture()["digest"]}]});
    let (_, response) = call(state, "POST", "/api/HubClient/SignHash", body).await;
    assert_eq!(response["status"], 403);
    assert!(response["data"].is_null());
}

#[tokio::test]
async fn every_repeated_request_requires_approval_and_denied_pdf_never_reads_a_file() {
    use std::sync::Mutex;
    struct Deny(Mutex<Vec<(approval::Operation, usize, String)>>);
    impl approval::Approval for Deny {
        fn with_approval(
            &self,
            request: &approval::Request,
            _: &mut dyn FnMut() -> Result<(), String>,
        ) -> Result<(), String> {
            self.0.lock().unwrap().push((
                request.operation,
                request.count,
                request.fingerprint.clone(),
            ));
            Err("User declined".into())
        }
    }
    let denial = Arc::new(Deny(Mutex::new(Vec::new())));
    let mut state = state();
    state.api_approval = Some(denial.clone());
    state.api_signing_enabled.store(true, Ordering::SeqCst);
    let body = json!({"serinumber":fixture()["serial"],"filePath":"never-read-without-consent.pdf","sig":[{}]});
    for _ in 0..2 {
        let (_, response) = call(
            state.clone(),
            "POST",
            "/api/HubClient/signpdf",
            body.clone(),
        )
        .await;
        assert_eq!(response["status"], 403);
        assert!(response["data"].is_null());
    }
    let seen = denial.0.lock().unwrap();
    assert_eq!(seen.len(), 2, "the global enable flag cannot cache consent");
    assert_eq!(seen[0].0, approval::Operation::SignPdf);
    assert_eq!(seen[0].1, 1);
    assert_eq!(seen[0].2.len(), 64);
    assert_eq!(seen[0].2, seen[1].2);
}

#[tokio::test]
async fn disabling_api_while_user_is_answering_cancels_the_signing_operation() {
    struct Revoke(Arc<std::sync::atomic::AtomicBool>);
    impl approval::Approval for Revoke {
        fn with_approval(
            &self,
            _: &approval::Request,
            sign: &mut dyn FnMut() -> Result<(), String>,
        ) -> Result<(), String> {
            self.0.store(false, Ordering::SeqCst);
            sign()
        }
    }
    let mut state = state();
    state.api_approval = Some(Arc::new(Revoke(state.api_signing_enabled.clone())));
    state.api_signing_enabled.store(true, Ordering::SeqCst);
    let body = json!({"serinumber":fixture()["serial"],"hash":[{"DLieuHash":fixture()["digest"]}]});
    let (_, response) = call(state, "POST", "/api/HubClient/SignHash", body).await;
    assert_eq!(response["status"], 403);
    assert!(response["data"].is_null());
}

#[tokio::test]
async fn certificate_wire_shape_and_unimplemented_operations_are_honest() {
    let listing = state();
    listing.api_signing_enabled.store(true, Ordering::SeqCst);
    let (_, response) = call(listing, "GET", "/api/HubClient/GetCert", Value::Null).await;
    let cert = &response["data"][0];
    for name in [
        "serinumber",
        "subjectDN",
        "issuedDN",
        "pemCert",
        "valid",
        "validFrom",
        "validTo",
        "error",
    ] {
        assert!(cert.get(name).is_some(), "missing {name}");
    }
    assert_eq!(cert["valid"], false);
    assert_eq!(
        cert["subjectDN"],
        "CN=CTSign TEST ONLY, O=Local Interoperability Fixture"
    );
    assert_eq!(
        cert["issuedDN"],
        "CN=CTSign TEST ONLY, O=Local Interoperability Fixture"
    );
    assert_eq!(
        STANDARD.decode(cert["pemCert"].as_str().unwrap()).unwrap(),
        include_bytes!("fixtures/ctsign/certificate.der")
    );
    for action in ["signxml", "signooxml"] {
        let (_, response) = call(
            state(),
            "POST",
            &format!("/api/HubClient/{action}"),
            json!({}),
        )
        .await;
        assert_eq!(response["status"], 501);
        assert!(response["data"].is_null());
    }
    assert!(
        !STANDARD
            .decode(fixture()["signature"].as_str().unwrap())
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn live_original_probe_headers_and_cors_match() {
    let probe = api::router(SigningState::default(), 32001)
        .oneshot(
            Request::builder()
                .uri("/api/Info/GetInfoCert")
                .header(header::HOST, "127.0.0.1:32001")
                .header(header::ORIGIN, "https://comparison.invalid")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(probe.status(), StatusCode::OK);
    assert_eq!(
        probe.headers()[header::CONTENT_TYPE],
        "application/json; charset=utf-8"
    );
    assert_eq!(probe.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");

    let missing = api::router(SigningState::default(), 32001)
        .oneshot(
            Request::builder()
                .uri("/api/Info/GetInfoCert/a/b")
                .header(header::HOST, "127.0.0.1:32001")
                .header(header::ORIGIN, "https://comparison.invalid")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert!(
        missing
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );
}

#[tokio::test]
async fn signpdf_follows_original_contract() {
    let pdf_in = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>\nendobj\nxref\n0 4\n0000000000 65535 f\r\n0000000009 00000 n\r\n0000000058 00000 n\r\n0000000115 00000 n\r\ntrailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n186\n%%EOF\n";
    let serial = fixture()["serial"].clone();
    let body = json!({
        "serinumber": serial,
        "dataFile": STANDARD.encode(pdf_in),
        "sig": [{"type": 5, "page": 1}, {"type": 2, "page": 1, "x": 300, "y": 40, "w": 220, "h": 60, "info": "Ghi chú: đã duyệt"}]
    });
    let state = state();
    assert_eq!(
        call(
            state.clone(),
            "POST",
            "/api/HubClient/signpdf",
            body.clone()
        )
        .await
        .1["status"],
        403
    );
    state.api_signing_enabled.store(true, Ordering::SeqCst);
    let mut unknown = body.clone();
    unknown["serinumber"] = json!("ABCDEF0123");
    let (_, missing) = call(state.clone(), "POST", "/api/HubClient/signpdf", unknown).await;
    assert_eq!(missing["status"], 301);
    let (_, response) = call(state, "POST", "/api/HubClient/signpdf", body).await;
    assert_eq!(response["status"], 200, "{response}");
    assert_eq!(response["message"], "Ký pdf thành công");
    let signed = STANDARD.decode(response["data"].as_str().unwrap()).unwrap();
    let reports = digicore_signing::pdf::verify(&signed);
    assert_eq!(reports.len(), 2);
    assert!(reports.iter().all(|r| r.valid()));
}

#[tokio::test]
async fn a_page_pin_signs_only_for_a_trusted_origin_and_never_shows_a_dialog() {
    use std::sync::Mutex;
    struct Trust(Mutex<Vec<String>>);
    impl approval::Approval for Trust {
        fn with_approval(
            &self,
            _: &approval::Request,
            _: &mut dyn FnMut() -> Result<(), String>,
        ) -> Result<(), String> {
            panic!("a PIN request must not open the approval dialog");
        }
        fn trusts_page_pin(&self, origin: &str) -> bool {
            origin == "https://web.example"
        }
        fn with_page_pin(
            &self,
            _: &approval::Request,
            pin: &str,
            sign: &mut dyn FnMut() -> Result<(), String>,
        ) -> Result<(), String> {
            self.0.lock().unwrap().push(pin.to_owned());
            if pin == "0000" {
                return Err("Sai PIN".into());
            }
            sign()
        }
    }
    let trust = Arc::new(Trust(Mutex::new(Vec::new())));
    let mut state = state();
    state.api_approval = Some(trust.clone());
    state.api_signing_enabled.store(true, Ordering::SeqCst);
    let send = |origin: Option<&'static str>, pin: &'static str| {
        let state = state.clone();
        async move {
            let body = json!({"serinumber":fixture()["serial"],"pin":pin,"hash":[{"DLieuHash":fixture()["digest"]}]});
            let mut builder = Request::builder()
                .method("POST")
                .uri("/api/HubClient/SignHash")
                .header(header::HOST, "127.0.0.1:32001")
                .header("Content-Type", "application/json");
            if let Some(origin) = origin {
                builder = builder.header(header::ORIGIN, origin);
            }
            let response = api::router(state, 32001)
                .oneshot(builder.body(Body::from(body.to_string())).unwrap())
                .await
                .unwrap();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice::<Value>(&bytes).unwrap()
        }
    };
    let refused = send(Some("https://evil.example"), "1234").await;
    assert_eq!(refused["status"], 403);
    assert!(refused["data"].is_null());
    assert_eq!(send(None, "1234").await["status"], 403);
    assert!(
        trust.0.lock().unwrap().is_empty(),
        "an untrusted origin's PIN is never used"
    );

    let signed = send(Some("https://web.example"), "1234").await;
    assert_eq!(signed["status"], 200);
    assert_eq!(signed["data"][0]["CKy"], fixture()["signature"]);
    let wrong = send(Some("https://web.example"), "0000").await;
    assert_eq!(wrong["status"], 401);
    assert_eq!(wrong["message"], "Sai PIN");
    assert_eq!(*trust.0.lock().unwrap(), vec!["1234", "0000"]);
}

/// The desktop app lists the certificates on plugged tokens before any signing loaded
/// them into the state, so a web page can see the token and link it.
#[tokio::test]
async fn getcert_lists_token_certificates_before_any_signing() {
    struct Plugged(Vec<digicore_signing::ctsign::model::CertificateInfo>);
    impl approval::Approval for Plugged {
        fn with_approval(
            &self,
            _: &approval::Request,
            sign: &mut dyn FnMut() -> Result<(), String>,
        ) -> Result<(), String> {
            sign()
        }
        fn token_certificates(&self) -> Vec<digicore_signing::ctsign::model::CertificateInfo> {
            self.0.clone()
        }
    }
    let info = certificate::describe(include_bytes!("fixtures/ctsign/certificate.der")).unwrap();
    let state = SigningState {
        api_approval: Some(Arc::new(Plugged(vec![info.clone()]))),
        ..Default::default()
    };
    state.api_signing_enabled.store(true, Ordering::SeqCst);
    let (_, response) = call(state, "GET", "/api/HubClient/GetCert", Value::Null).await;
    assert_eq!(response["status"], 200);
    assert_eq!(response["data"][0]["serinumber"], json!(info.serinumber));
    assert_eq!(response["data"].as_array().unwrap().len(), 1);
}

/// Any web page can reach the loopback API, so while API signing is off GetCert must
/// not reveal the user's certificates: it answers exactly like a machine with no token.
#[tokio::test]
async fn getcert_hides_certificates_while_api_signing_is_off() {
    let state = state();
    assert!(!state.api_signing_enabled.load(Ordering::SeqCst));
    let (status, response) =
        call(state.clone(), "GET", "/api/HubClient/GetCert", Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response, json!({"status":0,"data":null,"message":null}));

    state.api_signing_enabled.store(true, Ordering::SeqCst);
    let (_, response) = call(state, "GET", "/api/HubClient/GetCert", Value::Null).await;
    assert_eq!(response["status"], 200);
}
