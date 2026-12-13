// ECDSA identities through HubClient/SignHash, with synthetic TEST ONLY keys.
// No token, PIN or Windows certificate store is touched.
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
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{Arc, Mutex, atomic::Ordering},
};
use tower::ServiceExt;

fn root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ctsign")
}

fn load(curve: &str) -> Identity {
    signing::load_pem(
        &root().join(format!("ec-{curve}-certificate.der")),
        &root().join(format!("ec-{curve}-private-key.fixture")),
    )
    .unwrap()
    .pop()
    .unwrap()
}

/// Records every approval request and signs when asked: TEST ONLY host.
#[derive(Default)]
struct Recording(Mutex<Vec<(approval::Operation, usize)>>);
impl approval::Approval for Recording {
    fn with_approval(
        &self,
        request: &approval::Request,
        sign: &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<(), String> {
        self.0
            .lock()
            .unwrap()
            .push((request.operation, request.count));
        sign()
    }
}

fn digests(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| Sha256::digest(format!("tệp số {i}").as_bytes()).to_vec())
        .collect()
}

fn verify(curve: &str, digest: &[u8], signature: &[u8]) {
    let der = std::fs::read(root().join(format!("ec-{curve}-certificate.der"))).unwrap();
    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    let point = cert.public_key().subject_public_key.data.as_ref();
    match curve {
        "p256" => p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
            .unwrap()
            .verify_prehash(
                digest,
                &p256::ecdsa::Signature::from_der(signature).unwrap(),
            )
            .unwrap(),
        "p384" => p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
            .unwrap()
            .verify_prehash(
                digest,
                &p384::ecdsa::Signature::from_der(signature).unwrap(),
            )
            .unwrap(),
        _ => unreachable!(),
    }
}

async fn call(state: SigningState, path: &str, body: Value) -> (StatusCode, Value) {
    let response = api::router(state, 32001)
        .oneshot(
            Request::builder()
                .method("POST")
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
async fn one_approval_signs_a_batch_of_files_with_a_p256_key() {
    let host = Arc::new(Recording::default());
    let state = SigningState {
        api_approval: Some(host.clone()),
        ..Default::default()
    };
    let identity = load("p256");
    let serial = identity.info.serinumber.clone();
    state.add(vec![identity]).unwrap();
    state.api_signing_enabled.store(true, Ordering::SeqCst);
    let digests = digests(5);
    let hash: Vec<Value> = digests
        .iter()
        .enumerate()
        .map(|(i, d)| json!({"Ma": format!("tep-{i}"), "DLieuHash": STANDARD.encode(d)}))
        .collect();
    let (status, response) = call(
        state,
        "/api/HubClient/SignHash",
        json!({"serinumber": serial, "hash": hash}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let response: Response<Vec<HashInfo>> = serde_json::from_value(response).unwrap();
    assert_eq!(response.status, 200, "{:?}", response.message);
    let signed = response.data.unwrap();
    assert_eq!(signed.len(), 5);
    for (i, (item, digest)) in signed.iter().zip(&digests).enumerate() {
        assert_eq!(item.ma.as_deref(), Some(format!("tep-{i}").as_str()));
        assert_eq!(
            item.digest,
            STANDARD.encode(digest),
            "digest echoed unchanged"
        );
        let signature = STANDARD.decode(item.signature.as_deref().unwrap()).unwrap();
        assert_eq!(signature[0], 0x30, "ECDSA signatures are returned as DER");
        verify("p256", digest, &signature);
    }
    let seen = host.0.lock().unwrap();
    assert_eq!(
        seen.as_slice(),
        &[(approval::Operation::SignHash, 5)],
        "the whole batch is one approval that names five files"
    );
}

#[test]
fn p384_key_signs_sha256_digests() {
    let state = SigningState::default();
    let identity = load("p384");
    assert_eq!(identity.key_kind().unwrap(), certificate::KeyKind::EcP384);
    let serial = identity.info.serinumber.clone();
    state.add(vec![identity]).unwrap();
    let digests = digests(2);
    let request: SignHashRequest = serde_json::from_value(json!({
        "serinumber": serial,
        "hash": digests.iter().map(|d| json!({"DLieuHash": STANDARD.encode(d)})).collect::<Vec<_>>()
    }))
    .unwrap();
    let response = state.sign_hash(request);
    assert_eq!(response.status, 200, "{:?}", response.message);
    for (item, digest) in response.data.unwrap().iter().zip(&digests) {
        verify(
            "p384",
            digest,
            &STANDARD.decode(item.signature.as_deref().unwrap()).unwrap(),
        );
    }
}

#[test]
fn imports_ec_pkcs12_and_rejects_mismatched_keys() {
    let loaded =
        signing::load_pkcs12(&root().join("ec-p256-pkcs12.fixture"), "ecdsa-test").unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].key_kind().unwrap(), certificate::KeyKind::EcP256);
    assert!(signing::load_pkcs12(&root().join("ec-p256-pkcs12.fixture"), "wrong").is_err());
    // P-256 certificate with the P-384 key, and with a fresh P-256 key.
    assert!(
        signing::load_pem(
            &root().join("ec-p256-certificate.der"),
            &root().join("ec-p384-private-key.fixture"),
        )
        .is_err()
    );
    let other = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    let other_pem = {
        use p256::pkcs8::EncodePrivateKey;
        other.to_pkcs8_pem(Default::default()).unwrap().to_string()
    };
    let dir = std::env::temp_dir().join(format!("ctsign-ecdsa-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("other.pem");
    std::fs::write(&key_path, other_pem).unwrap();
    assert!(signing::load_pem(&root().join("ec-p256-certificate.der"), &key_path).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn malformed_ec_batches_are_rejected_before_any_signature() {
    let state = SigningState::default();
    let identity = load("p256");
    let serial = identity.info.serinumber.clone();
    state.add(vec![identity]).unwrap();
    let request: SignHashRequest = serde_json::from_value(json!({
        "serinumber": serial,
        "hash": [
            {"DLieuHash": STANDARD.encode([7u8; 32])},
            {"DLieuHash": STANDARD.encode([7u8; 48])}
        ]
    }))
    .unwrap();
    let response = state.sign_hash(request);
    assert_eq!(response.status, 500);
    assert!(response.data.is_none());
}

#[tokio::test]
async fn signpdf_refuses_ecdsa_instead_of_writing_an_rsa_container() {
    let state = SigningState {
        api_approval: Some(Arc::new(Recording::default())),
        ..Default::default()
    };
    let identity = load("p256");
    let serial = identity.info.serinumber.clone();
    state.add(vec![identity]).unwrap();
    state.api_signing_enabled.store(true, Ordering::SeqCst);
    let pdf = STANDARD.encode(b"%PDF-1.4\n%%EOF\n");
    let (_, response) = call(
        state,
        "/api/HubClient/signpdf",
        json!({"serinumber": serial, "dataFile": pdf, "sig": [{"page": 1, "x": 0, "y": 0, "w": 100, "h": 50, "type": 2}]}),
    )
    .await;
    assert_eq!(response["status"], 500);
    assert!(response["data"].is_null());
    assert!(
        response["message"]
            .as_str()
            .unwrap_or_default()
            .contains("ECDSA"),
        "{response}"
    );
}

#[test]
fn raw_pkcs11_signatures_are_converted_to_der_and_checked() {
    use digicore_signing::crypto::certificate as crypto;
    let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    let digest = Sha256::digest(b"raw r||s");
    let signature: p256::ecdsa::Signature =
        p256::ecdsa::signature::hazmat::PrehashSigner::sign_prehash(&key, &digest).unwrap();
    let raw = signature.to_bytes().to_vec();
    assert_eq!(raw.len(), 64);
    let der = crypto::ecdsa_signature_der(crypto::KeyKind::EcP256, &raw).unwrap();
    assert_eq!(der, signature.to_der().as_bytes());
    // DER input is kept, garbage is refused.
    assert_eq!(
        crypto::ecdsa_signature_der(crypto::KeyKind::EcP256, &der).unwrap(),
        der
    );
    assert!(crypto::ecdsa_signature_der(crypto::KeyKind::EcP256, &[1, 2, 3]).is_err());
    assert!(crypto::ecdsa_signature_der(crypto::KeyKind::Rsa, &raw).is_err());
}

#[test]
fn rsa_certificates_are_still_recognised_as_rsa() {
    let der = std::fs::read(root().join("certificate.der")).unwrap();
    assert_eq!(
        certificate::key_kind(&der).unwrap(),
        certificate::KeyKind::Rsa
    );
}
