//! Per-request consent boundary for browser/local-process CTSign signing.
//! Wire requests keep their upstream format; approval belongs to the local UI.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    SignHash,
    SignPdf,
}

pub struct Request {
    pub operation: Operation,
    pub origin: String,
    pub serial: String,
    pub count: usize,
    /// Binds the displayed approval to this exact request without disclosing data.
    pub fingerprint: String,
}

/// Must obtain a new informed user decision before invoking `sign` exactly once.
/// A global API-enable toggle is not approval for an individual request.
pub trait Approval: Send + Sync {
    fn with_approval(
        &self,
        request: &Request,
        sign: &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<(), String>;

    /// Certificates currently readable on the plugged USB tokens (a fresh scan).
    /// Listed by `HubClient/GetCert` so a web page can see a token before any
    /// signing has loaded it. Headless hosts have no tokens to scan.
    fn token_certificates(&self) -> Vec<crate::ctsign::model::CertificateInfo> {
        Vec::new()
    }

    /// The user trusts this web origin to collect the token PIN on its own page, so
    /// a request carrying a PIN from it needs no per-request dialog. Off by default.
    fn trusts_page_pin(&self, _origin: &str) -> bool {
        false
    }

    /// Signs with a PIN typed on the web page. Only called when `trusts_page_pin`
    /// holds for `request.origin`; implementations must re-check it.
    fn with_page_pin(
        &self,
        _request: &Request,
        _pin: &str,
        _sign: &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<(), String> {
        Err("Chưa cho phép nhập PIN trên web".into())
    }
}

pub fn run<T>(
    approval: &dyn Approval,
    request: &Request,
    sign: impl FnOnce() -> T,
) -> Result<T, String> {
    let mut sign = Some(sign);
    let mut result = None;
    approval.with_approval(request, &mut || {
        let sign = sign.take().ok_or("Approval callback already consumed")?;
        result = Some(sign());
        Ok(())
    })?;
    result.ok_or_else(|| "User approval did not authorize signing".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returning_ok_without_a_user_authorized_callback_is_not_success() {
        struct EmptyApproval;
        impl Approval for EmptyApproval {
            fn with_approval(
                &self,
                _: &Request,
                _: &mut dyn FnMut() -> Result<(), String>,
            ) -> Result<(), String> {
                Ok(())
            }
        }
        let request = Request {
            operation: Operation::SignHash,
            origin: String::new(),
            serial: String::new(),
            count: 1,
            fingerprint: String::new(),
        };
        let mut signed = false;
        let result = run(&EmptyApproval, &request, || {
            signed = true;
        });
        assert!(result.is_err());
        assert!(!signed);
    }
}

/// Parses a comma-separated list of web origins (e.g. `https://a.example,https://b.example`).
/// Entries are trimmed, lower-cased and stripped of trailing slashes; empty entries are dropped.
pub fn parse_origin_list(list: &str) -> Vec<String> {
    list.split(',')
        .map(|o| o.trim().trim_end_matches('/').to_ascii_lowercase())
        .filter(|o| !o.is_empty())
        .collect()
}

#[cfg(test)]
mod origin_list_tests {
    use super::parse_origin_list;

    #[test]
    fn parses_trims_and_normalizes_origins() {
        assert_eq!(
            parse_origin_list(" https://Digicore.Example/ , ,https://b.example"),
            vec!["https://digicore.example", "https://b.example"]
        );
        assert!(parse_origin_list("").is_empty());
    }
}
