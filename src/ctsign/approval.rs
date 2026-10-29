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
