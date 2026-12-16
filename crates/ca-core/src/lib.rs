//! The seam between the HTTP API and the AD CS client; tests use a fake.

use std::future::Future;

/// A PKCS#10 certificate signing request, DER encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Csr(pub Vec<u8>);

/// An issued X.509 certificate, DER encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate(pub Vec<u8>);

/// Certificate serial number as the CA reports it (hex, no separators).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialNumber(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRequest {
    pub csr: Csr,
    /// CA-specific profile, e.g. an AD CS certificate template name.
    pub profile: String,
}

/// RFC 5280 CRLReason codes the gateway accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationReason {
    Unspecified = 0,
    KeyCompromise = 1,
    AffiliationChanged = 3,
    Superseded = 4,
    CessationOfOperation = 5,
    CertificateHold = 6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueOutcome {
    Issued(Certificate),
    /// The CA queued the request for manual approval.
    Pending {
        request_id: u32,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum CaError {
    #[error("the CA denied the request: {0}")]
    Denied(String),
    #[error("the CA does not know serial number {0}")]
    UnknownSerial(String),
    #[error("could not reach the CA: {0}")]
    Unavailable(String),
    #[error("authentication to the CA failed: {0}")]
    Authentication(String),
}

pub trait CaBackend: Send + Sync {
    fn issue(
        &self,
        request: IssueRequest,
    ) -> impl Future<Output = Result<IssueOutcome, CaError>> + Send;

    fn revoke(
        &self,
        serial: SerialNumber,
        reason: RevocationReason,
    ) -> impl Future<Output = Result<(), CaError>> + Send;
}
