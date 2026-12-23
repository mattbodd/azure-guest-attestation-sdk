// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Evidence collected from the guest and the TEE, independent of the verifier.

use crate::report::{CvmReportType, RuntimeClaims};
use crate::{Endorsement, EndorsementKind};
use base64::Engine;
use serde::{Serialize, Serializer};
use std::io;

/// TEE evidence collected from the CVM hardware.
#[derive(Debug, Clone)]
pub struct CvmEvidence {
    /// Auto-detected CVM report type.
    pub report_type: CvmReportType,
    /// Raw TEE report bytes, trimmed to the correct size for the detected type.
    pub tee_report: Vec<u8>,
    /// Runtime claims (if present in the NV-backed CVM report).
    pub runtime_claims: Option<RuntimeClaims>,
    /// Raw runtime claims bytes (empty if not present).
    pub runtime_data: Vec<u8>,
    /// Platform quote bytes (TD Quote for TDX, empty otherwise).
    /// Only populated when [`CvmEvidenceOptions::fetch_platform_quote`](crate::client::CvmEvidenceOptions::fetch_platform_quote) is `true`.
    pub platform_quote: Vec<u8>,
}

/// TPM device evidence collected for attestation.
///
/// Bundles the serializable [`TpmInfo`] (for the guest attestation JSON request).
#[derive(Debug, Clone)]
pub struct DeviceEvidence {
    /// The TPM attestation artifacts (AK cert/pub, PCR quote, ephemeral key, etc.).
    pub tpm_info: TpmInfo,
    /// PCR indices used in the quote.
    pub pcrs: Vec<u32>,
}

/// TEE proof types (subset for SNP + TDX).
#[derive(Debug, Clone)]
pub enum TeeProof {
    /// AMD SEV-SNP proof.
    Snp {
        /// Raw SNP attestation report bytes.
        snp_report: Vec<u8>,
        /// VCEK certificate chain (PEM).
        vcek_chain: Vec<u8>,
    },
    /// Intel TDX proof.
    Tdx {
        /// Raw TD quote bytes.
        td_quote: Vec<u8>,
    },
}

/// A single PCR index/digest pair.
#[derive(Debug, Clone, Serialize)]
pub struct PcrEntry {
    /// PCR index (0–23).
    #[serde(rename = "Index")]
    pub index: u32,
    /// SHA-256 digest value.
    #[serde(rename = "Digest", serialize_with = "as_b64")]
    pub digest: Vec<u8>,
}

/// TPM-related artifacts included in attestation requests.
#[derive(Debug, Clone, Serialize)]
pub struct TpmInfo {
    /// Attestation Key (AK) certificate (DER).
    #[serde(rename = "AikCert", serialize_with = "as_b64")]
    pub ak_cert: Vec<u8>,
    /// AK public area (TPM2B_PUBLIC).
    #[serde(rename = "AikPub", serialize_with = "as_b64")]
    pub ak_pub: Vec<u8>,
    /// PCR quote blob (TPMS_ATTEST).
    #[serde(rename = "PcrQuote", serialize_with = "as_b64")]
    pub pcr_quote: Vec<u8>,
    /// Quote signature.
    #[serde(rename = "PcrSignature", serialize_with = "as_b64")]
    pub pcr_sig: Vec<u8>,
    /// PCR indices included in the quote.
    #[serde(rename = "PcrSet")]
    pub pcr_set: Vec<u32>,
    /// Individual PCR digest values.
    #[serde(rename = "PCRs")]
    pub pcrs: Vec<PcrEntry>,
    /// Ephemeral encryption key public area.
    #[serde(rename = "EncKeyPub", serialize_with = "as_b64")]
    pub enc_key_pub: Vec<u8>,
    /// Certify info for the ephemeral key (TPMS_ATTEST).
    #[serde(rename = "EncKeyCertifyInfo", serialize_with = "as_b64")]
    pub enc_key_certify_info: Vec<u8>,
    /// Signature over the certify info.
    #[serde(rename = "EncKeyCertifyInfoSignature", serialize_with = "as_b64")]
    pub enc_key_certify_info_sig: Vec<u8>,
}

pub(crate) fn as_b64<S>(data: &[u8], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let s = base64::engine::general_purpose::STANDARD.encode(data);
    serializer.serialize_str(&s)
}

/// Source of the platform data that completes TEE evidence for appraisal.
///
/// Production code uses IMDS; tests substitute a fake so the
/// reuse-or-fetch rules in [`TeeProofInput::resolve`] run without network access.
pub(crate) trait PlatformDataSource {
    /// Fetch the AMD SEV-SNP VCEK certificate chain (PEM).
    fn vcek_chain(&self) -> io::Result<Vec<u8>>;
    /// Fetch the Intel TDX TD Quote for `tdx_report`.
    fn td_quote(&self, tdx_report: &[u8]) -> io::Result<Vec<u8>>;
}

/// TEE evidence and any caller-supplied platform data, awaiting resolution
/// into a [`TeeProof`].
pub(crate) enum TeeProofInput<'a> {
    Snp {
        report: &'a [u8],
        endorsement: Option<&'a Endorsement>,
    },
    Tdx {
        report: &'a [u8],
        platform_quote: &'a [u8],
    },
}

impl<'a> TeeProofInput<'a> {
    pub(crate) fn from_evidence(
        evidence: &'a CvmEvidence,
        endorsement: Option<&'a Endorsement>,
    ) -> Result<Self, CvmReportType> {
        match evidence.report_type {
            CvmReportType::SnpVmReport => Ok(Self::Snp {
                report: &evidence.tee_report,
                endorsement,
            }),
            CvmReportType::TdxVmReport => Ok(Self::Tdx {
                report: &evidence.tee_report,
                platform_quote: &evidence.platform_quote,
            }),
            unsupported => Err(unsupported),
        }
    }

    pub(crate) fn resolve(self, platform: &impl PlatformDataSource) -> io::Result<TeeProof> {
        match self {
            Self::Snp {
                report,
                endorsement,
            } => {
                let vcek_chain = match endorsement {
                    Some(e) if e.kind == EndorsementKind::Vcek => e.data.clone(),
                    _ => platform.vcek_chain()?,
                };
                Ok(TeeProof::Snp {
                    snp_report: report.to_vec(),
                    vcek_chain,
                })
            }
            Self::Tdx {
                report,
                platform_quote,
            } => {
                let td_quote = if platform_quote.is_empty() {
                    platform.td_quote(report)?
                } else {
                    platform_quote.to_vec()
                };
                Ok(TeeProof::Tdx { td_quote })
            }
        }
    }
}

/// [`PlatformDataSource`] for tests. Returns the configured data and fails any fetch
/// left unconfigured, so `FakePlatformDataSource::default()` proves supplied platform
/// data is reused rather than fetched.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct FakePlatformDataSource {
    pub(crate) vcek_chain: Option<Vec<u8>>,
    pub(crate) td_quote: Option<Vec<u8>>,
    pub(crate) vcek_calls: std::cell::Cell<usize>,
    pub(crate) reports: std::cell::RefCell<Vec<Vec<u8>>>,
}

#[cfg(test)]
impl PlatformDataSource for FakePlatformDataSource {
    fn vcek_chain(&self) -> io::Result<Vec<u8>> {
        self.vcek_calls.set(self.vcek_calls.get() + 1);
        self.vcek_chain
            .clone()
            .ok_or_else(|| io::Error::other("unexpected VCEK chain fetch"))
    }

    fn td_quote(&self, tdx_report: &[u8]) -> io::Result<Vec<u8>> {
        self.reports.borrow_mut().push(tdx_report.to_vec());
        self.td_quote
            .clone()
            .ok_or_else(|| io::Error::other("unexpected TD Quote fetch"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // PcrEntry
    #[test]
    fn pcr_entry_serialization() {
        let entry = PcrEntry {
            index: 7,
            digest: vec![0xAA; 32],
        };
        let json = serde_json::to_string(&entry).unwrap();
        assert!(json.contains("\"Index\":7"));
        assert!(json.contains("\"Digest\":"));
    }

    // TpmInfo
    #[test]
    fn tpm_info_serialization() {
        let info = TpmInfo {
            ak_cert: vec![1],
            ak_pub: vec![2],
            pcr_quote: vec![3],
            pcr_sig: vec![4],
            pcr_set: vec![0, 1, 7],
            pcrs: vec![PcrEntry {
                index: 0,
                digest: vec![0; 32],
            }],
            enc_key_pub: vec![5],
            enc_key_certify_info: vec![6],
            enc_key_certify_info_sig: vec![7],
        };
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("\"AikCert\":"));
        assert!(json.contains("\"AikPub\":"));
        assert!(json.contains("\"PcrQuote\":"));
        assert!(json.contains("\"PcrSignature\":"));
        assert!(json.contains("\"PcrSet\":[0,1,7]"));
        assert!(json.contains("\"EncKeyPub\":"));
    }
}
