// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Evidence collected from the guest and the TEE, independent of the verifier.

use crate::report::{CvmReportType, RuntimeClaims};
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

impl CvmEvidence {
    /// Adapt the legacy empty-quote sentinel to an optional typed artifact.
    pub(crate) fn td_quote(&self) -> Option<TdQuote> {
        (self.report_type == CvmReportType::TdxVmReport && !self.platform_quote.is_empty())
            .then(|| TdQuote::from(self.platform_quote.clone()))
    }
}

// These types distinguish artifact roles, not validity or authenticity. Legacy
// callers may supply arbitrary bytes; parsing and verification remain separate.
/// A borrowed SNP report, without parsed or verified contents.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SnpReport<'a>(&'a [u8]);

impl<'a> SnpReport<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }
}

/// A borrowed TD Report, used as input to TD Quote generation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TdReport<'a>(&'a [u8]);

impl<'a> TdReport<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for TdReport<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0
    }
}

/// A TD Quote, without parsed or verified contents.
#[derive(Debug, Clone)]
pub(crate) struct TdQuote(Vec<u8>);

impl From<Vec<u8>> for TdQuote {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

/// VCEK certificate-chain bytes, distinct from TDX endorsement material.
#[derive(Debug, Clone)]
pub(crate) struct VcekChain(Vec<u8>);

impl From<Vec<u8>> for VcekChain {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

/// A locally collected report, independent of endorsement or quote retrieval.
#[derive(Debug)]
pub(crate) enum TeeReport<'a> {
    Snp(SnpReport<'a>),
    Tdx(TdReport<'a>),
}

impl<'a> TryFrom<&'a CvmEvidence> for TeeReport<'a> {
    type Error = CvmReportType;

    fn try_from(evidence: &'a CvmEvidence) -> Result<Self, Self::Error> {
        match evidence.report_type {
            CvmReportType::SnpVmReport => Ok(Self::Snp(SnpReport::new(&evidence.tee_report))),
            CvmReportType::TdxVmReport => Ok(Self::Tdx(TdReport::new(&evidence.tee_report))),
            unsupported => Err(unsupported),
        }
    }
}

/// SNP evidence composed with the endorsement material needed for submission.
#[derive(Debug)]
pub(crate) struct SnpProof<'a> {
    report: SnpReport<'a>,
    vcek_chain: VcekChain,
}

impl<'a> SnpProof<'a> {
    pub(crate) fn new(report: SnpReport<'a>, vcek_chain: VcekChain) -> Self {
        Self { report, vcek_chain }
    }
}

/// TDX evidence ready for submission; a TD Report alone is insufficient.
#[derive(Debug)]
pub(crate) struct TdxProof {
    quote: TdQuote,
}

impl TdxProof {
    pub(crate) fn new(quote: TdQuote) -> Self {
        Self { quote }
    }
}

impl From<SnpProof<'_>> for TeeProof {
    fn from(proof: SnpProof<'_>) -> Self {
        Self::Snp {
            snp_report: proof.report.0.to_vec(),
            vcek_chain: proof.vcek_chain.0,
        }
    }
}

impl From<TdxProof> for TeeProof {
    fn from(proof: TdxProof) -> Self {
        Self::Tdx {
            td_quote: proof.quote.0,
        }
    }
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
// TODO(next breaking release): replace these raw Vec fields with owned typed
// proof components. Keep the current variants and fields until then because
// downstream callers construct and match them directly.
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
/// Production code uses IMDS; tests substitute a fake. Callers explicitly
/// choose which operation to perform before assembling a proof.
pub(crate) trait PlatformDataSource {
    /// Fetch the AMD SEV-SNP VCEK certificate chain (PEM).
    fn vcek_chain(&self) -> io::Result<VcekChain>;
    /// Fetch the Intel TDX TD Quote for `tdx_report`.
    fn td_quote(&self, tdx_report: &TdReport<'_>) -> io::Result<TdQuote>;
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
    fn vcek_chain(&self) -> io::Result<VcekChain> {
        self.vcek_calls.set(self.vcek_calls.get() + 1);
        self.vcek_chain
            .clone()
            .map(VcekChain::from)
            .ok_or_else(|| io::Error::other("unexpected VCEK chain fetch"))
    }

    fn td_quote(&self, tdx_report: &TdReport<'_>) -> io::Result<TdQuote> {
        self.reports.borrow_mut().push(tdx_report.as_ref().to_vec());
        self.td_quote
            .clone()
            .map(TdQuote::from)
            .ok_or_else(|| io::Error::other("unexpected TD Quote fetch"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Endorsement, EndorsementKind};

    fn cvm_evidence(report_type: CvmReportType) -> CvmEvidence {
        CvmEvidence {
            report_type,
            tee_report: vec![0xAA; 64],
            runtime_claims: None,
            runtime_data: Vec::new(),
            platform_quote: Vec::new(),
        }
    }

    #[test]
    fn legacy_snp_artifacts_compose_without_fetching() {
        let evidence = cvm_evidence(CvmReportType::SnpVmReport);
        for data in [vec![0xDD; 128], Vec::new()] {
            let endorsement = Endorsement {
                kind: EndorsementKind::Vcek,
                data,
                endorsement_response: None,
            };
            let TeeReport::Snp(report) = TeeReport::try_from(&evidence).unwrap() else {
                panic!("expected SNP report");
            };
            let proof: TeeProof = SnpProof::new(report, endorsement.vcek_chain().unwrap()).into();
            let TeeProof::Snp {
                snp_report,
                vcek_chain,
            } = proof
            else {
                panic!("expected SNP proof");
            };
            assert_eq!(snp_report, evidence.tee_report);
            assert_eq!(vcek_chain, endorsement.data);
        }
    }

    #[test]
    fn unrelated_endorsement_is_not_a_vcek_chain() {
        let unrelated = Endorsement {
            kind: EndorsementKind::TdxMrtd { region: None },
            data: b"not-a-vcek".to_vec(),
            endorsement_response: None,
        };
        assert!(unrelated.vcek_chain().is_none());
    }

    #[test]
    fn legacy_tdx_artifacts_distinguish_report_from_quote() {
        let mut evidence = cvm_evidence(CvmReportType::TdxVmReport);
        evidence.platform_quote = vec![0xBB; 256];
        let TeeReport::Tdx(report) = TeeReport::try_from(&evidence).unwrap() else {
            panic!("expected TD Report");
        };
        assert_eq!(report.as_ref(), evidence.tee_report);
        let proof: TeeProof = TdxProof::new(evidence.td_quote().unwrap()).into();
        let TeeProof::Tdx { td_quote } = proof else {
            panic!("expected TDX proof");
        };
        assert_eq!(td_quote, evidence.platform_quote);
    }

    #[test]
    fn legacy_quote_is_present_only_for_nonempty_tdx_quotes() {
        let mut evidence = cvm_evidence(CvmReportType::TdxVmReport);
        assert!(evidence.td_quote().is_none());
        evidence.platform_quote = vec![1];
        evidence.report_type = CvmReportType::SnpVmReport;
        assert!(evidence.td_quote().is_none());
    }

    #[test]
    fn typed_report_rejects_unsupported_report_types() {
        let evidence = cvm_evidence(CvmReportType::VbsVmReport);
        assert!(matches!(
            TeeReport::try_from(&evidence),
            Err(CvmReportType::VbsVmReport)
        ));
    }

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
