// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! MAA request encoding: the wire types and serializers for the guest
//! attestation (`AzureGuest`) request and the TEE-only (platform) request.
//!
//! The request encoders consume resolved proofs without contacting IMDS or
//! the TPM. The nested TPM artifacts retain their existing `Serialize` impls.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::ser::{SerializeMap, SerializeStruct};
use serde::{Deserialize, Serialize, Serializer};
use std::io;

use crate::evidence::{TeeProof, TpmInfo, as_b64};

#[cfg(test)]
mod tests;

// ---------------------------------------------------------------------------
// Isolation info
// ---------------------------------------------------------------------------

/// VM isolation type for attestation.
#[derive(Debug, Clone, Serialize)]
pub enum IsolationType {
    /// AMD SEV-SNP isolation.
    SevSnp,
    /// Intel TDX isolation.
    Tdx,
    /// Trusted Launch (no hardware TEE).
    TrustedLaunch,
}

/// Isolation metadata included in attestation requests.
#[derive(Debug, Clone, Serialize)]
pub struct IsolationInfo {
    /// The VM isolation type.
    #[serde(rename = "Type")]
    pub vm_type: IsolationType,
    /// TEE evidence, if available.
    #[serde(rename = "Evidence", skip_serializing_if = "Option::is_none")]
    pub evidence: Option<IsolationEvidence>,
}

impl IsolationInfo {
    pub(crate) fn from_proof(tee_proof: TeeProof, runtime_data: Vec<u8>) -> Self {
        let vm_type = match &tee_proof {
            TeeProof::Snp { .. } => IsolationType::SevSnp,
            TeeProof::Tdx { .. } => IsolationType::Tdx,
        };
        Self {
            vm_type,
            evidence: Some(IsolationEvidence {
                tee_proof,
                runtime_data,
            }),
        }
    }
}

/// Evidence collected from the TEE for attestation.
#[derive(Debug, Clone)]
pub struct IsolationEvidence {
    /// The TEE proof (SNP report + VCEK chain, or TDX quote).
    pub tee_proof: TeeProof,
    /// Runtime data accompanying the proof.
    pub runtime_data: Vec<u8>,
}

impl Serialize for IsolationEvidence {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("IsolationEvidence", 2)?;

        // The encoding varies by TEE type to match the MAA service expectations:
        //   SNP → base64url (no padding) for Proof and RunTimeData
        //   TDX → standard base64 for Proof and RunTimeData
        match &self.tee_proof {
            TeeProof::Snp {
                snp_report,
                vcek_chain,
            } => {
                state.serialize_field("Proof", &snp_proof_b64url(snp_report, vcek_chain))?;
                state
                    .serialize_field("RunTimeData", &URL_SAFE_NO_PAD.encode(&self.runtime_data))?;
            }
            TeeProof::Tdx { td_quote } => {
                state.serialize_field("Proof", &STANDARD.encode(td_quote))?;
                state.serialize_field("RunTimeData", &STANDARD.encode(&self.runtime_data))?;
            }
        }
        state.end()
    }
}

// ---------------------------------------------------------------------------
// Serde helpers
// ---------------------------------------------------------------------------

fn str_as_b64<S>(str: &str, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let s = STANDARD.encode(str.as_bytes());
    serializer.serialize_str(&s)
}

/// Client payload stored as raw JSON string (object). At serialization we
/// parse and base64 encode each value.
fn client_payload_b64<S>(raw: &str, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let Ok(serde_json::Value::Object(obj)) = serde_json::from_str(raw) else {
        return serializer.serialize_map(Some(0))?.end();
    };
    let mut m = serializer.serialize_map(Some(obj.len()))?;
    for (key, value) in obj {
        let text = match value {
            serde_json::Value::String(s) => s,
            other => other.to_string(),
        };
        m.serialize_entry(&key, &STANDARD.encode(text))?;
    }
    m.end()
}

// ---------------------------------------------------------------------------
// Guest attestation parameters
// ---------------------------------------------------------------------------

/// Full guest attestation request payload sent to the attestation provider.
#[derive(Debug, Clone, Serialize)]
pub struct GuestAttestationParameters {
    /// Protocol version string.
    #[serde(rename = "AttestationProtocolVersion")]
    pub protocol_version: String,
    /// OS type (base64-encoded in wire format).
    #[serde(rename = "OSType", serialize_with = "str_as_b64")]
    pub os_type: String,
    /// OS distribution name (base64-encoded in wire format).
    #[serde(rename = "OSDistro", serialize_with = "str_as_b64")]
    pub os_distro: String,
    /// OS major version number.
    #[serde(rename = "OSVersionMajor")]
    pub os_version_major: u32,
    /// OS minor version number.
    #[serde(rename = "OSVersionMinor")]
    pub os_version_minor: u32,
    /// OS build string (base64-encoded in wire format).
    #[serde(rename = "OSBuild", serialize_with = "str_as_b64")]
    pub os_build: String,
    /// TCG event log bytes.
    #[serde(rename = "TcgLogs", serialize_with = "as_b64")]
    pub tcg_logs: Vec<u8>,
    /// Client-supplied JSON payload (values are individually base64-encoded).
    #[serde(rename = "ClientPayload", serialize_with = "client_payload_b64")]
    pub client_payload: String,
    /// TPM artifacts (quote, certs, keys).
    #[serde(rename = "TpmInfo")]
    pub tpm_info: TpmInfo,
    /// Isolation and TEE evidence.
    #[serde(rename = "IsolationInfo")]
    pub isolation: IsolationInfo,
}

impl GuestAttestationParameters {
    /// Serialize the parameters to a JSON string.
    pub fn to_json_string(&self) -> io::Result<String> {
        serde_json::to_string(self)
            .map_err(|e| io::Error::other(format!("attestation params serialization: {e}")))
    }
}

// ---------------------------------------------------------------------------
// TEE-only request
// ---------------------------------------------------------------------------

/// Lightweight TEE-only evidence structure (no TPM / PCR data) for platform attestation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeeOnlyRequest {
    /// Either 'quote' (TDX) or 'report' (SNP)
    pub evidence_field: String,
    /// Base64url (no padding) encoded evidence body (TD quote or JSON-wrapped SNP report+VCEK)
    pub evidence_b64: String,
    /// Base64url (no padding) encoded runtime data (currently empty or future use)
    pub runtime_b64: String,
    /// Original report type
    pub report_type: String,
}

/// Encode the MAA TEE-only (platform) request body for `proof`.
///
/// `runtime_data` must be the platform's runtime-claims bytes, verbatim: MAA
/// re-hashes them and compares the digest against the TEE report's
/// `report_data`.
pub(crate) fn encode_tee_only_payload(proof: &TeeProof, runtime_data: &[u8]) -> String {
    let (evidence_field, evidence_b64) = match proof {
        TeeProof::Snp {
            snp_report,
            vcek_chain,
        } => ("report", snp_proof_b64url(snp_report, vcek_chain)),
        TeeProof::Tdx { td_quote } => ("quote", URL_SAFE_NO_PAD.encode(td_quote)),
    };
    serde_json::json!({
        evidence_field: evidence_b64,
        "runtimeData": {"data": URL_SAFE_NO_PAD.encode(runtime_data), "dataType": "JSON"}
    })
    .to_string()
}

/// SNP proof shared by both request bodies: base64url (no padding) of the
/// compact JSON `{"SnpReport": b64url, "VcekCertChain": b64url}`.
fn snp_proof_b64url(snp_report: &[u8], vcek_chain: &[u8]) -> String {
    let inner = serde_json::json!({
        "SnpReport": URL_SAFE_NO_PAD.encode(snp_report),
        "VcekCertChain": URL_SAFE_NO_PAD.encode(vcek_chain),
    });
    URL_SAFE_NO_PAD.encode(inner.to_string())
}
