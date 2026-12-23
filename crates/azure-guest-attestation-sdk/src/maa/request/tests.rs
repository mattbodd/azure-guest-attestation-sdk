// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::evidence::PcrEntry;

// -----------------------------------------------------------------------
// Wire-format characterization
//
// Preserve the SDK's serialized output byte-for-byte: key
// order, compact JSON, and the base64 alphabet for each field. The input
// bytes 0xFB 0xFF encode to "+/" in standard base64 but "-_" in base64url.
// -----------------------------------------------------------------------

fn wire_format_params(isolation: IsolationInfo) -> GuestAttestationParameters {
    GuestAttestationParameters {
        protocol_version: "2.0".into(),
        os_type: "Linux".into(),
        os_distro: "Ubuntu".into(),
        os_version_major: 22,
        os_version_minor: 4,
        os_build: "NotApplication".into(),
        tcg_logs: vec![0xFB, 0xFF],
        client_payload: r#"{"nonce":"abc","n":1}"#.into(),
        tpm_info: TpmInfo {
            ak_cert: vec![0x10],
            ak_pub: vec![0x11],
            pcr_quote: vec![0x12],
            pcr_sig: vec![0x13],
            pcr_set: vec![0, 7],
            pcrs: vec![PcrEntry {
                index: 7,
                digest: vec![0xFB, 0xFF],
            }],
            enc_key_pub: vec![0x14],
            enc_key_certify_info: vec![0x15],
            enc_key_certify_info_sig: vec![0x16],
        },
        isolation,
    }
}

#[test]
fn guest_attestation_parameters_snp_wire_format_is_stable() {
    let params = wire_format_params(IsolationInfo {
        vm_type: IsolationType::SevSnp,
        evidence: Some(IsolationEvidence {
            tee_proof: TeeProof::Snp {
                snp_report: vec![0xFB, 0xFF],
                vcek_chain: b"PEM".to_vec(),
            },
            runtime_data: vec![0xFB, 0xFF],
        }),
    });
    assert_eq!(
        params.to_json_string().unwrap(),
        r#"{"AttestationProtocolVersion":"2.0","OSType":"TGludXg=","OSDistro":"VWJ1bnR1","OSVersionMajor":22,"OSVersionMinor":4,"OSBuild":"Tm90QXBwbGljYXRpb24=","TcgLogs":"+/8=","ClientPayload":{"nonce":"YWJj","n":"MQ=="},"TpmInfo":{"AikCert":"EA==","AikPub":"EQ==","PcrQuote":"Eg==","PcrSignature":"Ew==","PcrSet":[0,7],"PCRs":[{"Index":7,"Digest":"+/8="}],"EncKeyPub":"FA==","EncKeyCertifyInfo":"FQ==","EncKeyCertifyInfoSignature":"Fg=="},"IsolationInfo":{"Type":"SevSnp","Evidence":{"Proof":"eyJTbnBSZXBvcnQiOiItXzgiLCJWY2VrQ2VydENoYWluIjoiVUVWTiJ9","RunTimeData":"-_8"}}}"#
    );
}

#[test]
fn guest_attestation_parameters_tdx_wire_format_is_stable() {
    let params = wire_format_params(IsolationInfo {
        vm_type: IsolationType::Tdx,
        evidence: Some(IsolationEvidence {
            tee_proof: TeeProof::Tdx {
                td_quote: vec![0xFB, 0xFF],
            },
            runtime_data: vec![0xFB, 0xFF],
        }),
    });
    assert_eq!(
        params.to_json_string().unwrap(),
        r#"{"AttestationProtocolVersion":"2.0","OSType":"TGludXg=","OSDistro":"VWJ1bnR1","OSVersionMajor":22,"OSVersionMinor":4,"OSBuild":"Tm90QXBwbGljYXRpb24=","TcgLogs":"+/8=","ClientPayload":{"nonce":"YWJj","n":"MQ=="},"TpmInfo":{"AikCert":"EA==","AikPub":"EQ==","PcrQuote":"Eg==","PcrSignature":"Ew==","PcrSet":[0,7],"PCRs":[{"Index":7,"Digest":"+/8="}],"EncKeyPub":"FA==","EncKeyCertifyInfo":"FQ==","EncKeyCertifyInfoSignature":"Fg=="},"IsolationInfo":{"Type":"Tdx","Evidence":{"Proof":"+/8=","RunTimeData":"+/8="}}}"#
    );
}
