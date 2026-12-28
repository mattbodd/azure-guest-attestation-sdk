// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::evidence::PcrEntry;

// IsolationType
#[test]
fn isolation_type_serialization() {
    assert_eq!(
        serde_json::to_string(&IsolationType::SevSnp).unwrap(),
        "\"SevSnp\""
    );
    assert_eq!(
        serde_json::to_string(&IsolationType::Tdx).unwrap(),
        "\"Tdx\""
    );
    assert_eq!(
        serde_json::to_string(&IsolationType::TrustedLaunch).unwrap(),
        "\"TrustedLaunch\""
    );
}

// IsolationInfo
#[test]
fn isolation_info_without_evidence() {
    let info = IsolationInfo {
        vm_type: IsolationType::TrustedLaunch,
        evidence: None,
    };
    let json = serde_json::to_string(&info).unwrap();
    assert!(json.contains("\"Type\":\"TrustedLaunch\""));
    assert!(!json.contains("Evidence"));
}

#[test]
fn isolation_info_with_snp_evidence() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let snp_report = vec![0xAA; 32];
    let vcek_chain = vec![0xBB; 16];
    let runtime_data = vec![0xCC; 8];

    let info = IsolationInfo {
        vm_type: IsolationType::SevSnp,
        evidence: Some(IsolationEvidence {
            tee_proof: TeeProof::Snp {
                snp_report: snp_report.clone(),
                vcek_chain: vcek_chain.clone(),
            },
            runtime_data: runtime_data.clone(),
        }),
    };
    let json = serde_json::to_string(&info).unwrap();
    assert!(json.contains("\"Type\":\"SevSnp\""));
    assert!(json.contains("\"RunTimeData\":"));

    // The Proof field should be a base64url string, not a nested object.
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let evidence = v["Evidence"].as_object().unwrap();
    let proof_str = evidence["Proof"].as_str().expect("Proof must be a string");

    // Decode the outer base64url to recover the inner JSON.
    let inner_bytes = URL_SAFE_NO_PAD.decode(proof_str).unwrap();
    let inner: serde_json::Value = serde_json::from_slice(&inner_bytes).unwrap();
    assert!(inner.get("SnpReport").is_some());
    assert!(inner.get("VcekCertChain").is_some());

    // Verify the inner values round-trip back to the original bytes.
    let decoded_report = URL_SAFE_NO_PAD
        .decode(inner["SnpReport"].as_str().unwrap())
        .unwrap();
    assert_eq!(decoded_report, snp_report);
    let decoded_vcek = URL_SAFE_NO_PAD
        .decode(inner["VcekCertChain"].as_str().unwrap())
        .unwrap();
    assert_eq!(decoded_vcek, vcek_chain);

    // RunTimeData should also be base64url-encoded.
    let rt_str = evidence["RunTimeData"].as_str().unwrap();
    let decoded_rt = URL_SAFE_NO_PAD.decode(rt_str).unwrap();
    assert_eq!(decoded_rt, runtime_data);
}

#[test]
fn isolation_info_with_tdx_evidence() {
    use base64::engine::general_purpose::STANDARD;

    let td_quote = vec![0xDD; 64];
    let runtime_data = vec![0xEE; 16];

    let info = IsolationInfo {
        vm_type: IsolationType::Tdx,
        evidence: Some(IsolationEvidence {
            tee_proof: TeeProof::Tdx {
                td_quote: td_quote.clone(),
            },
            runtime_data: runtime_data.clone(),
        }),
    };
    let json = serde_json::to_string(&info).unwrap();
    assert!(json.contains("\"Type\":\"Tdx\""));

    // TDX uses standard base64 (with padding) for both Proof and RunTimeData.
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let evidence = v["Evidence"].as_object().unwrap();
    let proof_str = evidence["Proof"].as_str().unwrap();
    assert_eq!(STANDARD.decode(proof_str).unwrap(), td_quote);

    let rt_str = evidence["RunTimeData"].as_str().unwrap();
    assert_eq!(STANDARD.decode(rt_str).unwrap(), runtime_data);
}

// TeeProof (via IsolationEvidence)
#[test]
fn tee_proof_snp_double_encodes_as_base64url_string() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let evidence = IsolationEvidence {
        tee_proof: TeeProof::Snp {
            snp_report: vec![1, 2, 3],
            vcek_chain: vec![4, 5, 6],
        },
        runtime_data: vec![],
    };
    let json = serde_json::to_string(&evidence).unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();

    // Proof must be a flat string (not a nested object).
    let proof_str = v["Proof"].as_str().expect("Proof must be a string");

    // Decode outer → inner JSON → verify fields exist.
    let inner_bytes = URL_SAFE_NO_PAD.decode(proof_str).unwrap();
    let inner: serde_json::Value = serde_json::from_slice(&inner_bytes).unwrap();
    assert!(inner.get("SnpReport").is_some());
    assert!(inner.get("VcekCertChain").is_some());
}

#[test]
fn tee_proof_tdx_serializes_as_base64_string() {
    let evidence = IsolationEvidence {
        tee_proof: TeeProof::Tdx {
            td_quote: vec![7, 8, 9],
        },
        runtime_data: vec![],
    };
    let json = serde_json::to_string(&evidence).unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(v["Proof"].is_string());
}

// GuestAttestationParameters
#[test]
fn guest_attestation_parameters_to_json() {
    let params = GuestAttestationParameters {
        protocol_version: "2.0".into(),
        os_type: "Linux".into(),
        os_distro: "Ubuntu".into(),
        os_version_major: 22,
        os_version_minor: 4,
        os_build: "NotApplication".into(),
        tcg_logs: vec![0xAA],
        client_payload: r#"{"key":"value"}"#.into(),
        tpm_info: TpmInfo {
            ak_cert: vec![1],
            ak_pub: vec![2],
            pcr_quote: vec![3],
            pcr_sig: vec![4],
            pcr_set: vec![0],
            pcrs: vec![],
            enc_key_pub: vec![5],
            enc_key_certify_info: vec![6],
            enc_key_certify_info_sig: vec![7],
        },
        isolation: IsolationInfo {
            vm_type: IsolationType::TrustedLaunch,
            evidence: None,
        },
    };
    let json = params.to_json_string().unwrap();
    assert!(!json.is_empty());
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["AttestationProtocolVersion"], "2.0");
    assert!(v["TcgLogs"].is_string());
    assert!(v["ClientPayload"].is_object());
}

#[test]
fn guest_attestation_params_empty_client_payload() {
    let params = GuestAttestationParameters {
        protocol_version: "2.0".into(),
        os_type: "Linux".into(),
        os_distro: "Test".into(),
        os_version_major: 0,
        os_version_minor: 0,
        os_build: "".into(),
        tcg_logs: vec![],
        client_payload: "".into(),
        tpm_info: TpmInfo {
            ak_cert: vec![],
            ak_pub: vec![],
            pcr_quote: vec![],
            pcr_sig: vec![],
            pcr_set: vec![],
            pcrs: vec![],
            enc_key_pub: vec![],
            enc_key_certify_info: vec![],
            enc_key_certify_info_sig: vec![],
        },
        isolation: IsolationInfo {
            vm_type: IsolationType::TrustedLaunch,
            evidence: None,
        },
    };
    let json = params.to_json_string().unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(v["ClientPayload"].is_object());
    assert_eq!(v["ClientPayload"].as_object().unwrap().len(), 0);
}

#[test]
fn guest_attestation_params_invalid_json_client_payload() {
    let params = GuestAttestationParameters {
        protocol_version: "2.0".into(),
        os_type: "Linux".into(),
        os_distro: "Test".into(),
        os_version_major: 0,
        os_version_minor: 0,
        os_build: "".into(),
        tcg_logs: vec![],
        client_payload: "not valid json".into(),
        tpm_info: TpmInfo {
            ak_cert: vec![],
            ak_pub: vec![],
            pcr_quote: vec![],
            pcr_sig: vec![],
            pcr_set: vec![],
            pcrs: vec![],
            enc_key_pub: vec![],
            enc_key_certify_info: vec![],
            enc_key_certify_info_sig: vec![],
        },
        isolation: IsolationInfo {
            vm_type: IsolationType::TrustedLaunch,
            evidence: None,
        },
    };
    let json = params.to_json_string().unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(v["ClientPayload"].is_object());
    assert_eq!(v["ClientPayload"].as_object().unwrap().len(), 0);
}

// TeeOnlyRequest
#[test]
fn tee_only_request_serialization() {
    let req = TeeOnlyRequest {
        evidence_field: "quote".into(),
        evidence_b64: "abc123".into(),
        runtime_b64: "def456".into(),
        report_type: "TdxVmReport".into(),
    };
    let json = serde_json::to_string(&req).unwrap();
    let deserialized: TeeOnlyRequest = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized.evidence_field, "quote");
    assert_eq!(deserialized.report_type, "TdxVmReport");
}

// -----------------------------------------------------------------------
// client_payload_b64 edge cases
// -----------------------------------------------------------------------

#[test]
fn client_payload_non_object_json_produces_empty_map() {
    // Array payload should produce empty ClientPayload
    let params = GuestAttestationParameters {
        protocol_version: "2.0".into(),
        os_type: "Linux".into(),
        os_distro: "Test".into(),
        os_version_major: 0,
        os_version_minor: 0,
        os_build: "".into(),
        tcg_logs: vec![],
        client_payload: "[1, 2, 3]".into(),
        tpm_info: TpmInfo {
            ak_cert: vec![],
            ak_pub: vec![],
            pcr_quote: vec![],
            pcr_sig: vec![],
            pcr_set: vec![],
            pcrs: vec![],
            enc_key_pub: vec![],
            enc_key_certify_info: vec![],
            enc_key_certify_info_sig: vec![],
        },
        isolation: IsolationInfo {
            vm_type: IsolationType::TrustedLaunch,
            evidence: None,
        },
    };
    let json = params.to_json_string().unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(v["ClientPayload"].is_object());
    assert_eq!(v["ClientPayload"].as_object().unwrap().len(), 0);
}

#[test]
fn client_payload_numeric_values_encoded_as_string() {
    use base64::engine::general_purpose::STANDARD;
    let params = GuestAttestationParameters {
        protocol_version: "2.0".into(),
        os_type: "Linux".into(),
        os_distro: "Test".into(),
        os_version_major: 0,
        os_version_minor: 0,
        os_build: "".into(),
        tcg_logs: vec![],
        client_payload: r#"{"count":42,"flag":true}"#.into(),
        tpm_info: TpmInfo {
            ak_cert: vec![],
            ak_pub: vec![],
            pcr_quote: vec![],
            pcr_sig: vec![],
            pcr_set: vec![],
            pcrs: vec![],
            enc_key_pub: vec![],
            enc_key_certify_info: vec![],
            enc_key_certify_info_sig: vec![],
        },
        isolation: IsolationInfo {
            vm_type: IsolationType::TrustedLaunch,
            evidence: None,
        },
    };
    let json = params.to_json_string().unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let cp = v["ClientPayload"].as_object().unwrap();
    assert_eq!(cp.len(), 2);
    // Values should be base64-encoded strings
    let count_b64 = cp["count"].as_str().unwrap();
    let decoded = STANDARD.decode(count_b64).unwrap();
    assert_eq!(String::from_utf8(decoded).unwrap(), "42");
    let flag_b64 = cp["flag"].as_str().unwrap();
    let decoded = STANDARD.decode(flag_b64).unwrap();
    assert_eq!(String::from_utf8(decoded).unwrap(), "true");
}

#[test]
fn client_payload_nested_object_value_serialized() {
    use base64::engine::general_purpose::STANDARD;
    let params = GuestAttestationParameters {
        protocol_version: "2.0".into(),
        os_type: "Linux".into(),
        os_distro: "Test".into(),
        os_version_major: 0,
        os_version_minor: 0,
        os_build: "".into(),
        tcg_logs: vec![],
        client_payload: r#"{"nested":{"a":1}}"#.into(),
        tpm_info: TpmInfo {
            ak_cert: vec![],
            ak_pub: vec![],
            pcr_quote: vec![],
            pcr_sig: vec![],
            pcr_set: vec![],
            pcrs: vec![],
            enc_key_pub: vec![],
            enc_key_certify_info: vec![],
            enc_key_certify_info_sig: vec![],
        },
        isolation: IsolationInfo {
            vm_type: IsolationType::TrustedLaunch,
            evidence: None,
        },
    };
    let json = params.to_json_string().unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let cp = v["ClientPayload"].as_object().unwrap();
    let nested_b64 = cp["nested"].as_str().unwrap();
    let decoded = STANDARD.decode(nested_b64).unwrap();
    let decoded_str = String::from_utf8(decoded).unwrap();
    let inner: serde_json::Value = serde_json::from_str(&decoded_str).unwrap();
    assert_eq!(inner["a"], 1);
}

#[test]
fn client_payload_whitespace_only_produces_empty_map() {
    let params = GuestAttestationParameters {
        protocol_version: "2.0".into(),
        os_type: "Linux".into(),
        os_distro: "Test".into(),
        os_version_major: 0,
        os_version_minor: 0,
        os_build: "".into(),
        tcg_logs: vec![],
        client_payload: "   \t\n  ".into(),
        tpm_info: TpmInfo {
            ak_cert: vec![],
            ak_pub: vec![],
            pcr_quote: vec![],
            pcr_sig: vec![],
            pcr_set: vec![],
            pcrs: vec![],
            enc_key_pub: vec![],
            enc_key_certify_info: vec![],
            enc_key_certify_info_sig: vec![],
        },
        isolation: IsolationInfo {
            vm_type: IsolationType::TrustedLaunch,
            evidence: None,
        },
    };
    let json = params.to_json_string().unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(v["ClientPayload"].is_object());
    assert_eq!(v["ClientPayload"].as_object().unwrap().len(), 0);
}

// -----------------------------------------------------------------------
// str_as_b64 / as_b64 via GuestAttestationParameters serialization
// -----------------------------------------------------------------------

#[test]
fn os_type_and_distro_are_base64_encoded() {
    use base64::engine::general_purpose::STANDARD;
    let params = GuestAttestationParameters {
        protocol_version: "2.0".into(),
        os_type: "Linux".into(),
        os_distro: "Ubuntu".into(),
        os_version_major: 22,
        os_version_minor: 4,
        os_build: "NotApplication".into(),
        tcg_logs: vec![0xDE, 0xAD],
        client_payload: "".into(),
        tpm_info: TpmInfo {
            ak_cert: vec![1, 2, 3],
            ak_pub: vec![4, 5, 6],
            pcr_quote: vec![],
            pcr_sig: vec![],
            pcr_set: vec![],
            pcrs: vec![],
            enc_key_pub: vec![],
            enc_key_certify_info: vec![],
            enc_key_certify_info_sig: vec![],
        },
        isolation: IsolationInfo {
            vm_type: IsolationType::TrustedLaunch,
            evidence: None,
        },
    };
    let json = params.to_json_string().unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    // OSType is base64(str) encoded
    let os_type_b64 = v["OSType"].as_str().unwrap();
    let decoded = STANDARD.decode(os_type_b64).unwrap();
    assert_eq!(String::from_utf8(decoded).unwrap(), "Linux");
    // OSDistro is base64(str) encoded
    let os_distro_b64 = v["OSDistro"].as_str().unwrap();
    let decoded = STANDARD.decode(os_distro_b64).unwrap();
    assert_eq!(String::from_utf8(decoded).unwrap(), "Ubuntu");
    // TcgLogs is base64(bytes) encoded
    let tcg_b64 = v["TcgLogs"].as_str().unwrap();
    let decoded = STANDARD.decode(tcg_b64).unwrap();
    assert_eq!(decoded, vec![0xDE, 0xAD]);
}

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
