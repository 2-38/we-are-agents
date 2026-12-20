#![forbid(unsafe_code)]

//! Normative Rust core for the Passgrant protocol.
//!
//! Security guarantees:
//! - `#![forbid(unsafe_code)]` enforced at the crate root.
//! - Audited constant-time cryptography via RustCrypto (`ed25519-dalek`, `p256`, `sha2`, `hkdf`, `aes-gcm`, `subtle`).
//! - All private keys, shared secrets, vault keys, and decrypted buffers use `zeroize` / `ZeroizeOnDrop`.

pub mod base64url;
pub mod crypto;
pub mod dpop;
pub mod error;
pub mod jcs;
pub mod mandate;
pub mod prf_vault;
pub mod provenance;
pub mod stepup;
pub mod store;
pub mod types;
pub mod vectors;
pub mod webauthn;

pub use base64url::{base64url_decode, base64url_encode, constant_time_eq, constant_time_str_eq};
pub use crypto::{
    action_digest_signing_input, compute_action_digest, compute_jwk_thumbprint,
    compute_mandate_digest, compute_revoke_challenge, derive_verification_code,
    mandate_signing_input, random_bytes, random_id, sha256, sha256_base64url, sha256_hex,
    verify_with_public_jwk, AgentKeyPair, DOMAIN_ACTION_V1, DOMAIN_DPOP_V1, DOMAIN_MANDATE_V1,
    DOMAIN_REVOKE_V1, DOMAIN_VCODE_V1,
};
pub use dpop::{
    compute_body_hash, create_dpop_proof, dpop_signing_input, normalize_htu, verify_dpop_proof,
    verify_dpop_signature_only, CreateDpopParams, VerifyDpopParams,
    DEFAULT_DPOP_CLOCK_SKEW_SECONDS, DEFAULT_DPOP_MAX_AGE_SECONDS,
};
pub use error::{PassgrantError, Result};
pub use jcs::{canonicalize_serializable, canonicalize_value};
pub use mandate::{
    assert_constraints_attenuated, assert_monotonic_attenuation, build_root_mandate_envelope,
    create_root_mandate_payload, decode_mandate_chain_header, encode_mandate_chain_header,
    issue_sub_mandate, verify_mandate_chain, verify_sub_mandate_hops, CreateRootMandateParams,
    IssueSubMandateParams, VerifiedMandateChain, VerifyMandateChainParams,
};
pub use prf_vault::{
    derive_vault_key_from_prf, unwrap_secret_from_ecdh_envelope, unwrap_secret_with_prf,
    wrap_secret_for_ecdh_recipient, wrap_secret_with_prf, EcdhKeyPair, EcdhWrappedEnvelope,
    PrfWrappedBlob, ECDH_PAIRING_INFO_PREFIX, PRF_VAULT_INFO_PREFIX,
};
pub use provenance::{
    generate_release_manifest, validate_manifest_structure, verify_manifest_assets,
    ManifestFileInput, ProvenanceAssetEntry, ProvenanceVerificationResult, ReleaseBuildManifest,
};
pub use stepup::{
    create_step_up_approval, decide_step_up_approval, verify_and_consume_approval_proof,
    ApprovalDecision, CreateStepUpApprovalParams, DecideStepUpParams, VerifyApprovalProofParams,
    DEFAULT_APPROVAL_PROOF_TTL_SECONDS, DEFAULT_APPROVAL_TTL_SECONDS, DEFAULT_RETRY_AFTER_MS,
};
pub use store::{
    ApprovalStore, CredentialStore, JtiStore, MemoryStore, RevocationRecord, RevocationStore,
};
pub use types::{
    ActionDigestInput, ActionSummary, ActionSummaryField, AgentKeyAlgorithm, ApprovalProofRecord,
    ApprovalRecord, ApprovalRequiredPayload, ApprovalStatus, CoseAlgorithm, DpopPayload,
    MandateChain, MandateConstraints, MandateEnvelope, MandatePayload, PrivateJwk, PublicJwk,
    RootMandateEnvelope, RootMandatePayload, RootMandateProof, StoredCredential,
    SubMandateEnvelope, SubMandatePayload, SubMandateProof, WebAuthnAssertionPayload,
};
pub use vectors::{
    verify_conformance_vectors, verify_conformance_vectors_str, ConformanceVectors, VectorsReport,
};
pub use webauthn::{
    der_to_p1363, p1363_to_der, sign_webauthn_assertion, verify_webauthn_assertion,
    verify_webauthn_assertion_with_hook, VerifiedAssertion, VerifyAssertionParams, FLAG_UP,
    FLAG_UV,
};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Map};

    fn make_credential(
        key: &AgentKeyPair,
        cred_id: &str,
        subject: &str,
        rp_id: &str,
        sign_count: u32,
    ) -> StoredCredential {
        let alg = match key.algorithm() {
            AgentKeyAlgorithm::ES256 => CoseAlgorithm::Es256,
            AgentKeyAlgorithm::Ed25519 => CoseAlgorithm::EdDsa,
        };
        StoredCredential {
            credential_id: cred_id.to_string(),
            subject: subject.to_string(),
            rp_id: rp_id.to_string(),
            alg,
            public_key_jwk: key.public_jwk().clone(),
            sign_count,
            label: Some("Test Passkey".to_string()),
            created_at: 1_766_200_000,
            last_used_at: None,
        }
    }

    #[test]
    fn conformance_vectors_match_byte_for_byte() {
        let raw = include_str!("../../../conformance/vectors.json");
        let report = verify_conformance_vectors_str(raw).expect("conformance vectors must pass");
        assert_eq!(report.version, "0.1.0");
        assert_eq!(report.jcs_checked, 3);
        assert_eq!(report.jwk_thumbprints_checked, 3);
        assert!(report.ed25519_ok);
        assert!(report.root_mandate_ok);
        assert!(report.sub_mandate_ok);
        assert!(report.dpop_ok);
        assert!(report.action_ok);
    }

    #[test]
    fn webauthn_verifies_es256_der_and_raw_and_eddsa_and_rejects_attacks() {
        let rp_id = "passgrant.example";
        let origin = "https://passgrant.example";
        let origins = vec![origin.to_string()];
        let challenge = "action_digest_expected_12345";

        // 1. ES256 with ASN.1 DER signature
        let es_key = AgentKeyPair::generate(AgentKeyAlgorithm::ES256).unwrap();
        let es_cred = make_credential(&es_key, "cred_es_1", "sub_1", rp_id, 5);
        let der_assertion = sign_webauthn_assertion(
            &es_key,
            "cred_es_1",
            rp_id,
            origin,
            challenge,
            FLAG_UP | FLAG_UV,
            6,
            true,
        )
        .unwrap();
        let mut hook_seen = 0u32;
        let mut hook = |_cred: &StoredCredential, sc: u32| {
            hook_seen = sc;
            Ok(())
        };
        let verified = verify_webauthn_assertion_with_hook(
            &VerifyAssertionParams {
                assertion: &der_assertion,
                credential: &es_cred,
                expected_challenge: challenge,
                expected_rp_id: rp_id,
                expected_origins: &origins,
            },
            Some(&mut hook),
        )
        .unwrap();
        assert!(verified.user_present);
        assert!(verified.user_verified);
        assert_eq!(verified.sign_count, 6);
        assert_eq!(hook_seen, 6);

        // 2. ES256 with raw 64-byte IEEE P1363 signature
        let raw_assertion = sign_webauthn_assertion(
            &es_key,
            "cred_es_1",
            rp_id,
            origin,
            challenge,
            FLAG_UP | FLAG_UV,
            7,
            false,
        )
        .unwrap();
        let verified_raw = verify_webauthn_assertion(&VerifyAssertionParams {
            assertion: &raw_assertion,
            credential: &es_cred,
            expected_challenge: challenge,
            expected_rp_id: rp_id,
            expected_origins: &origins,
        })
        .unwrap();
        assert_eq!(verified_raw.sign_count, 7);

        // 3. EdDSA (Ed25519)
        let ed_key = AgentKeyPair::generate(AgentKeyAlgorithm::Ed25519).unwrap();
        let ed_cred = make_credential(&ed_key, "cred_ed_1", "sub_1", rp_id, 0);
        let ed_assertion = sign_webauthn_assertion(
            &ed_key,
            "cred_ed_1",
            rp_id,
            origin,
            challenge,
            FLAG_UP | FLAG_UV,
            1,
            false,
        )
        .unwrap();
        assert!(verify_webauthn_assertion(&VerifyAssertionParams {
            assertion: &ed_assertion,
            credential: &ed_cred,
            expected_challenge: challenge,
            expected_rp_id: rp_id,
            expected_origins: &origins,
        })
        .is_ok());

        // 4. Reject UV=0
        let uv0 = sign_webauthn_assertion(
            &es_key,
            "cred_es_1",
            rp_id,
            origin,
            challenge,
            FLAG_UP,
            8,
            true,
        )
        .unwrap();
        let err = verify_webauthn_assertion(&VerifyAssertionParams {
            assertion: &uv0,
            credential: &es_cred,
            expected_challenge: challenge,
            expected_rp_id: rp_id,
            expected_origins: &origins,
        })
        .unwrap_err();
        assert_eq!(err.code, "uv_required");

        // 5. Reject challenge mismatch
        let bad_ch = sign_webauthn_assertion(
            &es_key,
            "cred_es_1",
            rp_id,
            origin,
            "tampered_challenge",
            FLAG_UP | FLAG_UV,
            8,
            true,
        )
        .unwrap();
        let err = verify_webauthn_assertion(&VerifyAssertionParams {
            assertion: &bad_ch,
            credential: &es_cred,
            expected_challenge: challenge,
            expected_rp_id: rp_id,
            expected_origins: &origins,
        })
        .unwrap_err();
        assert_eq!(err.code, "challenge_mismatch");

        // 6. Reject origin mismatch
        let bad_origin = sign_webauthn_assertion(
            &es_key,
            "cred_es_1",
            rp_id,
            "https://evil.example",
            challenge,
            FLAG_UP | FLAG_UV,
            8,
            true,
        )
        .unwrap();
        let err = verify_webauthn_assertion(&VerifyAssertionParams {
            assertion: &bad_origin,
            credential: &es_cred,
            expected_challenge: challenge,
            expected_rp_id: rp_id,
            expected_origins: &origins,
        })
        .unwrap_err();
        assert_eq!(err.code, "origin_mismatch");

        // 7. Reject rpIdHash mismatch
        let bad_rp = sign_webauthn_assertion(
            &es_key,
            "cred_es_1",
            "evil.example",
            origin,
            challenge,
            FLAG_UP | FLAG_UV,
            8,
            true,
        )
        .unwrap();
        let err = verify_webauthn_assertion(&VerifyAssertionParams {
            assertion: &bad_rp,
            credential: &es_cred,
            expected_challenge: challenge,
            expected_rp_id: rp_id,
            expected_origins: &origins,
        })
        .unwrap_err();
        assert_eq!(err.code, "rpid_mismatch");

        // 8. Reject signCount regression
        let regressed = sign_webauthn_assertion(
            &es_key,
            "cred_es_1",
            rp_id,
            origin,
            challenge,
            FLAG_UP | FLAG_UV,
            5,
            true,
        )
        .unwrap();
        let err = verify_webauthn_assertion(&VerifyAssertionParams {
            assertion: &regressed,
            credential: &es_cred,
            expected_challenge: challenge,
            expected_rp_id: rp_id,
            expected_origins: &origins,
        })
        .unwrap_err();
        assert_eq!(err.code, "sign_count_regression");
    }

    #[test]
    fn mandate_chain_attenuation_expiry_and_o1_kill_switch() {
        let rp_id = "api.example";
        let origin = "https://api.example";
        let origins = vec![origin.to_string()];
        let now = 1_766_200_100i64;

        let mut store = MemoryStore::new();
        let passkey = AgentKeyPair::generate(AgentKeyAlgorithm::ES256).unwrap();
        store.save_credential(make_credential(
            &passkey,
            "cred_root",
            "sub_alice",
            rp_id,
            0,
        ));

        let root_agent = AgentKeyPair::generate(AgentKeyAlgorithm::Ed25519).unwrap();
        let child_agent = AgentKeyPair::generate(AgentKeyAlgorithm::Ed25519).unwrap();

        let mut extra = Map::new();
        extra.insert("region".to_string(), json!("ap-northeast-1"));
        let root_payload = create_root_mandate_payload(CreateRootMandateParams {
            mandate_id: Some("mnd_root_test".to_string()),
            subject: "sub_alice".to_string(),
            rp_id: rp_id.to_string(),
            agent_jkt: root_agent.jkt().to_string(),
            scopes: vec!["repo:read".to_string(), "deployments:read".to_string()],
            step_up_scopes: vec!["deployments:prod".to_string()],
            constraints: MandateConstraints {
                max_amount: Some(50000.0),
                currency: Some("JPY".to_string()),
                allowed_hosts: Some(vec!["api.example".to_string()]),
                allowed_paths: Some(vec!["/api/v1/".to_string()]),
                allowed_methods: Some(vec!["GET".to_string(), "POST".to_string()]),
                max_requests: Some(100),
                extra,
            },
            max_depth: 2,
            issued_at: now - 50,
            expires_at: now + 3600,
        })
        .unwrap();

        let root_digest =
            compute_mandate_digest(&MandatePayload::Root(root_payload.clone())).unwrap();
        let assertion = sign_webauthn_assertion(
            &passkey,
            "cred_root",
            rp_id,
            origin,
            &root_digest,
            FLAG_UP | FLAG_UV,
            1,
            true,
        )
        .unwrap();
        let root_env = MandateEnvelope::Root(build_root_mandate_envelope(
            root_payload,
            root_agent.public_jwk().clone(),
            assertion,
        ));

        let mut child_extra = Map::new();
        child_extra.insert("region".to_string(), json!("ap-northeast-1"));
        let sub_env = MandateEnvelope::Sub(
            issue_sub_mandate(IssueSubMandateParams {
                parent: &root_env,
                parent_key_pair: &root_agent,
                child_agent_public_key: child_agent.public_jwk().clone(),
                mandate_id: Some("sub_child_test".to_string()),
                scopes: vec!["deployments:read".to_string()],
                step_up_scopes: vec!["deployments:prod".to_string()],
                constraints: Some(MandateConstraints {
                    max_amount: Some(10000.0),
                    currency: Some("JPY".to_string()),
                    allowed_hosts: Some(vec!["api.example".to_string()]),
                    allowed_paths: Some(vec!["/api/v1/deployments".to_string()]),
                    allowed_methods: Some(vec!["POST".to_string()]),
                    max_requests: Some(10),
                    extra: child_extra,
                }),
                max_depth: Some(1),
                issued_at: now - 10,
                expires_at: now + 1800,
            })
            .unwrap(),
        );

        let chain = vec![root_env.clone(), sub_env];

        // Valid chain succeeds
        let rev_store = store.clone();
        let verified = verify_mandate_chain(VerifyMandateChainParams {
            chain: &chain,
            expected_rp_id: rp_id,
            expected_origins: &origins,
            credential_store: &mut store,
            revocation_store: &rev_store,
            now,
            update_sign_count: false,
        })
        .unwrap();
        assert_eq!(verified.depth, 1);
        assert_eq!(verified.leaf_agent_jkt, child_agent.jkt());

        // Header encode/decode round-trip
        let header = encode_mandate_chain_header(&chain).unwrap();
        let decoded = decode_mandate_chain_header(&header).unwrap();
        assert_eq!(decoded.len(), 2);

        // Scope escalation rejected
        let esc_err = issue_sub_mandate(IssueSubMandateParams {
            parent: &root_env,
            parent_key_pair: &root_agent,
            child_agent_public_key: child_agent.public_jwk().clone(),
            mandate_id: None,
            scopes: vec!["deployments:prod".to_string()], // promoting stepUpScope -> scopes MUST fail
            step_up_scopes: vec![],
            constraints: None,
            max_depth: None,
            issued_at: now,
            expires_at: now + 1000,
        })
        .unwrap_err();
        assert_eq!(esc_err.code, "scope_escalation");

        // Expiry escalation rejected
        let exp_err = issue_sub_mandate(IssueSubMandateParams {
            parent: &root_env,
            parent_key_pair: &root_agent,
            child_agent_public_key: child_agent.public_jwk().clone(),
            mandate_id: None,
            scopes: vec!["repo:read".to_string()],
            step_up_scopes: vec![],
            constraints: None,
            max_depth: None,
            issued_at: now,
            expires_at: now + 99999,
        })
        .unwrap_err();
        assert_eq!(exp_err.code, "expiry_escalation");

        // Expired mandate rejected (no auto-renewal)
        let expired_err = verify_mandate_chain(VerifyMandateChainParams {
            chain: &chain,
            expected_rp_id: rp_id,
            expected_origins: &origins,
            credential_store: &mut store,
            revocation_store: &rev_store,
            now: now + 5000,
            update_sign_count: false,
        })
        .unwrap_err();
        assert_eq!(expired_err.code, "mandate_expired");

        // O(1) Root Kill Switch revokes root AND offline-issued child sub-mandates immediately
        let mut revoked_store = store.clone();
        revoked_store.revoke("mnd_root_test", now, Some("emergency".to_string()));
        let rev_err = verify_mandate_chain(VerifyMandateChainParams {
            chain: &chain,
            expected_rp_id: rp_id,
            expected_origins: &origins,
            credential_store: &mut store,
            revocation_store: &revoked_store,
            now,
            update_sign_count: false,
        })
        .unwrap_err();
        assert_eq!(rev_err.code, "mandate_revoked");
    }

    #[test]
    fn dpop_signing_verification_and_replay_protection() {
        let key = AgentKeyPair::generate(AgentKeyAlgorithm::Ed25519).unwrap();
        let mut store = MemoryStore::new();
        let now = 1_766_200_200i64;
        let url = "https://api.example/api/v1/deployments?dryRun=0";
        let body = br#"{"release":"v2.4.0"}"#;
        let body_hash = compute_body_hash(Some(body));

        let (proof, _) = create_dpop_proof(CreateDpopParams {
            key_pair: &key,
            method: "POST",
            url: "https://api.example/api/v1/deployments?dryRun=0#ignored",
            body: Some(body),
            iat: now,
            jti: Some("jti_unique_123456".to_string()),
        })
        .unwrap();

        // First verification succeeds
        let verified = verify_dpop_proof(VerifyDpopParams {
            proof: &proof,
            expected_method: "POST",
            expected_url: url,
            expected_body_hash: &body_hash,
            public_jwk: key.public_jwk(),
            agent_jkt: key.jkt(),
            jti_store: &mut store,
            now,
            max_age_seconds: DEFAULT_DPOP_MAX_AGE_SECONDS,
            clock_skew_seconds: DEFAULT_DPOP_CLOCK_SKEW_SECONDS,
        })
        .unwrap();
        assert_eq!(verified.jti, "jti_unique_123456");

        // Replay rejected
        let replay = verify_dpop_proof(VerifyDpopParams {
            proof: &proof,
            expected_method: "POST",
            expected_url: url,
            expected_body_hash: &body_hash,
            public_jwk: key.public_jwk(),
            agent_jkt: key.jkt(),
            jti_store: &mut store,
            now,
            max_age_seconds: DEFAULT_DPOP_MAX_AGE_SECONDS,
            clock_skew_seconds: DEFAULT_DPOP_CLOCK_SKEW_SECONDS,
        })
        .unwrap_err();
        assert_eq!(replay.code, "dpop_replay");

        // Body swap rejected
        let tampered_hash = compute_body_hash(Some(br#"{"release":"v9.9.9"}"#));
        let swap = verify_dpop_proof(VerifyDpopParams {
            proof: &proof,
            expected_method: "POST",
            expected_url: url,
            expected_body_hash: &tampered_hash,
            public_jwk: key.public_jwk(),
            agent_jkt: key.jkt(),
            jti_store: &mut store,
            now,
            max_age_seconds: DEFAULT_DPOP_MAX_AGE_SECONDS,
            clock_skew_seconds: DEFAULT_DPOP_CLOCK_SKEW_SECONDS,
        })
        .unwrap_err();
        assert_eq!(swap.code, "dpop_body_hash_mismatch");
    }

    #[test]
    fn stepup_approval_wysiwys_and_one_time_proof_consumption() {
        let rp_id = "api.example";
        let origin = "https://api.example";
        let origins = vec![origin.to_string()];
        let now = 1_766_200_300i64;

        let mut approval_store = MemoryStore::new();
        let mut cred_store = MemoryStore::new();
        let passkey = AgentKeyPair::generate(AgentKeyAlgorithm::ES256).unwrap();
        cred_store.save_credential(make_credential(
            &passkey,
            "cred_stepup",
            "sub_bob",
            rp_id,
            0,
        ));

        let agent = AgentKeyPair::generate(AgentKeyAlgorithm::Ed25519).unwrap();
        let summary = ActionSummary {
            title: "Deploy v3.1.0".to_string(),
            description: None,
            agent_name: Some("release-bot".to_string()),
            resource: Some("prod-cluster".to_string()),
            amount: None,
            risk: Some("high".to_string()),
            fields: None,
            extra: Map::new(),
        };
        let body_hash = compute_body_hash(Some(br#"{"release":"v3.1.0"}"#));

        let (record, payload_428) = create_step_up_approval(
            &mut approval_store,
            CreateStepUpApprovalParams {
                rp_id: rp_id.to_string(),
                base_url: origin.to_string(),
                approver_base_url: None,
                root_mandate_id: "mnd_root_1".to_string(),
                mandate_id: "sub_1".to_string(),
                subject: "sub_bob".to_string(),
                agent_jkt: agent.jkt().to_string(),
                agent_name: None,
                idempotency_key: "idk_stepup_001".to_string(),
                method: "POST".to_string(),
                path: "/api/v1/deployments".to_string(),
                body_hash: body_hash.clone(),
                scope: "deployments:prod".to_string(),
                summary: summary.clone(),
                ttl_seconds: DEFAULT_APPROVAL_TTL_SECONDS,
                retry_after_ms: DEFAULT_RETRY_AFTER_MS,
                now,
            },
        )
        .unwrap();
        assert_eq!(payload_428.error, "approval_required");

        let assertion = sign_webauthn_assertion(
            &passkey,
            "cred_stepup",
            rp_id,
            origin,
            &record.action_digest,
            FLAG_UP | FLAG_UV,
            1,
            true,
        )
        .unwrap();

        let (decided, proof_opt) = decide_step_up_approval(
            &mut approval_store,
            &mut cred_store,
            DecideStepUpParams {
                approval_id: &record.approval_id,
                decision: ApprovalDecision::Approve,
                assertion: &assertion,
                expected_rp_id: rp_id,
                expected_origins: &origins,
                proof_ttl_seconds: DEFAULT_APPROVAL_PROOF_TTL_SECONDS,
                now: now + 5,
            },
        )
        .unwrap();
        assert_eq!(decided.status, ApprovalStatus::Approved);
        let proof = proof_opt.expect("approval proof must be issued");

        // Body tamper rejected before consumption
        let wrong_body = verify_and_consume_approval_proof(
            &mut approval_store,
            VerifyApprovalProofParams {
                approval_proof: &proof,
                rp_id,
                method: "POST",
                path: "/api/v1/deployments",
                body_hash: &compute_body_hash(Some(br#"{"release":"EVIL"}"#)),
                summary: summary.clone(),
                agent_jkt: agent.jkt(),
                root_mandate_id: "mnd_root_1",
                idempotency_key: "idk_stepup_001",
                now: now + 10,
            },
        )
        .unwrap_err();
        assert_eq!(wrong_body.code, "invalid_or_consumed_approval_proof");

        // Exact match consumes once
        let (consumed_id, _) = verify_and_consume_approval_proof(
            &mut approval_store,
            VerifyApprovalProofParams {
                approval_proof: &proof,
                rp_id,
                method: "POST",
                path: "/api/v1/deployments",
                body_hash: &body_hash,
                summary: summary.clone(),
                agent_jkt: agent.jkt(),
                root_mandate_id: "mnd_root_1",
                idempotency_key: "idk_stepup_001",
                now: now + 10,
            },
        )
        .unwrap();
        assert_eq!(consumed_id, record.approval_id);

        // Second use (replay) MUST fail
        let replay = verify_and_consume_approval_proof(
            &mut approval_store,
            VerifyApprovalProofParams {
                approval_proof: &proof,
                rp_id,
                method: "POST",
                path: "/api/v1/deployments",
                body_hash: &body_hash,
                summary,
                agent_jkt: agent.jkt(),
                root_mandate_id: "mnd_root_1",
                idempotency_key: "idk_stepup_001",
                now: now + 11,
            },
        )
        .unwrap_err();
        assert_eq!(replay.code, "invalid_or_consumed_approval_proof");
    }

    #[test]
    fn prf_vault_and_ecdh_wrap_unwrap_fail_closed() {
        let prf = random_bytes(32);
        let secret = br#"{"kty":"OKP","crv":"Ed25519","d":"secret_seed"}"#;

        let blob = wrap_secret_with_prf(&prf, secret, "agent-key:root:01", None, None).unwrap();
        let plain = unwrap_secret_with_prf(&prf, &blob, Some("agent-key:root:01")).unwrap();
        assert_eq!(&plain[..], secret);

        // Wrong PRF fails closed
        let wrong_prf = random_bytes(32);
        assert!(unwrap_secret_with_prf(&wrong_prf, &blob, Some("agent-key:root:01")).is_err());

        // Wrong AAD fails closed
        assert!(unwrap_secret_with_prf(&prf, &blob, Some("agent-key:other")).is_err());

        // ECDH P-256 wrap/unwrap
        let recipient = EcdhKeyPair::generate().unwrap();
        let attacker = EcdhKeyPair::generate().unwrap();
        let env = wrap_secret_for_ecdh_recipient(
            recipient.public_key_raw(),
            secret,
            "device-pairing:session-1",
        )
        .unwrap();
        let unwrapped =
            unwrap_secret_from_ecdh_envelope(&recipient, &env, Some("device-pairing:session-1"))
                .unwrap();
        assert_eq!(&unwrapped[..], secret);
        assert!(unwrap_secret_from_ecdh_envelope(
            &attacker,
            &env,
            Some("device-pairing:session-1")
        )
        .is_err());
    }

    #[test]
    fn provenance_manifest_detects_single_byte_tamper() {
        let mut files = [
            (
                "/".to_string(),
                b"<html>ok</html>".to_vec(),
                Some("text/html"),
            ),
            (
                "/assets/approver.js".to_string(),
                b"console.log('passgrant v0.1');".to_vec(),
                Some("application/javascript"),
            ),
        ];
        let inputs: Vec<ManifestFileInput<'_>> = files
            .iter()
            .map(|(p, c, ct)| ManifestFileInput {
                path: p,
                content: c,
                content_type: *ct,
            })
            .collect();

        let manifest = generate_release_manifest(
            "kandotrun/passgrant",
            "0123456789abcdef0123456789abcdef01234567",
            "v0.1.0",
            "2026-12-21T00:00:00Z",
            &inputs,
        )
        .unwrap();

        let res = verify_manifest_assets(&manifest, "https://approve.example", |path| {
            let found = files.iter().find(|(p, _, _)| p == path).unwrap();
            Ok((found.1.clone(), found.2.map(ToString::to_string)))
        })
        .unwrap();
        assert!(res.ok);
        assert_eq!(res.checked_count, 2);

        // 1-byte same-length tamper ('1' -> '2') MUST fail closed
        files[1].1 = b"console.log('passgrant v0.2');".to_vec();
        let err = verify_manifest_assets(&manifest, "https://approve.example", |path| {
            let found = files.iter().find(|(p, _, _)| p == path).unwrap();
            Ok((found.1.clone(), found.2.map(ToString::to_string)))
        })
        .unwrap_err();
        assert_eq!(err.code, "sha256_mismatch");
    }

    #[test]
    fn jcs_utf16_sorting_control_chars_and_numbers() {
        // U+1F680 (UTF-16: D83D DE80) MUST sort before U+E000 (UTF-16: E000) per RFC 8785!
        let val = json!({
            "\u{E000}": 1,
            "🚀": 2,
            "ctrl": "\u{0008}\u{000c}\n\r\t\u{0001}",
            "negZero": -0.0,
        });
        let canon = canonicalize_value(&val).unwrap();
        assert_eq!(
            canon,
            "{\"ctrl\":\"\\b\\f\\n\\r\\t\\u0001\",\"negZero\":0,\"🚀\":2,\"\u{E000}\":1}"
        );
    }

    #[test]
    fn monotonic_attenuation_rejects_all_constraint_escalations_and_path_prefix_bypass() {
        let now = 1_766_200_100i64;
        let root_agent = AgentKeyPair::generate(AgentKeyAlgorithm::ES256).unwrap();
        let child_agent = AgentKeyPair::generate(AgentKeyAlgorithm::Ed25519).unwrap();

        let mut custom = Map::new();
        custom.insert("tenant".to_string(), json!("acme"));
        let parent_payload = create_root_mandate_payload(CreateRootMandateParams {
            mandate_id: Some("mnd_es256_root".to_string()),
            subject: "sub_1".to_string(),
            rp_id: "api.example".to_string(),
            agent_jkt: root_agent.jkt().to_string(),
            scopes: vec!["repo:read".to_string()],
            step_up_scopes: vec!["deploy:prod".to_string()],
            constraints: MandateConstraints {
                max_amount: Some(1000.0),
                currency: Some("USD".to_string()),
                allowed_hosts: Some(vec!["api.example".to_string()]),
                allowed_paths: Some(vec!["/api/v1/deploys".to_string()]),
                allowed_methods: Some(vec!["POST".to_string()]),
                max_requests: Some(5),
                extra: custom.clone(),
            },
            max_depth: 1,
            issued_at: now - 10,
            expires_at: now + 600,
        })
        .unwrap();

        let root_env = MandateEnvelope::Root(RootMandateEnvelope {
            payload: parent_payload,
            agent_public_key: root_agent.public_jwk().clone(),
            proof: RootMandateProof {
                proof_type: "webauthn".to_string(),
                assertion: WebAuthnAssertionPayload {
                    credential_id: "c".to_string(),
                    client_data_json: String::new(),
                    authenticator_data: String::new(),
                    signature: String::new(),
                    user_handle: None,
                },
            },
        });

        // Path prefix bypass (/api/v1/deploys-evil MUST fail against /api/v1/deploys)
        let bad_path = issue_sub_mandate(IssueSubMandateParams {
            parent: &root_env,
            parent_key_pair: &root_agent,
            child_agent_public_key: child_agent.public_jwk().clone(),
            mandate_id: None,
            scopes: vec!["repo:read".to_string()],
            step_up_scopes: vec![],
            constraints: Some(MandateConstraints {
                max_amount: Some(500.0),
                currency: Some("USD".to_string()),
                allowed_hosts: Some(vec!["api.example".to_string()]),
                allowed_paths: Some(vec!["/api/v1/deploys-evil".to_string()]),
                allowed_methods: Some(vec!["POST".to_string()]),
                max_requests: Some(3),
                extra: custom.clone(),
            }),
            max_depth: Some(1),
            issued_at: now,
            expires_at: now + 300,
        })
        .unwrap_err();
        assert_eq!(bad_path.code, "constraint_escalation");

        // Removing custom constraint MUST fail closed
        let dropped_custom = issue_sub_mandate(IssueSubMandateParams {
            parent: &root_env,
            parent_key_pair: &root_agent,
            child_agent_public_key: child_agent.public_jwk().clone(),
            mandate_id: None,
            scopes: vec!["repo:read".to_string()],
            step_up_scopes: vec![],
            constraints: Some(MandateConstraints {
                max_amount: Some(500.0),
                currency: Some("USD".to_string()),
                allowed_hosts: Some(vec!["api.example".to_string()]),
                allowed_paths: Some(vec!["/api/v1/deploys/sub".to_string()]),
                allowed_methods: Some(vec!["POST".to_string()]),
                max_requests: Some(3),
                extra: Map::new(),
            }),
            max_depth: Some(1),
            issued_at: now,
            expires_at: now + 300,
        })
        .unwrap_err();
        assert_eq!(dropped_custom.code, "constraint_escalation");

        // Valid ES256-signed Sub-Mandate succeeds and verifies
        let valid_sub = issue_sub_mandate(IssueSubMandateParams {
            parent: &root_env,
            parent_key_pair: &root_agent,
            child_agent_public_key: child_agent.public_jwk().clone(),
            mandate_id: Some("sub_es256_child".to_string()),
            scopes: vec!["repo:read".to_string()],
            step_up_scopes: vec![],
            constraints: Some(MandateConstraints {
                max_amount: Some(500.0),
                currency: Some("USD".to_string()),
                allowed_hosts: Some(vec!["api.example".to_string()]),
                allowed_paths: Some(vec!["/api/v1/deploys/sub".to_string()]),
                allowed_methods: Some(vec!["POST".to_string()]),
                max_requests: Some(3),
                extra: custom,
            }),
            max_depth: Some(1),
            issued_at: now,
            expires_at: now + 300,
        })
        .unwrap();
        assert_eq!(valid_sub.proof.alg, AgentKeyAlgorithm::ES256);

        let rev = MemoryStore::new();
        let root_inner = match &root_env {
            MandateEnvelope::Root(r) => r,
            _ => unreachable!(),
        };
        let verified = verify_sub_mandate_hops(
            root_inner,
            &[MandateEnvelope::Sub(valid_sub)],
            &rev,
            now + 10,
        )
        .unwrap();
        assert_eq!(verified.leaf_agent_jkt, child_agent.jkt());
    }

    #[test]
    fn webauthn_rejects_up0_cross_origin_and_tampered_der() {
        let rp_id = "passgrant.example";
        let origin = "https://passgrant.example";
        let origins = vec![origin.to_string()];
        let key = AgentKeyPair::generate(AgentKeyAlgorithm::ES256).unwrap();
        let cred = make_credential(&key, "cred_strict", "sub_1", rp_id, 0);

        // UP=0 (flags = 0x04: UV=1, UP=0)
        let no_up =
            sign_webauthn_assertion(&key, "cred_strict", rp_id, origin, "ch_1", FLAG_UV, 1, true)
                .unwrap();
        let err = verify_webauthn_assertion(&VerifyAssertionParams {
            assertion: &no_up,
            credential: &cred,
            expected_challenge: "ch_1",
            expected_rp_id: rp_id,
            expected_origins: &origins,
        })
        .unwrap_err();
        assert_eq!(err.code, "up_required");

        // crossOrigin=true rejected
        let mut cross = sign_webauthn_assertion(
            &key,
            "cred_strict",
            rp_id,
            origin,
            "ch_1",
            FLAG_UP | FLAG_UV,
            2,
            true,
        )
        .unwrap();
        cross.client_data_json = base64url_encode(
            br#"{"type":"webauthn.get","challenge":"ch_1","origin":"https://passgrant.example","crossOrigin":true}"#,
        );
        let err = verify_webauthn_assertion(&VerifyAssertionParams {
            assertion: &cross,
            credential: &cred,
            expected_challenge: "ch_1",
            expected_rp_id: rp_id,
            expected_origins: &origins,
        })
        .unwrap_err();
        assert_eq!(err.code, "cross_origin_not_allowed");

        // Non-canonical DER padding rejected
        assert_eq!(
            der_to_p1363(&[0x30, 0x08, 0x02, 0x02, 0x00, 0x01, 0x02, 0x02, 0x00, 0x01])
                .unwrap_err()
                .code,
            "invalid_signature"
        );
    }
}
