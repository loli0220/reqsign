use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;

use super::access::Context;
use crate::backend::{BackendError, BackendRegistry, Platform, SignInput};
use crate::config::{AccountDenial, AccountPolicy};
use crate::crypto::hex;
use crate::qsec::jni_impl::SsoPacket;

#[derive(Deserialize)]
struct SignRequest {
    command: String,
    seq: i64,
    body: String,
    uin: i64,
    guid: String,
    qua: String,
}

#[derive(Serialize)]
struct SignValue {
    sec_sign: String,
    sec_token: String,
    sec_extra: String,
    #[serde(rename = "requestCallback", skip_serializing_if = "Vec::is_empty")]
    request_callback: Vec<SsoPacket>,
}

/// Lagrange V2 (`/api/sign/sec-sign`, `/api/sign/backends`) HTTP adapter over `BackendRegistry`.
pub(super) struct V2SignGateway {
    key: Option<String>,
    account_policy: AccountPolicy,
    registry: Arc<BackendRegistry>,
}

impl V2SignGateway {
    pub(super) fn new(
        registry: Arc<BackendRegistry>,
        account_policy: AccountPolicy,
        key: Option<String>,
    ) -> Self {
        Self {
            key: key.filter(|k| !k.is_empty()),
            account_policy,
            registry,
        }
    }

    pub(super) fn has_key(&self) -> bool {
        self.key.is_some()
    }

    fn authorize(&self, auth: Option<&str>, api_key: Option<&str>) -> bool {
        let Some(expected_key) = &self.key else {
            return true;
        };
        super::authorize_headers(auth, api_key, expected_key).unwrap_or(false)
    }

    pub(super) fn list_backends(
        &self,
        auth: Option<&str>,
        api_key: Option<&str>,
    ) -> (u16, Vec<u8>) {
        if !self.authorize(auth, api_key) {
            return error(401, "Missing or invalid API key");
        }
        let mut items: Vec<_> = self
            .registry
            .all()
            .iter()
            .map(|backend| {
                let meta = backend.meta();
                json!({
                    "name": meta.name,
                    "qua": meta.protocol.qua,
                    "platform": meta.platform.as_str(),
                    "version": meta.display_version(),
                    "engine": meta.engine,
                    "source": meta.source,
                    "capabilities": meta.capabilities,
                })
            })
            .collect();
        items.sort_by(|a, b| {
            (
                a["platform"].as_str(),
                a["qua"].as_str(),
                a["name"].as_str(),
            )
                .cmp(&(
                    b["platform"].as_str(),
                    b["qua"].as_str(),
                    b["name"].as_str(),
                ))
        });
        reply(200, 0, "", json!({ "backends": items }))
    }

    pub(super) fn sign(
        &self,
        auth: Option<&str>,
        api_key: Option<&str>,
        body: &[u8],
        access: &mut Context,
    ) -> (u16, Vec<u8>) {
        if !self.authorize(auth, api_key) {
            return error(401, "Missing or invalid API key");
        }

        let Ok(request) = serde_json::from_slice::<SignRequest>(body) else {
            return error(400, "Invalid signing request JSON");
        };
        access.account(Some(request.uin), Some(&request.command));
        if request.command.is_empty() || !is_hex(&request.body) || !is_hex(&request.guid) {
            return error(400, "Expected a command and hexadecimal body and guid");
        }
        let Some(seq) = super::signing_sequence(request.seq) else {
            return error(400, "Sequence number is outside the 32-bit range");
        };
        if let Err(denial) = self.account_policy.check(request.uin) {
            return match denial {
                AccountDenial::Blacklisted => error(403, "Account is blocked"),
                AccountDenial::NotWhitelisted => error(403, "Account is not in the whitelist"),
            };
        }
        let Some(backend) = self.registry.get_by_qua(&request.qua) else {
            let Some((platform, _)) = Platform::parse_qua(&request.qua) else {
                return error(400, "Expected a full QQ QUA");
            };
            let mut available: Vec<_> = self
                .registry
                .all()
                .iter()
                .map(|backend| backend.meta())
                .filter(|meta| meta.platform == platform && !meta.protocol.qua.is_empty())
                .map(|meta| meta.protocol.qua.as_str())
                .collect();
            available.sort_unstable();
            available.dedup();
            let mut message = format!("No signer configured for QUA {:?}.", request.qua);
            if !available.is_empty() {
                message.push_str(&format!(
                    " Configured {} QUAs are {}.",
                    platform.as_str(),
                    available.join(", ")
                ));
            }
            return error(404, &message);
        };
        access.backend(&backend.meta().name);
        let Ok(body_bytes) = hex::decode(&request.body) else {
            return error(400, "Invalid hexadecimal body");
        };

        backend.inc_requests();
        let meta = backend.meta();
        let input = SignInput {
            uin: request.uin,
            cmd: request.command,
            seq,
            body: body_bytes,
            qua: Some(request.qua.clone()),
            guid: request.guid,
            qimei36: String::new(),
            android_id: String::new(),
        };

        match backend.sign(&input) {
            Ok(out) => {
                let value = SignValue {
                    sec_sign: hex::encode_lower(&out.sign),
                    sec_token: hex::encode_lower(&out.token),
                    sec_extra: hex::encode_lower(&out.extra),
                    request_callback: out.callbacks,
                };
                (
                    200,
                    serde_json::to_vec(&json!({
                        "code": 0,
                        "message": "",
                        "name": meta.name,
                        "platform": meta.platform.as_str(),
                        "version": meta.display_version(),
                        "qua": request.qua,
                        "value": value,
                    }))
                    .unwrap_or_default(),
                )
            }
            Err(err) => {
                let status = err.v2_status();
                match &err {
                    BackendError::Internal(_) => {
                        log::error!(target: "backend", "V2 signing failed for instance={:?}: {err}", meta.name);
                    }
                    BackendError::Timeout(_) => {
                        log::warn!(target: "backend", "V2 signing timed out for instance={:?}: {err}", meta.name);
                    }
                    _ => {}
                }
                error(status, &err.to_string())
            }
        }
    }
}

fn is_hex(value: &str) -> bool {
    value.len().is_multiple_of(2) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn reply(status: u16, code: i32, message: &str, value: Value) -> (u16, Vec<u8>) {
    (
        status,
        serde_json::to_vec(&json!({"code": code, "message": message, "value": value}))
            .unwrap_or_default(),
    )
}

pub(super) fn error(status: u16, message: &str) -> (u16, Vec<u8>) {
    reply(status, i32::from(status), message, Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::tests::DummyBackend;

    #[test]
    fn v2_gateway_enforces_auth_and_lists_backends() {
        let mut reg = BackendRegistry::new();
        reg.register(DummyBackend::new(
            "linux-test",
            Platform::Linux,
            "3.2.33",
            "52892",
            "V1_LNX_NQ_3.2.33_52892_GW_B",
        ))
        .unwrap();
        let reg = Arc::new(reg);

        let authed = V2SignGateway::new(
            Arc::clone(&reg),
            AccountPolicy::default(),
            Some("global-key".into()),
        );
        assert!(authed.has_key());
        assert_eq!(authed.list_backends(None, None).0, 401);
        assert_eq!(authed.list_backends(Some("Bearer wrong"), None).0, 401);
        assert_eq!(
            authed
                .list_backends(Some("Bearer wrong"), Some("global-key"))
                .0,
            401
        );
        let (status, body) = authed.list_backends(Some("Bearer global-key"), None);
        assert_eq!(status, 200);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["value"]["backends"][0]["name"], "linux-test");
        assert_eq!(authed.list_backends(None, Some("global-key")).0, 200);

        assert_eq!(
            authed.sign(None, None, b"{}", &mut Context::default()).0,
            401
        );
        // Passes auth and hits JSON validation (400)
        assert_eq!(
            authed
                .sign(
                    Some("Bearer global-key"),
                    None,
                    b"{}",
                    &mut Context::default()
                )
                .0,
            400
        );
        assert_eq!(
            authed
                .sign(None, Some("global-key"), b"{}", &mut Context::default())
                .0,
            400
        );

        let open = V2SignGateway::new(reg, AccountPolicy::default(), None);
        assert!(!open.has_key());
        assert_eq!(open.list_backends(None, None).0, 200);
    }

    #[test]
    fn v2_gateway_enforces_account_policy() {
        let mut registry = BackendRegistry::new();
        registry
            .register(DummyBackend::new(
                "linux-test",
                Platform::Linux,
                "3.2.33",
                "52892",
                "V1_LNX_NQ_3.2.33_52892_GW_B",
            ))
            .unwrap();
        let policy = crate::config::ServiceConfig {
            white_list: vec![10, 20],
            black_list: vec![20],
            ..crate::config::ServiceConfig::default()
        }
        .account_policy();
        let gateway = V2SignGateway::new(Arc::new(registry), policy, None);
        for (uin, status, message) in [
            (10, 200, ""),
            (20, 403, "Account is blocked"),
            (30, 403, "Account is not in the whitelist"),
        ] {
            let body = serde_json::to_vec(&json!({
                "command": "test", "seq": 1, "uin": uin, "body": "00", "guid": "00",
                "qua": "V1_LNX_NQ_3.2.33_52892_GW_B",
            }))
            .unwrap();
            let (actual, reply) = gateway.sign(None, None, &body, &mut Context::default());
            assert_eq!(actual, status);
            assert_eq!(
                serde_json::from_slice::<Value>(&reply).unwrap()["message"],
                message
            );
        }
    }

    #[test]
    fn v2_gateway_rejects_truncated_sequences() {
        let mut registry = BackendRegistry::new();
        registry
            .register(DummyBackend::new(
                "test",
                Platform::Linux,
                "3.2.33",
                "52892",
                "test-qua",
            ))
            .unwrap();
        let gateway = V2SignGateway::new(Arc::new(registry), AccountPolicy::default(), None);
        for (seq, status) in [
            (i32::MIN as i64 - 1, 400),
            (i32::MIN as i64, 200),
            (u32::MAX as i64, 200),
            (u32::MAX as i64 + 1, 400),
        ] {
            let body = serde_json::to_vec(&json!({
                "command": "test", "seq": seq, "uin": 7, "body": "", "guid": "", "qua": "test-qua"
            }))
            .unwrap();
            assert_eq!(
                gateway.sign(None, None, &body, &mut Context::default()).0,
                status
            );
        }
    }

    #[test]
    fn v2_reports_configured_quas_for_the_requested_platform() {
        let mac_qua = "V1_MAC_NQ_7.0.6_55723_GW_B";
        let old_mac_qua = "V1_MAC_NQ_7.0.5_55173_GW_B";
        let linux_qua = "V1_LNX_NQ_3.2.33_52892_GW_B";
        let mut registry = BackendRegistry::new();
        registry
            .register(DummyBackend::new(
                "mac",
                Platform::Mac,
                "7.0.6",
                "55723",
                mac_qua,
            ))
            .unwrap();
        registry
            .register(DummyBackend::new(
                "linux",
                Platform::Linux,
                "3.2.33",
                "52892",
                linux_qua,
            ))
            .unwrap();
        let gateway = V2SignGateway::new(Arc::new(registry), AccountPolicy::default(), None);
        let sign = |qua| {
            let body = serde_json::to_vec(&json!({
                "command": "test", "seq": 1, "uin": 7, "body": "", "guid": "", "qua": qua,
            }))
            .unwrap();
            let (status, reply) = gateway.sign(None, None, &body, &mut Context::default());
            (status, serde_json::from_slice::<Value>(&reply).unwrap())
        };
        let (status, response) = sign(old_mac_qua);
        assert_eq!(status, 404);
        assert!(response["value"].is_null());
        let message = response["message"].as_str().unwrap();
        assert!(message.contains(old_mac_qua) && message.contains(mac_qua));
        assert!(!message.contains(linux_qua));
        assert_eq!(sign("7.0.6").0, 400);
        assert_eq!(sign(mac_qua).0, 200);
    }
}
