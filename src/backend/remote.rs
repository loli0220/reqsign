use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use ureq::http::{HeaderValue, Uri};

use crate::backend::{
    BackendCapabilities, BackendError, BackendMeta, BackendStats, Platform, SignBackend, SignInput,
    SignOutput,
};
use crate::config::{PcSignApi, ProtocolConfig, read_secret_env};
use crate::crypto::hex;

const RESPONSE_LIMIT: u64 = 64 * 1024;

#[derive(Deserialize, Serialize)]
struct V2SignRequest {
    command: String,
    seq: i64,
    body: String,
    uin: i64,
    guid: String,
    qua: String,
}

#[derive(Serialize)]
struct V1SignRequest<'a> {
    cmd: &'a str,
    seq: i64,
    src: &'a str,
}

#[derive(Deserialize, Serialize)]
struct SignValue {
    sec_sign: String,
    sec_token: String,
    sec_extra: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum BackendValue {
    V2(SignValue),
    V1 {
        sign: String,
        token: String,
        extra: String,
    },
}

#[derive(Deserialize)]
struct BackendReply {
    code: Option<i32>,
    value: Option<BackendValue>,
    qua: Option<String>,
    platform: Option<String>,
    version: Option<Value>,
}

impl BackendReply {
    fn into_signature(self, api: PcSignApi) -> Option<SignValue> {
        match (api, self.code, self.value?) {
            (PcSignApi::LagrangeV2, Some(0), BackendValue::V2(value)) => Some(value),
            (PcSignApi::LagrangeV1, None | Some(0), BackendValue::V1 { sign, token, extra }) => {
                Some(SignValue {
                    sec_sign: sign,
                    sec_token: token,
                    sec_extra: extra,
                })
            }
            _ => None,
        }
    }

    fn matches_profile(&self, qua: &str) -> bool {
        if self.qua.as_deref().is_some_and(|reported| reported != qua) {
            return false;
        }
        let Some(platform) = self.platform.as_deref() else {
            return true;
        };
        let Some((expected_platform, expected_version)) = Platform::parse_qua(qua) else {
            return false;
        };
        if !expected_platform.matches_label(platform) {
            return false;
        }
        let Some(version) = &self.version else {
            return true;
        };
        let Some((_, build)) = expected_version.rsplit_once('_') else {
            return false;
        };
        match version {
            Value::String(version) => {
                version == build || version.replace('-', "_") == expected_version
            }
            Value::Number(version) => version
                .as_u64()
                .is_some_and(|number| build.parse::<u64>().ok() == Some(number)),
            _ => false,
        }
    }
}

fn validate_backend_url(raw: &str) -> Result<Uri> {
    let url: Uri = raw.parse().context("Invalid URL")?;
    let authority = url.authority().context("URL requires a host")?;
    if authority.as_str().contains('@') {
        bail!("Backend URL must not embed credentials");
    }
    let loopback = authority
        .host()
        .trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback());
    if url.scheme_str() != Some("https") && (url.scheme_str() != Some("http") || !loopback) {
        bail!("Use HTTPS or an HTTP loopback IP address");
    }
    Ok(url)
}

fn is_hex(value: &str) -> bool {
    value.len().is_multiple_of(2) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Standardized remote Lagrange V1/V2 HTTP proxy backend.
pub struct RemoteProxyBackend {
    meta: BackendMeta,
    url: Uri,
    authorization: Option<HeaderValue>,
    api: PcSignApi,
    blacklist: HashSet<i64>,
    agent: ureq::Agent,
    start_time: Instant,
    total_requests: AtomicU64,
}

impl RemoteProxyBackend {
    pub fn new(
        name: Option<String>,
        qua: String,
        raw_url: &str,
        token_env: Option<&str>,
        api: PcSignApi,
        blacklist: HashSet<i64>,
    ) -> Result<Arc<Self>> {
        let Some((platform, version_raw)) = Platform::parse_qua(&qua) else {
            bail!("Expected a full QQ QUA for remote backend, got {qua:?}");
        };
        let url = validate_backend_url(raw_url)
            .with_context(|| format!("Invalid remote backend URL for {qua:?}"))?;
        let authorization = if let Some(env_name) = token_env {
            let token = read_secret_env(env_name)?;
            let mut value = HeaderValue::from_str(&format!("Bearer {token}"))?;
            value.set_sensitive(true);
            Some(value)
        } else {
            None
        };
        let (release, build) = version_raw.rsplit_once('_').unwrap_or((version_raw, ""));
        let release = release.to_string();
        let build = build.to_string();
        let default_name = if build.is_empty() {
            format!("{}-remote-{release}", platform.slug())
        } else {
            format!("{}-remote-{build}", platform.slug())
        };
        let instance_name = name.filter(|s| !s.is_empty()).unwrap_or(default_name);

        let protocol = ProtocolConfig {
            qua,
            version: release,
            code: build,
            package_name: format!("com.tencent.qq.{}", platform.slug()),
            fe_version: "remote-proxy".to_string(),
            apk_signature_md5: String::new(),
            cmd_whitelist: Vec::new(),
            ..ProtocolConfig::default()
        };
        let meta = BackendMeta {
            name: instance_name,
            platform,
            mode: "remote",
            engine: "reqsign-rust-remote-proxy",
            source: url.to_string(),
            protocol,
            capabilities: BackendCapabilities::pc_only(),
        };
        let agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .into();

        Ok(Arc::new(Self {
            meta,
            url,
            authorization,
            api,
            blacklist,
            agent,
            start_time: Instant::now(),
            total_requests: AtomicU64::new(0),
        }))
    }
}

impl SignBackend for RemoteProxyBackend {
    fn meta(&self) -> &BackendMeta {
        &self.meta
    }

    fn stats(&self) -> BackendStats {
        BackendStats {
            uptime_secs: self.start_time.elapsed().as_secs(),
            registered_uins: 0,
            active_vms: 0,
            total_requests: self.total_requests.load(Ordering::Relaxed),
        }
    }

    fn inc_requests(&self) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
    }

    fn sign(&self, req: &SignInput) -> std::result::Result<SignOutput, BackendError> {
        if self.blacklist.contains(&req.uin) {
            return Err(BackendError::Blacklisted);
        }
        let qua = req
            .qua
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.meta.protocol.qua)
            .to_string();
        let body_hex = hex::encode_lower(&req.body);
        let guid = if req.guid.is_empty() {
            format!("{:032x}", req.uin as u64)
        } else {
            req.guid.clone()
        };

        let payload = match self.api {
            PcSignApi::LagrangeV2 => serde_json::to_vec(&V2SignRequest {
                command: req.cmd.clone(),
                seq: i64::from(req.seq),
                body: body_hex,
                uin: req.uin,
                guid,
                qua: qua.clone(),
            }),
            PcSignApi::LagrangeV1 => serde_json::to_vec(&V1SignRequest {
                cmd: &req.cmd,
                seq: i64::from(req.seq),
                src: &body_hex,
            }),
        }
        .map_err(|_| BackendError::Internal("Failed to serialize remote signing request".into()))?;

        let mut call = self
            .agent
            .post(self.url.clone())
            .content_type("application/json");
        if let Some(auth) = &self.authorization {
            call = call.header("Authorization", auth.clone());
        }
        let mut response = call.send(&payload[..]).map_err(|err| {
            if matches!(err, ureq::Error::Timeout(_)) {
                BackendError::Timeout("Remote signing backend timed out".into())
            } else {
                BackendError::BadGateway("Remote signing backend failed".into())
            }
        })?;
        if !response.status().is_success() {
            return Err(BackendError::BadGateway(format!(
                "Remote signing backend returned status {}",
                response.status()
            )));
        }

        let raw = response
            .body_mut()
            .with_config()
            .limit(RESPONSE_LIMIT)
            .read_to_vec()
            .map_err(|_| {
                BackendError::BadGateway("Failed to read remote backend response".into())
            })?;

        let reply: BackendReply = serde_json::from_slice(&raw).map_err(|_| {
            BackendError::BadGateway("Invalid JSON from remote signing backend".into())
        })?;
        if !reply.matches_profile(&qua) {
            return Err(BackendError::BadGateway(
                "Remote signing backend reported a different protocol".into(),
            ));
        }
        let Some(value) = reply.into_signature(self.api) else {
            return Err(BackendError::BadGateway(
                "Remote signing backend returned an invalid signature".into(),
            ));
        };
        if !(is_hex(&value.sec_sign)
            && !value.sec_sign.is_empty()
            && is_hex(&value.sec_token)
            && is_hex(&value.sec_extra))
        {
            return Err(BackendError::BadGateway(
                "Remote signing backend returned non-hex signature fields".into(),
            ));
        }
        let sign = hex::decode(&value.sec_sign)
            .map_err(|_| BackendError::BadGateway("Invalid sec_sign hex".into()))?;
        let token = hex::decode(&value.sec_token)
            .map_err(|_| BackendError::BadGateway("Invalid sec_token hex".into()))?;
        let extra = hex::decode(&value.sec_extra)
            .map_err(|_| BackendError::BadGateway("Invalid sec_extra hex".into()))?;

        Ok(SignOutput {
            sign,
            extra,
            token,
            o3did: String::new(),
            callbacks: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn accepts_only_the_configured_signature_format() {
        let v1 = json!({"value": {"sign": "01", "token": "02", "extra": "03"}});
        let v2_value = json!({"sec_sign": "01", "sec_token": "02", "sec_extra": "03"});
        let v2 = json!({"code": 0, "value": &v2_value});
        for (api, response, valid) in [
            (PcSignApi::LagrangeV1, v1.clone(), true),
            (PcSignApi::LagrangeV2, v1, false),
            (PcSignApi::LagrangeV1, v2.clone(), false),
            (PcSignApi::LagrangeV2, v2, true),
            (PcSignApi::LagrangeV2, json!({"value": v2_value}), false),
            (
                PcSignApi::LagrangeV1,
                json!({"code": 2, "value": {"sign": "01", "token": "02", "extra": "03"}}),
                false,
            ),
        ] {
            let reply: BackendReply = serde_json::from_value(response.clone()).unwrap();
            let value = reply.into_signature(api);
            assert_eq!(value.is_some(), valid, "{response}");
            if let Some(value) = value {
                assert_eq!(serde_json::to_value(value).unwrap(), v2_value);
            }
        }
    }

    #[test]
    fn matches_pc_profile_reported_by_backend() {
        let mac = "V1_MAC_NQ_7.0.1_52892_GW_B";
        let linux = "V1_LNX_NQ_3.2.33_52892_GW_B";
        let windows = "V1_WIN_NQ_9.9.35_52892_GW_B";
        for (qua, response, matches) in [
            (mac, json!({"code": 0}), true),
            (mac, json!({"code": 0, "version": "1.4.0"}), true),
            (mac, json!({"code": 0, "qua": mac}), true),
            (
                mac,
                json!({"code": 0, "qua": "V1_MAC_NQ_7.0.5_55173_GW_B"}),
                false,
            ),
            (
                mac,
                json!({"code": 0, "platform": "Mac", "version": "7.0.1-52892"}),
                true,
            ),
            (
                mac,
                json!({"code": 0, "platform": "macOS", "version": 52892}),
                true,
            ),
            (
                mac,
                json!({"code": 0, "platform": "Mac", "version": "7.0.5-55173"}),
                false,
            ),
            (
                mac,
                json!({"code": 0, "platform": "Linux", "version": 52892}),
                false,
            ),
            (linux, json!({"code": 0, "platform": "LNX"}), true),
            (
                linux,
                json!({"code": 0, "platform": "Linux", "version": "3.2.33_52892"}),
                true,
            ),
            (
                windows,
                json!({"code": 0, "platform": "Windows", "version": "9.9.35-52892"}),
                true,
            ),
            (
                windows,
                json!({"code": 0, "platform": "Win32", "version": "52892"}),
                true,
            ),
            (windows, json!({"code": 0, "qua": linux}), false),
            (linux, json!({"code": 0, "platform": "Windows"}), false),
        ] {
            let result: BackendReply = serde_json::from_value(response.clone()).unwrap();
            assert_eq!(result.matches_profile(qua), matches, "{qua}: {response}");
        }
    }
}
