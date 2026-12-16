use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use ureq::http::{HeaderValue, Uri};

use crate::config::{PcSignApi, PcSignConfig, ServiceConfig, read_secret_env, validate_secret_token};
use crate::crypto::hex;
use crate::ios::{IosAssets, IosSessionManager};
use crate::pc::macho_arm64::IosDeviceFamily;
use crate::pc::{LocalPcSigner, PcPlatform, detect_qua_near_wrapper};

const RESPONSE_LIMIT: u64 = 64 * 1024;

#[derive(Deserialize, Serialize)]
struct SignRequest {
    command: String,
    seq: i64,
    body: String,
    uin: i64,
    guid: String,
    qua: String,
}

#[derive(Serialize)]
struct LegacySignRequest<'a> {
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
        let Some((expected_platform, expected_version)) = PcPlatform::parse_qua(qua) else {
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

enum Backend {
    Local {
        platform: PcPlatform,
        version: String,
        wrapper_path: String,
        signer: Mutex<LocalPcSigner>,
    },
    LocalIos {
        platform: PcPlatform,
        version: String,
        ipa_path: String,
        manager: Arc<IosSessionManager>,
    },
    Remote {
        url: Uri,
        authorization: Option<HeaderValue>,
        api: PcSignApi,
    },
}

pub(super) struct PcSign {
    key: Option<String>,
    blacklist: HashSet<i64>,
    backends: HashMap<String, Backend>,
    agent: ureq::Agent,
}

impl PcSign {
    pub(super) fn new(
        config: PcSignConfig,
        service: &ServiceConfig,
        shared_ios: &HashMap<String, (String, Arc<IosSessionManager>)>,
        fallback_key: Option<&str>,
    ) -> Result<Self> {
        let blacklist = service.blacklist_set();
        let debug = service.debug;
        if config.backends.is_empty() && shared_ios.is_empty() {
            bail!("pc_sign requires at least one backend");
        }
        if config.key_env.is_some() && config.key.is_some() {
            bail!("Specify at most one of pc_sign.key_env and pc_sign.key");
        }
        let key = if let Some(env_name) = &config.key_env {
            Some(read_secret_env(env_name)?)
        } else if let Some(literal) = config.key.filter(|k| !k.is_empty()) {
            validate_secret_token(&literal, "pc_sign.key")?;
            Some(literal)
        } else {
            fallback_key
                .filter(|k| !k.is_empty())
                .map(ToOwned::to_owned)
        };

        let mut backends = HashMap::new();
        let mut ipa_cache: HashMap<PathBuf, IosAssets> = HashMap::new();

        for (qua, (ipa_path, manager)) in shared_ios {
            let platform = match manager.device_family {
                IosDeviceFamily::IPhone => PcPlatform::IPhone,
                IosDeviceFamily::IPad => PcPlatform::IPad,
            };
            backends.insert(
                qua.clone(),
                Backend::LocalIos {
                    platform,
                    version: format!("{}-{}", manager.protocol.version, manager.protocol.code),
                    ipa_path: ipa_path.clone(),
                    manager: Arc::clone(manager),
                },
            );
        }

        for backend in config.backends {
            let source_count = usize::from(backend.wrapper.is_some())
                + usize::from(backend.ipa.is_some())
                + usize::from(backend.url.is_some());
            if source_count != 1 {
                bail!("Each pc_sign.backends entry requires exactly one of `wrapper`, `ipa`, or `url`");
            }

            if let Some(wrapper_path) = backend.wrapper {
                if backend.token_env.is_some() {
                    bail!("Local pc_sign wrapper backend does not accept `token_env`");
                }
                let signer = LocalPcSigner::load(&wrapper_path, debug)
                    .with_context(|| format!("Load local PC wrapper {}", wrapper_path.display()))?;
                let platform = signer.platform();
                let qua = match backend.qua {
                    Some(q) => q,
                    None => detect_qua_near_wrapper(&wrapper_path, platform).with_context(|| {
                        format!(
                            "Could not auto-detect QUA near {}; specify `qua` in [[pc_sign.backends]]",
                            wrapper_path.display()
                        )
                    })?,
                };
                let Some((qua_platform, version)) = PcPlatform::parse_qua(&qua) else {
                    bail!("Expected a full PC QUA in pc_sign.backends, got {qua:?}");
                };
                if qua_platform != platform {
                    bail!(
                        "PC wrapper {} is {:?} but configured QUA {qua:?} is {:?}",
                        wrapper_path.display(),
                        platform,
                        qua_platform
                    );
                }
                if backends.contains_key(&qua) {
                    bail!("Duplicate pc_sign backend for {qua:?}");
                }
                let version_dash = version.replacen('_', "-", 1);
                println!(
                    "PC local signer: {qua} (platform={}, version={version_dash}, wrapper={})",
                    platform.as_str(),
                    wrapper_path.display()
                );
                backends.insert(
                    qua,
                    Backend::Local {
                        platform,
                        version: version_dash,
                        wrapper_path: wrapper_path.display().to_string(),
                        signer: Mutex::new(signer),
                    },
                );
            } else if let Some(ipa_path) = backend.ipa {
                if backend.token_env.is_some() {
                    bail!("Local iOS ipa backend does not accept `token_env`");
                }
                let family = if let Some(dev) = backend.device.as_deref() {
                    IosDeviceFamily::parse(dev).with_context(|| {
                        format!("Invalid iOS device {dev:?} (expected `iphone` or `ipad`)")
                    })?
                } else if let Some(q) = backend.qua.as_deref() {
                    match PcPlatform::parse_qua(q) {
                        Some((PcPlatform::IPad, _)) => IosDeviceFamily::IPad,
                        _ => IosDeviceFamily::IPhone,
                    }
                } else {
                    IosDeviceFamily::IPhone
                };
                let platform = match family {
                    IosDeviceFamily::IPhone => PcPlatform::IPhone,
                    IosDeviceFamily::IPad => PcPlatform::IPad,
                };
                let cache_key = ipa_path.canonicalize().unwrap_or_else(|_| ipa_path.clone());
                let assets = if let Some(cached) = ipa_cache.get(&cache_key) {
                    cached.share()
                } else {
                    let loaded = IosAssets::load(&ipa_path)
                        .with_context(|| format!("Load iOS IPA {}", ipa_path.display()))?;
                    let shared = loaded.share();
                    ipa_cache.insert(cache_key, loaded);
                    shared
                };
                let qua = backend
                    .qua
                    .unwrap_or_else(|| assets.default_qua(family));
                if backends.contains_key(&qua) {
                    bail!("Duplicate pc_sign backend for {qua:?}");
                }
                let manager = IosSessionManager::new(service.clone(), assets, family, Some(qua.clone()))?;
                let version = format!("{}-{}", manager.protocol.version, manager.protocol.code);
                println!(
                    "iOS local signer: {qua} (platform={}, version={version}, source={})",
                    platform.as_str(),
                    ipa_path.display()
                );
                backends.insert(
                    qua,
                    Backend::LocalIos {
                        platform,
                        version,
                        ipa_path: ipa_path.display().to_string(),
                        manager,
                    },
                );
            } else {
                let raw_url = backend.url.unwrap();
                let qua = backend
                    .qua
                    .context("Remote pc_sign backend requires `qua`")?;
                if PcPlatform::parse_qua(&qua).is_none() {
                    bail!("Expected a full PC QUA in pc_sign.backends, got {qua:?}");
                }
                if backends.contains_key(&qua) {
                    bail!("Duplicate pc_sign backend for {qua:?}");
                }
                let url = backend_url(&raw_url)
                    .with_context(|| format!("Invalid pc_sign backend URL for {qua:?}"))?;
                let authorization = if let Some(name) = backend.token_env {
                    let token = read_secret_env(&name)?;
                    let mut value = HeaderValue::from_str(&format!("Bearer {token}"))?;
                    value.set_sensitive(true);
                    Some(value)
                } else {
                    None
                };
                println!("PC remote signer: {qua} (url={url})");
                backends.insert(
                    qua,
                    Backend::Remote {
                        url,
                        authorization,
                        api: backend.api,
                    },
                );
            }
        }

        let agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .into();
        Ok(Self {
            key,
            blacklist,
            backends,
            agent,
        })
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

    pub(super) fn list_backends(&self, auth: Option<&str>, api_key: Option<&str>) -> (u16, Vec<u8>) {
        if !self.authorize(auth, api_key) {
            return error(401, "Missing or invalid API key");
        }
        let mut items: Vec<_> = self
            .backends
            .iter()
            .map(|(qua, backend)| match backend {
                Backend::Local {
                    platform,
                    version,
                    wrapper_path,
                    ..
                } => json!({
                    "qua": qua,
                    "mode": "local",
                    "platform": platform.as_str(),
                    "version": version,
                    "wrapper": wrapper_path,
                }),
                Backend::LocalIos {
                    platform,
                    version,
                    ipa_path,
                    ..
                } => json!({
                    "qua": qua,
                    "mode": "local_ios",
                    "platform": platform.as_str(),
                    "version": version,
                    "ipa": ipa_path,
                }),
                Backend::Remote { url, .. } => json!({
                    "qua": qua,
                    "mode": "remote",
                    "url": url.to_string(),
                }),
            })
            .collect();
        items.sort_by(|a, b| a["qua"].as_str().cmp(&b["qua"].as_str()));
        reply(200, 0, "", json!({ "backends": items }))
    }

    pub(super) fn sign(
        &self,
        auth: Option<&str>,
        api_key: Option<&str>,
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        if !self.authorize(auth, api_key) {
            return error(401, "Missing or invalid API key");
        }

        let Ok(request) = serde_json::from_slice::<SignRequest>(body) else {
            return error(400, "Invalid signing request JSON");
        };
        if request.command.is_empty() || !is_hex(&request.body) || !is_hex(&request.guid) {
            return error(400, "Expected a command and hexadecimal body and guid");
        }
        if self.blacklist.contains(&request.uin) {
            return error(403, "Account is blocked");
        }
        let Some(backend) = self.backends.get(&request.qua) else {
            return error(404, "No PC signer configured for this QUA");
        };

        match backend {
            Backend::Local {
                platform,
                version,
                signer,
                ..
            } => {
                let Ok(body_bytes) = hex::decode(&request.body) else {
                    return error(400, "Invalid hexadecimal body");
                };
                let uin_str = request.uin.to_string();
                let mut guard = match signer.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                match guard.sign(
                    &request.command,
                    &body_bytes,
                    request.seq as i32,
                    &request.qua,
                    &uin_str,
                    &request.guid,
                ) {
                    Ok(out) => {
                        let value = SignValue {
                            sec_sign: hex::encode_lower(&out.sec_sign),
                            sec_token: hex::encode_lower(&out.sec_token),
                            sec_extra: hex::encode_lower(&out.sec_extra),
                        };
                        (
                            200,
                            serde_json::to_vec(&json!({
                                "code": 0,
                                "message": "",
                                "platform": platform.as_str(),
                                "version": version,
                                "qua": request.qua,
                                "value": value,
                            }))
                            .unwrap_or_default(),
                        )
                    }
                    Err(err) => {
                        eprintln!("[pc_sign] local sign failed for {}: {err:#}", request.qua);
                        error(500, "Local PC signing failed")
                    }
                }
            }
            Backend::LocalIos {
                platform,
                version,
                manager,
                ..
            } => {
                let Ok(body_bytes) = hex::decode(&request.body) else {
                    return error(400, "Invalid hexadecimal body");
                };
                match manager.sign(
                    request.uin,
                    &request.command,
                    &body_bytes,
                    request.seq as i32,
                    &request.guid,
                    "",
                    Some(&request.qua),
                ) {
                    Ok(out) => {
                        let value = SignValue {
                            sec_sign: hex::encode_lower(&out.sign),
                            sec_token: hex::encode_lower(&out.token),
                            sec_extra: hex::encode_lower(&out.extra),
                        };
                        (
                            200,
                            serde_json::to_vec(&json!({
                                "code": 0,
                                "message": "",
                                "platform": platform.as_str(),
                                "version": version,
                                "qua": request.qua,
                                "value": value,
                            }))
                            .unwrap_or_default(),
                        )
                    }
                    Err(err) => {
                        eprintln!("[pc_sign] local iOS sign failed for {}: {err:#}", request.qua);
                        error(500, "Local iOS signing failed")
                    }
                }
            }
            Backend::Remote {
                url,
                authorization,
                api,
            } => {
                let result = match self.request_signature(url, authorization.as_ref(), *api, &request)
                {
                    Ok(result) => result,
                    Err(err) if matches!(err.downcast_ref(), Some(ureq::Error::Timeout(_))) => {
                        return error(504, "PC signing backend timed out");
                    }
                    _ => return error(502, "PC signing backend failed"),
                };
                if !result.matches_profile(&request.qua) {
                    return error(502, "PC signing backend reported a different protocol");
                }
                match result.into_signature(*api) {
                    Some(value)
                        if is_hex(&value.sec_sign)
                            && is_hex(&value.sec_token)
                            && is_hex(&value.sec_extra) =>
                    {
                        reply(200, 0, "", json!(value))
                    }
                    _ => error(502, "PC signing backend failed"),
                }
            }
        }
    }

    fn request_signature(
        &self,
        url: &Uri,
        authorization: Option<&HeaderValue>,
        api: PcSignApi,
        request: &SignRequest,
    ) -> Result<BackendReply> {
        let body = match api {
            PcSignApi::LagrangeV1 => serde_json::to_vec(&LegacySignRequest {
                cmd: &request.command,
                seq: request.seq,
                src: &request.body,
            })?,
            PcSignApi::LagrangeV2 => serde_json::to_vec(request)?,
        };
        let mut outgoing = self
            .agent
            .post(url.clone())
            .content_type("application/json");
        if let Some(authorization) = authorization {
            outgoing = outgoing.header("Authorization", authorization.clone());
        }
        let mut response = outgoing.send(&body[..])?;
        if !response.status().is_success() {
            bail!("Unexpected PC signing backend status {}", response.status());
        }

        let body = response
            .body_mut()
            .with_config()
            .limit(RESPONSE_LIMIT)
            .read_to_vec()?;
        Ok(serde_json::from_slice(&body)?)
    }
}

fn backend_url(value: &str) -> Result<Uri> {
    let Ok(url) = value.parse::<Uri>() else {
        bail!("Expected a complete URL");
    };
    let Some(authority) = url.authority() else {
        bail!("Expected a hostname or IP address");
    };
    if authority.as_str().contains('@') || url.query().is_some() || value.contains('#') {
        bail!("Use a URL without credentials, query parameters, or fragments");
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

    fn remote_pc_config(key: Option<&str>) -> PcSignConfig {
        PcSignConfig {
            key_env: None,
            key: key.map(ToOwned::to_owned),
            backends: vec![crate::config::PcSignBackendConfig {
                qua: Some("V1_LNX_NQ_3.2.33_52892_GW_B".into()),
                wrapper: None,
                ipa: None,
                device: None,
                url: Some("http://127.0.0.1:19999/api/sign/sec-sign".into()),
                token_env: None,
                api: PcSignApi::LagrangeV2,
            }],
        }
    }

    #[test]
    fn pc_sign_inherits_fallback_key_and_supports_override() {
        let svc = ServiceConfig::default();
        let empty_ios = HashMap::new();
        let inherited = PcSign::new(remote_pc_config(None), &svc, &empty_ios, Some("global-key"))
            .unwrap();
        assert!(inherited.has_key());
        assert_eq!(inherited.list_backends(None, None).0, 401);
        assert_eq!(inherited.list_backends(Some("Bearer wrong"), None).0, 401);
        assert_eq!(
            inherited
                .list_backends(Some("Bearer wrong"), Some("global-key"))
                .0,
            401
        );
        assert_eq!(
            inherited.list_backends(Some("Bearer global-key"), None).0,
            200
        );
        assert_eq!(inherited.list_backends(None, Some("global-key")).0, 200);
        assert_eq!(inherited.sign(None, None, b"{}").0, 401);
        // Passes auth and reaches JSON validation (400)
        assert_eq!(inherited.sign(Some("Bearer global-key"), None, b"{}").0, 400);
        assert_eq!(inherited.sign(None, Some("global-key"), b"{}").0, 400);

        let overridden = PcSign::new(
            remote_pc_config(Some("pc-only-key")),
            &svc,
            &empty_ios,
            Some("global-key"),
        )
        .unwrap();
        assert!(overridden.has_key());
        assert_eq!(
            overridden.list_backends(Some("Bearer global-key"), None).0,
            401
        );
        assert_eq!(
            overridden.list_backends(Some("Bearer pc-only-key"), None).0,
            200
        );
        assert_eq!(overridden.list_backends(None, Some("pc-only-key")).0, 200);

        let open = PcSign::new(remote_pc_config(None), &svc, &empty_ios, None).unwrap();
        assert!(!open.has_key());
        assert_eq!(open.list_backends(None, None).0, 200);
    }
}
