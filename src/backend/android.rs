#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
use anyhow::Result;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::backend::{
    BackendCapabilities, BackendError, BackendMeta, BackendStats, Platform, RegisterInput,
    SignBackend, SignInput, SignOutput,
};
use crate::config::EnvData;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "linux")))]
use crate::crypto::hex;
use crate::qsec::api;
use crate::qsec::jni_impl::SsoPacket;
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
use crate::server::native_worker;
use crate::session::{SessionError, SessionManager};

fn dynarmic_engine(manager: &SessionManager) -> &'static str {
    match manager.assets.abi {
        crate::emu::elf::ArmAbi::Arm32 => "reqsign-rust-dynarmic-arm32",
        crate::emu::elf::ArmAbi::Arm64 => "reqsign-rust-dynarmic-arm64",
    }
}

fn map_session_err(err: SessionError) -> BackendError {
    match err {
        SessionError::NotFound | SessionError::Retired => BackendError::NotRegistered,
        SessionError::Denied(reason) => reason.into(),
        SessionError::MissingKey => BackendError::MissingDeviceInfo,
        SessionError::ContextChanged => BackendError::BadRequest(err.to_string()),
        SessionError::Timeout => BackendError::Timeout(err.to_string()),
        SessionError::Internal(e) => BackendError::Internal(e.to_string()),
    }
}

/// Standardized Android signing backend (supports both Dynarmic ARM32/ARM64 and pure-Rust native ARM64).
pub struct AndroidBackend {
    meta: BackendMeta,
    manager: Arc<SessionManager>,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    native: Option<native_worker::Router>,
}

impl AndroidBackend {
    pub fn dynarmic(name: String, manager: Arc<SessionManager>, source: String) -> Arc<Self> {
        let engine = dynarmic_engine(&manager);
        let meta = BackendMeta {
            name,
            platform: Platform::Android,
            engine,
            source,
            protocol: manager.config.qq.protocol.clone(),
            capabilities: BackendCapabilities::android(),
        };
        Arc::new(Self {
            meta,
            manager,
            #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
            native: None,
        })
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    pub fn native(name: String, manager: Arc<SessionManager>, source: String) -> Result<Arc<Self>> {
        let router = native_worker::Router::new()?;
        let meta = BackendMeta {
            name,
            platform: Platform::Android,
            engine: native_worker::ENGINE,
            source,
            protocol: manager.config.qq.protocol.clone(),
            capabilities: BackendCapabilities::android(),
        };
        Ok(Arc::new(Self {
            meta,
            manager,
            native: Some(router),
        }))
    }
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    fn native_call(
        &self,
        method: &str,
        path: &str,
        params: HashMap<String, String>,
    ) -> Option<std::result::Result<serde_json::Value, BackendError>> {
        let router = self.native.as_ref()?;
        let (_status, raw) = router.route(method, path, params, &self.manager);
        let parsed: serde_json::Value = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(e) => {
                return Some(Err(BackendError::Internal(format!(
                    "parse native {path} reply: {e}"
                ))));
            }
        };
        if parsed["code"].as_i64() != Some(0) {
            let msg = parsed["msg"]
                .as_str()
                .unwrap_or("native worker error")
                .to_string();
            let err = if msg.contains("Blacklist") {
                BackendError::Blacklisted
            } else if msg.contains("whitelist") {
                BackendError::NotWhitelisted
            } else if msg.contains("not exist") || msg.contains("not registered") {
                BackendError::NotRegistered
            } else if msg == SessionError::ContextChanged.to_string()
                || msg.starts_with("lack of")
                || msg.starts_with("invalid")
            {
                BackendError::BadRequest(msg)
            } else {
                BackendError::Internal(msg)
            };
            return Some(Err(err));
        }
        Some(Ok(parsed["data"].clone()))
    }
}

impl SignBackend for AndroidBackend {
    fn meta(&self) -> &BackendMeta {
        &self.meta
    }

    fn device_profile(&self) -> serde_json::Value {
        serde_json::json!({
            "os": "Android",
            "kernel": "Android",
            "vendor_os": "android",
        })
    }

    fn stats(&self) -> BackendStats {
        let mut stats = BackendStats {
            uptime_secs: self.manager.start_time.elapsed().as_secs(),
            total_requests: self.manager.total_requests.load(Ordering::Relaxed),
            ..BackendStats::default()
        };
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Some(router) = &self.native {
            (stats.registered_uins, stats.active_vms) = router.account_counts();
            return stats;
        }
        stats.registered_uins = self.manager.registered_count();
        stats.active_vms = self.manager.active_vm_count();
        stats
    }

    fn inc_requests(&self) {
        self.manager.inc_requests();
    }

    fn is_registered(&self, uin: i64) -> bool {
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Some(router) = &self.native {
            return router.is_registered(uin);
        }
        self.manager.is_registered(uin)
    }

    fn route_native_qsign(
        &self,
        method: &str,
        path: &str,
        params: &HashMap<String, String>,
    ) -> Option<(u16, Vec<u8>)> {
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Some(router) = &self.native {
            return Some(router.route(method, path, params.clone(), &self.manager));
        }
        let _ = (method, path, params);
        None
    }

    fn sign(&self, req: &SignInput) -> std::result::Result<SignOutput, BackendError> {
        self.manager
            .check_account(req.uin)
            .map_err(map_session_err)?;
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Some(router) = &self.native {
            let mut params = HashMap::new();
            params.insert("uin".into(), req.uin.to_string());
            params.insert("cmd".into(), req.cmd.clone());
            params.insert("seq".into(), req.seq.to_string());
            params.insert("buffer".into(), hex::encode_lower(&req.body));
            if let Some(qua) = &req.qua {
                params.insert("qua".into(), qua.clone());
            }
            if !req.guid.is_empty() {
                params.insert("guid".into(), req.guid.clone());
            }
            if !req.android_id.is_empty() {
                params.insert("android_id".into(), req.android_id.clone());
            }
            if !req.qimei36.is_empty() {
                params.insert("qimei36".into(), req.qimei36.clone());
            }
            let (_status, raw) = router.route("POST", "/sign", params, &self.manager);
            let parsed: serde_json::Value = serde_json::from_slice(&raw)
                .map_err(|e| BackendError::Internal(format!("parse native sign reply: {e}")))?;
            if parsed["code"].as_i64() != Some(0) {
                let msg = parsed["msg"]
                    .as_str()
                    .unwrap_or("native sign failed")
                    .to_string();
                if msg.contains("Blacklist") {
                    return Err(BackendError::Blacklisted);
                }
                if msg == SessionError::ContextChanged.to_string() {
                    return Err(BackendError::BadRequest(msg));
                }
                return Err(BackendError::Internal(msg));
            }
            let data = &parsed["data"];
            let sign = hex::decode(data["sign"].as_str().unwrap_or_default())
                .map_err(|e| BackendError::Internal(e.to_string()))?;
            let extra = hex::decode(data["extra"].as_str().unwrap_or_default())
                .map_err(|e| BackendError::Internal(e.to_string()))?;
            let token = hex::decode(data["token"].as_str().unwrap_or_default())
                .map_err(|e| BackendError::Internal(e.to_string()))?;
            let o3did = data["o3did"].as_str().unwrap_or_default().to_string();
            let callbacks: Vec<SsoPacket> =
                serde_json::from_value(data["requestCallback"].clone()).unwrap_or_default();
            return Ok(SignOutput {
                sign,
                extra,
                token,
                o3did,
                callbacks,
            });
        }

        let mut guard = self
            .manager
            .borrow_or_auto_register(
                req.uin,
                &req.android_id,
                &req.guid,
                &req.qimei36,
                req.qua.clone(),
            )
            .map_err(map_session_err)?;
        let vm = guard.vm_mut();
        vm.set_qimei36(&req.qimei36)
            .map_err(|err| map_session_err(err.into()))?;
        let qua = vm.env_data().qua;
        let uin_str = req.uin.to_string();
        let res = api::get_sign(vm, &qua, &req.cmd, &req.body, req.seq, &uin_str)
            .map_err(|e| BackendError::Internal(format!("sign failed: {e}")))?;
        let o3did = vm.o3did();
        let callbacks = vm.drain_packets();
        Ok(SignOutput {
            sign: res.sign,
            extra: res.extra,
            token: res.token,
            o3did,
            callbacks,
        })
    }

    fn register(&self, req: &RegisterInput) -> std::result::Result<bool, BackendError> {
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Some(router) = &self.native {
            let mut params = HashMap::from([
                ("uin".into(), req.uin.to_string()),
                ("android_id".into(), req.android_id.clone()),
                ("guid".into(), req.guid.to_lowercase()),
            ]);
            if !req.qimei36.is_empty() {
                params.insert("qimei36".into(), req.qimei36.to_lowercase());
            }
            if let Some(qua) = &req.qua {
                params.insert("qua".into(), qua.clone());
            }
            if let Some(version) = &req.version {
                params.insert("version".into(), version.clone());
            }
            if let Some(code) = &req.code {
                params.insert("code".into(), code.clone());
            }
            if let Some(o3did) = &req.o3did {
                params.insert("o3did".into(), o3did.clone());
            }
            if let Some(device) = &req.device
                && let Ok(encoded) = serde_json::to_string(device)
            {
                params.insert("device".into(), encoded);
            }
            let (_status, raw) = router.route("POST", "/register", params, &self.manager);
            let parsed: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| {
                BackendError::Internal(format!("parse native /register reply: {e}"))
            })?;
            if parsed["code"].as_i64() != Some(0) {
                return Err(BackendError::Internal(
                    parsed["msg"].as_str().unwrap_or("register failed").into(),
                ));
            }
            let replaced = parsed["msg"]
                .as_str()
                .is_some_and(|m| m.contains("deleting the existing"));
            return Ok(replaced);
        }

        let mut env = EnvData::from_config(
            &self.manager.config,
            req.uin,
            req.android_id.clone(),
            req.guid.to_lowercase(),
            req.qimei36.to_lowercase(),
            req.qua.clone(),
            req.version.clone(),
            req.code.clone(),
        );
        if let Some(o3did) = &req.o3did {
            env.o3did = o3did.clone();
        }
        if let Some(device) = &req.device {
            device.apply_to_android(&mut env.device);
        }
        self.manager.register(env).map_err(map_session_err)
    }

    fn destroy(&self, uin: i64) -> std::result::Result<bool, BackendError> {
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Some(res) = self.native_call(
            "POST",
            "/destroy",
            HashMap::from([("uin".into(), uin.to_string())]),
        ) {
            return match res {
                Ok(_) => Ok(true),
                Err(BackendError::NotRegistered) => Ok(false),
                Err(e) => Err(e),
            };
        }
        self.manager.close(uin).map_err(map_session_err)
    }

    fn submit(
        &self,
        uin: Option<i64>,
        cmd: &str,
        body: &[u8],
        callback_id: i64,
        android_id: &str,
        guid: &str,
    ) -> std::result::Result<Vec<SsoPacket>, BackendError> {
        let uin = uin.ok_or_else(|| BackendError::BadRequest("lack of uin".into()))?;
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Some(res) = self.native_call(
            "POST",
            "/submit",
            HashMap::from([
                ("uin".into(), uin.to_string()),
                ("cmd".into(), cmd.to_string()),
                ("callback_id".into(), callback_id.to_string()),
                ("buffer".into(), hex::encode_lower(body)),
                ("android_id".into(), android_id.to_string()),
                ("guid".into(), guid.to_string()),
            ]),
        ) {
            let data = res?;
            return Ok(serde_json::from_value(data).unwrap_or_default());
        }
        let mut guard = self.manager.borrow(uin).map_err(map_session_err)?;
        guard
            .check_context(android_id, guid, None)
            .map_err(map_session_err)?;
        let vm = guard.vm_mut();
        let callback_id = vm.take_callback(callback_id, cmd).ok_or_else(|| {
            BackendError::BadRequest(
                "No pending Android callback for this account and instance.".into(),
            )
        })?;
        api::channel_on_native_receive(vm, cmd, body, callback_id)
            .map_err(|e| BackendError::Internal(format!("submit failed: {e}")))?;
        Ok(vm.drain_packets())
    }

    fn request_token(
        &self,
        uin: i64,
        android_id: &str,
        guid: &str,
        qimei36: &str,
    ) -> std::result::Result<Vec<SsoPacket>, BackendError> {
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Some(res) = self.native_call(
            "POST",
            "/request_token",
            HashMap::from([
                ("uin".into(), uin.to_string()),
                ("android_id".into(), android_id.to_string()),
                ("guid".into(), guid.to_string()),
                ("qimei36".into(), qimei36.to_string()),
            ]),
        ) {
            let data = res?;
            return Ok(serde_json::from_value(data).unwrap_or_default());
        }
        let mut guard = self.manager.borrow(uin).map_err(map_session_err)?;
        guard
            .check_context(android_id, guid, None)
            .map_err(map_session_err)?;
        let vm = guard.vm_mut();
        vm.set_qimei36(qimei36)
            .map_err(|err| map_session_err(err.into()))?;
        api::request_token(vm)
            .map_err(|e| BackendError::Internal(format!("request_token failed: {e}")))?;
        Ok(vm.drain_packets())
    }

    fn cmd_whitelist(&self, uin: Option<i64>) -> std::result::Result<Vec<String>, BackendError> {
        self.cmd_whitelist_with_source(uin).map(|(list, _)| list)
    }

    fn cmd_whitelist_with_source(
        &self,
        uin: Option<i64>,
    ) -> std::result::Result<(Vec<String>, &'static str), BackendError> {
        if let Some(uin) = uin {
            self.manager.check_account(uin).map_err(map_session_err)?;
            #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
            if self.native.is_some()
                && self.is_registered(uin)
                && let Some(Ok(data)) = self.native_call(
                    "GET",
                    "/cmd_whitelist",
                    HashMap::from([("uin".into(), uin.to_string())]),
                )
                && let Some(arr) = data["list"].as_array()
            {
                let list: Vec<String> = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
                if !list.is_empty() {
                    let source = if list == self.manager.config.qq.protocol.cmd_whitelist {
                        "config"
                    } else {
                        "native"
                    };
                    return Ok((list, source));
                }
            }
            if let Ok(mut guard) = self.manager.borrow(uin) {
                let list = api::get_cmd_whitelist(guard.vm_mut());
                if !list.is_empty() {
                    let source = if list == self.manager.config.qq.protocol.cmd_whitelist {
                        "config"
                    } else {
                        "native"
                    };
                    return Ok((list, source));
                }
            }
        }
        Ok((
            self.manager.config.qq.protocol.cmd_whitelist.clone(),
            "config",
        ))
    }

    fn energy(
        &self,
        uin: i64,
        data: &str,
        salt: &[u8],
        android_id: &str,
        guid: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Some(res) = self.native_call(
            "POST",
            "/custom_energy",
            HashMap::from([
                ("uin".into(), uin.to_string()),
                ("data".into(), data.to_string()),
                ("salt".into(), hex::encode_lower(salt)),
                ("android_id".into(), android_id.to_string()),
                ("guid".into(), guid.to_string()),
            ]),
        ) {
            let hex_str = res?.as_str().unwrap_or_default().to_string();
            return hex::decode(&hex_str).map_err(|e| BackendError::Internal(e.to_string()));
        }
        let mut guard = self
            .manager
            .borrow_or_auto_register(uin, android_id, guid, "", None)
            .map_err(map_session_err)?;
        api::dandelion_energy(guard.vm_mut(), data, salt)
            .map_err(|e| BackendError::Internal(format!("energy failed: {e}")))
    }

    fn custom_energy(
        &self,
        uin: i64,
        data: &str,
        salt: &[u8],
        android_id: &str,
        guid: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        self.energy(uin, data, salt, android_id, guid)
    }

    fn get_byte(
        &self,
        uin: i64,
        data: &str,
        salt: &[u8],
        android_id: &str,
        guid: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        let mut guard = self
            .manager
            .borrow_or_auto_register(uin, android_id, guid, "", None)
            .map_err(map_session_err)?;
        let vm = guard.vm_mut();
        let _ = api::qsec_get_est(vm);
        api::bytedata_get_byte(vm, &uin.to_string(), data, salt, guid)
            .map_err(|e| BackendError::Internal(format!("get_byte failed: {e}")))
    }

    fn friend_sign(
        &self,
        uin: i64,
        friend_uin: i64,
        source: i32,
        sub_source: i32,
        android_id: &str,
        guid: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Some(res) = self.native_call(
            "GET",
            "/friend_sign",
            HashMap::from([
                ("uin".into(), uin.to_string()),
                ("add_uin".into(), friend_uin.to_string()),
                ("source".into(), source.to_string()),
                ("sub_source".into(), sub_source.to_string()),
                ("android_id".into(), android_id.to_string()),
                ("guid".into(), guid.to_string()),
            ]),
        ) {
            let hex_str = res?.as_str().unwrap_or_default().to_string();
            return hex::decode(&hex_str).map_err(|e| BackendError::Internal(e.to_string()));
        }
        let mut guard = self
            .manager
            .borrow_or_auto_register(uin, android_id, guid, "", None)
            .map_err(map_session_err)?;
        let mut payload = Vec::with_capacity(24);
        payload.extend_from_slice(&uin.to_be_bytes());
        payload.extend_from_slice(&friend_uin.to_be_bytes());
        payload.extend_from_slice(&source.to_be_bytes());
        payload.extend_from_slice(&sub_source.to_be_bytes());
        api::dandelion_energy(guard.vm_mut(), "add_friend", &payload)
            .map_err(|e| BackendError::Internal(format!("friend_sign failed: {e}")))
    }

    fn group_sign(
        &self,
        uin: i64,
        group_uin: i64,
        source: i32,
        sub_source: i32,
        android_id: &str,
        guid: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Some(res) = self.native_call(
            "GET",
            "/group_sign",
            HashMap::from([
                ("uin".into(), uin.to_string()),
                ("group_uin".into(), group_uin.to_string()),
                ("source".into(), source.to_string()),
                ("sub_source".into(), sub_source.to_string()),
                ("android_id".into(), android_id.to_string()),
                ("guid".into(), guid.to_string()),
            ]),
        ) {
            let hex_str = res?.as_str().unwrap_or_default().to_string();
            return hex::decode(&hex_str).map_err(|e| BackendError::Internal(e.to_string()));
        }
        let mut guard = self
            .manager
            .borrow_or_auto_register(uin, android_id, guid, "", None)
            .map_err(map_session_err)?;
        let mut payload = Vec::with_capacity(24);
        payload.extend_from_slice(&uin.to_be_bytes());
        payload.extend_from_slice(&group_uin.to_be_bytes());
        payload.extend_from_slice(&source.to_be_bytes());
        payload.extend_from_slice(&sub_source.to_be_bytes());
        api::dandelion_energy(guard.vm_mut(), "add_group", &payload)
            .map_err(|e| BackendError::Internal(format!("group_sign failed: {e}")))
    }

    fn est(
        &self,
        uin: i64,
        android_id: &str,
        guid: &str,
        qimei36: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Some(res) = self.native_call(
            "GET",
            "/est",
            HashMap::from([
                ("uin".into(), uin.to_string()),
                ("android_id".into(), android_id.to_string()),
                ("guid".into(), guid.to_string()),
                ("qimei36".into(), qimei36.to_string()),
            ]),
        ) {
            let hex_str = res?.as_str().unwrap_or_default().to_string();
            return hex::decode(&hex_str).map_err(|e| BackendError::Internal(e.to_string()));
        }
        let mut guard = self
            .manager
            .borrow_or_auto_register(uin, android_id, guid, qimei36, None)
            .map_err(map_session_err)?;
        guard
            .vm_mut()
            .set_qimei36(qimei36)
            .map_err(|err| map_session_err(err.into()))?;
        api::qsec_get_est(guard.vm_mut())
            .map_err(|e| BackendError::Internal(format!("est failed: {e}")))
    }

    fn lite_sign(
        &self,
        uin: i64,
        cmd: &str,
        body: &[u8],
        android_id: &str,
        guid: &str,
        qimei36: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Some(res) = self.native_call(
            "POST",
            "/lite_sign",
            HashMap::from([
                ("uin".into(), uin.to_string()),
                ("cmd".into(), cmd.to_string()),
                ("buffer".into(), hex::encode_lower(body)),
                ("android_id".into(), android_id.to_string()),
                ("guid".into(), guid.to_string()),
                ("qimei36".into(), qimei36.to_string()),
            ]),
        ) {
            let hex_str = res?.as_str().unwrap_or_default().to_string();
            return hex::decode(&hex_str).map_err(|e| BackendError::Internal(e.to_string()));
        }
        let mut guard = self
            .manager
            .borrow_or_auto_register(uin, android_id, guid, qimei36, None)
            .map_err(map_session_err)?;
        guard
            .vm_mut()
            .set_qimei36(qimei36)
            .map_err(|err| map_session_err(err.into()))?;
        api::qsec_get_lite_sign(guard.vm_mut(), cmd, body)
            .map_err(|e| BackendError::Internal(format!("lite_sign failed: {e}")))
    }

    fn tlv553(
        &self,
        uin: i64,
        data: &str,
        android_id: &str,
        guid: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Some(res) = self.native_call(
            "POST",
            "/get_tlv553",
            HashMap::from([
                ("uin".into(), uin.to_string()),
                ("data".into(), data.to_string()),
                ("android_id".into(), android_id.to_string()),
                ("guid".into(), guid.to_string()),
            ]),
        ) {
            let hex_str = res?.as_str().unwrap_or_default().to_string();
            return hex::decode(&hex_str).map_err(|e| BackendError::Internal(e.to_string()));
        }
        let mut guard = self
            .manager
            .borrow_or_auto_register(uin, android_id, guid, "", None)
            .map_err(map_session_err)?;
        api::qsec_get_xw_debug_id(guard.vm_mut(), data)
            .map_err(|e| BackendError::Internal(format!("get_tlv553 failed: {e}")))
    }

    fn attach(
        &self,
        uin: i64,
        cmd: &str,
        sub_cmd: &str,
        android_id: &str,
        guid: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Some(res) = self.native_call(
            "POST",
            "/attach",
            HashMap::from([
                ("uin".into(), uin.to_string()),
                ("cmd".into(), cmd.to_string()),
                ("sub_cmd".into(), sub_cmd.to_string()),
                ("android_id".into(), android_id.to_string()),
                ("guid".into(), guid.to_string()),
            ]),
        ) {
            let hex_str = res?.as_str().unwrap_or_default().to_string();
            return hex::decode(&hex_str).map_err(|e| BackendError::Internal(e.to_string()));
        }
        let mut guard = self
            .manager
            .borrow_or_auto_register(uin, android_id, guid, "", None)
            .map_err(map_session_err)?;
        api::qsec_get_fekit_attach(guard.vm_mut(), &uin.to_string(), cmd, sub_cmd)
            .map_err(|e| BackendError::Internal(format!("attach failed: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{QSignConfig, QqConfig, ServiceConfig};
    use crate::qsec::SharedVmAssets;
    use std::path::Path;

    #[test]
    #[ignore = "requires the local Android QQ 9.3.90 assets"]
    fn android_guid_only_sign_uses_session_device_id_and_updates_qimei() {
        let path = Path::new("txlib/9.3.90");
        let cfg = QSignConfig {
            qq: QqConfig::load(&path.join("qq.toml")).unwrap(),
            service: ServiceConfig {
                auto_register: true,
                ..ServiceConfig::default()
            },
        };
        let apk = Path::new("9.3.90.43625_59f33114091efd70.apk");
        let assets =
            SharedVmAssets::load(path.into(), apk.is_file().then(|| apk.into()), &cfg).unwrap();
        let manager = SessionManager::new(cfg, assets);
        let backend = AndroidBackend::dynarmic(
            "fixture".into(),
            Arc::clone(&manager),
            path.display().to_string(),
        );
        let mut req = SignInput {
            uin: 114514,
            cmd: "wtlogin.login".into(),
            seq: 1001,
            body: vec![0x02, 0x03, 0x48, 0x01, 0x02, 0x03],
            qua: None,
            guid: "ABCDABCDABCDABCDABCDABCDABCDABCD".into(),
            android_id: String::new(),
            qimei36: String::new(),
        };
        assert!(!backend.sign(&req).unwrap().sign.is_empty());
        let device = manager.borrow(req.uin).unwrap().vm_mut().env_data();
        let digest = hex::md5_bytes(req.guid.to_ascii_lowercase().as_bytes());
        assert_eq!(device.android_id, hex::encode_lower(&digest[..8]));

        req.qimei36 = "0123456789ABCDEF0123456789ABCDEF0123".into();
        req.seq += 1;
        assert!(!backend.sign(&req).unwrap().sign.is_empty());
        let device = manager.borrow(req.uin).unwrap().vm_mut().env_data();
        assert_eq!(device.qimei36, req.qimei36.to_ascii_lowercase());
    }
}
