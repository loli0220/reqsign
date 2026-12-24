use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::backend::{
    BackendCapabilities, BackendError, BackendMeta, BackendStats, Platform, RegisterInput,
    SignBackend, SignInput, SignOutput,
};
use crate::ios::IosSessionManager;
use crate::pc::macho_arm64::IosDeviceFamily;
use crate::qsec::jni_impl::SsoPacket;

/// Standardized iOS signing backend (iPhone & iPad via Unicorn ARM64 Mach-O FGESDK).
pub struct IosBackend {
    meta: BackendMeta,
    manager: Arc<IosSessionManager>,
}

impl IosBackend {
    pub fn new(name: String, manager: Arc<IosSessionManager>, source: String) -> Arc<Self> {
        let platform = match manager.device_family {
            IosDeviceFamily::IPhone => Platform::IPhone,
            IosDeviceFamily::IPad => Platform::IPad,
        };
        let meta = BackendMeta {
            name,
            platform,
            engine: manager.engine(),
            source,
            protocol: manager.protocol.clone(),
            capabilities: BackendCapabilities::ios(),
        };
        Arc::new(Self { meta, manager })
    }
}

impl SignBackend for IosBackend {
    fn meta(&self) -> &BackendMeta {
        &self.meta
    }

    fn device_profile(&self) -> serde_json::Value {
        match self.manager.device_family {
            IosDeviceFamily::IPhone => serde_json::json!({
                "brand": "Apple",
                "manufacturer": "Apple",
                "device_family": "iPhone",
                "model": "iPhone15,2",
                "hw_model": "D73AP",
                "os": "iOS",
                "kernel": "iOS",
                "vendor_os": "ios",
                "os_version": "17.6.1",
                "idiom": 0,
            }),
            IosDeviceFamily::IPad => serde_json::json!({
                "brand": "Apple",
                "manufacturer": "Apple",
                "device_family": "iPad",
                "model": "iPad14,3",
                "hw_model": "J617AP",
                "os": "iPadOS",
                "kernel": "iPadOS",
                "vendor_os": "ipados",
                "os_version": "17.6.1",
                "idiom": 1,
            }),
        }
    }

    fn stats(&self) -> BackendStats {
        let registered_uins = self.manager.registered_count();
        BackendStats {
            uptime_secs: self.manager.start_time.elapsed().as_secs(),
            registered_uins,
            active_vms: registered_uins,
            total_requests: self.manager.total_requests.load(Ordering::Relaxed),
        }
    }

    fn inc_requests(&self) {
        self.manager.inc_requests();
    }

    fn is_registered(&self, uin: i64) -> bool {
        self.manager.is_registered(uin)
    }

    fn owns_callback(&self, callback_id: i64) -> bool {
        self.manager.owns_callback(callback_id)
    }

    fn sign(&self, req: &SignInput) -> std::result::Result<SignOutput, BackendError> {
        let out = self.manager.sign(
            req.uin,
            &req.cmd,
            &req.body,
            req.seq,
            &req.guid,
            &req.qimei36,
            req.qua.as_deref(),
        )?;
        Ok(SignOutput {
            sign: out.sign,
            extra: out.extra,
            token: out.token,
            o3did: String::new(),
            callbacks: out.callbacks,
        })
    }

    fn register(&self, req: &RegisterInput) -> std::result::Result<bool, BackendError> {
        self.manager
            .register(req.uin, &req.guid, &req.qimei36, req.qua.as_deref())
    }

    fn destroy(&self, uin: i64) -> std::result::Result<bool, BackendError> {
        self.manager.close(uin)
    }

    fn submit(
        &self,
        uin: Option<i64>,
        cmd: &str,
        body: &[u8],
        callback_id: i64,
        _android_id: &str,
        _guid: &str,
    ) -> std::result::Result<Vec<SsoPacket>, BackendError> {
        self.manager.submit(uin, cmd, body, callback_id)
    }

    fn request_token(
        &self,
        uin: i64,
        _android_id: &str,
        guid: &str,
        qimei36: &str,
    ) -> std::result::Result<Vec<SsoPacket>, BackendError> {
        self.manager.request_token(uin, guid, qimei36)
    }

    fn cmd_whitelist(&self, uin: Option<i64>) -> std::result::Result<Vec<String>, BackendError> {
        self.manager.cmd_whitelist(uin)
    }

    fn cmd_whitelist_with_source(
        &self,
        uin: Option<i64>,
    ) -> std::result::Result<(Vec<String>, &'static str), BackendError> {
        if let Some(uin) = uin {
            match self.manager.cmd_whitelist(Some(uin)) {
                Ok(list) if !list.is_empty() => return Ok((list, "native")),
                Err(BackendError::NotRegistered) => {}
                Err(err) => return Err(err),
                Ok(_) => {}
            }
        }
        Ok((self.meta.protocol.cmd_whitelist.clone(), "config"))
    }

    fn lite_sign(
        &self,
        uin: i64,
        cmd: &str,
        body: &[u8],
        _android_id: &str,
        guid: &str,
        qimei36: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        self.manager.lite_sign(uin, cmd, body, guid, qimei36)
    }
}
