use anyhow::{Result, bail};
use std::collections::HashMap;
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::config::{AccountDenial, AccountPolicy, EnvData, QSignConfig};
use crate::qsec::{QSecVm, SharedVmAssets};

#[derive(Debug)]
pub enum SessionError {
    NotFound,
    Retired,
    Denied(AccountDenial),
    MissingKey,
    ContextChanged,
    Timeout,
    Internal(anyhow::Error),
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::NotFound | SessionError::Retired => write!(f, "Uin is not registered."),
            SessionError::Denied(reason) => write!(f, "{reason}"),
            SessionError::MissingKey => {
                write!(f, "First use must be submitted with android_id and guid.")
            }
            SessionError::ContextChanged => write!(
                f,
                "Account device context changed. Register the account again."
            ),
            SessionError::Timeout => write!(f, "Timed out waiting for an available VM worker."),
            SessionError::Internal(e) => write!(f, "{}", e),
        }
    }
}

impl From<anyhow::Error> for SessionError {
    fn from(e: anyhow::Error) -> Self {
        SessionError::Internal(e)
    }
}

struct PoolInner {
    idle: Option<QSecVm>,
    created: bool,
    retired: bool,
}

struct VmPool {
    env: EnvData,
    inner: Mutex<PoolInner>,
    cond: Condvar,
}

impl VmPool {
    fn new(env: EnvData) -> Self {
        Self {
            env,
            inner: Mutex::new(PoolInner {
                idle: None,
                created: false,
                retired: false,
            }),
            cond: Condvar::new(),
        }
    }

    fn retire(&self) -> Option<QSecVm> {
        let mut state = self.inner.lock().unwrap();
        state.retired = true;
        self.cond.notify_all();
        state.idle.take()
    }

    fn active_count(&self) -> usize {
        usize::from(self.inner.lock().unwrap().created)
    }

    fn check_context(
        &self,
        android_id: &str,
        guid: &str,
        qua: Option<&str>,
    ) -> Result<(), SessionError> {
        let env = &self.env;
        // Some older signing clients use the GUID as a fallback Android ID.
        if (!android_id.is_empty()
            && !android_id.eq_ignore_ascii_case(guid)
            && !android_id.eq_ignore_ascii_case(&env.android_id))
            || (!guid.is_empty() && !guid.eq_ignore_ascii_case(&env.guid))
            || qua.is_some_and(|qua| !qua.is_empty() && qua != env.qua)
        {
            return Err(SessionError::ContextChanged);
        }
        Ok(())
    }

    fn borrow(
        self: Arc<Self>,
        initialize: impl FnOnce() -> Result<QSecVm>,
    ) -> Result<SessionGuard, SessionError> {
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut state = self.inner.lock().unwrap();
        loop {
            if state.retired {
                return Err(SessionError::Retired);
            }
            if let Some(vm) = state.idle.take() {
                drop(state);
                return Ok(SessionGuard {
                    pool: self,
                    vm: Some(vm),
                });
            }
            if !state.created {
                state.created = true;
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(SessionError::Timeout);
            }
            (state, _) = self.cond.wait_timeout(state, deadline - now).unwrap();
        }
        drop(state);

        let result = initialize();
        let mut state = self.inner.lock().unwrap();
        if state.retired {
            drop(state);
            return Err(SessionError::Retired);
        }
        match result {
            Ok(vm) => {
                drop(state);
                Ok(SessionGuard {
                    pool: self,
                    vm: Some(vm),
                })
            }
            Err(error) => {
                state.created = false;
                self.cond.notify_one();
                Err(SessionError::Internal(error))
            }
        }
    }
}

pub struct SessionGuard {
    pool: Arc<VmPool>,
    vm: Option<QSecVm>,
}

impl SessionGuard {
    pub fn vm_mut(&mut self) -> &mut QSecVm {
        self.vm.as_mut().expect("SessionGuard already released")
    }

    pub(crate) fn check_context(
        &self,
        android_id: &str,
        guid: &str,
        qua: Option<&str>,
    ) -> Result<(), SessionError> {
        self.pool.check_context(android_id, guid, qua)
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let mut state = self.pool.inner.lock().unwrap();
        if !state.retired {
            state.idle = self.vm.take();
            self.pool.cond.notify_one();
        }
    }
}

pub struct SessionManager {
    pub config: QSignConfig,
    pub assets: Arc<SharedVmAssets>,
    account_policy: AccountPolicy,
    pools: Mutex<HashMap<i64, Arc<VmPool>>>,
    pub start_time: Instant,
    pub total_requests: AtomicU64,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    native_mode: bool,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    native_init_failed: AtomicBool,
}

impl SessionManager {
    pub fn new(config: QSignConfig, assets: SharedVmAssets) -> Arc<Self> {
        Arc::new(Self::build(config, assets))
    }

    fn build(config: QSignConfig, assets: SharedVmAssets) -> Self {
        let account_policy = config.service.account_policy();
        Self {
            config,
            assets: Arc::new(assets),
            account_policy,
            pools: Mutex::new(HashMap::new()),
            start_time: Instant::now(),
            total_requests: AtomicU64::new(0),
            #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
            native_mode: false,
            #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
            native_init_failed: AtomicBool::new(false),
        }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    pub(crate) fn new_native_worker(config: QSignConfig, assets: SharedVmAssets) -> Self {
        let mut manager = Self::build(config, assets);
        manager.native_mode = true;
        manager
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    pub(crate) fn native_init_failed(&self) -> bool {
        self.native_init_failed.load(Ordering::Relaxed)
    }

    pub fn registered_count(&self) -> usize {
        self.pools.lock().unwrap().len()
    }

    pub(crate) fn is_registered(&self, uin: i64) -> bool {
        self.pools.lock().unwrap().contains_key(&uin)
    }

    pub fn active_vm_count(&self) -> usize {
        self.pools
            .lock()
            .unwrap()
            .values()
            .map(|pool| pool.active_count())
            .sum()
    }

    pub fn register(&self, env_data: EnvData) -> Result<bool, SessionError> {
        self.register_env(env_data, true)
            .map(|(_, replaced)| replaced)
    }

    pub(crate) fn check_account(&self, uin: i64) -> Result<(), SessionError> {
        self.account_policy.check(uin).map_err(SessionError::Denied)
    }

    fn register_env(
        &self,
        env_data: EnvData,
        replace: bool,
    ) -> Result<(Arc<VmPool>, bool), SessionError> {
        let uin = env_data.uin;
        self.check_account(uin)?;
        let mut pools = self.pools.lock().unwrap();
        if !replace && let Some(pool) = pools.get(&uin) {
            return Ok((Arc::clone(pool), true));
        }
        let pool = Arc::new(VmPool::new(env_data));
        let previous = pools.insert(uin, Arc::clone(&pool));
        let idle = previous.as_ref().and_then(|pool| pool.retire());
        drop(pools);
        drop(idle);
        let replaced = previous.is_some();
        if replaced {
            log::info!(target: "session", "Replaced Android session uin={uin} qua={}", self.config.qq.protocol.qua);
        } else {
            log::info!(target: "session", "Registered Android session uin={uin} qua={}", self.config.qq.protocol.qua);
        }
        Ok((pool, replaced))
    }

    pub fn close(&self, uin: i64) -> Result<bool, SessionError> {
        self.check_account(uin)?;
        let retired = {
            let mut pools = self.pools.lock().unwrap();
            pools.remove(&uin).map(|pool| pool.retire())
        };
        if let Some(idle) = retired {
            drop(idle);
            log::info!(target: "session", "Destroyed Android session uin={uin} qua={}", self.config.qq.protocol.qua);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn borrow(&self, uin: i64) -> Result<SessionGuard, SessionError> {
        self.check_account(uin)?;
        let pool = self
            .pools
            .lock()
            .unwrap()
            .get(&uin)
            .cloned()
            .ok_or(SessionError::NotFound)?;
        self.borrow_pool(pool)
    }

    fn borrow_pool(&self, pool: Arc<VmPool>) -> Result<SessionGuard, SessionError> {
        Arc::clone(&pool).borrow(|| {
            let started = Instant::now();
            let result = self.create_and_init_vm(pool.env.clone());
            if result.is_ok() {
                log::info!(target: "session", "Android runtime ready uin={} qua={} ready_ms={:.2}", pool.env.uin, pool.env.qua, started.elapsed().as_secs_f64()*1000.0);
            }
            #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
            if result.is_err() && self.native_mode {
                self.native_init_failed.store(true, Ordering::Relaxed);
            }
            result
        })
    }

    pub fn borrow_or_auto_register(
        &self,
        uin: i64,
        android_id: &str,
        guid: &str,
        qimei36: &str,
        qua: Option<String>,
    ) -> Result<SessionGuard, SessionError> {
        self.check_account(uin)?;
        let existing = self.pools.lock().unwrap().get(&uin).cloned();
        let pool = match existing {
            Some(pool) => pool,
            None => {
                if !self.config.service.auto_register {
                    return Err(SessionError::NotFound);
                }
                if guid.is_empty() {
                    return Err(SessionError::MissingKey);
                }
                let effective_android_id = if android_id.is_empty() {
                    // Yogurt non-legacy Android requests provide `guid` without `android_id`.
                    // Derive a deterministic 16-hex-char Android ID from `guid`.
                    let digest = crate::crypto::hex::md5_bytes(guid.to_lowercase().as_bytes());
                    crate::crypto::hex::encode_lower(&digest[..8])
                } else {
                    android_id.to_string()
                };
                let env = EnvData::from_config(
                    &self.config,
                    uin,
                    effective_android_id,
                    guid.to_lowercase(),
                    qimei36.to_string(),
                    qua.clone(),
                    None,
                    None,
                );
                self.register_env(env, false)?.0
            }
        };
        pool.check_context(android_id, guid, qua.as_deref())?;
        self.borrow_pool(pool)
    }

    fn create_and_init_vm(&self, env_data: EnvData) -> Result<QSecVm> {
        let mut vm = self.create_vm(env_data)?;
        vm.init_fekit()?;
        if !vm.initialized {
            bail!("Failed to initialize FEKit");
        }
        Ok(vm)
    }

    fn create_vm(&self, env_data: EnvData) -> Result<QSecVm> {
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if self.native_mode {
            return QSecVm::new_native(&self.assets, env_data);
        }
        QSecVm::new(&self.assets, env_data)
    }

    pub fn inc_requests(&self) -> u64 {
        self.total_requests.fetch_add(1, Ordering::Relaxed) + 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{QqConfig, ServiceConfig};
    use std::path::Path;

    #[test]
    fn retired_android_pool_rejects_initialization_and_later_borrows() {
        let cfg = QSignConfig {
            qq: QqConfig::load(Path::new("txlib/9.x-template/qq.toml")).unwrap(),
            service: ServiceConfig::default(),
        };
        let env = EnvData::from_config(
            &cfg,
            7,
            "android-id".into(),
            "guid".into(),
            String::new(),
            None,
            None,
            None,
        );
        let pool = Arc::new(VmPool::new(env));
        let result = Arc::clone(&pool).borrow(|| {
            assert!(pool.retire().is_none());
            bail!("initialization finished after retirement")
        });
        assert!(matches!(result, Err(SessionError::Retired)));
        assert!(matches!(
            pool.borrow(|| panic!("retired pool restarted")),
            Err(SessionError::Retired)
        ));
    }
}
