use anyhow::{Result, bail};
use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::config::{EnvData, QSignConfig};
use crate::qsec::{QSecVm, SharedVmAssets};

#[derive(Debug)]
pub enum SessionError {
    NotFound,
    Blacklisted,
    MissingKey,
    Timeout,
    Internal(anyhow::Error),
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::NotFound => write!(f, "Uin is not registered."),
            SessionError::Blacklisted => write!(f, "Blacklist uin."),
            SessionError::MissingKey => {
                write!(f, "First use must be submitted with android_id and guid.")
            }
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
    idle: VecDeque<QSecVm>,
    created: usize,
    max_size: usize,
    generation: u64,
    retired: bool,
    seed_env: EnvData,
}

struct VmPool {
    inner: Mutex<PoolInner>,
    cond: Condvar,
}

impl VmPool {
    fn new(seed_env: EnvData, max_size: usize) -> Self {
        Self {
            inner: Mutex::new(PoolInner {
                idle: VecDeque::with_capacity(max_size),
                created: 0,
                max_size: max_size.max(1),
                generation: 0,
                retired: false,
                seed_env,
            }),
            cond: Condvar::new(),
        }
    }

    fn clear_idle(&self, retire: bool) {
        let mut g = self.inner.lock().unwrap();
        let idle = std::mem::take(&mut g.idle);
        g.created = g.created.saturating_sub(idle.len());
        g.generation += 1;
        g.retired |= retire;
        self.cond.notify_all();
        drop(g);
        drop(idle);
    }

    fn active_count(&self) -> usize {
        self.inner.lock().unwrap().created
    }
}

pub struct SessionGuard {
    pool: Arc<VmPool>,
    vm: Option<QSecVm>,
    generation: u64,
}

impl SessionGuard {
    pub fn vm_mut(&mut self) -> &mut QSecVm {
        self.vm.as_mut().expect("SessionGuard already released")
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if let Some(vm) = self.vm.take() {
            let mut g = self.pool.inner.lock().unwrap();
            if g.generation == self.generation {
                g.idle.push_back(vm);
            } else {
                // Stale generation from reload; drop this VM and free the slot
                g.created = g.created.saturating_sub(1);
                drop(vm);
            }
            self.pool.cond.notify_one();
        }
    }
}

#[derive(Default)]
struct SessionRegistry {
    env_by_uin: HashMap<i64, EnvData>,
    pools: HashMap<i64, Arc<VmPool>>,
}

pub struct SessionManager {
    pub config: QSignConfig,
    pub assets: Arc<SharedVmAssets>,
    blacklist: HashSet<i64>,
    registry: Mutex<SessionRegistry>,
    pub start_time: Instant,
    pub total_requests: AtomicU64,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    native_mode: bool,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    native_init_failed: AtomicBool,
}

impl SessionManager {
    pub fn new(config: QSignConfig, assets: SharedVmAssets) -> Arc<Self> {
        let mgr = Arc::new(Self::build(config, assets));
        mgr.start_periodic_reload();
        mgr
    }

    fn build(config: QSignConfig, assets: SharedVmAssets) -> Self {
        let blacklist = config.service.blacklist_set();
        Self {
            config,
            assets: Arc::new(assets),
            blacklist,
            registry: Mutex::new(SessionRegistry::default()),
            start_time: Instant::now(),
            total_requests: AtomicU64::new(0),
            #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
            native_mode: false,
            #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
            native_init_failed: AtomicBool::new(false),
        }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    pub(crate) fn new_native_worker(mut config: QSignConfig, assets: SharedVmAssets) -> Self {
        config.service.share_token = false;
        let mut manager = Self::build(config, assets);
        manager.native_mode = true;
        manager
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    pub(crate) fn native_init_failed(&self) -> bool {
        self.native_init_failed.load(Ordering::Relaxed)
    }

    fn start_periodic_reload(self: &Arc<Self>) {
        // Optional background periodic pool reload (matches unidbg-fetch-qsign 40-min reload)
        if self.config.service.share_token && self.config.service.reload_interval > 0 {
            let weak = Arc::downgrade(self);
            let interval = Duration::from_secs(self.config.service.reload_interval * 60);
            std::thread::Builder::new()
                .name("reqsign-reload".into())
                .spawn(move || {
                    loop {
                        std::thread::sleep(interval);
                        let Some(m) = weak.upgrade() else { break };
                        let pool = m.registry.lock().unwrap().pools.get(&0).cloned();
                        if let Some(pool) = pool {
                            pool.clear_idle(false);
                        }
                    }
                })
                .ok();
        }
    }

    pub fn registered_count(&self) -> usize {
        self.registry.lock().unwrap().env_by_uin.len()
    }

    pub(crate) fn is_registered(&self, uin: i64) -> bool {
        self.registry.lock().unwrap().env_by_uin.contains_key(&uin)
    }

    pub fn active_vm_count(&self) -> usize {
        self.registry
            .lock()
            .unwrap()
            .pools
            .values()
            .map(|p| p.active_count())
            .sum()
    }

    pub fn register(&self, env_data: EnvData) -> Result<bool, SessionError> {
        self.register_env(env_data, true)
    }

    fn register_env(&self, env_data: EnvData, replace: bool) -> Result<bool, SessionError> {
        if self.blacklist.contains(&env_data.uin) {
            return Err(SessionError::Blacklisted);
        }
        let uin = env_data.uin;
        let mut registry = self.registry.lock().unwrap();
        let existed = registry.env_by_uin.contains_key(&uin);
        if existed && !replace {
            return Ok(true);
        }
        registry.env_by_uin.insert(uin, env_data.clone());

        if self.config.service.share_token {
            registry
                .pools
                .entry(0)
                .or_insert_with(|| Arc::new(VmPool::new(env_data, self.config.service.count)));
        } else {
            // Signing and its callbacks must reuse the same FEKit state for this UIN.
            let previous = registry
                .pools
                .insert(uin, Arc::new(VmPool::new(env_data, 1)));
            drop(registry);
            if let Some(pool) = previous {
                pool.clear_idle(true);
            }
        }
        Ok(existed)
    }

    pub fn close(&self, uin: i64) -> bool {
        let mut registry = self.registry.lock().unwrap();
        let removed = registry.env_by_uin.remove(&uin).is_some();
        if !self.config.service.share_token {
            let pool = registry.pools.remove(&uin);
            drop(registry);
            if let Some(pool) = pool {
                pool.clear_idle(true);
            }
        }
        removed
    }

    pub fn borrow(&self, uin: i64) -> Result<SessionGuard, SessionError> {
        let (env_data, pool) = {
            let registry = self.registry.lock().unwrap();
            let env_data = registry
                .env_by_uin
                .get(&uin)
                .cloned()
                .ok_or(SessionError::NotFound)?;
            let pool_key = if self.config.service.share_token {
                0
            } else {
                uin
            };
            let pool = registry
                .pools
                .get(&pool_key)
                .cloned()
                .ok_or(SessionError::NotFound)?;
            (env_data, pool)
        };

        let deadline = Instant::now() + Duration::from_secs(60);
        let mut need_create = false;
        let generation;
        let mut seed_env_opt: Option<EnvData> = None;

        let mut vm_opt: Option<QSecVm> = {
            let mut g = pool.inner.lock().unwrap();
            loop {
                if g.retired {
                    return Err(SessionError::NotFound);
                }
                if let Some(vm) = g.idle.pop_front() {
                    generation = g.generation;
                    break Some(vm);
                }
                if g.created < g.max_size {
                    g.created += 1;
                    generation = g.generation;
                    need_create = true;
                    seed_env_opt = Some(g.seed_env.clone());
                    break None;
                }
                let now = Instant::now();
                if now >= deadline {
                    return Err(SessionError::Timeout);
                }
                let (ng, _) = pool
                    .cond
                    .wait_timeout(g, deadline.saturating_duration_since(now))
                    .unwrap();
                g = ng;
            }
        };

        if need_create {
            let init_env = seed_env_opt.unwrap_or_else(|| env_data.clone());
            match self.create_and_init_vm(init_env) {
                Ok(vm) => vm_opt = Some(vm),
                Err(e) => {
                    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
                    if self.native_mode {
                        self.native_init_failed.store(true, Ordering::Relaxed);
                    }
                    let mut g = pool.inner.lock().unwrap();
                    g.created = g.created.saturating_sub(1);
                    pool.cond.notify_one();
                    return Err(SessionError::Internal(e));
                }
            }
        }

        let mut vm = vm_opt.expect("VM must be available");
        if self.config.service.share_token {
            vm.update_env(&env_data)?;
        }

        Ok(SessionGuard {
            pool,
            vm: Some(vm),
            generation,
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
        match self.borrow(uin) {
            Ok(guard) => Ok(guard),
            Err(SessionError::NotFound) => {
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
                    qua,
                    None,
                    None,
                );
                self.register_env(env, false)?;
                self.borrow(uin)
            }
            Err(e) => Err(e),
        }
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
