use anyhow::{bail, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::config::{EnvData, QSignConfig};
use crate::qsec::{QSecVm, SharedVmAssets};

#[derive(Debug)]
pub enum SessionError {
    NotFound,
    Blacklisted,
    MissingKey,
    WrongKey,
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
            SessionError::WrongKey => write!(f, "Wrong API key."),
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
                seed_env,
            }),
            cond: Condvar::new(),
        }
    }

    fn clear_idle(&self) {
        let mut g = self.inner.lock().unwrap();
        let dropped = g.idle.len();
        g.idle.clear();
        g.created = g.created.saturating_sub(dropped);
        g.generation += 1;
        self.cond.notify_all();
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

pub struct SessionManager {
    pub config: QSignConfig,
    pub assets: Arc<SharedVmAssets>,
    blacklist: HashSet<i64>,
    env_by_uin: RwLock<HashMap<i64, EnvData>>,
    pools: Mutex<HashMap<i64, Arc<VmPool>>>,
    pub start_time: Instant,
    pub total_requests: AtomicU64,
}

impl SessionManager {
    pub fn new(config: QSignConfig, assets: SharedVmAssets) -> Arc<Self> {
        let blacklist = config.blacklist_set();
        let mgr = Arc::new(Self {
            config,
            assets: Arc::new(assets),
            blacklist,
            env_by_uin: RwLock::new(HashMap::new()),
            pools: Mutex::new(HashMap::new()),
            start_time: Instant::now(),
            total_requests: AtomicU64::new(0),
        });

        // Optional background periodic pool reload (matches unidbg-fetch-qsign 40-min reload)
        if mgr.config.share_token && mgr.config.reload_interval > 0 {
            let weak = Arc::downgrade(&mgr);
            let interval = Duration::from_secs(mgr.config.reload_interval * 60);
            std::thread::Builder::new()
                .name("reqsign-reload".into())
                .spawn(move || loop {
                    std::thread::sleep(interval);
                    let Some(m) = weak.upgrade() else { break };
                    let pools = m.pools.lock().unwrap();
                    if let Some(pool) = pools.get(&0) {
                        pool.clear_idle();
                    }
                })
                .ok();
        }

        mgr
    }

    pub fn contains(&self, uin: i64) -> bool {
        self.env_by_uin.read().unwrap().contains_key(&uin)
    }

    pub fn registered_count(&self) -> usize {
        self.env_by_uin.read().unwrap().len()
    }

    pub fn active_vm_count(&self) -> usize {
        self.pools
            .lock()
            .unwrap()
            .values()
            .map(|p| p.active_count())
            .sum()
    }

    pub fn register(&self, env_data: EnvData) -> Result<bool, SessionError> {
        if self.blacklist.contains(&env_data.uin) {
            return Err(SessionError::Blacklisted);
        }
        let uin = env_data.uin;
        let existed = self.contains(uin);
        if existed && !self.config.share_token {
            self.close(uin);
        }

        self.env_by_uin
            .write()
            .unwrap()
            .insert(uin, env_data.clone());

        let pool_key = if self.config.share_token { 0 } else { uin };
        let mut pools = self.pools.lock().unwrap();
        if self.config.share_token && pools.contains_key(&0) {
            return Ok(existed);
        }
        pools.insert(pool_key, Arc::new(VmPool::new(env_data, self.config.count)));
        Ok(existed)
    }

    pub fn close(&self, uin: i64) -> bool {
        let removed = self.env_by_uin.write().unwrap().remove(&uin).is_some();
        if !self.config.share_token {
            if let Some(pool) = self.pools.lock().unwrap().remove(&uin) {
                pool.clear_idle();
            }
        }
        removed
    }

    pub fn borrow(&self, uin: i64) -> Result<SessionGuard, SessionError> {
        let env_data = self
            .env_by_uin
            .read()
            .unwrap()
            .get(&uin)
            .cloned()
            .ok_or(SessionError::NotFound)?;

        let pool_key = if self.config.share_token { 0 } else { uin };
        let pool = self
            .pools
            .lock()
            .unwrap()
            .get(&pool_key)
            .cloned()
            .ok_or(SessionError::NotFound)?;

        let deadline = Instant::now() + Duration::from_secs(60);
        let mut need_create = false;
        let generation;
        let mut seed_env_opt: Option<EnvData> = None;

        let mut vm_opt: Option<QSecVm> = {
            let mut g = pool.inner.lock().unwrap();
            loop {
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
                    let mut g = pool.inner.lock().unwrap();
                    g.created = g.created.saturating_sub(1);
                    pool.cond.notify_one();
                    return Err(SessionError::Internal(e));
                }
            }
        }

        let mut vm = vm_opt.expect("VM must be available");
        if self.config.share_token {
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
                if !self.config.auto_register {
                    return Err(SessionError::NotFound);
                }
                if android_id.is_empty() || guid.is_empty() {
                    return Err(SessionError::MissingKey);
                }
                let env = EnvData::from_config(
                    &self.config,
                    uin,
                    android_id.to_string(),
                    guid.to_lowercase(),
                    qimei36.to_string(),
                    qua,
                    None,
                    None,
                );
                self.register(env)?;
                self.borrow(uin)
            }
            Err(e) => Err(e),
        }
    }

    fn create_and_init_vm(&self, env_data: EnvData) -> Result<QSecVm> {
        let mut vm = QSecVm::new(&self.assets, env_data)?;
        vm.init_fekit()?;
        if !vm.initialized {
            bail!("Failed to initialize FEKit");
        }
        Ok(vm)
    }

    pub fn inc_requests(&self) -> u64 {
        self.total_requests.fetch_add(1, Ordering::Relaxed) + 1
    }
}
