pub mod api;
pub mod jni_impl;

use anyhow::{Context, Result};
use std::collections::HashMap;
use std::ops::{Deref, DerefMut};
use std::path::PathBuf;
use std::sync::Arc;

use crate::config::{EnvData, QSignConfig};
use crate::crypto::febound::FeBound;
use crate::emu::AndroidEmulator;
use crate::emu::elf::ArmAbi;
use crate::emu::jni::JniContext;
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
use crate::native::{NativeRuntime, NativeState};
use crate::qsec::jni_impl::{CallbackHandles, QSecJni, SsoPacket, build_system_props};

pub struct SharedVmAssets {
    pub abi: ArmAbi,
    pub base_path: PathBuf,
    pub apk_path: PathBuf,
    pub fekit_bytes: Arc<Vec<u8>>,
    pub companion_libs: Vec<(PathBuf, Arc<Vec<u8>>)>,
    pub febound: Arc<FeBound>,
    pub white_mode: bool,
    pub debug: bool,
    pub default_cmd_whitelist: Vec<String>,
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    pub qq_version: String,
}

impl SharedVmAssets {
    pub fn load(base_path: PathBuf, apk_path: Option<PathBuf>, cfg: &QSignConfig) -> Result<Self> {
        let apk_path = apk_path.unwrap_or_else(|| base_path.join("QQ.apk"));
        let fekit_path = base_path.join("libfekit.so");
        let fekit_bytes = Arc::new(
            std::fs::read(&fekit_path)
                .with_context(|| format!("Failed to read {}", fekit_path.display()))?,
        );
        let abi = ArmAbi::from_elf(&fekit_bytes)
            .with_context(|| format!("Check {}", fekit_path.display()))?;
        let febound = Arc::new(FeBound::load_from_dir(&base_path)?);

        // Automatically preload QQ 9.x companion libs if present (e.g. libQSec.so) + configured extra_libs
        let mut companion_names: Vec<String> = Vec::new();
        {
            let name = "libQSec.so";
            if base_path.join(name).exists() {
                companion_names.push(name.to_string());
            }
        }
        for name in &cfg.qq.emulator.extra_libs {
            if !companion_names.contains(name) && base_path.join(name).exists() {
                companion_names.push(name.clone());
            }
        }

        let mut companion_libs = Vec::new();
        for name in companion_names {
            let p = base_path.join(&name);
            let b = Arc::new(
                std::fs::read(&p)
                    .with_context(|| format!("Failed to read companion lib {}", p.display()))?,
            );
            companion_libs.push((p, b));
        }

        Ok(Self {
            abi,
            base_path,
            apk_path,
            fekit_bytes,
            companion_libs,
            febound,
            white_mode: cfg.qq.emulator.white_mode,
            debug: cfg.service.debug,
            default_cmd_whitelist: cfg.qq.protocol.cmd_whitelist.clone(),
            #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
            qq_version: cfg.qq.protocol.version.clone(),
        })
    }
}

pub(crate) enum Runtime {
    Emulated(AndroidEmulator<QSecJni>),
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    Native(NativeRuntime),
}

pub(crate) enum ContextRef<'a> {
    Emulated(&'a JniContext<QSecJni>),
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    Native(std::sync::MutexGuard<'a, NativeState>),
}

impl Deref for ContextRef<'_> {
    type Target = JniContext<QSecJni>;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Emulated(context) => context,
            #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
            Self::Native(state) => &state.context,
        }
    }
}

pub(crate) enum ContextMut<'a> {
    Emulated(&'a mut JniContext<QSecJni>),
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    Native(std::sync::MutexGuard<'a, NativeState>),
}

impl Deref for ContextMut<'_> {
    type Target = JniContext<QSecJni>;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Emulated(context) => context,
            #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
            Self::Native(state) => &state.context,
        }
    }
}

impl DerefMut for ContextMut<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Emulated(context) => context,
            #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
            Self::Native(state) => &mut state.context,
        }
    }
}

impl Runtime {
    fn ctx(&self) -> ContextRef<'_> {
        match self {
            Self::Emulated(runtime) => ContextRef::Emulated(&runtime.ctx().jni_context),
            #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
            Self::Native(runtime) => ContextRef::Native(runtime.lock()),
        }
    }

    fn ctx_mut(&mut self) -> ContextMut<'_> {
        match self {
            Self::Emulated(runtime) => ContextMut::Emulated(&mut runtime.ctx_mut().jni_context),
            #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
            Self::Native(runtime) => ContextMut::Native(runtime.lock()),
        }
    }

    fn call_function(&mut self, address: u64, args: &[u64]) -> Result<u64> {
        match self {
            Self::Emulated(runtime) => runtime.call_function(address, args),
            #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
            Self::Native(runtime) => runtime.call_function(address, args),
        }
    }
}

pub struct QSecVm {
    emu: Runtime,
    pub initialized: bool,
    pub unique_instances: HashMap<String, u64>,
    pending_callbacks: CallbackHandles,
}

impl QSecVm {
    pub fn new(assets: &SharedVmAssets, env_data: EnvData) -> Result<Self> {
        let sys_props = build_system_props(&env_data.device);
        let package_name = env_data.package_name.clone();
        let bridge = QSecJni::new(
            env_data,
            Arc::clone(&assets.febound),
            assets.white_mode,
            assets.debug,
            assets.default_cmd_whitelist.clone(),
        );

        let mut emu = AndroidEmulator::new(
            assets.abi,
            assets.apk_path.clone(),
            package_name,
            Arc::clone(&assets.fekit_bytes),
            sys_props,
            bridge,
            assets.debug,
        )?;

        // Load companion libs (e.g. libQSec.so in QQ 9.x) if present
        for (path, bytes) in &assets.companion_libs {
            let idx = emu.load_library_bytes(path, bytes, true)?;
            let _ = emu.call_jni_onload(idx);
        }

        // Load main libfekit.so and invoke JNI_OnLoad
        let fekit_path = assets.base_path.join("libfekit.so");
        let fekit_idx = emu.load_library_bytes(&fekit_path, &assets.fekit_bytes, true)?;
        let jni_ver = emu.call_jni_onload(fekit_idx)?;
        if assets.debug {
            log::debug!(target: "qsec", "libfekit.so JNI_OnLoad returned 0x{:x}", jni_ver);
        }

        Ok(Self {
            emu: Runtime::Emulated(emu),
            initialized: false,
            unique_instances: HashMap::new(),
            pending_callbacks: CallbackHandles::default(),
        })
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    pub(crate) fn new_native(assets: &SharedVmAssets, env_data: EnvData) -> Result<Self> {
        anyhow::ensure!(
            assets.abi == ArmAbi::Arm64,
            "The native backend requires an ARM64 Android library"
        );
        Ok(Self {
            emu: Runtime::Native(NativeRuntime::load(assets, env_data)?),
            initialized: false,
            unique_instances: HashMap::new(),
            pending_callbacks: CallbackHandles::default(),
        })
    }

    pub fn init_fekit(&mut self) -> Result<()> {
        if self.initialized {
            return Ok(());
        }
        let uin = self.emu.ctx().bridge.env_data.uin.to_string();
        api::fekit_init(self, &uin)?;
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Runtime::Native(runtime) = &self.emu {
            runtime.wait_for_device_cache();
        }
        self.initialized = true;
        Ok(())
    }

    pub fn set_qimei36(&mut self, qimei36: &str) -> Result<()> {
        if qimei36.is_empty() {
            return Ok(());
        }
        let value = qimei36.to_lowercase();
        let (previous, previous_env, uin) = {
            let bridge = &mut self.emu.ctx_mut().bridge;
            if bridge.qimei36 == value {
                return Ok(());
            }
            (
                std::mem::replace(&mut bridge.qimei36, value.clone()),
                std::mem::replace(&mut bridge.env_data.qimei36, value),
                bridge.env_data.uin.to_string(),
            )
        };
        if self.initialized
            && let Err(error) = api::dtn_init_global_config(self, &uin)
        {
            let bridge = &mut self.emu.ctx_mut().bridge;
            bridge.qimei36 = previous;
            bridge.env_data.qimei36 = previous_env;
            return Err(error).context("Update Android QIMEI36");
        }
        Ok(())
    }

    pub fn o3did(&self) -> String {
        self.emu.ctx().bridge.o3did.clone()
    }

    pub fn drain_packets(&mut self) -> Vec<SsoPacket> {
        let mut packets = std::mem::take(&mut self.emu.ctx_mut().bridge.packets);
        self.pending_callbacks
            .publish(self.emu.ctx().bridge.env_data.uin, &mut packets);
        packets
    }

    pub(crate) fn take_callback(&mut self, id: i64, cmd: &str) -> Option<i64> {
        self.pending_callbacks
            .take(self.emu.ctx().bridge.env_data.uin, id, cmd)
    }

    pub fn unique_instance(&mut self, class_name: &str) -> u64 {
        let norm = class_name.replace('.', "/");
        if let Some(&h) = self.unique_instances.get(&norm) {
            return h;
        }
        let jni = &mut self.emu.ctx_mut().jni;
        let h = jni.new_instance(&norm, None);
        jni.mark_global(h);
        self.unique_instances.insert(norm, h);
        h
    }

    pub fn env_data(&self) -> EnvData {
        self.emu.ctx().bridge.env_data.clone()
    }
}
