pub mod api;
pub mod jni_impl;

use anyhow::{Context, Result};
use std::collections::HashMap;
use std::io::Read;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::config::{EnvData, QSignConfig};
use crate::crypto::febound::FeBound;
use crate::emu::AndroidEmulator;
use crate::emu::elf::ArmAbi;
use crate::emu::jni::JniContext;
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
use crate::native::{NativeRuntime, NativeState};
use crate::qsec::jni_impl::{build_system_props, QSecJni, SsoPacket};

pub struct SharedVmAssets {
    pub abi: ArmAbi,
    pub runtime_lib_dir: PathBuf,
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
    pub fn load(
        runtime_lib_dir: PathBuf,
        base_path: PathBuf,
        apk_path: Option<PathBuf>,
        cfg: &QSignConfig,
    ) -> Result<Self> {
        let apk_path = apk_path.unwrap_or_else(|| base_path.join("QQ.apk"));
        let fekit_path = base_path.join("libfekit.so");
        let fekit_bytes = Arc::new(
            std::fs::read(&fekit_path)
                .with_context(|| format!("Failed to read {}", fekit_path.display()))?,
        );
        let abi = ArmAbi::from_elf(&fekit_bytes)
            .with_context(|| format!("Check {}", fekit_path.display()))?;
        let arch_dir = match abi {
            ArmAbi::Arm32 => "arm",
            ArmAbi::Arm64 => "arm64",
        };
        let subdir = runtime_lib_dir.join(arch_dir);
        let runtime_lib_dir = if subdir.join("libc.so").is_file() {
            subdir
        } else if abi == ArmAbi::Arm32 && runtime_lib_dir.ends_with("arm64") {
            runtime_lib_dir.with_file_name(arch_dir)
        } else {
            runtime_lib_dir
        };
        if abi == ArmAbi::Arm32 {
            for name in ["libc.so", "libm.so"] {
                let path = runtime_lib_dir.join(name);
                let mut header = [0u8; 20];
                std::fs::File::open(&path)
                    .and_then(|mut file| file.read_exact(&mut header))
                    .with_context(|| format!("Read ARM32 Android runtime library {}. Supply an ARM32 Bionic directory with --runtime-dir.", path.display()))?;
                anyhow::ensure!(
                    ArmAbi::from_elf(&header).ok() == Some(abi),
                    "Expected an ARM32 Android runtime library at {}",
                    path.display()
                );
            }
        }
        let febound = Arc::new(FeBound::load_from_dir(&base_path)?);

        // Automatically preload QQ 9.x companion libs if present (e.g. libQSec.so) + configured extra_libs
        let mut companion_names: Vec<String> = Vec::new();
        for name in ["libQSec.so"] {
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
            runtime_lib_dir,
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
            assets.runtime_lib_dir.clone(),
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
            eprintln!("[QSecVm] libfekit.so JNI_OnLoad returned 0x{:x}", jni_ver);
        }

        Ok(Self {
            emu: Runtime::Emulated(emu),
            initialized: false,
            unique_instances: HashMap::new(),
        })
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    pub(crate) fn new_native(
        loader: &Path,
        assets: &SharedVmAssets,
        env_data: EnvData,
    ) -> Result<Self> {
        anyhow::ensure!(
            assets.abi == ArmAbi::Arm64,
            "The native backend requires an ARM64 Android library"
        );
        Ok(Self {
            emu: Runtime::Native(NativeRuntime::load(loader, assets, env_data)?),
            initialized: false,
            unique_instances: HashMap::new(),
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

    pub fn update_env(&mut self, env_data: &EnvData) -> Result<()> {
        let old_uin = self.emu.ctx().bridge.env_data.uin;
        {
            let b = &mut self.emu.ctx_mut().bridge;
            b.env_data = env_data.clone();
            b.uin = env_data.uin.to_string();
            b.guid = env_data.guid.to_lowercase();
            b.qimei36 = env_data.qimei36.to_lowercase();
            if !env_data.o3did.is_empty() {
                b.o3did = env_data.o3did.clone();
            }
            if !env_data.seed.is_empty() {
                b.seed = env_data.seed.clone();
            }
        }
        if old_uin != env_data.uin {
            let uin_str = env_data.uin.to_string();
            let _ = api::fekit_change_uin(self, &uin_str);
        }
        Ok(())
    }

    pub fn set_qimei36(&mut self, qimei36: &str) {
        if !qimei36.is_empty() {
            let low = qimei36.to_lowercase();
            let b = &mut self.emu.ctx_mut().bridge;
            b.qimei36 = low.clone();
            b.env_data.qimei36 = low;
        }
    }

    pub fn o3did(&self) -> String {
        self.emu.ctx().bridge.o3did.clone()
    }

    pub fn drain_packets(&mut self) -> Vec<SsoPacket> {
        std::mem::take(&mut self.emu.ctx_mut().bridge.packets)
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

    pub fn resolve_runtime_dir(explicit: Option<&Path>) -> PathBuf {
        if let Some(p) = explicit {
            return p.to_path_buf();
        }
        if let Ok(env_p) = std::env::var("QSIGN_RUNTIME_DIR") {
            let p = PathBuf::from(env_p);
            if p.join("libc.so").exists() {
                return p;
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let c1 = dir.join("runtime/android/arm64");
                if c1.join("libc.so").exists() {
                    return c1;
                }
                if let Some(p) = dir.parent() {
                    let c2 = p.join("runtime/android/arm64");
                    if c2.join("libc.so").exists() {
                        return c2;
                    }
                    if let Some(gp) = p.parent() {
                        let c3 = gp.join("runtime/android/arm64");
                        if c3.join("libc.so").exists() {
                            return c3;
                        }
                    }
                }
            }
        }
        PathBuf::from("runtime/android/arm64")
    }
}
