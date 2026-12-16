mod apk;
mod backend;
mod config;
mod crypto;
mod emu;
mod ios;
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
mod native;
mod pc;
mod qsec;
mod server;
mod session;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use crate::backend::android::AndroidBackend;
use crate::backend::ios::IosBackend;
use crate::backend::pc::LocalPcBackend;
use crate::backend::remote::RemoteProxyBackend;
use crate::backend::{BackendRegistry, Platform, SignBackend};
use crate::config::{
    EnvData, InstanceConfig, PcSignBackendConfig, QSignConfig, QqConfig, ServiceConfig, ServiceFile,
};
use crate::crypto::hex;
use crate::ios::{IosAssets, IosSessionManager};
use crate::pc::macho_arm64::{IosDeviceFamily, IosSigner};
use crate::qsec::{QSecVm, SharedVmAssets, api};
use crate::session::SessionManager;

const DEFAULT_BASE_PATH: &str = "txlib/9.3.90";

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum Backend {
    Auto,
    Native,
    Unicorn,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum IosDeviceArg {
    Iphone,
    Ipad,
    Both,
}

#[derive(Parser, Debug)]
#[command(name = "reqsign", version, about = "Rust QSign server for QQ 9.x")]
struct Cli {
    #[command(subcommand)]
    command: Option<Action>,

    /// Directory containing extracted Android QQ assets (repeatable; default: txlib/9.3.90)
    #[arg(long = "basePath", alias = "base-path", value_name = "DIR")]
    base_paths: Vec<PathBuf>,

    /// Android QQ APK file (repeatable)
    #[arg(long = "apk", value_name = "APK")]
    apks: Vec<PathBuf>,

    /// Local iOS QQ .ipa archive, extracted directory, or arm64 QQ Mach-O executable (repeatable)
    #[arg(long = "ipa", value_name = "IPA_OR_BIN")]
    ipas: Vec<PathBuf>,

    /// iOS device profile(s) to serve when using --ipa (iphone, ipad, or both)
    #[arg(long = "ios-device", value_enum, default_value = "both")]
    ios_device: IosDeviceArg,

    /// Local PC QQNT wrapper.node path (Linux ELF, Windows PE, or macOS Mach-O; repeatable)
    #[arg(long = "pc-wrapper", value_name = "WRAPPER_NODE")]
    pc_wrappers: Vec<PathBuf>,

    /// Optional QUA override when using a single --pc-wrapper without sibling metadata
    #[arg(long = "pc-qua", value_name = "QUA")]
    pc_qua: Option<String>,

    /// Service configuration file (default: ./config.toml when present)
    #[arg(long)]
    config: Option<PathBuf>,

    /// QQ profile TOML (overrides qq.toml or the profile extracted from a single APK)
    #[arg(long)]
    qq_config: Option<PathBuf>,

    /// Override the FEBound tables used with a single --apk
    #[arg(long)]
    dtconfig: Option<PathBuf>,

    /// Optional override for the Android runtime directory (libc.so, libm.so, etc.)
    #[arg(long)]
    runtime_dir: Option<PathBuf>,

    /// Execution backend (auto prefers native on ARM64 Linux when available)
    #[arg(long, value_enum, default_value = "auto")]
    backend: Backend,

    /// Override the native libhybris-common.so path
    #[arg(long, value_name = "LIBHYBRIS")]
    native_loader: Option<PathBuf>,

    #[arg(
        long,
        hide = true,
        requires = "native_loader",
        conflicts_with = "native_probe"
    )]
    native_worker: Option<i64>,

    #[arg(long, hide = true, requires = "native_loader")]
    native_probe: bool,

    #[arg(long, hide = true, requires = "native_loader")]
    apk_source: Option<PathBuf>,

    /// Optional port override (overrides config.toml server.port)
    #[arg(long)]
    port: Option<u16>,

    /// Optional API secret key override (overrides config.toml key / key_env)
    #[arg(long)]
    key: Option<String>,

    /// Enable verbose emulator / JNI / syscall debugging logs
    #[arg(long)]
    debug: bool,

    /// Run a local benchmark / self-test instead of starting the HTTP server
    #[arg(long)]
    smoke_test: bool,
}

#[derive(Debug, Subcommand)]
enum Action {
    /// Inspect an APK, IPA, HAP, HSP, or HarmonyOS App Pack
    Inspect { package: PathBuf },

    /// Extract QQ signing assets from an APK or IPA
    Dump {
        #[arg(long, conflicts_with = "ipa", required_unless_present = "ipa")]
        apk: Option<PathBuf>,
        /// Extract iOS QQ Mach-O executable and Info.plist from an IPA
        #[arg(long, conflicts_with = "apk", required_unless_present = "apk")]
        ipa: Option<PathBuf>,
        /// Destination directory, which must not already exist
        #[arg(short, long)]
        output: PathBuf,
        /// Supply a QQ profile instead of deriving it from the APK
        #[arg(long)]
        qq_config: Option<PathBuf>,
        /// Supply FEBound tables instead of deriving them from the APK
        #[arg(long)]
        dtconfig: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Some(Action::Inspect { package }) => {
            if ios::is_ipa_path(&package) {
                let report = ios::inspect_ipa(&package)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let report = apk::inspect(&package)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            return Ok(());
        }
        Some(Action::Dump {
            apk: source_apk,
            ipa: source_ipa,
            output,
            qq_config,
            dtconfig,
        }) => {
            if let Some(ipa) = source_ipa {
                let (bin, bundle) = ios::dump_ipa(&ipa, &output)?;
                println!(
                    "Extracted iOS QQ {} ({}, qua={}) to {}",
                    bundle.short_version,
                    bundle.bundle_version,
                    bundle.qua,
                    bin.display()
                );
            } else {
                let source = source_apk.unwrap();
                apk::dump(&source, &output, qq_config.as_deref(), dtconfig.as_deref())?;
                println!("Extracted QQ assets to {}", output.display());
            }
            return Ok(());
        }
        None => {}
    }

    if cli.backend == Backend::Unicorn && cli.native_loader.is_some() {
        bail!("--native-loader requires --backend=auto or --backend=native");
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
    if cli.backend == Backend::Native || cli.native_loader.is_some() {
        bail!("The native backend requires ARM64 Linux");
    }

    let runtime_dir = QSecVm::resolve_runtime_dir(cli.runtime_dir.as_deref());
    let first_base_path = cli
        .base_paths
        .first()
        .cloned()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_BASE_PATH));
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    {
        if cli.native_probe {
            let loader = cli.native_loader.as_deref().unwrap();
            let cfg: QSignConfig = serde_json::from_reader(std::io::stdin().lock())?;
            let assets = SharedVmAssets::load(runtime_dir, first_base_path, cli.apk_source, &cfg)?;
            native::configure_loader(loader, &assets.runtime_lib_dir)?;
            QSecVm::new_native(loader, &assets, sample_env(&cfg))?;
            return Ok(());
        }
        if let Some(uin) = cli.native_worker {
            let loader = cli.native_loader.unwrap();
            native::configure_loader(&loader, &runtime_dir)?;
            return server::native_worker::run_worker(
                runtime_dir,
                first_base_path,
                cli.apk_source,
                loader,
                uin,
            );
        }
    }

    let ServiceFile {
        mut service,
        mut instances,
        mut pc_sign,
    } = ServiceFile::load(cli.config.as_deref())?;
    service.debug |= cli.debug;
    if let Some(port) = cli.port {
        service.server.port = port;
    }
    service.resolve_key(cli.key)?;
    service.validate()?;

    if cli.pc_qua.is_some() && cli.pc_wrappers.len() != 1 {
        bail!("--pc-qua requires exactly one --pc-wrapper");
    }
    if cli.dtconfig.is_some() && cli.apks.len() != 1 {
        bail!("--dtconfig requires exactly one --apk");
    }
    if cli.qq_config.is_some() && cli.apks.len() + cli.base_paths.len() > 1 {
        bail!("--qq-config can only be used with a single --apk or --basePath");
    }

    // Smoke-test shortcuts for PC wrappers or iOS IPAs
    if cli.smoke_test {
        if !cli.pc_wrappers.is_empty() {
            return run_pc_smoke_test(&cli.pc_wrappers, cli.pc_qua.as_deref(), service.debug);
        }
        if !cli.ipas.is_empty() {
            let families: &[IosDeviceFamily] = match cli.ios_device {
                IosDeviceArg::Iphone => &[IosDeviceFamily::IPhone],
                IosDeviceArg::Ipad => &[IosDeviceFamily::IPad],
                IosDeviceArg::Both => &[IosDeviceFamily::IPhone, IosDeviceFamily::IPad],
            };
            for ipa in &cli.ipas {
                run_ios_smoke_test(ipa, families, service.debug)?;
            }
            return Ok(());
        }
    }

    let has_cli_assets = !cli.apks.is_empty()
        || !cli.base_paths.is_empty()
        || !cli.ipas.is_empty()
        || !cli.pc_wrappers.is_empty();

    // When CLI asset flags are given without an explicit `--config`, serve only the requested CLI
    // assets (still respecting service settings like `key` / `server` from `./config.toml`).
    if has_cli_assets && cli.config.is_none() {
        instances.clear();
        if let Some(pc) = &mut pc_sign {
            pc.backends.clear();
        }
    }

    // Append CLI Android APKs
    for apk in &cli.apks {
        let stem = apk
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("android");
        instances.push(InstanceConfig {
            name: sanitize_instance_name(stem, "android"),
            apk: Some(apk.clone()),
            qq_config: cli.qq_config.clone(),
            dtconfig: cli.dtconfig.clone(),
            ..InstanceConfig::default()
        });
    }
    // Append CLI Android base_paths
    for bp in &cli.base_paths {
        let stem = bp.file_name().and_then(|s| s.to_str()).unwrap_or("android");
        instances.push(InstanceConfig {
            name: sanitize_instance_name(stem, "android"),
            base_path: Some(bp.clone()),
            qq_config: cli.qq_config.clone(),
            ..InstanceConfig::default()
        });
    }
    // Append CLI iOS IPAs
    let ios_families: &[IosDeviceFamily] = match cli.ios_device {
        IosDeviceArg::Iphone => &[IosDeviceFamily::IPhone],
        IosDeviceArg::Ipad => &[IosDeviceFamily::IPad],
        IosDeviceArg::Both => &[IosDeviceFamily::IPhone, IosDeviceFamily::IPad],
    };
    for ipa in &cli.ipas {
        for &family in ios_families {
            instances.push(InstanceConfig {
                name: family.as_str().to_ascii_lowercase(),
                ipa: Some(ipa.clone()),
                device: Some(family.as_str().to_ascii_lowercase()),
                ..InstanceConfig::default()
            });
        }
    }
    // Append CLI PC wrappers
    for wrapper in &cli.pc_wrappers {
        instances.push(InstanceConfig {
            name: String::new(), // auto-derived from platform + build
            wrapper: Some(wrapper.clone()),
            qua: cli.pc_qua.clone(),
            ..InstanceConfig::default()
        });
    }

    let has_legacy_pc = pc_sign
        .as_ref()
        .is_some_and(|pc| !pc.backends.is_empty());
    let use_default_android = instances.is_empty()
        && !has_legacy_pc
        && (!has_cli_assets
            || cli.smoke_test
            || cli.qq_config.is_some()
            || cli.runtime_dir.is_some()
            || cli.backend != Backend::Auto
            || cli.native_loader.is_some());
    if use_default_android {
        instances.push(InstanceConfig {
            name: "default".into(),
            base_path: Some(first_base_path),
            qq_config: cli.qq_config.clone(),
            ..InstanceConfig::default()
        });
    } else if cli.qq_config.is_some() && cli.apks.is_empty() && cli.base_paths.is_empty() {
        bail!("Use qq_config in the instance definition, or specify --apk or --basePath");
    }

    let total_android_count = instances
        .iter()
        .filter(|i| i.apk.is_some() || i.base_path.is_some())
        .count();
    if cli.smoke_test && total_android_count != 1 {
        bail!("Select one set of assets with --apk, --basePath, --ipa, or --pc-wrapper for --smoke-test");
    }
    if total_android_count > 1 && service.share_token {
        println!("Using per-account sessions for multi-version signing");
        service.share_token = false;
    }

    let fallback_key = (!service.key.is_empty()).then_some(service.key.as_str());
    let v2_key = match &pc_sign {
        Some(pc) => pc.resolve_key(fallback_key)?,
        None => fallback_key.map(ToOwned::to_owned),
    };

    // Build unified BackendRegistry across ALL platforms & versions!
    let mut registry = BackendRegistry::new();
    let mut extracted_dirs = Vec::new();
    let mut ios_assets_cache: HashMap<PathBuf, IosAssets> = HashMap::new();

    for instance in instances {
        if let Some(ipa_path) = &instance.ipa {
            let families: &[IosDeviceFamily] = match instance.device.as_deref() {
                Some(dev) if dev.eq_ignore_ascii_case("both") => {
                    &[IosDeviceFamily::IPhone, IosDeviceFamily::IPad]
                }
                Some(dev) => match IosDeviceFamily::parse(dev) {
                    Some(IosDeviceFamily::IPhone) => &[IosDeviceFamily::IPhone],
                    Some(IosDeviceFamily::IPad) => &[IosDeviceFamily::IPad],
                    None => bail!(
                        "Instance {:?}: invalid iOS device {dev:?} (expected `iphone`, `ipad`, or `both`)",
                        instance.name
                    ),
                },
                None => match instance.qua.as_deref().and_then(Platform::parse_qua) {
                    Some((Platform::IPhone, _)) => &[IosDeviceFamily::IPhone],
                    Some((Platform::IPad, _)) => &[IosDeviceFamily::IPad],
                    // Default: one `[[instances]]` entry enables BOTH iPhone and iPad from the same IPA.
                    _ => &[IosDeviceFamily::IPhone, IosDeviceFamily::IPad],
                },
            };
            if families.len() > 1 && instance.qua.is_some() {
                bail!(
                    "Instance {:?}: `qua` override requires a single `device` (`iphone` or `ipad`)",
                    instance.name
                );
            }
            let mut registered_names = Vec::with_capacity(families.len());
            for &family in families {
                let assets = load_cached_ios_assets(&mut ios_assets_cache, ipa_path)?;
                let mgr = IosSessionManager::new(
                    service.clone(),
                    assets,
                    family,
                    instance.qua.clone(),
                )
                .with_context(|| format!("Initialize iOS instance {:?}", instance.name))?;
                let family_slug = family.as_str().to_ascii_lowercase();
                let base_name = if instance.name.is_empty() {
                    format!("{family_slug}-{}", mgr.protocol.version)
                } else if families.len() == 1 {
                    instance.name.clone()
                } else {
                    format!("{}-{family_slug}", instance.name)
                };
                let name = registry.unique_name(&base_name);
                let backend = IosBackend::new(name.clone(), mgr, ipa_path.display().to_string());
                print_registered_backend(backend.as_ref());
                registry.register(backend)?;
                registered_names.push(name);
            }
            if families.len() > 1 && !instance.name.is_empty() {
                registry.register_alias(instance.name.clone(), &registered_names);
            }
            continue;
        }

        if let Some(wrapper_path) = &instance.wrapper {
            let explicit_name = (!instance.name.is_empty()).then_some(instance.name.clone());
            let backend = LocalPcBackend::load(
                explicit_name,
                wrapper_path,
                instance.qua.clone(),
                service.blacklist_set(),
                service.debug,
            )?;
            let mut backend_arc: Arc<dyn SignBackend> = backend;
            if registry.get_by_name(&backend_arc.meta().name).is_some() {
                let unique = registry.unique_name(&backend_arc.meta().name);
                backend_arc = LocalPcBackend::load(
                    Some(unique),
                    wrapper_path,
                    instance.qua.clone(),
                    service.blacklist_set(),
                    service.debug,
                )?;
            }
            print_registered_backend(backend_arc.as_ref());
            registry.register(backend_arc)?;
            continue;
        }

        if let Some(raw_url) = &instance.url {
            let qua = instance
                .qua
                .clone()
                .with_context(|| format!("Instance {:?} with `url` requires `qua`", instance.name))?;
            let explicit_name = (!instance.name.is_empty()).then_some(instance.name.clone());
            let backend = RemoteProxyBackend::new(
                explicit_name,
                qua,
                raw_url,
                instance.token_env.as_deref(),
                instance.api,
                service.blacklist_set(),
            )?;
            print_registered_backend(backend.as_ref());
            registry.register(backend)?;
            continue;
        }

        // Android APK / extracted directory
        let source_label = instance
            .apk
            .as_ref()
            .or(instance.base_path.as_ref())
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let (cfg, assets, extracted) = load_instance(&instance, &runtime_dir, service.clone())
            .with_context(|| format!("Load Android QQ instance {:?}", instance.name))?;
        extracted_dirs.extend(extracted);
        let name = registry.unique_name(&instance.name);

        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Some(loader) =
            select_native(cli.backend, cli.native_loader.as_deref(), &assets, &cfg)
                .with_context(|| format!("Select backend for instance {:?}", name))?
        {
            if cli.smoke_test {
                native::configure_loader(&loader, &assets.runtime_lib_dir)?;
                let start = Instant::now();
                let vm = QSecVm::new_native(&loader, &assets, sample_env(&cfg))?;
                return run_smoke_test(&cfg, vm, start);
            }
            let mut cfg = cfg;
            cfg.service.share_token = false;
            let backend =
                AndroidBackend::native(name, SessionManager::new(cfg, assets), loader, source_label)?;
            print_registered_backend(backend.as_ref());
            registry.register(backend)?;
            continue;
        }

        if cli.smoke_test {
            let start = Instant::now();
            let vm = QSecVm::new(&assets, sample_env(&cfg))?;
            return run_smoke_test(&cfg, vm, start);
        }
        let backend = AndroidBackend::unicorn(name, SessionManager::new(cfg, assets), source_label);
        print_registered_backend(backend.as_ref());
        registry.register(backend)?;
    }

    // Legacy `[pc_sign]` / `[mac_sign]` backends registered into the same unified BackendRegistry!
    if let Some(pc_cfg) = pc_sign {
        for b in pc_cfg.backends {
            register_legacy_pc_backend(&mut registry, &service, &mut ios_assets_cache, b)?;
        }
    }

    let _keep_extracted = extracted_dirs;
    server::run_server(&service, Arc::new(registry), v2_key)
}

fn sanitize_instance_name(raw: &str, fallback: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if clean.is_empty() || matches!(clean.as_str(), "." | "..") {
        fallback.to_string()
    } else {
        clean
    }
}

fn load_cached_ios_assets(
    cache: &mut HashMap<PathBuf, IosAssets>,
    ipa_path: &Path,
) -> Result<IosAssets> {
    let cache_key = ipa_path
        .canonicalize()
        .unwrap_or_else(|_| ipa_path.to_path_buf());
    if let Some(cached) = cache.get(&cache_key) {
        return Ok(cached.share());
    }
    let loaded = IosAssets::load(ipa_path)
        .with_context(|| format!("Load iOS assets from {}", ipa_path.display()))?;
    let shared = loaded.share();
    cache.insert(cache_key, loaded);
    Ok(shared)
}

fn print_registered_backend(backend: &dyn SignBackend) {
    let meta = backend.meta();
    println!(
        "Backend [{}]: platform={} mode={} engine={} version={} qua={} source={}",
        meta.name,
        meta.platform.as_str(),
        meta.mode,
        meta.engine,
        meta.display_version(),
        meta.protocol.qua,
        meta.source
    );
}

fn register_legacy_pc_backend(
    registry: &mut BackendRegistry,
    service: &ServiceConfig,
    ios_cache: &mut HashMap<PathBuf, IosAssets>,
    backend: PcSignBackendConfig,
) -> Result<()> {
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
        let loaded = LocalPcBackend::load(
            None,
            &wrapper_path,
            backend.qua,
            service.blacklist_set(),
            service.debug,
        )?;
        let unique = registry.unique_name(&loaded.meta().name);
        let b: Arc<dyn SignBackend> = if unique == loaded.meta().name {
            loaded
        } else {
            LocalPcBackend::load(
                Some(unique),
                &wrapper_path,
                Some(loaded.meta().protocol.qua.clone()),
                service.blacklist_set(),
                service.debug,
            )?
        };
        print_registered_backend(b.as_ref());
        registry.register_unique_qua(b)?;
    } else if let Some(ipa_path) = backend.ipa {
        if backend.token_env.is_some() {
            bail!("Local iOS ipa backend does not accept `token_env`");
        }
        let family = if let Some(dev) = backend.device.as_deref() {
            IosDeviceFamily::parse(dev)
                .with_context(|| format!("Invalid iOS device {dev:?} (expected `iphone` or `ipad`)"))?
        } else if let Some(q) = backend.qua.as_deref() {
            match Platform::parse_qua(q) {
                Some((Platform::IPad, _)) => IosDeviceFamily::IPad,
                _ => IosDeviceFamily::IPhone,
            }
        } else {
            IosDeviceFamily::IPhone
        };
        let assets = load_cached_ios_assets(ios_cache, &ipa_path)?;
        let qua = backend.qua.unwrap_or_else(|| assets.default_qua(family));
        let mgr = IosSessionManager::new(service.clone(), assets, family, Some(qua))?;
        let name = registry.unique_name(&format!(
            "{}-{}",
            family.as_str().to_ascii_lowercase(),
            mgr.protocol.version
        ));
        let b = IosBackend::new(name, mgr, ipa_path.display().to_string());
        print_registered_backend(b.as_ref());
        registry.register_unique_qua(b)?;
    } else {
        let raw_url = backend.url.unwrap();
        let qua = backend
            .qua
            .context("Remote pc_sign backend requires `qua`")?;
        let loaded = RemoteProxyBackend::new(
            None,
            qua.clone(),
            &raw_url,
            backend.token_env.as_deref(),
            backend.api,
            service.blacklist_set(),
        )?;
        let unique = registry.unique_name(&loaded.meta().name);
        let b: Arc<dyn SignBackend> = if unique == loaded.meta().name {
            loaded
        } else {
            RemoteProxyBackend::new(
                Some(unique),
                qua,
                &raw_url,
                backend.token_env.as_deref(),
                backend.api,
                service.blacklist_set(),
            )?
        };
        print_registered_backend(b.as_ref());
        registry.register_unique_qua(b)?;
    }
    Ok(())
}

fn load_instance(
    instance: &InstanceConfig,
    runtime_dir: &Path,
    service: ServiceConfig,
) -> Result<(QSignConfig, SharedVmAssets, Option<tempfile::TempDir>)> {
    let (base_path, source_apk, qq, extracted) = if let Some(path) = &instance.apk {
        let source = path
            .canonicalize()
            .with_context(|| format!("Resolve APK {}", path.display()))?;
        let dir = tempfile::Builder::new().prefix("reqsign-apk-").tempdir()?;
        let qq = apk::extract(
            &source,
            dir.path(),
            instance.qq_config.as_deref(),
            instance.dtconfig.as_deref(),
        )?;
        (dir.path().to_path_buf(), Some(source), qq, Some(dir))
    } else {
        let directory = instance
            .base_path
            .as_ref()
            .context("Missing QQ asset source")?;
        let profile = directory.join("qq.toml");
        let qq = QqConfig::load(instance.qq_config.as_deref().unwrap_or(&profile))?;
        (directory.clone(), None, qq, None)
    };
    let cfg = QSignConfig { service, qq };
    let assets = SharedVmAssets::load(runtime_dir.to_path_buf(), base_path, source_apk, &cfg)?;
    Ok((cfg, assets, extracted))
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
fn select_native(
    backend: Backend,
    loader: Option<&Path>,
    assets: &SharedVmAssets,
    cfg: &QSignConfig,
) -> Result<Option<PathBuf>> {
    if assets.abi == emu::elf::ArmAbi::Arm32 {
        if backend == Backend::Native || loader.is_some() {
            bail!(
                "ARM32 Android libraries use Unicorn. Select --backend=auto or --backend=unicorn."
            );
        }
        return Ok(None);
    }
    if let Some(path) = loader {
        if !path.is_file() {
            bail!("Native loader {} is not a file", path.display());
        }
        Ok(Some(std::path::absolute(path)?))
    } else if backend == Backend::Unicorn {
        Ok(None)
    } else {
        native::find_loader(assets, cfg, backend == Backend::Native)
    }
}

fn sample_env(cfg: &QSignConfig) -> EnvData {
    EnvData::from_config(
        cfg,
        114514,
        "a1b2c3d4e5f60708".into(),
        "abcdabcdabcdabcdabcdabcdabcdabcd".into(),
        "0123456789abcdef0123456789abcdef0123".into(),
        None,
        None,
        None,
    )
}

fn run_pc_smoke_test(
    wrappers: &[PathBuf],
    qua_override: Option<&str>,
    debug: bool,
) -> Result<()> {
    let payload = [0x02u8, 0x03, 0x48, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    for wrapper in wrappers {
        let t0 = Instant::now();
        let mut signer = pc::LocalPcSigner::load(wrapper, debug)
            .with_context(|| format!("Load PC wrapper {}", wrapper.display()))?;
        let platform = signer.platform();
        let qua = match qua_override {
            Some(q) => q.to_string(),
            None => pc::detect_qua_near_wrapper(wrapper, platform).unwrap_or_else(|| {
                format!("{}0.0.0_0_GW_B", platform.qua_prefix())
            }),
        };
        println!(
            "[pc-smoke] loaded {} ({}, qua={}) in {:?}",
            wrapper.display(),
            platform.as_str(),
            qua,
            t0.elapsed()
        );

        let t1 = Instant::now();
        let cold = signer.sign(
            "wtlogin.login",
            &payload,
            2333,
            &qua,
            "114514",
            "0123456789abcdef0123456789abcdef",
        )?;
        println!(
            "[pc-smoke] cold sign: {:?} | sign={}B extra={}B token={}B | sign={}...",
            t1.elapsed(),
            cold.sec_sign.len(),
            cold.sec_extra.len(),
            cold.sec_token.len(),
            &hex::encode_lower(&cold.sec_sign)[..24.min(cold.sec_sign.len() * 2)]
        );

        let t2 = Instant::now();
        let warm = signer.sign(
            "MessageSvc.PbSendMsg",
            &payload,
            2334,
            &qua,
            "114514",
            "0123456789abcdef0123456789abcdef",
        )?;
        println!(
            "[pc-smoke] warm sign: {:?} | sign={}B extra={}B token={}B | sign={}...",
            t2.elapsed(),
            warm.sec_sign.len(),
            warm.sec_extra.len(),
            warm.sec_token.len(),
            &hex::encode_lower(&warm.sec_sign)[..24.min(warm.sec_sign.len() * 2)]
        );
    }
    println!("[pc-smoke] Process RSS: {} KB", server::read_self_rss_kb());
    Ok(())
}

fn run_smoke_test(cfg: &QSignConfig, mut vm: QSecVm, start: Instant) -> Result<()> {
    println!("[smoke] Runtime + JNI_OnLoad: {:?}", start.elapsed());

    let t1 = Instant::now();
    vm.init_fekit()?;
    println!("[smoke] FEKit.init: {:?}", t1.elapsed());

    let payload = [0x02u8, 0x03, 0x48, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    let t2 = Instant::now();
    let res1 = api::get_sign(
        &mut vm,
        &cfg.qq.protocol.qua,
        "wtlogin.login",
        &payload,
        2333,
        "114514",
    )?;
    println!(
        "[smoke] getSign #1 (cold): {:?} | sign={}B extra={}B token={}B packets={}",
        t2.elapsed(),
        res1.sign.len(),
        res1.extra.len(),
        res1.token.len(),
        vm.drain_packets().len()
    );

    let mut warm_total = std::time::Duration::ZERO;
    for i in 0..5 {
        let tw = Instant::now();
        let r = api::get_sign(
            &mut vm,
            &cfg.qq.protocol.qua,
            "MessageSvc.PbSendMsg",
            &payload,
            2334 + i,
            "114514",
        )?;
        let dt = tw.elapsed();
        warm_total += dt;
        println!(
            "[smoke] getSign #{} (warm): {:?} | sign={}...",
            i + 2,
            dt,
            &hex::encode_lower(&r.sign)[..24]
        );
    }
    println!("[smoke] avg warm getSign: {:?}", warm_total / 5);

    let te = Instant::now();
    let energy = api::dandelion_energy(&mut vm, "810_9", &[0u8; 32])?;
    println!(
        "[smoke] energy: {:?} | len={}B hex={}...",
        te.elapsed(),
        energy.len(),
        &hex::encode_lower(&energy)[..24]
    );
    println!("[smoke] Process RSS: {} KB", server::read_self_rss_kb());

    Ok(())
}

fn run_ios_smoke_test(
    ipa_path: &Path,
    families: &[IosDeviceFamily],
    debug: bool,
) -> Result<()> {
    let t_extract = Instant::now();
    let assets = IosAssets::load(ipa_path)
        .with_context(|| format!("Load iOS IPA/binary {}", ipa_path.display()))?;
    println!(
        "[ios-smoke] loaded {} (bundle={} version={} build={} qua={}) in {:?}",
        ipa_path.display(),
        assets.bundle.bundle_id,
        assets.bundle.short_version,
        assets.bundle.bundle_version,
        assets.bundle.qua,
        t_extract.elapsed()
    );

    for &family in families {
        let mut bundle = assets.bundle.clone();
        bundle.qua = assets.default_qua(family);
        let t0 = Instant::now();
        let mut signer = IosSigner::load(&assets.binary_path, family, bundle.clone(), debug)?;
        let load_dt = t0.elapsed();

        let t1 = Instant::now();
        let out1 = signer.sign(
            "wtlogin.login",
            &[0x02, 0x03, 0x48, 0x01, 0x02, 0x03],
            1234,
            &bundle.qua,
            "114514",
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef1234",
        )?;
        let cold_dt = t1.elapsed();

        let t2 = Instant::now();
        let out2 = signer.sign(
            "MessageSvc.PbSendMsg",
            &[0x0a, 0x04, 0xde, 0xad, 0xbe, 0xef],
            1235,
            &bundle.qua,
            "114514",
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef1234",
        )?;
        let warm_dt = t2.elapsed();
        let wl = signer.cmd_whitelist().unwrap_or_default();

        println!(
            "[ios-smoke] {} ({}) | load={:?} cold={:?} warm={:?} | sign1={}B extra1={}B | sign2={}B | whitelist={}",
            family.as_str(),
            bundle.qua,
            load_dt,
            cold_dt,
            warm_dt,
            out1.sign.len(),
            out1.extra.len(),
            out2.sign.len(),
            wl.len(),
        );
        let s1 = hex::encode_lower(&out1.sign);
        let e1 = hex::encode_lower(&out1.extra);
        println!("  sign1:  {}...", &s1[..s1.len().min(64)]);
        println!("  extra1: {}", e1);
    }
    println!("[ios-smoke] Process RSS: {} KB", server::read_self_rss_kb());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{crypt, self_base64};
    use std::path::Path;

    #[test]
    fn test_qq_tea_roundtrip() {
        let key = hex::md5_bytes(b"123456");
        for plain in [
            b"".as_slice(),
            b"a",
            b"hello world",
            b"0123456789abcdef0123456789abcdef",
        ] {
            let enc = crypt::encrypt(plain, &key);
            assert!(enc.len() >= 16 && enc.len() % 8 == 0);
            let dec = crypt::decrypt(&enc, &key).expect("TEA decrypt should succeed");
            assert_eq!(dec, plain);
        }
    }

    #[test]
    fn test_self_base64() {
        let out5 = self_base64::encode_to_string(b"hello");
        assert_eq!(out5.len(), 8);
        assert!(out5.ends_with('='));
        assert!(!out5.ends_with("=="));

        let out4 = self_base64::encode_to_string(b"hell");
        assert_eq!(out4.len(), 8);
        assert!(out4.ends_with("=="));
    }

    #[test]
    fn test_config_parses() {
        let config = QqConfig::load(Path::new("txlib/9.x-template/qq.toml")).unwrap();
        assert!(config.protocol.version.starts_with("9."));
        assert_eq!(config.device.sdk_int, 33);
        assert!(config.emulator.white_mode);
        assert!(!config.protocol.cmd_whitelist.is_empty());
        let service: config::ServiceConfig =
            config::read_toml(Path::new("config.example.toml")).unwrap();
        service.validate().unwrap();
    }

    #[test]
    #[ignore = "requires the local QQ 9.3.90 fixture"]
    fn test_vm_sign_and_energy() {
        let source = PathBuf::from(DEFAULT_BASE_PATH)
            .join("QQ.apk")
            .canonicalize()
            .unwrap();
        let assets_dir = tempfile::tempdir().unwrap();
        let cfg = QSignConfig {
            service: config::ServiceConfig::default(),
            qq: apk::extract(&source, assets_dir.path(), None, None).unwrap(),
        };
        let runtime_dir = QSecVm::resolve_runtime_dir(None);
        let assets =
            SharedVmAssets::load(runtime_dir, assets_dir.path().into(), Some(source), &cfg)
                .unwrap();
        let mut vm = QSecVm::new(&assets, sample_env(&cfg)).unwrap();
        vm.init_fekit().unwrap();

        let sign = api::get_sign(
            &mut vm,
            &cfg.qq.protocol.qua,
            "wtlogin.login",
            &[0x02, 0x03, 0x48, 0x01, 0x02, 0x03],
            1001,
            "114514",
        )
        .unwrap();
        assert!(!sign.sign.is_empty());
        assert!(sign.extra.len() > 30);
        assert!(!sign.token.is_empty());
        let packets = vm.drain_packets();
        let report = packets
            .iter()
            .find(|packet| {
                packet.cmd == "trpc.o3.report.Report.SsoReport" && packet.callback_id == 0
            })
            .expect("first sign should collect its report callback");
        let body = hex::decode(&report.body).unwrap();
        assert!(
            body.windows(b"./libfekit.so".len())
                .any(|field| field == b"./libfekit.so")
        );

        let energy = api::dandelion_energy(&mut vm, "810_9", &[1u8; 32]).unwrap();
        assert!(!energy.is_empty());
    }
}
