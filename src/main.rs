mod apk;
mod backend;
mod config;
mod crypto;
mod emu;
mod ios;
mod logging;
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
use crate::backend::{BackendRegistry, Platform, SignBackend};
use crate::config::{
    EnvData, InstanceConfig, LogConfig, LogFormat, PcSignBackendConfig, QSignConfig, QqConfig,
    ServiceConfig, ServiceFile,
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
    Dynarmic,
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

    /// Local PC QQ installer (.deb, .exe, or .dmg, repeatable)
    #[arg(long = "pc-installer", value_name = "INSTALLER")]
    pc_installers: Vec<PathBuf>,

    /// Optional QUA for a single PC source. Must match the package when using --pc-installer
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

    /// Execution backend (auto prefers native on ARM64 Linux for ARM64 Android libraries)
    #[arg(long, value_enum, default_value = "auto")]
    backend: Backend,

    #[arg(long, hide = true)]
    native_worker: Option<i64>,

    #[arg(long, hide = true, requires = "native_worker")]
    apk_source: Option<PathBuf>,

    /// Optional listen host override (overrides config.toml server.host, e.g. 0.0.0.0)
    #[arg(long)]
    host: Option<String>,

    /// Optional port override (overrides config.toml server.port)
    #[arg(long)]
    port: Option<u16>,

    /// Optional API secret key override (overrides config.toml key / key_env)
    #[arg(long)]
    key: Option<String>,

    /// Optional log level override (off, error, warn, info, debug, trace)
    #[arg(long, global = true, value_name = "LEVEL")]
    log_level: Option<log::LevelFilter>,

    /// Optional log output format override (text or json)
    #[arg(long, global = true, value_enum)]
    log_format: Option<LogFormat>,

    /// Optional log file path override (overrides config.toml log.file)
    #[arg(long, global = true, value_name = "PATH")]
    log_file: Option<PathBuf>,

    /// Enable verbose emulator / JNI / syscall debugging logs
    #[arg(long, global = true)]
    debug: bool,

    /// Run a local benchmark / self-test instead of starting the HTTP server
    #[arg(long)]
    smoke_test: bool,
}

#[derive(Debug, Subcommand)]
enum Action {
    /// Inspect an APK, IPA, HAP, HSP, HarmonyOS App Pack, or PC installer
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

fn main() -> std::process::ExitCode {
    let code = match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            if log::log_enabled!(target: "reqsign", log::Level::Error) {
                log::error!(target: "reqsign", "{error:#}");
            } else {
                eprintln!("Error: {error:#}");
            }
            std::process::ExitCode::FAILURE
        }
    };
    log::logger().flush();
    code
}

fn apply_log_overrides(
    log_cfg: &mut LogConfig,
    level: Option<log::LevelFilter>,
    format: Option<LogFormat>,
    file: Option<PathBuf>,
) {
    if let Some(level) = level {
        log_cfg.level = level;
    }
    if let Some(format) = format {
        log_cfg.format = format;
    }
    if let Some(file) = file {
        log_cfg.file = Some(file);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Some(Action::Inspect { package }) => {
            let mut log_cfg = LogConfig::default();
            apply_log_overrides(&mut log_cfg, cli.log_level, cli.log_format, cli.log_file);
            logging::init(&log_cfg, cli.debug)?;
            if ios::is_ipa_path(&package) {
                let report = ios::inspect_ipa(&package)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if let Some(report) = pc::installer::inspect(&package)? {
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
            let mut log_cfg = LogConfig::default();
            apply_log_overrides(&mut log_cfg, cli.log_level, cli.log_format, cli.log_file);
            logging::init(&log_cfg, cli.debug)?;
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

    #[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
    if cli.backend == Backend::Native {
        bail!("The native backend requires ARM64 Linux");
    }

    let first_base_path = cli
        .base_paths
        .first()
        .cloned()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_BASE_PATH));
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    if let Some(uin) = cli.native_worker {
        return server::native_worker::run_worker(first_base_path, cli.apk_source, uin);
    }

    let ServiceFile {
        mut service,
        mut instances,
        mut pc_sign,
    } = ServiceFile::load(cli.config.as_deref())?;
    service.debug |= cli.debug;
    apply_log_overrides(
        &mut service.log,
        cli.log_level,
        cli.log_format,
        cli.log_file,
    );
    if let Some(host) = cli.host {
        service.server.host = host;
    }
    if let Some(port) = cli.port {
        service.server.port = port;
    }
    service.resolve_key(cli.key)?;
    service.validate()?;
    logging::init(&service.log, service.debug)?;
    service.debug = logging::runtime_debug_enabled();

    let pc_source_count = cli.pc_wrappers.len() + cli.pc_installers.len();
    if cli.pc_qua.is_some() && pc_source_count != 1 {
        bail!("--pc-qua requires one PC source specified with --pc-wrapper or --pc-installer");
    }
    if cli.dtconfig.is_some() && cli.apks.len() != 1 {
        bail!("--dtconfig requires exactly one --apk");
    }
    if cli.qq_config.is_some() && cli.apks.len() + cli.base_paths.len() > 1 {
        bail!("--qq-config can only be used with a single --apk or --basePath");
    }

    let cli_pc_instances: Vec<_> = cli
        .pc_wrappers
        .into_iter()
        .map(|path| InstanceConfig {
            wrapper: Some(path),
            qua: cli.pc_qua.clone(),
            ..InstanceConfig::default()
        })
        .chain(cli.pc_installers.into_iter().map(|path| InstanceConfig {
            installer: Some(path),
            qua: cli.pc_qua.clone(),
            ..InstanceConfig::default()
        }))
        .collect();

    // Smoke-test shortcuts for PC and iOS packages
    if cli.smoke_test {
        if !cli_pc_instances.is_empty() {
            return run_pc_smoke_test(&cli_pc_instances, service.debug);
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
        || !cli_pc_instances.is_empty();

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
    // CLI PC instance names are derived from the platform and build.
    instances.extend(cli_pc_instances);

    let has_legacy_pc = pc_sign.as_ref().is_some_and(|pc| !pc.backends.is_empty());
    let use_default_android = instances.is_empty()
        && !has_legacy_pc
        && (!has_cli_assets
            || cli.smoke_test
            || cli.qq_config.is_some()
            || cli.backend != Backend::Auto);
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
        bail!(
            "Select assets with --apk, --basePath, --ipa, --pc-wrapper, or --pc-installer for --smoke-test"
        );
    }
    if service.share_token {
        log::info!(target: "startup", "Legacy share_token configuration uses per-account signing sessions");
    }

    let fallback_key = (!service.key.is_empty()).then_some(service.key.as_str());
    let v2_key = match &pc_sign {
        Some(pc) => pc.resolve_key(fallback_key)?,
        None => fallback_key.map(ToOwned::to_owned),
    };

    // Build unified BackendRegistry across ALL platforms & versions!
    let mut registry = BackendRegistry::new();
    let mut extracted_dirs = Vec::new();
    let mut desktop_installers = Vec::new();
    let mut ios_assets_cache: HashMap<PathBuf, IosAssets> = HashMap::new();
    let startup = Instant::now();
    log::info!(
        target: "startup",
        "Starting reqsign v{} configured_instances={} legacy_backends={} white_list={} black_list={}",
        env!("CARGO_PKG_VERSION"),
        instances.len(),
        pc_sign.as_ref().map_or(0, |pc| pc.backends.len()),
        service.white_list.len(),
        service.black_list.len(),
    );

    for instance in instances {
        let started = Instant::now();
        if let Some(source) = instance
            .apk
            .as_ref()
            .or(instance.base_path.as_ref())
            .or(instance.ipa.as_ref())
            .or(instance.wrapper.as_ref())
            .or(instance.installer.as_ref())
        {
            log::info!(target: "startup", "Loading instance={:?} source={:?}", instance.name, source);
        }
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
                let started = Instant::now();
                let assets = load_cached_ios_assets(&mut ios_assets_cache, ipa_path)?;
                let mgr =
                    IosSessionManager::new(service.clone(), assets, family, instance.qua.clone())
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
                log_registered_backend(backend.as_ref(), started);
                registry.register(backend)?;
                registered_names.push(name);
            }
            if families.len() > 1 && !instance.name.is_empty() {
                registry.register_alias(instance.name.clone(), &registered_names);
            }
            continue;
        }

        let extracted = instance
            .installer
            .as_deref()
            .map(|path| pc::installer::extract(path, instance.qua.as_deref()))
            .transpose()
            .with_context(|| format!("Load PC installer for instance {:?}", instance.name))?;
        let extracted_wrapper = extracted.as_ref().map(|assets| assets.wrapper_path());
        if let Some(wrapper_path) = extracted_wrapper.as_deref().or(instance.wrapper.as_deref()) {
            let source = instance.installer.as_deref().unwrap_or(wrapper_path);
            let qua_override = extracted
                .as_ref()
                .map(|assets| assets.qua.clone())
                .or_else(|| instance.qua.clone());
            let sub_id_override = extracted.as_ref().and_then(|assets| assets.sub_id);
            let explicit_name = (!instance.name.is_empty()).then_some(instance.name.clone());
            let backend = LocalPcBackend::load(
                explicit_name,
                wrapper_path,
                source,
                qua_override.clone(),
                sub_id_override,
                &service,
            )?;
            let mut backend_arc: Arc<dyn SignBackend> = backend;
            if registry.get_by_name(&backend_arc.meta().name).is_some() {
                let unique = registry.unique_name(&backend_arc.meta().name);
                backend_arc = LocalPcBackend::load(
                    Some(unique),
                    wrapper_path,
                    source,
                    qua_override,
                    sub_id_override,
                    &service,
                )?;
            }
            log_registered_backend(backend_arc.as_ref(), started);
            registry.register(backend_arc)?;
            desktop_installers.extend(extracted);
            continue;
        }

        // Android APK / extracted directory
        let source_label = instance
            .apk
            .as_ref()
            .or(instance.base_path.as_ref())
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let (cfg, assets, extracted) = load_instance(&instance, service.clone())
            .with_context(|| format!("Load Android QQ instance {:?}", instance.name))?;
        extracted_dirs.extend(extracted);
        let name = registry.unique_name(&instance.name);

        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if select_native(cli.backend, &assets)
            .with_context(|| format!("Select backend for instance {:?}", name))?
        {
            if cli.smoke_test {
                let start = Instant::now();
                let vm = QSecVm::new_native(&assets, sample_env(&cfg))?;
                return run_smoke_test(&cfg, vm, start);
            }
            let backend =
                AndroidBackend::native(name, SessionManager::new(cfg, assets), source_label)?;
            log_registered_backend(backend.as_ref(), started);
            registry.register(backend)?;
            continue;
        }

        if cli.smoke_test {
            let start = Instant::now();
            let vm = QSecVm::new(&assets, sample_env(&cfg))?;
            return run_smoke_test(&cfg, vm, start);
        }
        let backend =
            AndroidBackend::dynarmic(name, SessionManager::new(cfg, assets), source_label);
        log_registered_backend(backend.as_ref(), started);
        registry.register(backend)?;
    }

    // Legacy `[pc_sign]` / `[mac_sign]` backends registered into the same unified BackendRegistry!
    if let Some(pc_cfg) = pc_sign {
        for b in pc_cfg.backends {
            register_legacy_pc_backend(&mut registry, &service, &mut ios_assets_cache, b)?;
        }
    }

    let _keep_extracted = extracted_dirs;
    log::info!(target: "startup", "Initialized {} backends in {:.2}s", registry.len(), startup.elapsed().as_secs_f64());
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

fn log_registered_backend(backend: &dyn SignBackend, started: Instant) {
    let meta = backend.meta();
    log::info!(target: "startup",
        "Backend [{}]: platform={} engine={} version={} qua={} source={:?} ready_ms={:.2}",
        meta.name,
        meta.platform.as_str(),
        meta.engine,
        meta.display_version(),
        meta.protocol.qua,
        meta.source,
        started.elapsed().as_secs_f64() * 1000.0,
    );
}

fn register_legacy_pc_backend(
    registry: &mut BackendRegistry,
    service: &ServiceConfig,
    ios_cache: &mut HashMap<PathBuf, IosAssets>,
    backend: PcSignBackendConfig,
) -> Result<()> {
    let started = Instant::now();
    if backend.wrapper.is_some() == backend.ipa.is_some() {
        bail!("Each pc_sign.backends entry requires exactly one of `wrapper` or `ipa`");
    }
    if let Some(wrapper_path) = backend.wrapper {
        let loaded = LocalPcBackend::load(
            None,
            &wrapper_path,
            &wrapper_path,
            backend.qua,
            None,
            service,
        )?;
        let unique = registry.unique_name(&loaded.meta().name);
        let b: Arc<dyn SignBackend> = if unique == loaded.meta().name {
            loaded
        } else {
            LocalPcBackend::load(
                Some(unique),
                &wrapper_path,
                &wrapper_path,
                Some(loaded.meta().protocol.qua.clone()),
                None,
                service,
            )?
        };
        log_registered_backend(b.as_ref(), started);
        registry.register_unique_qua(b)?;
    } else if let Some(ipa_path) = backend.ipa {
        let family = if let Some(dev) = backend.device.as_deref() {
            IosDeviceFamily::parse(dev).with_context(|| {
                format!("Invalid iOS device {dev:?} (expected `iphone` or `ipad`)")
            })?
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
        log_registered_backend(b.as_ref(), started);
        registry.register_unique_qua(b)?;
    }
    Ok(())
}

fn load_instance(
    instance: &InstanceConfig,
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
    let assets = SharedVmAssets::load(base_path, source_apk, &cfg)?;
    Ok((cfg, assets, extracted))
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
fn select_native(backend: Backend, assets: &SharedVmAssets) -> Result<bool> {
    if assets.abi == emu::elf::ArmAbi::Arm32 {
        if backend == Backend::Native {
            bail!(
                "ARM32 Android libraries use Dynarmic. Select --backend=auto or --backend=dynarmic."
            );
        }
        return Ok(false);
    }
    Ok(backend != Backend::Dynarmic)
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

fn run_pc_smoke_test(instances: &[InstanceConfig], debug: bool) -> Result<()> {
    let payload = [0x02u8, 0x03, 0x48, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    for instance in instances {
        let t0 = Instant::now();
        let source = instance
            .installer
            .as_deref()
            .or(instance.wrapper.as_deref())
            .context("Missing PC asset source")?;
        let extracted = instance
            .installer
            .as_deref()
            .map(|installer| pc::installer::extract(installer, instance.qua.as_deref()))
            .transpose()?;
        let extracted_wrapper = extracted.as_ref().map(|assets| assets.wrapper_path());
        let wrapper = extracted_wrapper.as_deref().unwrap_or(source);
        let platform = pc::PcPlatform::detect_binary(wrapper)?;
        let qua_override = extracted
            .as_ref()
            .map(|assets| assets.qua.as_str())
            .or(instance.qua.as_deref());
        let qua = match qua_override {
            Some(q) => pc::resolve_wrapper_qua(wrapper, platform, Some(q))?,
            None => pc::detect_qua_near_wrapper(wrapper, platform)
                .unwrap_or_else(|| format!("{}0.0.0_0_GW_B", platform.qua_prefix())),
        };
        let mut signer = pc::LocalPcSigner::load(wrapper, debug)
            .with_context(|| format!("Load PC assets from {}", source.display()))?;
        println!(
            "[pc-smoke] loaded {} ({}, qua={}) in {:?}",
            source.display(),
            platform.as_str(),
            qua,
            t0.elapsed()
        );

        let t1 = Instant::now();
        let cold = signer.sign(&pc::PcSignRequest {
            cmd: "wtlogin.login",
            body: &payload,
            seq: 2333,
            qua: &qua,
            uin: "114514",
            guid: "0123456789abcdef0123456789abcdef",
            q36: "0123456789abcdef0123456789abcdef0123",
        })?;
        println!(
            "[pc-smoke] cold sign: {:?} | sign={}B extra={}B token={}B | sign={}...",
            t1.elapsed(),
            cold.sec_sign.len(),
            cold.sec_extra.len(),
            cold.sec_token.len(),
            &hex::encode_lower(&cold.sec_sign)[..24.min(cold.sec_sign.len() * 2)]
        );

        let t2 = Instant::now();
        let warm = signer.sign(&pc::PcSignRequest {
            cmd: "MessageSvc.PbSendMsg",
            body: &payload,
            seq: 2334,
            qua: &qua,
            uin: "114514",
            guid: "0123456789abcdef0123456789abcdef",
            q36: "0123456789abcdef0123456789abcdef0123",
        })?;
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

fn run_ios_smoke_test(ipa_path: &Path, families: &[IosDeviceFamily], debug: bool) -> Result<()> {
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
            assert!(enc.len() >= 16 && enc.len().is_multiple_of(8));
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
        let assets = SharedVmAssets::load(assets_dir.path().into(), Some(source), &cfg).unwrap();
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
            .find(|packet| packet.cmd == "trpc.o3.report.Report.SsoReport")
            .expect("first sign should collect its report callback");
        assert_eq!(vm.take_callback(report.callback_id, &report.cmd), Some(0));
        let body = hex::decode(&report.body).unwrap();
        assert!(
            body.windows(b"./libfekit.so".len())
                .any(|field| field == b"./libfekit.so")
        );

        let energy = api::dandelion_energy(&mut vm, "810_9", &[1u8; 32]).unwrap();
        assert!(!energy.is_empty());

        let lite = api::qsec_get_lite_sign(&mut vm, "MessageSvc.PbSendMsg", &[1u8; 16]).unwrap();
        assert!(!lite.is_empty());

        let attach = api::qsec_get_fekit_attach(&mut vm, "114514", "wtlogin.login", "").unwrap();
        assert!(!attach.is_empty());

        let bytedata = api::bytedata_get_byte(&mut vm, "114514", "810_9", &[2u8; 16], &cfg.qq.protocol.qua).unwrap();
        assert!(!bytedata.is_empty());
    }
}
