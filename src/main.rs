mod apk;
mod backend;
mod config;
mod crypto;
mod emu;
mod ios;
mod logging;
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
mod native;
mod package;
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
    EnvData, InstanceConfig, LogConfig, LogFormat, QSignConfig, QqConfig, ServiceConfig,
    ServiceFile,
};
use crate::crypto::hex;
use crate::ios::{IosAssets, IosSessionManager};
use crate::package::Source;
use crate::pc::macho_arm64::{IosDeviceFamily, IosSigner};
use crate::qsec::{QSecVm, SharedVmAssets, api};
use crate::session::SessionManager;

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

    /// QQ APK, IPA, PC installer, wrapper.node, or extracted signing directory (repeatable)
    #[arg(long = "package", value_name = "PATH")]
    packages: Vec<PathBuf>,

    /// iOS device profiles to serve from a package (iphone, ipad, or both)
    #[arg(long = "ios-device", value_enum, default_value = "both")]
    ios_device: IosDeviceArg,

    /// Optional QUA for a single PC source. Must match any available QQ package metadata
    #[arg(long = "pc-qua", value_name = "QUA")]
    pc_qua: Option<String>,

    /// Service configuration file (default: ./config.toml when present)
    #[arg(long)]
    config: Option<PathBuf>,

    /// QQ profile TOML (overrides qq.toml or the profile extracted from a single APK)
    #[arg(long)]
    qq_config: Option<PathBuf>,

    /// Override the FEBound tables used with a single APK package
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

    /// Override the shared API key from REQSIGN_KEY or config.toml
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

    /// Extract QQ signing assets from an APK, IPA, or PC installer
    Dump {
        #[arg(long, value_name = "PATH")]
        package: PathBuf,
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
    if let Some(action) = cli.command {
        let mut log_cfg = LogConfig::default();
        apply_log_overrides(&mut log_cfg, cli.log_level, cli.log_format, cli.log_file);
        logging::init(&log_cfg, cli.debug)?;
        match action {
            Action::Inspect { package } => {
                let report = crate::package::inspect(&package)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            Action::Dump {
                package,
                output,
                qq_config,
                dtconfig,
            } => {
                crate::package::dump(&package, &output, qq_config.as_deref(), dtconfig.as_deref())?;
                println!("Extracted QQ assets to {}", output.display());
            }
        }
        return Ok(());
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
    if cli.backend == Backend::Native {
        bail!("The native backend requires ARM64 Linux");
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    if let Some(uin) = cli.native_worker {
        let [base_path] = cli.packages.as_slice() else {
            bail!("The native worker requires one extracted Android directory via --package");
        };
        return server::native_worker::run_worker(base_path.clone(), cli.apk_source, uin);
    }

    let cli_instances = collect_cli_instances(&cli)?;
    let ServiceFile {
        mut service,
        mut instances,
        ..
    } = ServiceFile::load(cli.config.as_deref())?;
    service.resolve_key(cli.key, std::env::var_os("REQSIGN_KEY"))?;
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
    service.validate()?;
    logging::init(&service.log, service.debug)?;
    service.debug = logging::runtime_debug_enabled();

    if !cli_instances.is_empty() && (cli.config.is_none() || cli.smoke_test) {
        instances.clear();
    }
    if instances.is_empty() && cli_instances.is_empty() {
        bail!("Select QQ assets with --package or configure packages in config.toml");
    }
    let configured_instances = instances.len() + cli_instances.len();
    let configured = instances.into_iter().map(|instance| -> Result<_> {
        let source = instance
            .detect_source()
            .with_context(|| format!("Resolve signing source for instance {:?}", instance.name))?;
        Ok((instance, source))
    });

    // Build unified BackendRegistry across ALL platforms & versions!
    let mut registry = BackendRegistry::new();
    let mut extracted_dirs = Vec::new();
    let mut desktop_installers = Vec::new();
    let mut ios_assets_cache: HashMap<PathBuf, IosAssets> = HashMap::new();
    let startup = Instant::now();
    log::info!(
        target: "startup",
        "Starting reqsign v{} configured_instances={} white_list={} black_list={}",
        env!("CARGO_PKG_VERSION"),
        configured_instances,
        service.white_list.len(),
        service.black_list.len(),
    );

    for instance in configured.chain(cli_instances.into_iter().map(Ok)) {
        let (instance, source) = instance?;
        let started = Instant::now();
        let path = &instance.package;
        log::info!(target: "startup", "Loading instance={:?} source={path:?}", instance.name);
        if matches!(source, Source::Ios) {
            let ipa_path = path;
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
            if cli.smoke_test {
                run_ios_smoke_test(ipa_path, families, instance.qua.as_deref(), service.debug)?;
                continue;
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

        let extracted = matches!(source, Source::PcInstaller)
            .then(|| pc::installer::extract(path, instance.qua.as_deref()))
            .transpose()
            .with_context(|| format!("Load PC installer for instance {:?}", instance.name))?;
        let wrapper = match &source {
            Source::PcWrapper(wrapper) => Some(wrapper.clone()),
            _ => extracted.as_ref().map(|assets| assets.wrapper_path()),
        };
        if let Some(wrapper_path) = wrapper.as_deref() {
            let qua_override = extracted
                .as_ref()
                .map(|assets| assets.qua.clone())
                .or_else(|| instance.qua.clone());
            if cli.smoke_test {
                run_pc_smoke_test(path, wrapper_path, qua_override.as_deref(), service.debug)?;
                continue;
            }
            let sub_id_override = extracted.as_ref().and_then(|assets| assets.sub_id);
            let explicit_name = (!instance.name.is_empty()).then_some(instance.name.clone());
            let backend = LocalPcBackend::load(
                explicit_name,
                wrapper_path,
                path,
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
                    path,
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
        let source_label = path.display().to_string();
        let (cfg, assets, extracted) =
            load_android_instance(&instance, &source, service.clone())
                .with_context(|| format!("Load Android QQ instance {:?}", instance.name))?;
        extracted_dirs.extend(extracted);
        let name = if instance.name.is_empty() {
            registry.unique_name(&format!("android-{}", cfg.qq.protocol.version))
        } else {
            registry.unique_name(&instance.name)
        };

        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if select_native(cli.backend, &assets)
            .with_context(|| format!("Select backend for instance {:?}", name))?
        {
            if cli.smoke_test {
                let start = Instant::now();
                let vm = QSecVm::new_native(&assets, sample_env(&cfg))?;
                run_smoke_test(&cfg, vm, start)?;
                continue;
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
            run_smoke_test(&cfg, vm, start)?;
            continue;
        }
        let backend =
            AndroidBackend::dynarmic(name, SessionManager::new(cfg, assets), source_label);
        log_registered_backend(backend.as_ref(), started);
        registry.register(backend)?;
    }

    if cli.smoke_test {
        return Ok(());
    }

    let _keep_extracted = extracted_dirs;
    log::info!(target: "startup", "Initialized {} backends in {:.2}s", registry.len(), startup.elapsed().as_secs_f64());
    server::run_server(&service, Arc::new(registry))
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

fn collect_cli_instances(cli: &Cli) -> Result<Vec<(InstanceConfig, Source)>> {
    let mut instances = Vec::new();
    let mut apk_count = 0;
    let mut android_count = 0;
    let mut pc_count = 0;
    for path in &cli.packages {
        let source = Source::detect(path)?;
        let mut instance = InstanceConfig::new(path.clone());
        match source {
            Source::Apk | Source::AndroidDir => {
                android_count += 1;
                let label = if matches!(source, Source::Apk) {
                    apk_count += 1;
                    instance.dtconfig = cli.dtconfig.clone();
                    path.file_stem()
                } else {
                    path.file_name()
                };
                let label = label.and_then(|label| label.to_str()).unwrap_or("android");
                instance.name = sanitize_instance_name(label, "android");
                instance.qq_config = cli.qq_config.clone();
            }
            Source::Ios => {
                let device = match cli.ios_device {
                    IosDeviceArg::Iphone => "iphone",
                    IosDeviceArg::Ipad => "ipad",
                    IosDeviceArg::Both => "both",
                };
                instance.device = Some(device.to_owned());
            }
            Source::PcInstaller | Source::PcWrapper(_) => {
                pc_count += 1;
                instance.qua = cli.pc_qua.clone();
            }
        }
        instances.push((instance, source));
    }
    if cli.pc_qua.is_some() && pc_count != 1 {
        bail!("--pc-qua requires exactly one PC signing source");
    }
    if cli.dtconfig.is_some() && apk_count != 1 {
        bail!("--dtconfig requires exactly one APK package");
    }
    if cli.qq_config.is_some() && android_count != 1 {
        bail!("--qq-config requires exactly one Android signing source selected with --package");
    }
    Ok(instances)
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

fn load_android_instance(
    instance: &InstanceConfig,
    source: &Source,
    service: ServiceConfig,
) -> Result<(QSignConfig, SharedVmAssets, Option<tempfile::TempDir>)> {
    let path = &instance.package;
    let (base_path, source_apk, qq, extracted) = if matches!(source, Source::Apk) {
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
        let profile = path.join("qq.toml");
        let qq = QqConfig::load(instance.qq_config.as_deref().unwrap_or(&profile))?;
        (path.clone(), None, qq, None)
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

fn run_pc_smoke_test(
    source: &Path,
    wrapper: &Path,
    qua_override: Option<&str>,
    debug: bool,
) -> Result<()> {
    let payload = [0x02u8, 0x03, 0x48, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    let t0 = Instant::now();
    let platform = pc::PcPlatform::detect_binary(wrapper)?;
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
    qua: Option<&str>,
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
        bundle.qua = qua
            .map(str::to_owned)
            .unwrap_or_else(|| assets.default_qua(family));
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
        let source = PathBuf::from("txlib/9.3.90")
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

        let bytedata =
            api::bytedata_get_byte(&mut vm, "114514", "810_9", &[2u8; 16], &cfg.qq.protocol.qua)
                .unwrap();
        assert!(!bytedata.is_empty());
    }
}
