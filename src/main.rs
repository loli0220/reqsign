mod apk;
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
use std::time::Instant;

use crate::config::{
    EnvData, InstanceConfig, PcSignApi, PcSignBackendConfig, PcSignConfig, QSignConfig, QqConfig,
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

    /// Directory containing extracted QQ assets (default: txlib/9.3.90)
    #[arg(long = "basePath", alias = "base-path", conflicts_with = "apk")]
    base_path: Option<PathBuf>,

    /// Read QQ assets and protocol metadata directly from an APK
    #[arg(long)]
    apk: Option<PathBuf>,

    /// Local iOS QQ .ipa archive, extracted directory, or arm64 QQ Mach-O executable
    #[arg(long, value_name = "IPA_OR_BIN", conflicts_with_all = ["apk", "base_path"])]
    ipa: Option<PathBuf>,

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

    /// QQ profile TOML (overrides qq.toml or the profile extracted from the APK)
    #[arg(long)]
    qq_config: Option<PathBuf>,

    /// Override the FEBound tables used with --apk
    #[arg(long, requires = "apk")]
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
    let base_path = cli
        .base_path
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_BASE_PATH));
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    {
        if cli.native_probe {
            let loader = cli.native_loader.as_deref().unwrap();
            let cfg: QSignConfig = serde_json::from_reader(std::io::stdin().lock())?;
            let assets = SharedVmAssets::load(runtime_dir, base_path, cli.apk_source, &cfg)?;
            native::configure_loader(loader, &assets.runtime_lib_dir)?;
            QSecVm::new_native(loader, &assets, sample_env(&cfg))?;
            return Ok(());
        }
        if let Some(uin) = cli.native_worker {
            let loader = cli.native_loader.unwrap();
            native::configure_loader(&loader, &runtime_dir)?;
            return server::native_worker::run_worker(
                runtime_dir,
                base_path,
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

    if !cli.pc_wrappers.is_empty() {
        if cli.pc_qua.is_some() && cli.pc_wrappers.len() > 1 {
            bail!("--pc-qua can only be used with a single --pc-wrapper");
        }
        if cli.smoke_test {
            return run_pc_smoke_test(&cli.pc_wrappers, cli.pc_qua.as_deref(), service.debug);
        }
        let mut backends = Vec::with_capacity(cli.pc_wrappers.len());
        for wrapper in cli.pc_wrappers {
            backends.push(PcSignBackendConfig {
                qua: cli.pc_qua.clone(),
                wrapper: Some(wrapper),
                ipa: None,
                device: None,
                url: None,
                token_env: None,
                api: PcSignApi::LagrangeV2,
            });
        }
        if let Some(existing) = &mut pc_sign {
            existing.backends.extend(backends);
        } else {
            pc_sign = Some(PcSignConfig {
                key_env: None,
                key: None,
                backends,
            });
        }
    } else if cli.pc_qua.is_some() {
        bail!("--pc-qua requires --pc-wrapper");
    }

    if let Some(ipa_path) = cli.ipa {
        let families: &[IosDeviceFamily] = match cli.ios_device {
            IosDeviceArg::Iphone => &[IosDeviceFamily::IPhone],
            IosDeviceArg::Ipad => &[IosDeviceFamily::IPad],
            IosDeviceArg::Both => &[IosDeviceFamily::IPhone, IosDeviceFamily::IPad],
        };
        if cli.smoke_test {
            return run_ios_smoke_test(&ipa_path, families, service.debug);
        }
        instances = families
            .iter()
            .map(|&family| InstanceConfig {
                name: family.as_str().to_ascii_lowercase(),
                base_path: None,
                apk: None,
                ipa: Some(ipa_path.clone()),
                device: Some(family.as_str().to_ascii_lowercase()),
                qua: None,
                qq_config: None,
                dtconfig: None,
            })
            .collect();
    }

    let use_default_android = instances.is_empty()
        && (pc_sign.is_none()
            || cli.smoke_test
            || cli.qq_config.is_some()
            || cli.runtime_dir.is_some()
            || cli.backend != Backend::Auto
            || cli.native_loader.is_some());
    if use_default_android || cli.apk.is_some() || cli.base_path.is_some() {
        instances = vec![InstanceConfig {
            name: "default".into(),
            base_path: cli.apk.is_none().then_some(base_path),
            apk: cli.apk,
            ipa: None,
            device: None,
            qua: None,
            qq_config: cli.qq_config,
            dtconfig: cli.dtconfig,
        }];
    } else if cli.qq_config.is_some() {
        bail!("Use qq_config in the instance definition, or specify --apk or --basePath");
    }
    if cli.smoke_test && instances.len() != 1 {
        bail!("Select one set of assets with --apk, --basePath, or --ipa for --smoke-test");
    }
    if instances.len() > 1 && service.share_token {
        println!("Using per-account sessions for multi-version signing");
        service.share_token = false;
    }

    // The parent keeps extracted files available to every account worker.
    let mut extracted_dirs = Vec::new();
    let mut ios_assets_cache: HashMap<PathBuf, IosAssets> = HashMap::new();
    let mut running = Vec::with_capacity(instances.len());
    for instance in instances {
        if let Some(ipa_path) = &instance.ipa {
            let family = match instance.device.as_deref() {
                Some(dev) => IosDeviceFamily::parse(dev).with_context(|| {
                    format!(
                        "Instance {:?}: invalid iOS device {dev:?} (expected `iphone` or `ipad`)",
                        instance.name
                    )
                })?,
                None => IosDeviceFamily::IPhone,
            };
            let cache_key = ipa_path
                .canonicalize()
                .unwrap_or_else(|_| ipa_path.clone());
            let assets = if let Some(cached) = ios_assets_cache.get(&cache_key) {
                cached.share()
            } else {
                let loaded = IosAssets::load(ipa_path)
                    .with_context(|| format!("Load iOS instance {:?} from {}", instance.name, ipa_path.display()))?;
                let shared = loaded.share();
                ios_assets_cache.insert(cache_key, loaded);
                shared
            };
            let mgr = IosSessionManager::new(
                service.clone(),
                assets,
                family,
                instance.qua.clone(),
            )
            .with_context(|| format!("Initialize iOS instance {:?}", instance.name))?;
            println!(
                "Instance {}: {} (device={} version={} code={} qua={})",
                instance.name,
                mgr.protocol.package_name,
                family.as_str(),
                mgr.protocol.version,
                mgr.protocol.code,
                mgr.protocol.qua
            );
            println!("Backend = {} (Unicorn ARM64 Mach-O)", mgr.engine());
            running.push(server::Instance::ios(
                instance.name,
                mgr,
                ipa_path.display().to_string(),
            ));
            continue;
        }

        let (cfg, assets, extracted) = load_instance(&instance, &runtime_dir, service.clone())
            .with_context(|| format!("Load QQ instance {:?}", instance.name))?;
        extracted_dirs.extend(extracted);

        println!(
            "Instance {}: {} (version={} code={} qua={})",
            instance.name,
            cfg.qq.protocol.package_name,
            cfg.qq.protocol.version,
            cfg.qq.protocol.code,
            cfg.qq.protocol.qua
        );
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        if let Some(loader) =
            select_native(cli.backend, cli.native_loader.as_deref(), &assets, &cfg)
                .with_context(|| format!("Select backend for instance {:?}", instance.name))?
        {
            println!("Backend = native ARM64 ({})", loader.display());
            if cli.smoke_test {
                native::configure_loader(&loader, &assets.runtime_lib_dir)?;
                let start = Instant::now();
                let vm = QSecVm::new_native(&loader, &assets, sample_env(&cfg))?;
                return run_smoke_test(&cfg, vm, start);
            }
            let mut cfg = cfg;
            cfg.service.share_token = false;
            running.push(server::Instance::native(
                instance.name,
                SessionManager::new(cfg, assets),
                loader,
            )?);
            continue;
        }

        println!("Backend = Unicorn ({:?})", assets.abi);
        println!("FEBound sum = {}", assets.febound.checksum());
        if cli.smoke_test {
            let start = Instant::now();
            let vm = QSecVm::new(&assets, sample_env(&cfg))?;
            return run_smoke_test(&cfg, vm, start);
        }
        running.push(server::Instance::unicorn(
            instance.name,
            SessionManager::new(cfg, assets),
        ));
    }
    server::run_server(&service, running, pc_sign)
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
