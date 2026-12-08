mod config;
mod crypto;
mod emu;
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
mod native;
mod qsec;
mod server;
mod session;

use anyhow::{bail, Result};
use clap::{Parser, ValueEnum};
use std::path::PathBuf;
use std::time::Instant;

use crate::config::{EnvData, QSignConfig};
use crate::crypto::hex;
use crate::qsec::{api, QSecVm, SharedVmAssets};
use crate::session::SessionManager;

const DEFAULT_BASE_PATH: &str = "txlib/9.3.90";

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum Backend {
    Auto,
    Native,
    Unicorn,
}

#[derive(Parser, Debug)]
#[command(
    name = "reqsign",
    version,
    about = "Rust QSign server for QQ 9.x"
)]
struct Cli {
    /// Directory containing the QQ 9.x libfekit.so, config.json, and dtconfig.json
    #[arg(long = "basePath", alias = "base-path", default_value = DEFAULT_BASE_PATH)]
    base_path: PathBuf,

    /// Optional override for Android ARM64 runtime sysroot directory (libc.so, libm.so, etc.)
    #[arg(long)]
    runtime_dir: Option<PathBuf>,

    /// Execution backend (auto prefers native on ARM64 Linux when available)
    #[arg(long, value_enum, default_value = "auto")]
    backend: Backend,

    /// Override the native libhybris-common.so path
    #[arg(long, value_name = "LIBHYBRIS")]
    native_loader: Option<PathBuf>,

    #[arg(long, hide = true, requires = "native_loader", conflicts_with = "native_probe")]
    native_worker: Option<i64>,

    #[arg(long, hide = true, requires = "native_loader")]
    native_probe: bool,

    /// Optional port override (overrides config.json server.port)
    #[arg(long)]
    port: Option<u16>,

    /// Enable verbose emulator / JNI / syscall debugging logs
    #[arg(long)]
    debug: bool,

    /// Run a local benchmark / self-test instead of starting the HTTP server
    #[arg(long)]
    smoke_test: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let runtime_dir = QSecVm::resolve_runtime_dir(cli.runtime_dir.as_deref());

    if !cli.base_path.is_dir()
        || !cli.base_path.join("libfekit.so").exists()
        || !cli.base_path.join("config.json").exists()
        || !cli.base_path.join("dtconfig.json").exists()
    {
        bail!(
            "Invalid basePath '{}': must be a directory containing libfekit.so, config.json, and dtconfig.json",
            cli.base_path.display()
        );
    }

    let mut cfg = QSignConfig::load(&cli.base_path.join("config.json"))?;
    if cli.debug {
        cfg.unidbg.debug = true;
    }
    if let Some(p) = cli.port {
        cfg.server.port = p;
    }

    let assets = SharedVmAssets::load(runtime_dir, cli.base_path.clone(), &cfg)?;

    if cli.backend == Backend::Unicorn && cli.native_loader.is_some() {
        bail!("--native-loader requires --backend=auto or --backend=native");
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
    if cli.backend == Backend::Native || cli.native_loader.is_some() {
        bail!("The native backend requires ARM64 Linux");
    }
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    {
        if cli.native_probe {
            let loader = cli.native_loader.as_deref().unwrap();
            native::configure_loader(loader, &assets.runtime_lib_dir)?;
            QSecVm::new_native(loader, &assets, sample_env(&cfg))?;
            return Ok(());
        }
        if let Some(uin) = cli.native_worker {
            let loader = cli.native_loader.unwrap();
            native::configure_loader(&loader, &assets.runtime_lib_dir)?;
            let mgr = SessionManager::new_native_worker(cfg, assets, loader);
            return server::native_worker::run_worker(mgr, uin);
        }
        let loader = if let Some(path) = &cli.native_loader {
            if !path.is_file() {
                bail!("Native loader {} is not a file", path.display());
            }
            Some(std::path::absolute(path)?)
        } else if cli.backend != Backend::Unicorn {
            native::find_loader(&assets, cli.backend == Backend::Native, cli.debug)?
        } else {
            None
        };
        if let Some(loader) = loader {
            println!("Backend = native ARM64 ({})", loader.display());
            if cli.smoke_test {
                native::configure_loader(&loader, &assets.runtime_lib_dir)?;
                let start = Instant::now();
                let vm = QSecVm::new_native(&loader, &assets, sample_env(&cfg))?;
                return run_smoke_test(&cfg, vm, start);
            }
            cfg.share_token = false;
            return server::native_worker::run_server(SessionManager::new(cfg, assets), loader);
        }
    }

    println!("Backend = Unicorn");
    println!("FEBound sum = {}", assets.febound.checksum());
    println!(
        "Load Package = {} (version={} code={} qua={})",
        cfg.protocol.package_name, cfg.protocol.version, cfg.protocol.code, cfg.protocol.qua
    );

    if cli.smoke_test {
        let start = Instant::now();
        let vm = QSecVm::new(&assets, sample_env(&cfg))?;
        return run_smoke_test(&cfg, vm, start);
    }

    let mgr = SessionManager::new(cfg, assets);
    server::run_server(mgr)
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

fn run_smoke_test(cfg: &QSignConfig, mut vm: QSecVm, start: Instant) -> Result<()> {
    println!("[smoke] Runtime + JNI_OnLoad: {:?}", start.elapsed());

    let t1 = Instant::now();
    vm.init_fekit()?;
    println!("[smoke] FEKit.init: {:?}", t1.elapsed());

    let payload = [0x02u8, 0x03, 0x48, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    let t2 = Instant::now();
    let res1 = api::get_sign(&mut vm, &cfg.protocol.qua, "wtlogin.login", &payload, 2333, "114514")?;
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
            &cfg.protocol.qua,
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
        let config = QSignConfig::load(Path::new("txlib/9.x-template/config.json")).unwrap();
        assert!(config.protocol.version.starts_with("9."));
        assert_eq!(config.device.sdk_int, 33);
        assert!(config.unidbg.white_mode);
        assert!(!config.protocol.cmd_whitelist.is_empty());
    }

    #[test]
    #[ignore = "requires the local QQ 9.3.90 fixture"]
    fn test_vm_sign_and_energy() {
        let base_path = PathBuf::from(DEFAULT_BASE_PATH);
        let cfg = QSignConfig::load(&base_path.join("config.json")).unwrap();
        let runtime_dir = QSecVm::resolve_runtime_dir(None);
        let assets = SharedVmAssets::load(runtime_dir, base_path, &cfg).unwrap();
        let env_data = EnvData::from_config(
            &cfg,
            114514,
            "a1b2c3d4e5f60708".into(),
            "abcdabcdabcdabcdabcdabcdabcdabcd".into(),
            "0123456789abcdef0123456789abcdef0123".into(),
            None,
            None,
            None,
        );
        let mut vm = QSecVm::new(&assets, env_data).unwrap();
        vm.init_fekit().unwrap();

        let sign = api::get_sign(
            &mut vm,
            &cfg.protocol.qua,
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
            .find(|packet| packet.cmd == "trpc.o3.report.Report.SsoReport" && packet.callback_id == 0)
            .expect("first sign should collect its report callback");
        let body = hex::decode(&report.body).unwrap();
        assert!(body.windows(b"./libfekit.so".len()).any(|field| field == b"./libfekit.so"));

        let energy = api::dandelion_energy(&mut vm, "810_9", &[1u8; 32]).unwrap();
        assert!(!energy.is_empty());
    }
}
