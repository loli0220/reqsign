use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub workers: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 8080,
            workers: std::thread::available_parallelism()
                .map(|n| (n.get() * 2).max(8))
                .unwrap_or(16),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtocolConfig {
    pub qua: String,
    pub version: String,
    pub code: String,
    #[serde(default = "default_package_name")]
    pub package_name: String,
    /// FEKit report version passed to ChannelManager.initReport (e.g. "6.100.248")
    #[serde(default = "default_fe_version")]
    pub fe_version: String,
    /// APK signing certificate MD5 (uppercase hex)
    #[serde(default = "default_apk_sig_md5")]
    pub apk_signature_md5: String,
    /// Optional O3 command whitelist override for newer QQ versions
    #[serde(default)]
    pub cmd_whitelist: Vec<String>,
    /// QQ protocol AppId (e.g. 16 for Android QQ, 1600001615/1600001604/1600001602 for PC QQNT)
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub app_id: u32,
    /// Primary SubAppId extracted from APK `assets/appid.ini` or PC `package.json`
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub sub_id: u32,
    /// Android Pad SubAppId extracted from APK `assets/appid.ini` when present
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub pad_sub_id: u32,
    /// WtLogin SDK version extracted from APK DEX (e.g. "6.0.0.2591") or PC ("nt.wtlogin.0.0.1")
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sdk_ver: String,
    /// Package build timestamp (Unix seconds) extracted from APK metadata when available
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub build_time: i64,
    /// Build revision string extracted from APK `assets/revision.txt` when present
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub revision: String,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn default_package_name() -> String {
    "com.tencent.mobileqq".to_string()
}

pub(crate) fn default_fe_version() -> String {
    "6.100.248".to_string()
}

fn default_apk_sig_md5() -> String {
    "90721E0B3A587F77503B6ABEDD960C2E".to_string()
}

/// Android device profile for QQ 9.x Dtc, QSecEst, and ChannelManager.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceConfig {
    #[serde(default = "default_brand")]
    pub brand: String,
    #[serde(default = "default_model")]
    pub model: String,
    #[serde(default = "default_device")]
    pub device: String,
    #[serde(default = "default_board")]
    pub board: String,
    #[serde(default = "default_manufacturer")]
    pub manufacturer: String,
    #[serde(default = "default_hardware")]
    pub hardware: String,
    #[serde(default = "default_android_os")]
    pub android_os: String,
    #[serde(default = "default_sdk_int")]
    pub sdk_int: i32,
    #[serde(default = "default_target_sdk")]
    pub target_sdk: i32,
    #[serde(default = "default_build_id")]
    pub build_id: String,
    #[serde(default = "default_incremental")]
    pub incremental: String,
    #[serde(default = "default_security_patch")]
    pub security_patch: String,
    #[serde(default = "default_fingerprint")]
    pub fingerprint: String,
    #[serde(default = "default_screen_size")]
    pub screen_size: String,
    #[serde(default = "default_density")]
    pub density: String,
    #[serde(default = "default_font_dpi")]
    pub font_dpi: String,
    #[serde(default)]
    pub oaid: String,
}

/// Optional per-session device metadata supplied by a client (e.g. `POST /api/v1/instances/{name}/sessions`).
/// Unspecified fields fall back to the backend's configured defaults.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeviceOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware: Option<String>,
    #[serde(default, alias = "os_version", skip_serializing_if = "Option::is_none")]
    pub android_os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk_int: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sdk: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incremental: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_patch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_size: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub density: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub font_dpi: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oaid: Option<String>,
    /// Optional Apple hardware model identifier (e.g. `"D73AP"` for iPhone 14 Pro / `"D83AP"` for iPhone 15 Pro).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hw_model: Option<String>,
    /// Optional OS build string (e.g. `"21G93"` on iOS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_build: Option<String>,
}

impl DeviceOverride {
    pub fn apply_to_android(&self, dst: &mut DeviceConfig) {
        fn set_nonempty(src: &Option<String>, dst: &mut String) {
            if let Some(v) = src.as_deref().filter(|s| !s.is_empty()) {
                *dst = v.to_string();
            }
        }
        set_nonempty(&self.brand, &mut dst.brand);
        set_nonempty(&self.manufacturer, &mut dst.manufacturer);
        set_nonempty(&self.model, &mut dst.model);
        set_nonempty(&self.device, &mut dst.device);
        set_nonempty(&self.board, &mut dst.board);
        set_nonempty(&self.hardware, &mut dst.hardware);
        set_nonempty(&self.android_os, &mut dst.android_os);
        if let Some(v) = self.sdk_int.filter(|&n| n > 0) {
            dst.sdk_int = v;
        }
        if let Some(v) = self.target_sdk.filter(|&n| n > 0) {
            dst.target_sdk = v;
        }
        set_nonempty(&self.build_id, &mut dst.build_id);
        set_nonempty(&self.incremental, &mut dst.incremental);
        set_nonempty(&self.security_patch, &mut dst.security_patch);
        set_nonempty(&self.fingerprint, &mut dst.fingerprint);
        set_nonempty(&self.screen_size, &mut dst.screen_size);
        set_nonempty(&self.density, &mut dst.density);
        set_nonempty(&self.font_dpi, &mut dst.font_dpi);
        if let Some(v) = &self.oaid {
            dst.oaid = v.clone();
        }
    }
}

impl Default for DeviceConfig {
    fn default() -> Self {
        Self {
            brand: default_brand(),
            model: default_model(),
            device: default_device(),
            board: default_board(),
            manufacturer: default_manufacturer(),
            hardware: default_hardware(),
            android_os: default_android_os(),
            sdk_int: default_sdk_int(),
            target_sdk: default_target_sdk(),
            build_id: default_build_id(),
            incremental: default_incremental(),
            security_patch: default_security_patch(),
            fingerprint: default_fingerprint(),
            screen_size: default_screen_size(),
            density: default_density(),
            font_dpi: default_font_dpi(),
            oaid: String::new(),
        }
    }
}

fn default_brand() -> String {
    "Redmi".into()
}
fn default_model() -> String {
    "23013RK75C".into()
}
fn default_device() -> String {
    "mondrian".into()
}
fn default_board() -> String {
    "taro".into()
}
fn default_manufacturer() -> String {
    "Xiaomi".into()
}
fn default_hardware() -> String {
    "qcom".into()
}
fn default_android_os() -> String {
    "12".into()
}
fn default_sdk_int() -> i32 {
    31
}
fn default_target_sdk() -> i32 {
    30
}
fn default_build_id() -> String {
    "TKQ1.220905.001".into()
}
fn default_incremental() -> String {
    "V14.0.18.0.TMNCNXM".into()
}
fn default_security_patch() -> String {
    "2023-07-01".into()
}
fn default_fingerprint() -> String {
    "Redmi/mondrian/mondrian:12/TKQ1.220905.001/V14.0.18.0.TMNCNXM:user/release-keys".into()
}
fn default_screen_size() -> String {
    "[1440,3200]".into()
}
fn default_density() -> String {
    "3.5".into()
}
fn default_font_dpi() -> String {
    "3.5".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmulatorConfig {
    /// Enable the QQ 9.x JNI class whitelist.
    #[serde(default = "default_true")]
    pub white_mode: bool,
    /// Optional additional .so libraries to preload before libfekit.so
    #[serde(default)]
    pub extra_libs: Vec<String>,
}

impl Default for EmulatorConfig {
    fn default() -> Self {
        Self {
            white_mode: true,
            extra_libs: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    pub level: log::LevelFilter,
    pub format: LogFormat,
    pub file: Option<PathBuf>,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: log::LevelFilter::Info,
            format: LogFormat::Text,
            file: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceConfig {
    pub server: ServerConfig,
    pub log: LogConfig,
    pub key: String,
    pub auto_register: bool,
    pub black_list: Vec<i64>,
    pub white_list: Vec<i64>,
    /// Maximum concurrent account sessions per desktop or iOS instance.
    pub count: usize,
    /// Maximum queued signing requests per account on emulated desktop or iOS instances.
    pub max_queue: usize,
    pub debug: bool,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            log: LogConfig::default(),
            key: String::new(),
            auto_register: true,
            black_list: Vec::new(),
            white_list: Vec::new(),
            count: 4,
            max_queue: 32,
            debug: false,
        }
    }
}

impl ServiceConfig {
    pub fn resolve_key(
        &mut self,
        cli_key: Option<String>,
        env_key: Option<OsString>,
    ) -> Result<()> {
        if let Some(key) = cli_key {
            validate_secret_token(&key, "--key")?;
            self.key = key;
        } else if let Some(key) = env_key {
            let key = key
                .into_string()
                .ok()
                .context("REQSIGN_KEY is not valid UTF-8")?;
            validate_secret_token(&key, "REQSIGN_KEY")?;
            self.key = key;
        } else if !self.key.is_empty() {
            validate_secret_token(&self.key, "key")?;
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.server.port == 0 {
            bail!("Port is out of range (must be 1..=65535)");
        }
        if self.count == 0 {
            bail!("count must be >= 1");
        }
        if let Some(file) = &self.log.file
            && file.as_os_str().is_empty()
        {
            bail!("log.file must not be empty");
        }
        Ok(())
    }

    pub(crate) fn account_policy(&self) -> AccountPolicy {
        AccountPolicy {
            blacklist: self.black_list.iter().copied().collect(),
            whitelist: self.white_list.iter().copied().collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountDenial {
    Blacklisted,
    NotWhitelisted,
}

impl std::fmt::Display for AccountDenial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Blacklisted => f.write_str("Blacklist uin."),
            Self::NotWhitelisted => f.write_str("Uin is not in the whitelist."),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct AccountPolicy {
    blacklist: HashSet<i64>,
    whitelist: HashSet<i64>,
}

impl AccountPolicy {
    pub(crate) fn check(&self, uin: i64) -> Result<(), AccountDenial> {
        if self.blacklist.contains(&uin) {
            return Err(AccountDenial::Blacklisted);
        }
        if !self.whitelist.is_empty() && !self.whitelist.contains(&uin) {
            return Err(AccountDenial::NotWhitelisted);
        }
        Ok(())
    }
}

pub(crate) fn validate_secret_token(token: &str, source: &str) -> Result<()> {
    if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
        bail!(
            "Invalid secret key in {source} (must be non-empty printable ASCII without whitespace)"
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QqConfig {
    pub protocol: ProtocolConfig,
    #[serde(default)]
    pub device: DeviceConfig,
    #[serde(default)]
    pub emulator: EmulatorConfig,
}

impl QqConfig {
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let config: Self = read_toml(path)?;
        config.validate()?;
        Ok(config)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if !self.protocol.version.starts_with("9.") {
            bail!(
                "Unsupported QQ version '{}'. Set protocol.version to a QQ 9.x version.",
                self.protocol.version
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QSignConfig {
    pub service: ServiceConfig,
    pub qq: QqConfig,
}

pub(crate) fn read_toml<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read config {}", path.display()))?;
    toml::from_str(&text).map_err(|error| {
        let line = error.span().map_or(1, |span| {
            text.bytes()
                .take(span.start)
                .filter(|&byte| byte == b'\n')
                .count()
                + 1
        });
        anyhow::anyhow!(
            "Parse TOML config {} at line {line}: {}",
            path.display(),
            error.message()
        )
    })
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServiceFile {
    #[serde(flatten)]
    pub service: ServiceConfig,
    #[serde(default)]
    packages: Vec<PathBuf>,
    #[serde(default)]
    pub instances: Vec<InstanceConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InstanceConfig {
    #[serde(default)]
    pub name: String,
    pub package: PathBuf,
    /// iOS device family (`"both"` by default, `"iphone"`, or `"ipad"`).
    pub device: Option<String>,
    /// Optional desktop or iOS QUA. With an installer it must match the package.
    pub qua: Option<String>,
    pub qq_config: Option<PathBuf>,
    pub dtconfig: Option<PathBuf>,
}

impl InstanceConfig {
    pub(crate) fn new(package: PathBuf) -> Self {
        Self {
            name: String::new(),
            package,
            device: None,
            qua: None,
            qq_config: None,
            dtconfig: None,
        }
    }

    pub(crate) fn detect_source(&self) -> Result<crate::package::Source> {
        use crate::package::Source;

        let source = Source::detect(&self.package)?;
        let name = &self.name;
        if self.dtconfig.is_some() && !matches!(source, Source::Apk) {
            bail!("Instance {name:?}: `dtconfig` requires an APK");
        }
        if self.qq_config.is_some() && !matches!(source, Source::Apk | Source::AndroidDir) {
            bail!("Instance {name:?}: `qq_config` only applies to Android assets");
        }
        if self.device.is_some() && !matches!(source, Source::Ios) {
            bail!("Instance {name:?}: `device` only applies to iOS assets");
        }
        if self.qua.is_some() && matches!(source, Source::Apk | Source::AndroidDir) {
            bail!("Instance {name:?}: `qua` only applies to desktop and iOS assets");
        }
        Ok(source)
    }
}

impl ServiceFile {
    pub(crate) fn load(path: Option<&Path>) -> Result<Self> {
        let global = Path::new("config.toml");
        let path = match path {
            Some(path) => path,
            None if global.try_exists()? => global,
            None => return Ok(Self::default()),
        };
        let file: Self = read_toml(path)?;
        let base = path.parent().unwrap_or(Path::new(""));
        file.validate_and_resolve(base, &path.display().to_string())
    }

    fn validate_and_resolve(mut self, base: &Path, source_label: &str) -> Result<Self> {
        if let Some(file) = &mut self.service.log.file {
            if file.as_os_str().is_empty() {
                bail!("log.file must not be empty in {source_label}");
            }
            *file = base.join(&*file);
        }
        self.instances
            .extend(self.packages.drain(..).map(InstanceConfig::new));
        let mut names = HashSet::new();
        for instance in &mut self.instances {
            let name = &instance.name;
            if matches!(name.as_str(), "." | "..")
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            {
                bail!("Invalid instance name {name:?} in {source_label}");
            }
            if !name.is_empty() && !names.insert(name) {
                bail!("Duplicate instance name {name:?} in {source_label}");
            }
            if instance.package.as_os_str().is_empty() {
                bail!("Instance {name:?}: `package` must not be empty");
            }
            instance.package = base.join(&instance.package);
            for asset in [&mut instance.qq_config, &mut instance.dtconfig]
                .into_iter()
                .flatten()
            {
                *asset = base.join(&*asset);
            }
        }
        Ok(self)
    }
}

#[derive(Debug, Clone)]
pub struct EnvData {
    pub uin: i64,
    pub android_id: String,
    pub guid: String,
    pub qimei36: String,
    pub qua: String,
    pub version: String,
    pub code: String,
    pub package_name: String,
    pub o3did: String,
    pub seed: String,
    pub device: DeviceConfig,
    pub fe_version: String,
    pub apk_signature_md5: String,
}

impl EnvData {
    #[allow(clippy::too_many_arguments)]
    pub fn from_config(
        cfg: &QSignConfig,
        uin: i64,
        android_id: String,
        guid: String,
        qimei36: String,
        qua: Option<String>,
        version: Option<String>,
        code: Option<String>,
    ) -> Self {
        Self {
            uin,
            android_id: android_id.to_lowercase(),
            guid: guid.to_lowercase(),
            qimei36: qimei36.to_lowercase(),
            qua: qua
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| cfg.qq.protocol.qua.clone()),
            version: version
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| cfg.qq.protocol.version.clone()),
            code: code
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| cfg.qq.protocol.code.clone()),
            package_name: cfg.qq.protocol.package_name.clone(),
            o3did: String::new(),
            seed: String::new(),
            device: cfg.qq.device.clone(),
            fe_version: cfg.qq.protocol.fe_version.clone(),
            apk_signature_md5: cfg.qq.protocol.apk_signature_md5.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omitted_service_fields_use_rust_defaults() {
        let defaults = ServiceConfig::default();
        let parsed: ServiceFile = toml::from_str("").unwrap();
        assert_eq!(
            serde_json::to_value(&parsed.service).unwrap(),
            serde_json::to_value(&defaults).unwrap()
        );

        let parsed: ServiceFile = toml::from_str("[server]\nport = 8081").unwrap();
        assert_eq!(parsed.service.server.host, defaults.server.host);
        assert_eq!(parsed.service.server.workers, defaults.server.workers);
        assert_eq!(parsed.service.server.port, 8081);
    }

    #[test]
    fn account_lists_apply_blacklist_first() {
        let configured: ServiceConfig =
            toml::from_str("white_list = [10, 20, 20]\nblack_list = [20, 30]").unwrap();
        let policy = configured.account_policy();
        assert_eq!(policy.check(10), Ok(()));
        assert_eq!(policy.check(20), Err(AccountDenial::Blacklisted));
        assert_eq!(policy.check(30), Err(AccountDenial::Blacklisted));
        assert_eq!(policy.check(40), Err(AccountDenial::NotWhitelisted));

        assert_eq!(ServiceConfig::default().account_policy().check(20), Ok(()));
    }

    #[test]
    fn resolve_key_uses_cli_then_reqsign_key_then_config() {
        for (cli, env, literal, expected) in [
            (Some("cli-key"), Some("env-key"), "config-key", "cli-key"),
            (None, Some("env-key"), "config-key", "env-key"),
            (None, None, "config-key", "config-key"),
            (None, None, "", ""),
        ] {
            let mut config = ServiceConfig {
                key: literal.into(),
                ..ServiceConfig::default()
            };
            config
                .resolve_key(cli.map(String::from), env.map(OsString::from))
                .unwrap();
            assert_eq!(config.key, expected);
        }

        for bad in ["", "has space", "has\nnewline", "has\ttab"] {
            let mut config = ServiceConfig {
                key: "config-key".into(),
                ..ServiceConfig::default()
            };
            assert!(config.resolve_key(Some(bad.into()), None).is_err());
            let error = config.resolve_key(None, Some(bad.into())).unwrap_err();
            assert!(error.to_string().contains("REQSIGN_KEY"));
        }
    }

    #[test]
    fn service_file_resolves_package_paths_and_overrides() {
        let raw = r#"
key = "top-secret"
packages = ["QQ.apk", "QQ.dmg"]
auto_register = false
white_list = [10]

[server]
port = 8081

[[instances]]
package = "com.tencent.mqq_9.3.95.ipa"
name = "ios"
device = "iphone"

[[instances]]
package = "packages/QQ_9.3.95.apk"
qq_config = "qq.toml"
dtconfig = "dtconfig.json"
"#;
        let file = toml::from_str::<ServiceFile>(raw)
            .unwrap()
            .validate_and_resolve(Path::new("/srv/reqsign"), "test.toml")
            .unwrap();
        assert_eq!(file.service.key, "top-secret");
        assert!(!file.service.auto_register);
        assert_eq!(file.service.white_list, [10]);
        assert_eq!(file.service.server.port, 8081);
        let paths: Vec<_> = file.instances.iter().map(|i| i.package.as_path()).collect();
        assert_eq!(
            paths,
            [
                Path::new("/srv/reqsign/com.tencent.mqq_9.3.95.ipa"),
                Path::new("/srv/reqsign/packages/QQ_9.3.95.apk"),
                Path::new("/srv/reqsign/QQ.apk"),
                Path::new("/srv/reqsign/QQ.dmg"),
            ]
        );
        assert_eq!(file.instances[0].device.as_deref(), Some("iphone"));
        assert_eq!(
            file.instances[1].qq_config.as_deref(),
            Some(Path::new("/srv/reqsign/qq.toml"))
        );
        assert_eq!(
            file.instances[1].dtconfig.as_deref(),
            Some(Path::new("/srv/reqsign/dtconfig.json"))
        );
    }

    #[test]
    fn service_file_rejects_removed_and_unknown_fields() {
        for (field, value) in [
            ("key_env", "'OLD_KEY'"),
            ("share_token", "true"),
            ("autoRegister", "false"),
            ("whiteList", "[10]"),
            ("blackList", "[10]"),
            ("pc_sign", "{}"),
            ("mac_sign", "{}"),
        ] {
            let config = format!("{field} = {value}");
            let error = toml::from_str::<ServiceFile>(&config).err().unwrap();
            assert!(
                error
                    .message()
                    .contains(&format!("unknown field `{field}`")),
                "{error}"
            );
        }
        for (field, value) in [
            ("apk", "'QQ.apk'"),
            ("ipa", "'QQ.ipa'"),
            ("base_path", "'txlib'"),
            ("installer", "'QQ.exe'"),
            ("wrapper", "'wrapper.node'"),
            ("url", "'https://sign.example.com/sign'"),
            ("token_env", "'REMOTE_SIGN_TOKEN'"),
            ("api", "'lagrange_v2'"),
        ] {
            let config = format!("[[instances]]\npackage = 'QQ.apk'\n{field} = {value}");
            let error = toml::from_str::<ServiceFile>(&config).err().unwrap();
            assert!(
                error
                    .message()
                    .contains(&format!("unknown field `{field}`")),
                "{error}"
            );
        }

        assert!(toml::from_str::<ServiceFile>("[[instances]]\nname = 'test'").is_err());
        let duplicate = r#"
[[instances]]
name = "dup"
package = "QQ.apk"
[[instances]]
name = "dup"
package = "QQ.ipa"
"#;
        let parsed: ServiceFile = toml::from_str(duplicate).unwrap();
        assert!(
            parsed
                .validate_and_resolve(Path::new("."), "test.toml")
                .is_err()
        );
    }

    #[test]
    fn log_config_parses_resolves_and_validates() {
        let raw = r#"
[log]
level = "debug"
format = "json"
file = "logs/reqsign.log"
"#;
        let parsed: ServiceFile = toml::from_str(raw).unwrap();
        let resolved = parsed
            .validate_and_resolve(Path::new("/srv/reqsign"), "config.toml")
            .unwrap();
        resolved.service.validate().unwrap();
        let log = &resolved.service.log;
        assert_eq!(log.level, log::LevelFilter::Debug);
        assert_eq!(log.format, LogFormat::Json);
        assert_eq!(
            log.file.as_deref(),
            Some(Path::new("/srv/reqsign/logs/reqsign.log"))
        );

        let empty_file: ServiceFile = toml::from_str("[log]\nfile = ''").unwrap();
        assert!(
            empty_file
                .validate_and_resolve(Path::new("/srv/reqsign"), "config.toml")
                .is_err()
        );
        for (field, value) in [
            ("color", "'never'"),
            ("filter", "'access=off'"),
            ("stderr", "false"),
            ("access", "false"),
            ("health", "true"),
            ("slow_ms", "10"),
            ("max_size_mb", "100"),
            ("max_files", "3"),
        ] {
            let raw = format!("[log]\n{field} = {value}");
            let error = toml::from_str::<ServiceFile>(&raw).err().unwrap();
            assert!(
                error
                    .message()
                    .contains(&format!("unknown field `{field}`")),
                "{error}"
            );
        }
    }
}
