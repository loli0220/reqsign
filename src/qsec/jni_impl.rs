use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::config::{DeviceConfig, EnvData};
use crate::crypto::febound::FeBound;
use crate::crypto::hex;
use crate::crypto::self_base64;
use crate::emu::jni::{DvmObject, JniBridge, JniHandle, JniState, JniValue};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoPacket {
    pub cmd: String,
    pub body: String,
    #[serde(rename = "callbackId", alias = "callback_id")]
    pub callback_id: i64,
}

fn next_callback_handle() -> i64 {
    // Each process has its own sequence. Leave room for increments within the JS integer range.
    static NEXT: LazyLock<AtomicI64> =
        LazyLock::new(|| AtomicI64::new(fastrand::i64((1_i64 << 52)..(3_i64 << 51))));
    NEXT.fetch_add(1, Ordering::Relaxed)
}

struct PendingCallback {
    uin: i64,
    sdk_id: i64,
    command: String,
}

#[derive(Default)]
pub(crate) struct CallbackHandles(HashMap<i64, PendingCallback>);

impl CallbackHandles {
    pub(crate) fn publish(&mut self, uin: i64, packets: &mut [SsoPacket]) {
        for packet in packets {
            if packet.callback_id >= 0 {
                let id = next_callback_handle();
                self.0.insert(
                    id,
                    PendingCallback {
                        uin,
                        sdk_id: packet.callback_id,
                        command: packet.cmd.clone(),
                    },
                );
                packet.callback_id = id;
            }
        }
    }

    pub(crate) fn owner(&self, id: i64) -> Option<i64> {
        self.0.get(&id).map(|pending| pending.uin)
    }

    pub(crate) fn take(&mut self, uin: i64, id: i64, command: &str) -> Option<i64> {
        let pending = self.0.get(&id)?;
        if pending.uin != uin || pending.command != command {
            return None;
        }
        self.0.remove(&id).map(|pending| pending.sdk_id)
    }

    pub(crate) fn clear_account(&mut self, uin: i64) {
        self.0.retain(|_, pending| pending.uin != uin);
    }
}

#[cfg(test)]
mod callback_tests {
    use super::*;

    #[test]
    fn callback_handles_follow_their_account_and_runtime_generation() {
        let packet = |id| SsoPacket {
            cmd: "test.callback".into(),
            body: String::new(),
            callback_id: id,
        };
        let mut handles = CallbackHandles::default();
        let mut first = [packet(5), packet(-1)];
        let mut second = [packet(5)];
        handles.publish(10, &mut first);
        handles.publish(20, &mut second);
        let first_id = first[0].callback_id;
        let second_id = second[0].callback_id;
        assert_ne!(first_id, second_id);
        assert_eq!(first[1].callback_id, -1);
        assert!(first_id < (1_i64 << 53));
        assert_eq!(handles.owner(first_id), Some(10));
        assert_eq!(handles.take(20, first_id, "test.callback"), None);
        assert_eq!(handles.take(20, second_id, "other.command"), None);
        assert_eq!(handles.take(20, second_id, "test.callback"), Some(5));
        assert_eq!(handles.take(20, second_id, "test.callback"), None);
        handles.clear_account(10);
        assert_eq!(handles.owner(first_id), None);
        let mut renewed = [packet(5)];
        handles.publish(10, &mut renewed);
        assert_ne!(renewed[0].callback_id, first_id);
        assert_eq!(handles.take(10, first_id, "test.callback"), None);
        assert_eq!(
            handles.take(10, renewed[0].callback_id, "test.callback"),
            Some(5)
        );
    }
}

#[derive(Debug, Clone, Default)]
pub struct SignResult {
    pub sign: Vec<u8>,
    pub extra: Vec<u8>,
    pub token: Vec<u8>,
}

pub struct QSecJni {
    pub env_data: EnvData,
    pub febound: Arc<FeBound>,
    pub uin: String,
    pub guid: String,
    pub qimei36: String,
    pub o3did: String,
    pub seed: String,
    pub est_data: Option<Vec<u8>>,
    pub packets: Vec<SsoPacket>,
    pub mmkv: HashMap<String, String>,
    mmkv_bytes: HashMap<String, Vec<u8>>,
    pub sign_results: HashMap<JniHandle, SignResult>,
    pub list_objects: HashMap<JniHandle, Vec<JniHandle>>,
    pub white_mode: bool,
    pub whitelist_classes: HashSet<String>,
    pub start_instant: Instant,
    pub install_time_ms: u64,
    pub deep_sleep_stopped: bool,
    pub device_uuid: String,
    pub debug: bool,
}

impl QSecJni {
    pub fn new(
        env_data: EnvData,
        febound: Arc<FeBound>,
        white_mode: bool,
        debug: bool,
        default_cmd_whitelist: Vec<String>,
    ) -> Self {
        let uin = env_data.uin.to_string();
        let guid = env_data.guid.to_lowercase();
        let qimei36 = env_data.qimei36.to_lowercase();
        let o3did = env_data.o3did.clone();
        let seed = env_data.seed.clone();

        let mut mmkv = HashMap::new();
        mmkv.insert("o3_switch_Xwid".into(), "1".into());
        mmkv.insert("o3_xwid_switch".into(), "1".into());
        mmkv.insert("kO3SecSwitchKey".into(), "1".into());
        if !default_cmd_whitelist.is_empty() {
            mmkv.insert("kO3WhiteCmdListKey".into(), default_cmd_whitelist.join(","));
        }

        let device_uuid = format!(
            "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
            fastrand::u32(..),
            fastrand::u16(..),
            fastrand::u16(..) & 0x0FFF,
            (fastrand::u16(..) & 0x3FFF) | 0x8000,
            fastrand::u64(..) & 0xFFFF_FFFF_FFFF
        );

        let whitelist_classes: HashSet<String> = [
            // Core Android / Java classes
            "android/os/Build$VERSION",
            "android/os/Build",
            "android/content/pm/ApplicationInfo",
            "android/content/pm/PackageManager",
            "android/content/pm/PackageInfo",
            "android/content/Context",
            "android/content/ContentResolver",
            "android/content/Intent",
            "android/provider/Settings$System",
            "android/provider/Settings$Secure",
            "java/lang/String",
            "java/lang/ClassLoader",
            "java/lang/Class",
            "java/lang/Thread",
            "java/lang/StackTraceElement",
            "java/lang/Integer",
            "java/lang/Long",
            "java/lang/Boolean",
            "java/lang/Object",
            "java/lang/Throwable",
            "java/io/File",
            "java/util/List",
            "java/util/ArrayList",
            "java/util/HashMap",
            "java/util/Map",
            // QQ 9.x FEKit / QSec / DT / Channel / Sign classes
            "com/tencent/mobileqq/fe/IFEKitLog",
            "com/tencent/mobileqq/fe/EventCallback",
            "com/tencent/mobileqq/fe/FEKit",
            "com/tencent/mobileqq/fe/utils/DeepSleepDetector",
            "com/tencent/mobileqq/channel/ChannelProxy",
            "com/tencent/mobileqq/channel/ChannelManager",
            "com/tencent/mobileqq/qsec/qsecurity/QSec",
            "com/tencent/mobileqq/qsec/qsecurity/QSecConfig",
            "com/tencent/mobileqq/qsec/qsecest/QsecEst",
            "com/tencent/mobileqq/qsec/qsecdandelionsdk/Dandelion",
            "com/tencent/mobileqq/qsec/qsecprotocol/ByteData",
            "com/tencent/mobileqq/qsec/qseccodec/SecCipher",
            "com/tencent/mobileqq/qsec/qseccodec/SecCipher$SecInfo",
            "com/tencent/qqprotect/qsec/QSecFramework",
            "com/tencent/mobileqq/sign/QQSecuritySign",
            "com/tencent/mobileqq/sign/QQSecuritySign$SignResult",
            "com/tencent/mobileqq/dt/Dtn",
            "com/tencent/mobileqq/dt/app/Dtc",
            "com/tencent/mobileqq/dt/app/Dte",
            "com/tencent/mobileqq/dt/model/FEBound",
            "com/tencent/secprotocol/ByteData",
            "com/tencent/secprotocol/t/s",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        // Stable past install timestamp (7..37 days ago) instead of drifting `now - 10s`.
        let install_offset_ms = (7 + fastrand::u64(..30)) * 86_400_000 + fastrand::u64(..86_400_000);
        let install_time_ms = now_ms.saturating_sub(install_offset_ms);

        Self {
            env_data,
            febound,
            uin,
            guid,
            qimei36,
            o3did,
            seed,
            est_data: None,
            packets: Vec::new(),
            mmkv,
            mmkv_bytes: HashMap::new(),
            sign_results: HashMap::new(),
            list_objects: HashMap::new(),
            white_mode,
            whitelist_classes,
            start_instant: Instant::now(),
            install_time_ms,
            deep_sleep_stopped: false,
            device_uuid,
            debug,
        }
    }

    fn prop_value(&self, key: &str) -> String {
        let d = &self.env_data.device;
        match key {
            "ro.build.id" => d.build_id.clone(),
            "ro.build.display.id" => format!("{} test-keys", d.build_id),
            "ro.product.device" | "ro.product.name" => d.device.clone(),
            "ro.product.board" => d.board.clone(),
            "ro.product.manufacturer" => d.manufacturer.clone(),
            "ro.product.brand" => d.brand.clone(),
            "ro.product.model" => d.model.clone(),
            "ro.bootloader" => "unknown".into(),
            "persist.sys.timezone" => "Asia/Shanghai".into(),
            "ro.hardware" | "ro.board.platform" => d.hardware.clone(),
            "ro.product.cpu.abi" => "arm64-v8a".into(),
            "ro.product.cpu.abilist" => "arm64-v8a,armeabi-v7a,armeabi".into(),
            "ro.product.cpu.abilist64" => "arm64-v8a".into(),
            "ro.product.cpu.abilist32" => "armeabi-v7a,armeabi".into(),
            "ro.build.version.incremental" => d.incremental.clone(),
            "ro.build.version.release" => d.android_os.clone(),
            "ro.build.version.sdk" => d.sdk_int.to_string(),
            "ro.build.version.base_os"
            | "ro.boot.container"
            | "ro.vendor.build.fingerprint"
            | "ro.build.expect.bootloader"
            | "ro.build.expect.baseband"
            | "ro.build.user"
            | "ro.dalvik.vm.native.bridge" => String::new(),
            "ro.build.fingerprint" => d.fingerprint.clone(),
            "ro.build.version.security_patch" => d.security_patch.clone(),
            "ro.build.version.preview_sdk" => "0".into(),
            "ro.build.version.codename" | "ro.build.version.all_codenames" => "REL".into(),
            "ro.build.type" => "user".into(),
            "ro.build.tags" => "release-keys".into(),
            "ro.treble.enabled" => "true".into(),
            "ro.build.date.utc" => "1688169600".into(),
            "ro.build.host" => "build".into(),
            "net.bt.name" => "Android".into(),
            "ro.build.characteristics" => "default".into(),
            "ro.build.description" => format!(
                "{}-user {} {} release-keys",
                d.device, d.android_os, d.build_id
            ),
            "ro.product.locale" => "zh-CN".into(),
            "ro.build.flavor" => "full_miui_64-user".into(),
            "ro.config.ringtone" => "Ring_Synth_04.ogg".into(),
            "ro.sf.lcd_density" => "440".into(),
            "ro.boot.verifiedbootstate" => "green".into(),
            "ro.boot.flash.locked" => "1".into(),
            "ro.debuggable" => "0".into(),
            "ro.secure" => "1".into(),
            "init.svc.adbd" => "stopped".into(),
            _ => {
                if self.debug {
                    log::debug!(target: "qsec::jni", "Unknown getPropSafe key {key:?}");
                }
                String::new()
            }
        }
    }

    fn mmkv_get(&self, key: &str) -> String {
        if let Some(v) = self.mmkv.get(key) {
            return v.clone();
        }
        let d = &self.env_data.device;
        match key {
            k if k.starts_with("TuringRiskID-TuringCache-") => String::new(),
            "o3_switch_Xwid" | "o3_xwid_switch" | "kO3SecSwitchKey" => "1".into(),
            "kO3WhiteCmdListKey" => String::new(),
            "DeviceToken-oaid-V001" => d.oaid.clone(),
            "DeviceToken-MODEL-XX-V001" => String::new(),
            "DeviceToken-BRAND-XX-V001" => d.brand.clone(),
            "DeviceToken-BOARD-XX-V001" => d.board.clone(),
            "DeviceToken-MANUFACTURER-XX-V001" => d.manufacturer.clone(),
            "DeviceToken-ANDROID-ID-V001" => String::new(),
            "DeviceToken-qimei36-V001" => self.qimei36.clone(),
            "DeviceToken-CPU-ABI-V001" => "arm64-v8a".into(),
            "DeviceToken-OS-VERSION-V001" => d.android_os.clone(),
            "DeviceToken-SCREEN-V001" => d.screen_size.clone(),
            k if k.starts_with("MQQ_SP_DEVICETOKEN_DID_DEVICEIDUUID_") => {
                format!("{}|{}", self.device_uuid, self.env_data.version)
            }
            "DeviceToken-APN-V001"
            | "DeviceToken-TuringCache-V001"
            | "DeviceToken-MAC-ADR-V001"
            | "DeviceToken-wifissid-V001" => "-1".into(),
            _ => {
                if self.debug {
                    log::debug!(target: "qsec::jni", "Unknown mmKVValue key {key:?}");
                }
                String::new()
            }
        }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    pub(crate) fn has_device_id_cache(&self) -> bool {
        self.mmkv_bytes
            .get("896202_6FAcBa17D93747A5_k")
            .is_some_and(|bytes| !bytes.is_empty())
    }

    fn system_prop_get(&self, key: &str) -> String {
        match key {
            "user.locale" => "zh-CN".into(),
            "http.agent" => format!(
                "Dalvik/2.1.0 (Linux; U; Android {}; {} Build/{})",
                self.env_data.device.android_os,
                self.env_data.device.model,
                self.env_data.device.build_id
            ),
            "java.vm.version" => "2.1.0".into(),
            "os.version" => "5.10.168-android12".into(),
            "persist.sys.timezone" => "Asia/Shanghai".into(),
            "java.runtime.version" => "0.9".into(),
            "java.boot.class.path" => "/system/framework/core-oj.jar:/system/framework/core-libart.jar:/system/framework/conscrypt.jar:/system/framework/bouncycastle.jar:/system/framework/apache-xml.jar:/system/framework/ext.jar:/system/framework/framework.jar:/system/framework/telephony-common.jar:/system/framework/ims-common.jar".into(),
            _ => String::new(),
        }
    }

    fn qsec_est_prop(&self, id: i32) -> String {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        match id {
            0 => self.env_data.device.sdk_int.to_string(),
            1 => "k1".into(),
            23 => "8".into(),
            25 => "0.0.12".into(),
            26 => self.env_data.apk_signature_md5.to_uppercase(),
            27 => "0".into(),
            28 | 43 => self.env_data.package_name.clone(),
            31 => "0".into(),
            41 => String::new(),
            42 => "WiFi".into(),
            44 => "1704067200000".into(),
            45 => "86400".into(),
            46..=49 => "0".into(),
            50 => "1704067200".into(),
            51 => self.env_data.version.clone(),
            52 => self.env_data.code.clone(),
            68 => "0".into(),
            70 => "java.agent".into(),
            71 | 80 => "Asia/Shanghai".into(),
            72 => "1440,3200".into(),
            73 => self.env_data.device.android_os.clone(),
            74 => "200".into(),
            75 => fastrand::u32(0..500_000).to_string(),
            76 => "1,20,50".into(),
            77 => (32u64 * 1024 * 1024 * 1024).to_string(),
            78 => "0".into(),
            79 => "1.1.2".into(),
            81 => "zh".into(),
            82 => self.env_data.apk_signature_md5.to_uppercase(),
            83 => "0".into(),
            86 => {
                const CHARS: &[u8] =
                    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
                let mut s = String::with_capacity(32);
                for _ in 0..32 {
                    s.push(CHARS[fastrand::usize(..CHARS.len())] as char);
                }
                s
            }
            87 | 88 => "0".into(),
            89 => now_ms.to_string(),
            90..=120 => "0".into(),
            _ => "0".into(),
        }
    }
}

pub fn build_system_props(d: &DeviceConfig) -> HashMap<String, String> {
    let mut m = HashMap::new();
    m.insert("ro.build.id".into(), d.build_id.clone());
    m.insert(
        "ro.build.display.id".into(),
        format!("{} release-keys", d.build_id),
    );
    m.insert("ro.build.version.codename".into(), "REL".into());
    m.insert("ro.build.date".into(), "Thu Jul 1 00:00:00 CST 2023".into());
    m.insert("ro.build.date.utc".into(), "1688169600".into());
    m.insert("ro.build.user".into(), "builder".into());
    m.insert("ro.build.host".into(), "build".into());
    m.insert("ro.product.brand".into(), d.brand.clone());
    m.insert("ro.product.model".into(), d.model.clone());
    m.insert("ro.product.device".into(), d.device.clone());
    m.insert("ro.product.name".into(), d.device.clone());
    m.insert("ro.product.board".into(), d.board.clone());
    m.insert("ro.product.manufacturer".into(), d.manufacturer.clone());
    m.insert("ro.hardware".into(), d.hardware.clone());
    m.insert("ro.board.platform".into(), d.hardware.clone());
    m.insert("ro.build.version.release".into(), d.android_os.clone());
    m.insert("ro.build.version.sdk".into(), d.sdk_int.to_string());
    m.insert("ro.build.version.incremental".into(), d.incremental.clone());
    m.insert(
        "ro.build.version.security_patch".into(),
        d.security_patch.clone(),
    );
    m.insert("ro.build.fingerprint".into(), d.fingerprint.clone());
    m.insert("ro.build.type".into(), "user".into());
    m.insert("ro.build.tags".into(), "release-keys".into());
    m.insert("ro.product.cpu.abi".into(), "arm64-v8a".into());
    m.insert(
        "ro.product.cpu.abilist".into(),
        "arm64-v8a,armeabi-v7a,armeabi".into(),
    );
    m.insert("ro.product.cpu.abilist64".into(), "arm64-v8a".into());
    m.insert("ro.debuggable".into(), "0".into());
    m.insert("ro.secure".into(), "1".into());
    m.insert("ro.boot.verifiedbootstate".into(), "green".into());
    m.insert("ro.boot.flash.locked".into(), "1".into());
    m.insert("persist.sys.timezone".into(), "Asia/Shanghai".into());
    m
}

fn java_string_hash_code(s: &str) -> i32 {
    let mut h: i32 = 0;
    for unit in s.encode_utf16() {
        h = h.wrapping_mul(31).wrapping_add(unit as i32);
    }
    h
}

impl JniBridge for QSecJni {
    fn find_class(&mut self, jni: &mut JniState, name: &str) -> Option<JniHandle> {
        let norm = name.replace('.', "/");
        // Always block anti-hook / emulator probe classes
        if norm.contains("xposed")
            || norm.contains("substrate")
            || norm.contains("frida")
            || norm.contains("riru")
            || norm.contains("zygisk")
        {
            jni.throw_exception("java/lang/ClassNotFoundException", &norm);
            return None;
        }
        // Apply the QQ 9.x JNI class whitelist when enabled.
        if self.white_mode && !self.whitelist_classes.contains(&norm) {
            if self.debug {
                log::debug!(target: "qsec::jni", "white_mode blocked FindClass({norm:?})");
            }
            jni.throw_exception("java/lang/ClassNotFoundException", &norm);
            return None;
        }
        Some(jni.get_or_create_class(&norm))
    }

    fn accept_method(&self, class_name: &str, name: &str, sig: &str, _is_static: bool) -> bool {
        let full = format!("{}->{}{}", class_name, name, sig);
        if full
            == "com/tencent/mobileqq/qsec/qsecest/QsecEst->p(Landroid/content/Context;I)Ljava/lang/String;"
            && self.env_data.package_name == "com.tencent.mobileqq"
        {
            return false;
        }
        if full
            == "com/tencent/qqprotect/qsec/QSecFramework->goingUp(JJJJLjava/lang/Object;Ljava/lang/Object;[Ljava/lang/Object;[Ljava/lang/Object;)I"
            && self.env_data.package_name == "com.tencent.mobileqq"
        {
            return false;
        }
        // Reject malformed / anti-hook probe method descriptors (e.g. QQ 9.5 `Dtc->systemGetsafe(Ljava/lang/String;)Ljava/lang/String`).
        if name == "systemGetsafe"
            || (class_name == "com/tencent/mobileqq/dt/app/Dtc"
                && sig.ends_with("Ljava/lang/String"))
        {
            return false;
        }
        true
    }

    fn new_object(
        &mut self,
        jni: &mut JniState,
        class_name: &str,
        sig: &str,
        args: &[JniValue],
    ) -> JniHandle {
        match (class_name, sig) {
            ("java/io/File", "(Ljava/lang/String;)V") => {
                let path = args
                    .first()
                    .and_then(|v| jni.get_string(v.as_handle()))
                    .unwrap_or("")
                    .to_string();
                jni.new_instance("java/io/File", Some(path))
            }
            ("com/tencent/mobileqq/sign/QQSecuritySign$SignResult", "()V") => {
                let h =
                    jni.new_instance("com/tencent/mobileqq/sign/QQSecuritySign$SignResult", None);
                self.sign_results.insert(h, SignResult::default());
                h
            }
            ("android/content/Intent", "(Ljava/lang/String;)V") => {
                let action = args
                    .first()
                    .and_then(|v| jni.get_string(v.as_handle()))
                    .unwrap_or("")
                    .to_string();
                jni.new_instance("android/content/Intent", Some(action))
            }
            ("java/util/ArrayList", "()V") | ("java/util/ArrayList", "(I)V") => {
                let h = jni.new_instance("java/util/ArrayList", None);
                self.list_objects.insert(h, Vec::new());
                h
            }
            ("java/lang/String", "([B)V") | ("java/lang/String", "([BLjava/lang/String;)V") => {
                let bytes = args
                    .first()
                    .and_then(|v| jni.get_bytes(v.as_handle()))
                    .unwrap_or(&[]);
                let charset = if sig == "([B)V" {
                    "UTF-8"
                } else if let Some(name) = args.get(1).and_then(|v| jni.get_string(v.as_handle())) {
                    name
                } else {
                    jni.throw_exception("java/lang/NullPointerException", "charsetName");
                    return 0;
                };
                let text = match charset.to_ascii_uppercase().as_str() {
                    "UTF-8" | "UTF8" => String::from_utf8_lossy(bytes).into_owned(),
                    "ISO-8859-1" | "ISO8859_1" | "ISO8859-1" | "LATIN1" => {
                        bytes.iter().copied().map(char::from).collect()
                    }
                    "US-ASCII" | "ASCII" => bytes
                        .iter()
                        .map(|&byte| {
                            if byte.is_ascii() {
                                char::from(byte)
                            } else {
                                '\u{fffd}'
                            }
                        })
                        .collect(),
                    _ => {
                        let name = charset.to_owned();
                        jni.throw_exception("java/io/UnsupportedEncodingException", &name);
                        return 0;
                    }
                };
                jni.new_string(text)
            }
            _ => jni.new_instance(class_name, None),
        }
    }

    fn call_method(
        &mut self,
        jni: &mut JniState,
        obj: JniHandle,
        class_name: &str,
        name: &str,
        sig: &str,
        args: &[JniValue],
    ) -> JniValue {
        let full = format!("{}->{}{}", class_name, name, sig);
        match full.as_str() {
            "com/tencent/mobileqq/fe/IFEKitLog->i(Ljava/lang/String;ILjava/lang/String;)V"
            | "com/tencent/mobileqq/fe/IFEKitLog->e(Ljava/lang/String;ILjava/lang/String;)V"
            | "com/tencent/mobileqq/fe/IFEKitLog->d(Ljava/lang/String;ILjava/lang/String;)V"
            | "com/tencent/mobileqq/fe/IFEKitLog->w(Ljava/lang/String;ILjava/lang/String;)V" => {
                if self.debug {
                    let tag = args
                        .first()
                        .and_then(|v| jni.get_string(v.as_handle()))
                        .unwrap_or("");
                    let msg = args
                        .get(2)
                        .and_then(|v| jni.get_string(v.as_handle()))
                        .unwrap_or("");
                    log::debug!(target: "qsec::guest", "method={name:?} tag={tag:?} message={msg:?}");
                }
                JniValue::Void
            }
            "com/tencent/mobileqq/channel/ChannelProxy->sendMessage(Ljava/lang/String;[BJ)V"
            | "com/tencent/mobileqq/channel/ChannelProxy->sendMessageInner(Ljava/lang/String;[BJ)V" =>
            {
                let cmd = args
                    .first()
                    .and_then(|v| jni.get_string(v.as_handle()))
                    .unwrap_or("")
                    .to_string();
                let data = args
                    .get(1)
                    .and_then(|v| jni.get_bytes(v.as_handle()))
                    .unwrap_or(&[]);
                let callback_id = args.get(2).map(|v| v.as_long()).unwrap_or(-1);
                if callback_id != -1 {
                    let body = hex::encode_lower(data);
                    if self.debug {
                        log::debug!(
                            target: "qsec::channel",
                            "uin={} id={} cmd={:?} len={}",
                            self.uin,
                            callback_id,
                            cmd,
                            data.len()
                        );
                    }
                    self.packets.push(SsoPacket {
                        cmd,
                        body,
                        callback_id,
                    });
                }
                JniValue::Void
            }
            "com/tencent/mobileqq/qsec/qsecurity/QSec->updateO3DID(Ljava/lang/String;)V" => {
                if let Some(s) = args.first().and_then(|v| jni.get_string(v.as_handle())) {
                    self.o3did = s.to_string();
                }
                JniValue::Void
            }
            "com/tencent/mobileqq/qsec/qsecurity/QSec->getEstInfo()Ljava/lang/String;" => {
                let s = match &self.est_data {
                    Some(bytes) if !bytes.is_empty() => self_base64::encode_to_string(bytes),
                    _ => "e_null".to_string(),
                };
                JniValue::Object(jni.new_string(s))
            }
            "com/tencent/secprotocol/ByteData->putUping(IIILjava/lang/Object;)V" => JniValue::Void,
            "java/lang/String->hashCode()I" => {
                let h = jni.get_string(obj).map(java_string_hash_code).unwrap_or(0);
                JniValue::Int(h)
            }
            "java/lang/String->getBytes()[B"
            | "java/lang/String->getBytes(Ljava/lang/String;)[B" => {
                let bytes = jni
                    .get_string(obj)
                    .map(|s| s.as_bytes().to_vec())
                    .unwrap_or_default();
                JniValue::Object(jni.new_byte_array(bytes))
            }
            "android/content/Context->getApplicationInfo()Landroid/content/pm/ApplicationInfo;" => {
                JniValue::Object(jni.new_instance("android/content/pm/ApplicationInfo", None))
            }
            "android/content/Context->getFilesDir()Ljava/io/File;" => {
                let path = format!("/data/user/0/{}/files", self.env_data.package_name);
                JniValue::Object(jni.new_instance("java/io/File", Some(path)))
            }
            "android/content/Context->getExternalFilesDir(Ljava/lang/String;)Ljava/io/File;" => {
                JniValue::Object(jni.new_instance("java/io/File", Some("/mnt/sdcard".into())))
            }
            "android/content/Context->getContentResolver()Landroid/content/ContentResolver;" => {
                JniValue::Object(jni.new_instance("android/content/ContentResolver", None))
            }
            "android/content/ContentResolver->acquireContentProviderClient(Ljava/lang/String;)Landroid/content/ContentProviderClient;" => {
                JniValue::Null
            }
            "android/content/Context->getPackageManager()Landroid/content/pm/PackageManager;" => {
                JniValue::Object(jni.new_instance("android/content/pm/PackageManager", None))
            }
            "android/content/Context->getPackageName()Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.package_name.clone()))
            }
            "android/content/Context->getPackageResourcePath()Ljava/lang/String;"
            | "java/io/File->getPackageResourcePath()Ljava/lang/String;" => {
                let p = format!(
                    "/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/{}-xJKJPVp9lorkCgR_w5zhyA==/base.apk",
                    self.env_data.package_name
                );
                JniValue::Object(jni.new_string(p))
            }
            "android/content/Context->toString()Ljava/lang/String;"
            | "java/io/File->getPath()Ljava/lang/String;"
            | "java/io/File->getAbsolutePath()Ljava/lang/String;"
            | "java/io/File->toString()Ljava/lang/String;" => {
                let s = match jni.objects.get(&obj) {
                    Some(DvmObject::Instance { tag: Some(t), .. }) => t.clone(),
                    _ => format!("/data/user/0/{}/files", self.env_data.package_name),
                };
                JniValue::Object(jni.new_string(s))
            }
            "java/io/File->getParent()Ljava/lang/String;" => {
                let s = match jni.objects.get(&obj) {
                    Some(DvmObject::Instance { tag: Some(t), .. }) => t.clone(),
                    _ => format!("/data/user/0/{}/files", self.env_data.package_name),
                };
                let parent = std::path::Path::new(&s)
                    .parent()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| format!("/data/user/0/{}", self.env_data.package_name));
                JniValue::Object(jni.new_string(parent))
            }
            "java/io/File->canRead()Z" => {
                let p = match jni.objects.get(&obj) {
                    Some(DvmObject::Instance { tag: Some(t), .. }) => t.as_str(),
                    _ => "",
                };
                let blocked = p == format!("/data/data/{}/..", self.env_data.package_name)
                    || p == format!("\\data\\data\\{}\\..", self.env_data.package_name)
                    || p == "/data/data/"
                    || p == "/data/data";
                JniValue::Bool(!blocked)
            }
            "java/io/File->exists()Z" => {
                let p = match jni.objects.get(&obj) {
                    Some(DvmObject::Instance { tag: Some(t), .. }) => t.as_str(),
                    _ => "",
                };
                let is_sus = p.contains("su")
                    || p.contains("magisk")
                    || p.contains("busybox")
                    || p.contains("xposed")
                    || p.contains("qemu");
                JniValue::Bool(!is_sus)
            }
            "android/content/pm/PackageManager->queryIntentServices(Landroid/content/Intent;I)Ljava/util/List;" =>
            {
                let h = jni.new_instance("java/util/ArrayList", None);
                self.list_objects.insert(h, Vec::new());
                JniValue::Object(h)
            }
            "android/content/Intent->addCategory(Ljava/lang/String;)Landroid/content/Intent;" => {
                JniValue::Object(obj)
            }
            "java/lang/ClassLoader->loadClass(Ljava/lang/String;)Ljava/lang/Class;" => {
                let cls_name = args
                    .first()
                    .and_then(|v| jni.get_string(v.as_handle()))
                    .unwrap_or("")
                    .to_string();
                match self.find_class(jni, &cls_name) {
                    Some(h) => JniValue::Object(h),
                    None => JniValue::Null,
                }
            }
            "java/lang/Thread->getStackTrace()[Ljava/lang/StackTraceElement;" => {
                JniValue::Object(jni.new_object_array("java/lang/StackTraceElement", Vec::new()))
            }
            "java/util/List->size()I" | "java/util/ArrayList->size()I" => {
                let n = self
                    .list_objects
                    .get(&obj)
                    .map(|v| v.len() as i32)
                    .unwrap_or(0);
                JniValue::Int(n)
            }
            "java/util/List->add(Ljava/lang/Object;)Z"
            | "java/util/ArrayList->add(Ljava/lang/Object;)Z" => {
                if let Some(item) = args.first() {
                    self.list_objects
                        .entry(obj)
                        .or_default()
                        .push(item.as_handle());
                }
                JniValue::Bool(true)
            }
            "java/util/List->get(I)Ljava/lang/Object;"
            | "java/util/ArrayList->get(I)Ljava/lang/Object;" => {
                let idx = args.first().map(|v| v.as_int() as usize).unwrap_or(0);
                let h = self
                    .list_objects
                    .get(&obj)
                    .and_then(|v| v.get(idx))
                    .copied()
                    .unwrap_or(0);
                JniValue::Object(h)
            }
            "com/tencent/mobileqq/fe/EventCallback->onResult(I[B)V" => JniValue::Void,
            _ => {
                if self.debug {
                    log::debug!(target: "qsec::jni", "Unhandled instance method {full:?}");
                }
                if sig.ends_with(")Ljava/lang/String;") {
                    JniValue::Object(jni.new_string(String::new()))
                } else {
                    JniValue::Void
                }
            }
        }
    }

    fn call_static_method(
        &mut self,
        jni: &mut JniState,
        class_name: &str,
        name: &str,
        sig: &str,
        args: &[JniValue],
    ) -> JniValue {
        let full = format!("{}->{}{}", class_name, name, sig);
        match full.as_str() {
            "com/tencent/mobileqq/dt/app/Dtc->mmKVValue(Ljava/lang/String;)Ljava/lang/String;"
            | "com/tencent/mobileqq/dt/app/Dtc->mmQsecKVValue(Ljava/lang/String;)Ljava/lang/String;" =>
            {
                let key = args
                    .first()
                    .and_then(|v| jni.get_string(v.as_handle()))
                    .unwrap_or("");
                let val = self.mmkv_get(key);
                JniValue::Object(jni.new_string(val))
            }
            "com/tencent/mobileqq/dt/app/Dtc->mmKVSaveValue(Ljava/lang/String;Ljava/lang/String;)V"
            | "com/tencent/mobileqq/dt/app/Dtc->mmKVQsecSaveValue(Ljava/lang/String;Ljava/lang/String;)V" =>
            {
                let key = args
                    .first()
                    .and_then(|v| jni.get_string(v.as_handle()))
                    .unwrap_or("")
                    .to_string();
                let val = args
                    .get(1)
                    .and_then(|v| jni.get_string(v.as_handle()))
                    .unwrap_or("")
                    .to_string();
                if !key.is_empty() {
                    self.mmkv.insert(key, val);
                }
                JniValue::Void
            }
            "com/tencent/mobileqq/dt/app/Dtc->mmQsecKVValueBytes(Ljava/lang/String;)[B" => {
                let bytes = args
                    .first()
                    .and_then(|key| jni.get_string(key.as_handle()))
                    .and_then(|key| self.mmkv_bytes.get(key));
                match bytes {
                    Some(bytes) => JniValue::Object(jni.new_byte_array(bytes.clone())),
                    None => JniValue::Null,
                }
            }
            "com/tencent/mobileqq/dt/app/Dtc->mmKVQsecSaveValue(Ljava/lang/String;[B)V" => {
                if let Some(key) = args.first().and_then(|key| jni.get_string(key.as_handle())) {
                    if let Some(bytes) = args
                        .get(1)
                        .and_then(|bytes| jni.get_bytes(bytes.as_handle()))
                    {
                        if self.debug {
                            log::debug!(
                                target: "qsec::jni",
                                "mmKVQsecSaveValue({key:?}, {} bytes)",
                                bytes.len()
                            );
                        }
                        self.mmkv_bytes.insert(key.to_owned(), bytes.to_vec());
                    } else {
                        self.mmkv_bytes.remove(key);
                    }
                }
                JniValue::Void
            }
            "com/tencent/mobileqq/dt/app/Dtc->saveList(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V" => {
                JniValue::Void
            }
            "com/tencent/mobileqq/dt/app/Dtc->getPropSafe(Ljava/lang/String;)Ljava/lang/String;" => {
                let key = args
                    .first()
                    .and_then(|v| jni.get_string(v.as_handle()))
                    .unwrap_or("");
                let val = self.prop_value(key);
                JniValue::Object(jni.new_string(val))
            }
            "com/tencent/mobileqq/dt/app/Dtc->systemGetSafe(Ljava/lang/String;)Ljava/lang/String;" =>
            {
                let key = args
                    .first()
                    .and_then(|v| jni.get_string(v.as_handle()))
                    .unwrap_or("");
                let val = self.system_prop_get(key);
                JniValue::Object(jni.new_string(val))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getAppVersionName(Ljava/lang/String;)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.version.clone()))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getAppVersionCode(Ljava/lang/String;)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.code.clone()))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getUid(Ljava/lang/String;)Ljava/lang/String;" => {
                // Dtc returns the Android process UID as a decimal string.
                JniValue::Object(jni.new_string(crate::emu::syscall::ANDROID_UID.to_string()))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getAppInstallTime(Ljava/lang/String;)Ljava/lang/String;" =>
            {
                JniValue::Object(jni.new_string(self.install_time_ms.to_string()))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getDensity(Ljava/lang/String;)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.device.density.clone()))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getFontDpi(Ljava/lang/String;)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.device.font_dpi.clone()))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getScreenSize(Ljava/lang/String;)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.device.screen_size.clone()))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getStorage(Ljava/lang/String;)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string("137438953471"))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getIME(Ljava/lang/String;)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string("com.sohu.inputmethod.sogou/.SogouIME"))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getAndroidId(Ljava/lang/String;)Ljava/lang/String;"
            | "com/tencent/mobileqq/dt/app/Dtc->getAndroidID(Ljava/lang/String;)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.android_id.to_lowercase()))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getQimei36(Ljava/lang/String;)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.qimei36.clone()))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getOaid()Ljava/lang/String;"
            | "com/tencent/mobileqq/dt/app/Dtc->getMQOaid()Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.device.oaid.clone()))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getCpuCores()Ljava/lang/String;" => {
                JniValue::Object(jni.new_string("8"))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getPackageName()Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.package_name.clone()))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getNativeLibraryDir()Ljava/lang/String;" => {
                let p = format!(
                    "/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/{}-xJKJPVp9lorkCgR_w5zhyA==/lib/arm64",
                    self.env_data.package_name
                );
                JniValue::Object(jni.new_string(p))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getApkPath(Ljava/lang/String;)Ljava/lang/String;" => {
                let p = format!(
                    "/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/{}-xJKJPVp9lorkCgR_w5zhyA==/base.apk",
                    self.env_data.package_name
                );
                JniValue::Object(jni.new_string(p))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getLoginUins(Ljava/lang/String;)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.uin.clone()))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getGlRenderer()Ljava/lang/String;" => {
                JniValue::Object(jni.new_string("Adreno (TM) 730"))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getBatteryCap(Ljava/lang/String;)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string("5000"))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getNetWorkInfo(Ljava/lang/String;)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string("WiFi"))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getNetworkInterfaceNames()Ljava/lang/String;" => {
                JniValue::Object(jni.new_string("wlan0,lo"))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getBluetoothInfo()Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(""))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getUUID(Ljava/lang/String;)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.guid.clone()))
            }
            "com/tencent/mobileqq/dt/app/Dtc->dtcProcessCall()V" => JniValue::Void,
            "com/tencent/mobileqq/dt/app/Dtc->dtcBL([B)[Ljava/lang/Object;" => JniValue::Null,
            "com/tencent/mobileqq/dt/app/Dtc->getTeeAttestation()[B" => {
                JniValue::Object(jni.new_byte_array(Vec::new()))
            }
            "com/tencent/mobileqq/dt/app/Dtc->isAbnormalConfig()Z" => JniValue::Bool(false),
            "com/tencent/mobileqq/dt/app/Dtc->hasNetworkConnection()Z" => JniValue::Bool(true),
            "com/tencent/mobileqq/dt/app/Dtc->getDisplayInfo(Ljava/lang/String;)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.device.screen_size.clone()))
            }
            "com/tencent/mobileqq/dt/app/Dtc->getContext()Landroid/content/Context;" => {
                JniValue::Object(jni.new_instance("android/content/Context", None))
            }
            "com/tencent/mobileqq/dt/app/Dtc->checkAppInstalled(Ljava/lang/String;)Z" => {
                JniValue::Bool(false)
            }
            "com/tencent/mobileqq/dt/app/Dtc->getScreenPasswordStatus(Landroid/content/Context;)Z" => {
                JniValue::Bool(true)
            }
            "com/tencent/mobileqq/dt/app/Dtc->getAccessibilityEnabledStatus(Landroid/content/Context;)I" => {
                JniValue::Int(0)
            }
            "com/tencent/mobileqq/dt/app/Dtc->getAccessibilityServiceList(Landroid/content/Context;Z)Ljava/lang/String;"
            | "com/tencent/mobileqq/dt/app/Dtc->getAccessibilityEnabledServiceList(Landroid/content/Context;Z)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(String::new()))
            }
            "com/tencent/mobileqq/dt/app/Dtc->networkConnected()V" => JniValue::Void,
            "com/tencent/mobileqq/dt/app/Dtc->getBssid(Ljava/lang/String;)Ljava/lang/String;"
            | "com/tencent/mobileqq/dt/app/Dtc->getBSSID(Landroid/content/Context;)Ljava/lang/String;"
            | "com/tencent/mobileqq/dt/app/Dtc->getSsid(Ljava/lang/String;)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string("-1"))
            }
            "android/provider/Settings$System->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;"
            | "android/provider/Settings$Secure->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;" =>
            {
                let key = args
                    .get(1)
                    .and_then(|v| jni.get_string(v.as_handle()))
                    .unwrap_or("");
                if key == "android_id" {
                    JniValue::Object(jni.new_string(self.env_data.android_id.to_lowercase()))
                } else {
                    JniValue::Object(jni.new_string(String::new()))
                }
            }
            "com/tencent/mobileqq/fe/utils/DeepSleepDetector->getCheckResult()Ljava/lang/String;" =>
            {
                // Zero-thread simulation: realistic fractional drift in [0.0, 0.999]
                let drift = (self.start_instant.elapsed().as_millis() % 1000) as f32 / 1000.0;
                JniValue::Object(jni.new_string(format!("{:.3}", drift)))
            }
            "com/tencent/mobileqq/fe/utils/DeepSleepDetector->stopCheck()V" => {
                self.deep_sleep_stopped = true;
                JniValue::Void
            }
            "com/tencent/mobileqq/dt/model/FEBound->transform(I[B)[B" => {
                let mode = args.first().map(|v| v.as_int()).unwrap_or_default();
                let Some(data) = args.get(1).and_then(|v| jni.get_bytes(v.as_handle())) else {
                    return JniValue::Null;
                };
                let result = self.febound.transform(mode, data);
                if self.debug {
                    log::debug!(target: "qsec::febound", "transform(mode={mode}, len={})", data.len());
                }
                JniValue::Object(jni.new_byte_array(result))
            }
            "java/lang/ClassLoader->getSystemClassLoader()Ljava/lang/ClassLoader;" => {
                JniValue::Object(jni.new_instance("java/lang/ClassLoader", None))
            }
            "java/lang/Thread->currentThread()Ljava/lang/Thread;" => {
                JniValue::Object(jni.new_instance("java/lang/Thread", None))
            }
            "com/tencent/mobileqq/qsec/qsecest/QsecEst->p(Landroid/content/Context;I)Ljava/lang/String;" =>
            {
                let id = args.get(1).map(|v| v.as_int()).unwrap_or(0);
                let val = self.qsec_est_prop(id);
                JniValue::Object(jni.new_string(val))
            }
            "com/tencent/secprotocol/t/s->c(Landroid/content/Context;)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.package_name.clone()))
            }
            "com/tencent/secprotocol/t/s->d(Landroid/content/Context;)Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.apk_signature_md5.to_uppercase()))
            }
            _ => {
                if self.debug {
                    log::debug!(target: "qsec::jni", "Unhandled static method {full:?}");
                }
                if sig.ends_with(")Ljava/lang/String;") {
                    JniValue::Object(jni.new_string(String::new()))
                } else {
                    JniValue::Void
                }
            }
        }
    }

    fn get_field(
        &mut self,
        jni: &mut JniState,
        _obj: JniHandle,
        class_name: &str,
        name: &str,
        sig: &str,
    ) -> JniValue {
        let full = format!("{}->{}:{}", class_name, name, sig);
        match full.as_str() {
            "android/content/pm/ApplicationInfo->targetSdkVersion:I" => {
                JniValue::Int(self.env_data.device.target_sdk)
            }
            "android/content/pm/ApplicationInfo->nativeLibraryDir:Ljava/lang/String;" => {
                let p = format!(
                    "/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/{}-xJKJPVp9lorkCgR_w5zhyA==/lib/arm64",
                    self.env_data.package_name
                );
                JniValue::Object(jni.new_string(p))
            }
            "android/content/pm/ApplicationInfo->sourceDir:Ljava/lang/String;" => {
                let p = format!(
                    "/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/{}-xJKJPVp9lorkCgR_w5zhyA==/base.apk",
                    self.env_data.package_name
                );
                JniValue::Object(jni.new_string(p))
            }
            "android/content/pm/ApplicationInfo->dataDir:Ljava/lang/String;" => {
                let p = format!("/data/user/0/{}", self.env_data.package_name);
                JniValue::Object(jni.new_string(p))
            }
            _ => {
                if self.debug {
                    log::debug!(target: "qsec::jni", "Unhandled getField {full:?}");
                }
                JniValue::Null
            }
        }
    }

    fn set_field(
        &mut self,
        jni: &mut JniState,
        obj: JniHandle,
        class_name: &str,
        name: &str,
        sig: &str,
        val: JniValue,
    ) {
        let full = format!("{}->{}:{}", class_name, name, sig);
        match full.as_str() {
            "com/tencent/mobileqq/sign/QQSecuritySign$SignResult->token:[B" => {
                let bytes = jni.get_bytes(val.as_handle()).unwrap_or(&[]).to_vec();
                self.sign_results.entry(obj).or_default().token = bytes;
            }
            "com/tencent/mobileqq/sign/QQSecuritySign$SignResult->extra:[B" => {
                let bytes = jni.get_bytes(val.as_handle()).unwrap_or(&[]).to_vec();
                self.sign_results.entry(obj).or_default().extra = bytes;
            }
            "com/tencent/mobileqq/sign/QQSecuritySign$SignResult->sign:[B" => {
                let bytes = jni.get_bytes(val.as_handle()).unwrap_or(&[]).to_vec();
                self.sign_results.entry(obj).or_default().sign = bytes;
            }
            _ => {
                if let Some(DvmObject::Instance { fields, .. }) = jni.objects.get_mut(&obj) {
                    fields.insert(name.to_string(), val);
                }
            }
        }
    }

    fn get_static_field(
        &mut self,
        jni: &mut JniState,
        class_name: &str,
        name: &str,
        sig: &str,
    ) -> JniValue {
        let full = format!("{}->{}:{}", class_name, name, sig);
        match full.as_str() {
            "android/os/Build$VERSION->SDK_INT:I" => JniValue::Int(self.env_data.device.sdk_int),
            "android/os/Build$VERSION->RELEASE:Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.device.android_os.clone()))
            }
            "android/os/Build->MODEL:Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.device.model.clone()))
            }
            "android/os/Build->BRAND:Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.device.brand.clone()))
            }
            "android/os/Build->MANUFACTURER:Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.device.manufacturer.clone()))
            }
            "android/os/Build->FINGERPRINT:Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.device.fingerprint.clone()))
            }
            "com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_uin:Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.uin.clone()))
            }
            "com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_seed:Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.seed.clone()))
            }
            "com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_guid:Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.guid.clone()))
            }
            "com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_o3did:Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.o3did.clone()))
            }
            "com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_q36:Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.qimei36.clone()))
            }
            "com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_qua:Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.qua.clone()))
            }
            "com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_os:Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.device.android_os.clone()))
            }
            "com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_version:Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.version.clone()))
            }
            "com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_android_id:Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.android_id.clone()))
            }
            "com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_oaid:Ljava/lang/String;" => {
                JniValue::Object(jni.new_string(self.env_data.device.oaid.clone()))
            }
            "com/tencent/mobileqq/qsec/qsecurity/QSecConfig->sign_open:Z"
            | "com/tencent/mobileqq/qsec/qsecurity/QSecConfig->sign_open:I" => JniValue::Int(1),
            "com/tencent/mobileqq/dt/app/Dtc->mBaseDir:Ljava/lang/String;" => {
                let p = format!("/data/user/0/{}/files", self.env_data.package_name);
                JniValue::Object(jni.new_string(p))
            }
            _ => {
                if self.debug {
                    log::debug!(target: "qsec::jni", "Unhandled getStaticField {full:?}");
                }
                if sig == "Ljava/lang/String;" {
                    JniValue::Object(jni.new_string(String::new()))
                } else {
                    JniValue::Null
                }
            }
        }
    }

    fn set_static_field(
        &mut self,
        jni: &mut JniState,
        class_name: &str,
        name: &str,
        sig: &str,
        val: JniValue,
    ) {
        let full = format!("{}->{}:{}", class_name, name, sig);
        if full
            == "com/tencent/mobileqq/qsec/qsecurity/QSecConfig->business_o3did:Ljava/lang/String;"
            && let Some(s) = jni.get_string(val.as_handle())
        {
            self.o3did = s.to_string();
        }
    }
}
