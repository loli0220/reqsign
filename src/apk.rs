mod dex;
mod inspect;
mod manifest;

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use tempfile::TempDir;
use zip::{ZipArchive, result::ZipError};

use crate::config::{
    DeviceConfig, EmulatorConfig, ProtocolConfig, QqConfig, default_fe_version, read_toml,
};
use crate::crypto::{febound::DtConfig, hex};

const ARM64_DIR: &str = "lib/arm64-v8a/";
const ARM32_DIR: &str = "lib/armeabi-v7a/";
const MAX_LIBRARY_SIZE: u64 = 128 * 1024 * 1024;
const MAX_DEX_SIZE: u64 = 128 * 1024 * 1024;
const WATCH_PACKAGE: &str = "com.tencent.qqlite";
const WATCH_QUA_PREFIX: &str = "V1_WAT_SQ_";
const QQ_LIBRARIES: [&str; 2] = ["libfekit.so", "libQSec.so"];
const PROFILE: &str = "qq.toml";
const TABLES: &str = "dtconfig.toml";

pub(crate) use inspect::inspect;

pub(crate) fn dump(
    apk: &Path,
    output: &Path,
    profile: Option<&Path>,
    tables: Option<&Path>,
) -> Result<()> {
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    ensure!(
        !output.try_exists()?,
        "Output already exists: {}",
        output.display()
    );
    let staging = TempDir::new_in(parent)?;
    extract(apk, staging.path(), profile, tables)?;
    // Reserve the destination so two dumps cannot replace each other's output.
    fs::create_dir(output)
        .with_context(|| format!("Create output directory {}", output.display()))?;
    if let Err(error) = fs::rename(staging.path(), output) {
        let _ = fs::remove_dir(output);
        return Err(error).with_context(|| format!("Publish dump to {}", output.display()));
    }
    Ok(())
}

pub(crate) fn extract(
    apk: &Path,
    output: &Path,
    profile: Option<&Path>,
    tables: Option<&Path>,
) -> Result<QqConfig> {
    let file = File::open(apk).with_context(|| format!("Open APK {}", apk.display()))?;
    let mut archive = ZipArchive::new(file.try_clone()?)
        .with_context(|| format!("Read APK archive {}", apk.display()))?;
    if archive.index_for_name("AndroidManifest.xml").is_none()
        && (archive.index_for_name("module.json").is_some()
            || archive.index_for_name("pack.info").is_some())
    {
        bail!(
            "Cannot load a HarmonyOS package as an Android APK. Use reqsign inspect for package metadata."
        );
    }
    let (lib_dir, elf_class, machine) = [(ARM64_DIR, 2, 183), (ARM32_DIR, 1, 40)]
        .into_iter()
        .find(|(dir, _, _)| {
            archive
                .index_for_name(&format!("{dir}libfekit.so"))
                .is_some()
        })
        .context("APK has no Android ARM library libfekit.so")?;
    let config = if let Some(path) = profile {
        QqConfig::load(path)?
    } else {
        // Archive entries seek to their own offsets. The cloned handle keeps metadata
        // and contents on the same open APK if the path is replaced during extraction.
        signing_certificate(file, archive.central_directory_start())
            .and_then(|certificate| read_profile(&mut archive, &certificate))
            .context("Extract QQ profile (a separate profile can be supplied with --qq-config)")?
    };
    config.validate()?;

    let tables: DtConfig = match tables {
        Some(path) => read_toml(path)?,
        None => read_tables(&mut archive)
            .context("Extract FEBound tables (a separate file can be supplied with --dtconfig)")?,
    };
    tables.validate()?;
    fs::write(output.join(TABLES), toml::to_string_pretty(&tables)?)?;

    let mut names = Vec::new();
    for path in archive.file_names() {
        let path = path?;
        let Some(name) = path.strip_prefix(lib_dir).filter(|name| library_name(name)) else {
            continue;
        };
        if QQ_LIBRARIES.contains(&name)
            || config.emulator.extra_libs.iter().any(|extra| extra == name)
        {
            names.push(name.to_owned());
        }
    }
    for name in &config.emulator.extra_libs {
        ensure!(
            names.contains(name),
            "APK has no companion library {lib_dir}{name}"
        );
    }
    names.sort_unstable();
    for name in names {
        let entry_name = format!("{lib_dir}{name}");
        let mut entry = archive.by_name(&entry_name)?;
        ensure!(
            entry.size() <= MAX_LIBRARY_SIZE,
            "APK library is too large: {entry_name}"
        );
        let mut ident = [0; 20];
        entry
            .read_exact(&mut ident)
            .with_context(|| format!("Read {entry_name}"))?;
        ensure!(
            is_elf(&ident, elf_class, machine),
            "APK entry has the wrong ELF architecture for {lib_dir}: {entry_name}"
        );
        let mut destination = File::create_new(output.join(&name))?;
        destination.write_all(&ident)?;
        let header_size = ident.len() as u64;
        let copied = io::copy(
            &mut entry.take(MAX_LIBRARY_SIZE + 1 - header_size),
            &mut destination,
        )?;
        ensure!(
            copied + header_size <= MAX_LIBRARY_SIZE,
            "APK library is too large: {entry_name}"
        );
    }
    fs::write(output.join(PROFILE), toml::to_string_pretty(&config)?)?;
    Ok(config)
}

fn is_elf(bytes: &[u8], class: u8, machine: u16) -> bool {
    bytes.get(..6) == Some(&[0x7f, b'E', b'L', b'F', class, 1])
        && bytes.get(18..20) == Some(&machine.to_le_bytes())
}

fn library_name(name: &str) -> bool {
    let path = Path::new(name);
    path.extension().is_some_and(|extension| extension == "so")
        && path.file_name().is_some_and(|component| component == name)
        && !name.contains(['/', '\\'])
}

fn read_limited(reader: impl Read, limit: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    reader.take(limit + 1).read_to_end(&mut data)?;
    ensure!(data.len() as u64 <= limit, "Input exceeds {limit} bytes");
    Ok(data)
}

fn read_entry(
    archive: &mut ZipArchive<impl Read + Seek>,
    name: &str,
    limit: u64,
) -> Result<Option<Vec<u8>>> {
    match archive.by_name(name) {
        Ok(entry) => {
            ensure!(
                entry.size() <= limit,
                "Archive entry {name} exceeds {limit} bytes"
            );
            Ok(Some(
                read_limited(entry, limit).with_context(|| format!("Read {name}"))?,
            ))
        }
        Err(ZipError::FileNotFound) => Ok(None),
        Err(error) => Err(error).with_context(|| format!("Open archive entry {name}")),
    }
}

fn read_manifest(archive: &mut ZipArchive<File>) -> Result<(manifest::Manifest, i64)> {
    let build_time = archive
        .by_name("AndroidManifest.xml")
        .ok()
        .and_then(|e| e.last_modified())
        .and_then(dos_datetime_to_unix)
        .unwrap_or(0);
    let bytes = read_entry(archive, "AndroidManifest.xml", 8 * 1024 * 1024)?
        .context("APK has no AndroidManifest.xml")?;
    Ok((manifest::read(&bytes)?, build_time))
}

fn dos_datetime_to_unix(dt: zip::DateTime) -> Option<i64> {
    let year = i64::from(dt.year());
    if year < 2015 {
        // Ignore deterministic ZIP sentinel dates (e.g. 1980/1981).
        return None;
    }
    let month = i64::from(dt.month());
    let day = i64::from(dt.day());
    // Howard Hinnant civil-from-days formula (UTC)
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400
        + i64::from(dt.hour()) * 3_600
        + i64::from(dt.minute()) * 60
        + i64::from(dt.second());
    Some(secs)
}

/// Extract (phone_sub_id, pad_sub_id) from `assets/appid.ini`, which contains concatenated JSON
/// objects such as `{"appId":"537412625",...}{"appId":"537412636",...}`.
fn read_app_sub_ids(archive: &mut ZipArchive<File>) -> Result<(u32, u32)> {
    let Some(bytes) = read_entry(archive, "assets/appid.ini", 8192)? else {
        return Ok((0, 0));
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut ids = Vec::new();
    let mut rest = text.as_ref();
    while let Some(pos) = rest.find("\"appId\"") {
        rest = &rest[pos + 7..];
        let Some(colon) = rest.find(':') else {
            break;
        };
        rest = rest[colon + 1..].trim_start();
        let digits: String = rest
            .trim_start_matches('"')
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(id) = digits.parse::<u32>() {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    Ok((
        ids.first().copied().unwrap_or(0),
        ids.get(1).copied().unwrap_or(0),
    ))
}

fn read_revision(archive: &mut ZipArchive<File>) -> Result<String> {
    let Some(bytes) = read_entry(archive, "assets/revision.txt", 256)? else {
        return Ok(String::new());
    };
    Ok(String::from_utf8_lossy(&bytes).trim().to_owned())
}

fn find_wtlogin_sdk_ver_in_bytes(bytes: &[u8]) -> Option<String> {
    const PREFIX: &[u8] = b"6.0.0.";
    let mut i = 0;
    while i + 10 <= bytes.len() {
        let Some(rel) = bytes[i..].windows(PREFIX.len()).position(|w| w == PREFIX) else {
            break;
        };
        let pos = i + rel;
        let tail = &bytes[pos + PREFIX.len()..];
        if tail.len() >= 4
            && tail[..4].iter().all(|b| b.is_ascii_digit())
            && tail.get(4).is_none_or(|b| !b.is_ascii_digit())
        {
            if let Ok(s) = std::str::from_utf8(&bytes[pos..pos + 10]) {
                return Some(s.to_owned());
            }
        }
        i = pos + PREFIX.len();
    }
    None
}

fn read_wtlogin_sdk_ver(archive: &mut ZipArchive<File>) -> Result<String> {
    let mut dex_files = Vec::new();
    for name in archive.file_names() {
        let name = name?;
        let Some(index) = name
            .strip_prefix("classes")
            .and_then(|text| text.strip_suffix(".dex"))
        else {
            continue;
        };
        if let Ok(order) = if index.is_empty() {
            Ok(1)
        } else {
            index.parse::<u32>()
        } {
            dex_files.push((order, name.into_owned()));
        }
    }
    dex_files.sort_unstable();
    for (_, name) in dex_files {
        let bytes = read_entry(archive, &name, MAX_DEX_SIZE)?.context("Missing DEX entry")?;
        if let Some(ver) = find_wtlogin_sdk_ver_in_bytes(&bytes) {
            return Ok(ver);
        }
    }
    Ok(String::new())
}

fn read_tables(archive: &mut ZipArchive<File>) -> Result<DtConfig> {
    let mut dex_files = Vec::new();
    for name in archive.file_names() {
        let name = name?;
        let Some(index) = name
            .strip_prefix("classes")
            .and_then(|text| text.strip_suffix(".dex"))
        else {
            continue;
        };
        if let Ok(order) = if index.is_empty() {
            Ok(1)
        } else {
            index.parse::<u32>()
        } {
            dex_files.push((order, name.into_owned()));
        }
    }
    dex_files.sort_unstable();
    for (_, name) in dex_files {
        let bytes = read_entry(archive, &name, MAX_DEX_SIZE)?.context("Missing DEX entry")?;
        if let Some(tables) = dex::tables(&bytes).with_context(|| format!("Decode {name}"))? {
            return Ok(tables);
        }
    }
    bail!("No FEBound class found in the APK DEX files")
}

fn read_qua(
    archive: &mut ZipArchive<File>,
    manifest: &manifest::Manifest,
) -> Result<Option<String>> {
    if let Some(bytes) = read_entry(archive, "assets/qua.ini", 4096)? {
        let qua = std::str::from_utf8(&bytes)?
            .trim_start_matches('\u{feff}')
            .trim();
        return Ok(Some(qua.to_owned()));
    }
    if manifest.package_name == WATCH_PACKAGE
        && let Some(version) = &manifest.version_name
        && let Some(dex) = read_entry(archive, "classes.dex", MAX_DEX_SIZE)?
    {
        return dex::watch_qua(&dex, version).context("Read QQ Watch QUA from classes.dex");
    }
    Ok(None)
}

fn read_profile(archive: &mut ZipArchive<File>, certificate: &[u8]) -> Result<QqConfig> {
    let (manifest, build_time) = read_manifest(archive)?;
    let qua = read_qua(archive, &manifest)?.context("APK has no supported QQ QUA")?;
    let watch = manifest.package_name == WATCH_PACKAGE && qua.starts_with(WATCH_QUA_PREFIX);
    let (version, code) = if watch {
        let version = manifest
            .version_name
            .context("QQ Watch manifest has no version name")?;
        let code = manifest
            .version_code
            .context("QQ Watch manifest has no build code")?;
        (version, code.to_string())
    } else {
        let mut components = qua
            .strip_prefix("V1_AND_SQ_")
            .context("Unsupported QQ QUA format")?
            .split('_');
        let version = components
            .next()
            .filter(|value| !value.is_empty())
            .context("Missing QUA version")?;
        let code = components
            .next()
            .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
            .context("Missing QUA build code")?;
        (version.to_owned(), code.to_owned())
    };
    let (sub_id, pad_sub_id) = read_app_sub_ids(archive).unwrap_or((0, 0));
    let revision = read_revision(archive).unwrap_or_default();
    let sdk_ver = read_wtlogin_sdk_ver(archive).unwrap_or_default();
    let mut device = DeviceConfig::default();
    if let Some(target_sdk) = manifest.target_sdk {
        device.target_sdk = target_sdk;
    }
    let apk_signature_md5 = hex::encode_lower(&hex::md5_bytes(certificate)).to_ascii_uppercase();
    // The archive does not provide reqsign's command defaults or the host device profile.
    const DEFAULT_COMMANDS: &[&str] = &[
        "wtlogin.login",
        "wtlogin.exchange_emp",
        "wtlogin.trans_emp",
        "MessageSvc.PbSendMsg",
        "OidbSvcTrpcTcp.0x11c5_100",
        "trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey",
        "trpc.o3.ecdh_access.EcdhAccess.SsoSecureAccess",
        "trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Establish",
    ];
    Ok(QqConfig {
        protocol: ProtocolConfig {
            qua,
            version,
            code,
            package_name: manifest.package_name,
            fe_version: if watch {
                String::new()
            } else {
                default_fe_version()
            },
            apk_signature_md5,
            cmd_whitelist: if watch {
                Vec::new()
            } else {
                DEFAULT_COMMANDS
                    .iter()
                    .map(|cmd| (*cmd).to_owned())
                    .collect()
            },
            app_id: 16,
            sub_id,
            pad_sub_id,
            sdk_ver,
            build_time,
            revision,
        },
        device,
        emulator: EmulatorConfig::default(),
    })
}

fn signing_certificate(mut file: File, central_start: u64) -> Result<Vec<u8>> {
    const APK_V2: u32 = 0x7109_871a;
    const APK_V3: u32 = 0xf053_68c0;
    const APK_V31: u32 = 0x1b93_ad61;
    let footer_start = central_start
        .checked_sub(24)
        .context("Missing APK signing block")?;
    file.seek(SeekFrom::Start(footer_start))?;
    let mut footer = [0; 24];
    file.read_exact(&mut footer)?;
    ensure!(
        &footer[8..] == b"APK Sig Block 42",
        "APK has no v2 or v3 signing block"
    );
    let size = u64::from_le_bytes(footer[..8].try_into()?);
    ensure!(
        (24..=32 * 1024 * 1024).contains(&size),
        "Invalid APK signing block size"
    );
    let start = central_start
        .checked_sub(size + 8)
        .context("Invalid APK signing block offset")?;
    file.seek(SeekFrom::Start(start))?;
    let mut header = [0; 8];
    file.read_exact(&mut header)?;
    ensure!(
        u64::from_le_bytes(header) == size,
        "Mismatched APK signing block sizes"
    );
    let mut block = vec![0; usize::try_from(size - 24)?];
    file.read_exact(&mut block)?;
    let mut entries = block.as_slice();
    let mut preferred = None;
    while !entries.is_empty() {
        let size = u64::from_le_bytes(region(entries, 0, 8)?.try_into()?);
        let result = region(entries, 8, usize::try_from(size)?)?;
        let kind = le32(result, 0)?;
        entries = &entries[8 + result.len()..];
        if matches!(kind, APK_V2 | APK_V3 | APK_V31) && (preferred.is_none() || kind == APK_V2) {
            preferred = Some(&result[4..]);
            if kind == APK_V2 {
                break;
            }
        }
    }
    let mut body = preferred.context("APK has no v2 or v3 signer")?;
    let mut signers = take_field(&mut body)?;
    let mut signer = take_field(&mut signers)?;
    let mut signed_data = take_field(&mut signer)?;
    take_field(&mut signed_data)?; // digests
    let mut certificates = take_field(&mut signed_data)?;
    let certificate = take_field(&mut certificates)?;
    ensure!(
        certificate.first() == Some(&0x30),
        "Invalid APK signing certificate"
    );
    Ok(certificate.to_vec())
}

fn take_field<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let field = region(input, 4, le32(input, 0)? as usize)?;
    *input = &input[4 + field.len()..];
    Ok(field)
}

fn region(bytes: &[u8], offset: usize, size: usize) -> Result<&[u8]> {
    bytes
        .get(offset..)
        .and_then(|tail| tail.get(..size))
        .context("Truncated APK data")
}

fn le16(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(region(bytes, offset, 2)?.try_into()?))
}

fn le32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(region(bytes, offset, 4)?.try_into()?))
}
