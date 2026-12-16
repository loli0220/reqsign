use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use zip::ZipArchive;

use super::{read_app_sub_ids, read_entry, read_manifest, read_qua, read_wtlogin_sdk_ver};

const MAX_METADATA_SIZE: u64 = 4 * 1024 * 1024;
const MAX_MODULE_SIZE: u64 = 1024 * 1024 * 1024;

pub(crate) fn inspect(path: &Path) -> Result<Value> {
    let file = File::open(path).with_context(|| format!("Open {}", path.display()))?;
    let mut archive = ZipArchive::new(file)
        .with_context(|| format!("Read package archive {}", path.display()))?;
    if archive.index_for_name("AndroidManifest.xml").is_some() {
        let (manifest, build_time) = read_manifest(&mut archive)?;
        let qua = read_qua(&mut archive, &manifest)?;
        let (sub_id, pad_sub_id) = read_app_sub_ids(&mut archive).unwrap_or((0, 0));
        let sdk_ver = read_wtlogin_sdk_ver(&mut archive).unwrap_or_default();
        let mut abis = BTreeSet::new();
        let mut fekit = Vec::new();
        for entry in archive.file_names() {
            let entry = entry?;
            if let Some((abi, library)) = entry
                .strip_prefix("lib/")
                .and_then(|path| path.split_once('/'))
            {
                if super::library_name(library) {
                    abis.insert(abi.to_owned());
                }
                if library == "libfekit.so" {
                    fekit.push(entry.into_owned());
                }
            }
        }
        fekit.sort_unstable();
        return Ok(json!({
            "format": "apk",
            "package_name": manifest.package_name,
            "version": manifest.version_name,
            "version_code": manifest.version_code,
            "target_sdk": manifest.target_sdk,
            "qua": qua,
            "sub_id": sub_id,
            "pad_sub_id": pad_sub_id,
            "sdk_ver": sdk_ver,
            "build_time": build_time,
            "abis": abis,
            "fekit_libraries": fekit,
        }));
    }
    if archive.index_for_name("module.json").is_some() {
        return inspect_module(&mut archive);
    }

    let mut modules = Vec::new();
    for entry in archive.file_names() {
        let entry = entry?;
        if entry.ends_with(".hap") || entry.ends_with(".hsp") {
            modules.push(entry.into_owned());
        }
    }
    if modules.is_empty() {
        bail!("Expected an Android APK, HarmonyOS module, or HarmonyOS App Pack");
    }
    modules.sort_unstable();
    let mut reports = Vec::with_capacity(modules.len());
    for name in modules {
        let report = inspect_embedded_module(&mut archive, &name)
            .with_context(|| format!("Inspect module {name}"))?;
        reports.push(report);
    }
    Ok(json!({ "format": "app", "modules": reports }))
}

fn inspect_module(archive: &mut ZipArchive<File>) -> Result<Value> {
    let bytes = read_entry(archive, "module.json", MAX_METADATA_SIZE)?
        .context("HarmonyOS module has no module.json")?;
    let metadata: Value = serde_json::from_slice(&bytes).context("Parse module.json")?;
    let bundle = metadata["app"]["bundleName"]
        .as_str()
        .context("Missing app.bundleName")?;
    let module = metadata["module"]["name"]
        .as_str()
        .context("Missing module.name")?;
    let module_type = metadata["module"]["type"]
        .as_str()
        .context("Missing module.type")?;
    let format = match module_type {
        "entry" | "feature" => "hap",
        "shared" => "hsp",
        _ => bail!("Unsupported HarmonyOS module type {module_type:?}"),
    };
    let mut libraries = Vec::new();
    for entry in archive.file_names() {
        let entry = entry?;
        if entry.starts_with("libs/") && entry.ends_with(".so") {
            libraries.push(entry.into_owned());
        }
    }
    libraries.sort_unstable();
    Ok(json!({
        "format": format,
        "bundle_name": bundle,
        "version": metadata["app"]["versionName"],
        "version_code": metadata["app"]["versionCode"],
        "module_name": module,
        "module_type": module_type,
        "native_libraries": libraries,
    }))
}

fn inspect_embedded_module(archive: &mut ZipArchive<File>, name: &str) -> Result<Value> {
    let entry = archive.by_name(name)?;
    ensure!(
        entry.size() <= MAX_MODULE_SIZE,
        "HarmonyOS module is too large"
    );
    let mut temporary = tempfile::tempfile()?;
    let copied = io::copy(&mut entry.take(MAX_MODULE_SIZE + 1), &mut temporary)?;
    ensure!(copied <= MAX_MODULE_SIZE, "HarmonyOS module is too large");
    temporary.seek(SeekFrom::Start(0))?;
    let mut module = ZipArchive::new(temporary)?;
    let mut report = inspect_module(&mut module)?;
    report["entry"] = json!(name);
    Ok(report)
}
