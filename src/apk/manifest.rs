use anyhow::{Context, Result, bail, ensure};

use super::{le16, le32, region};

pub(super) struct Manifest {
    pub package_name: String,
    pub version_name: Option<String>,
    pub version_code: Option<u32>,
    pub target_sdk: Option<i32>,
}

pub(super) fn read(bytes: &[u8]) -> Result<Manifest> {
    ensure!(
        le16(bytes, 0)? == 3,
        "Expected an Android binary XML manifest"
    );
    let root = region(bytes, 0, le32(bytes, 4)? as usize)?;
    let mut offset = le16(root, 2)? as usize;
    ensure!(
        (8..=root.len()).contains(&offset),
        "Invalid Android XML header size"
    );
    let mut strings = None;
    let mut package_name = None;
    let mut version_name = None;
    let mut version_code = None;
    let mut target_sdk = None;
    while offset < root.len() {
        let size = le32(root, offset + 4)? as usize;
        let chunk = region(root, offset, size)?;
        let header_size = le16(chunk, 2)? as usize;
        ensure!(
            (8..=size).contains(&header_size),
            "Invalid Android XML chunk size"
        );
        match le16(chunk, 0)? {
            1 => strings = Some(StringPool::new(chunk, header_size)?),
            0x0102 => {
                let strings = strings.as_ref().context("No Android XML string pool")?;
                let extension = region(chunk, header_size, chunk.len() - header_size)?;
                let name = strings.get(le32(extension, 4)?)?;
                if name == "manifest" || name == "uses-sdk" {
                    let start = le16(extension, 8)? as usize;
                    let stride = le16(extension, 10)? as usize;
                    let count = le16(extension, 12)? as usize;
                    ensure!(stride >= 20, "Invalid Android XML attribute size");
                    for index in 0..count {
                        let attr = region(extension, start + index * stride, stride)?;
                        let attr_name = strings.get(le32(attr, 4)?)?;
                        let raw = le32(attr, 8)?;
                        let value_type = region(attr, 15, 1)?[0];
                        let value = le32(attr, 16)?;
                        match (name.as_str(), attr_name.as_str(), value_type) {
                            ("manifest", "package", 3) => package_name = Some(strings.get(value)?),
                            ("manifest", "package", _) if raw != u32::MAX => {
                                package_name = Some(strings.get(raw)?);
                            }
                            ("manifest", "versionName", 3) => {
                                version_name = Some(strings.get(value)?);
                            }
                            ("manifest", "versionCode", 0x10 | 0x11) => {
                                version_code = Some(value);
                            }
                            ("uses-sdk", "targetSdkVersion", 0x10 | 0x11) => {
                                target_sdk = Some(i32::try_from(value)?);
                            }
                            ("uses-sdk", "targetSdkVersion", 3) => {
                                target_sdk = strings.get(value)?.parse().ok();
                            }
                            _ => {}
                        }
                    }
                }
                if package_name.is_some() && target_sdk.is_some() {
                    break;
                }
            }
            _ => {}
        }
        offset += size;
    }
    let package_name = package_name.context("Android manifest contains no package name")?;
    ensure!(
        !package_name.is_empty(),
        "Android manifest has an empty package name"
    );
    Ok(Manifest {
        package_name,
        version_name,
        version_code,
        target_sdk,
    })
}

struct StringPool<'a> {
    bytes: &'a [u8],
    offsets: &'a [u8],
    utf8: bool,
}

impl<'a> StringPool<'a> {
    fn new(chunk: &'a [u8], header_size: usize) -> Result<Self> {
        let count = le32(chunk, 8)? as usize;
        let offsets = region(
            chunk,
            header_size,
            count.checked_mul(4).context("Too many manifest strings")?,
        )?;
        let flags = le32(chunk, 16)?;
        let start = le32(chunk, 20)? as usize;
        let bytes = chunk
            .get(start..)
            .context("Invalid Android XML string pool offset")?;
        Ok(Self {
            bytes,
            offsets,
            utf8: flags & 0x100 != 0,
        })
    }

    fn get(&self, index: u32) -> Result<String> {
        let slot = (index as usize)
            .checked_mul(4)
            .context("Invalid manifest string index")?;
        let offset = le32(self.offsets, slot)? as usize;
        let string = self
            .bytes
            .get(offset..)
            .context("Invalid manifest string offset")?;
        if self.utf8 {
            let (_, first) = utf8_length(string, 0)?;
            let (size, begin) = utf8_length(string, first)?;
            return Ok(std::str::from_utf8(region(string, begin, size)?)?.to_owned());
        }
        let first = le16(string, 0)? as usize;
        let (size, begin) = if first & 0x8000 == 0 {
            (first, 2)
        } else {
            (((first & 0x7fff) << 16) | le16(string, 2)? as usize, 4)
        };
        let bytes = region(
            string,
            begin,
            size.checked_mul(2).context("Invalid UTF-16 length")?,
        )?;
        let words: Vec<_> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        Ok(String::from_utf16(&words)?)
    }
}

fn utf8_length(bytes: &[u8], offset: usize) -> Result<(usize, usize)> {
    let first = *bytes
        .get(offset)
        .context("Missing manifest string length")? as usize;
    if first & 0x80 == 0 {
        return Ok((first, offset + 1));
    }
    if let Some(&second) = bytes.get(offset + 1) {
        return Ok((((first & 0x7f) << 8) | second as usize, offset + 2));
    }
    bail!("Truncated Android manifest string length")
}
