use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct FeBound {
    encode_table: Vec<[u8; 16]>,
    decode_table: Vec<[u8; 16]>,
}

#[derive(Deserialize)]
struct DtConfigJson {
    en: Vec<Vec<u8>>,
    de: Vec<Vec<u8>>,
}

impl FeBound {
    pub fn load_from_dir(base_dir: &Path) -> Result<Self> {
        let path = base_dir.join("dtconfig.json");
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("Failed to read {}", path.display()))?;
        let parsed: DtConfigJson = serde_json::from_str(&text)
            .with_context(|| format!("Failed to parse {}", path.display()))?;

        let encode_table = Self::convert_rows(&parsed.en, "en")?;
        let decode_table = Self::convert_rows(&parsed.de, "de")?;

        Ok(Self {
            encode_table,
            decode_table,
        })
    }

    fn convert_rows(rows: &[Vec<u8>], name: &str) -> Result<Vec<[u8; 16]>> {
        if rows.is_empty() {
            bail!("dtconfig.json '{}' table is empty", name);
        }
        let mut out = Vec::with_capacity(rows.len());
        for (i, row) in rows.iter().enumerate() {
            if row.len() != 16 {
                bail!(
                    "dtconfig.json '{}'[{}] expected 16 entries, got {}",
                    name,
                    i,
                    row.len()
                );
            }
            let mut arr = [0u8; 16];
            arr.copy_from_slice(row);
            out.push(arr);
        }
        Ok(out)
    }

    pub fn checksum(&self) -> i32 {
        let sum_en: i32 = self
            .encode_table
            .iter()
            .flat_map(|r| r.iter())
            .map(|&b| (b as i8) as i32)
            .sum();
        let sum_de: i32 = self
            .decode_table
            .iter()
            .flat_map(|r| r.iter())
            .map(|&b| (b as i8) as i32)
            .sum();
        sum_en + sum_de
    }

    /// mode == 1: encode, mode == 2: decode
    pub fn transform(&self, mode: i32, data: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; data.len()];
        let table = match mode {
            1 => &self.encode_table,
            2 => &self.decode_table,
            _ => return out,
        };
        let level1 = table.len();
        if level1 == 0 {
            return out;
        }
        for (i, &b) in data.iter().enumerate() {
            let i2 = i * 2;
            let hi = table[i2 % level1][((b >> 4) & 0x0F) as usize];
            let lo = table[(i2 + 1) % level1][(b & 0x0F) as usize];
            out[i] = (hi << 4) | lo;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::FeBound;

    #[test]
    fn test_febound_transform() {
        let identity = std::array::from_fn(|index| index as u8);
        let reverse = identity.map(|value| 15 - value);
        let table = vec![identity, reverse];
        let bound = FeBound {
            encode_table: table.clone(),
            decode_table: table,
        };

        assert_eq!(bound.checksum(), 480);
        let encoded = bound.transform(1, &[0xAB, 0x03]);
        assert_eq!(encoded, [0xA4, 0x0C]);
        assert_eq!(bound.transform(2, &encoded), [0xAB, 0x03]);
    }
}
