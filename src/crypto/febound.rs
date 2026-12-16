use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::Path;

const ROWS: usize = 32;

#[derive(Debug, Clone)]
pub struct FeBound {
    encode_table: Vec<[u8; 16]>,
    decode_table: Vec<[u8; 16]>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct DtConfig {
    pub en: Vec<[u8; 16]>,
    pub de: Vec<[u8; 16]>,
}

impl DtConfig {
    pub(crate) fn validate(&self) -> Result<()> {
        for (name, table) in [("en", &self.en), ("de", &self.de)] {
            if table.len() != ROWS {
                bail!(
                    "FEBound '{name}' must have {ROWS} rows, found {}",
                    table.len()
                );
            }
            for (index, row) in table.iter().enumerate() {
                let mut ordered = *row;
                ordered.sort_unstable();
                if ordered != std::array::from_fn(|index| index as u8) {
                    bail!("FEBound '{name}'[{index}] must be a permutation of 0..15");
                }
            }
        }
        Ok(())
    }
}

impl FeBound {
    pub fn load_from_dir(base_dir: &Path) -> Result<Self> {
        let path = base_dir.join("dtconfig.toml");
        let tables: DtConfig = crate::config::read_toml(&path)?;
        tables
            .validate()
            .with_context(|| format!("Validate {}", path.display()))?;
        Ok(Self {
            encode_table: tables.en,
            decode_table: tables.de,
        })
    }

    #[cfg(test)]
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
            // Java returns the zero-filled output array for unsupported modes.
            _ => return out,
        };
        for (i, &b) in data.iter().enumerate() {
            let i2 = i * 2;
            let hi = table[i2 % ROWS][(b >> 4) as usize];
            let lo = table[(i2 + 1) % ROWS][(b & 0x0F) as usize];
            out[i] = (hi << 4) | lo;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{DtConfig, FeBound, ROWS};

    #[test]
    fn test_febound_transform() {
        let identity = std::array::from_fn(|index| index as u8);
        let reverse = identity.map(|value| 15 - value);
        let mut tables = DtConfig {
            en: vec![identity; ROWS],
            de: vec![reverse; ROWS],
        };
        tables.en[1] = reverse;
        tables.de[1] = identity;
        tables.de.pop();
        assert!(tables.validate().is_err());
        tables.de.push(reverse);
        tables.validate().unwrap();
        let bound = FeBound {
            encode_table: tables.en,
            decode_table: tables.de,
        };

        let mut encoded = [0xAB; 17];
        encoded[0] = 0xA4;
        encoded[16] = 0xA4;
        let mut decoded = [0x54; 17];
        decoded[0] = 0x5B;
        decoded[16] = 0x5B;

        assert_eq!(bound.checksum(), 7680);
        assert_eq!(bound.transform(1, &[0xAB; 17]), encoded);
        assert_eq!(bound.transform(2, &[0xAB; 17]), decoded);
        assert_eq!(bound.transform(0, &[0xAB]), [0]);
    }
}
