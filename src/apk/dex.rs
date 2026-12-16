use anyhow::{Context, Result, bail, ensure};

use super::{le16, le32, region};
use crate::crypto::febound::DtConfig;

const FEBOUND_CLASS: &[u8] = b"Lcom/tencent/mobileqq/dt/model/FEBound;";

pub(super) fn watch_qua(bytes: &[u8], version: &str) -> Result<Option<String>> {
    ensure!(bytes.starts_with(b"dex\n"), "Invalid DEX header");
    let dex = Dex { bytes };
    let prefix = format!("{}{version}_", super::WATCH_QUA_PREFIX);
    let mut qua = None;
    for index in 0..le32(bytes, 56)? {
        let value = dex.string(index)?;
        if !value.starts_with(prefix.as_bytes()) {
            continue;
        }
        let value = std::str::from_utf8(value)?;
        ensure!(
            value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._".contains(&byte)),
            "Invalid QQ Watch QUA"
        );
        ensure!(
            qua.is_none_or(|previous| previous == value),
            "Ambiguous QQ Watch QUA"
        );
        qua = Some(value);
    }
    Ok(qua.map(str::to_owned))
}

pub(super) fn tables(bytes: &[u8]) -> Result<Option<DtConfig>> {
    ensure!(bytes.starts_with(b"dex\n"), "Invalid DEX header");
    let dex = Dex { bytes };
    let classes = dex.table(96, 32)?;
    for class in classes.as_chunks::<32>().0 {
        let class_index = le32(class, 0)?;
        if dex.type_name(class_index)? == FEBOUND_CLASS {
            let start = le32(class, 24)? as usize;
            let code = dex.initializer(start)?;
            return read_initializer(&dex, class_index, code).map(Some);
        }
    }
    Ok(None)
}

struct Dex<'a> {
    bytes: &'a [u8],
}

impl<'a> Dex<'a> {
    fn table(&self, header: usize, stride: usize) -> Result<&'a [u8]> {
        let count = le32(self.bytes, header)? as usize;
        let offset = le32(self.bytes, header + 4)? as usize;
        let length = count
            .checked_mul(stride)
            .context("Invalid DEX table size")?;
        region(self.bytes, offset, length)
    }

    fn entry(&self, header: usize, index: u32, stride: usize) -> Result<&'a [u8]> {
        let offset = (index as usize)
            .checked_mul(stride)
            .context("Invalid DEX index")?;
        region(self.table(header, stride)?, offset, stride)
    }

    fn string(&self, index: u32) -> Result<&'a [u8]> {
        let offset = le32(self.entry(56, index, 4)?, 0)? as usize;
        let mut input = self
            .bytes
            .get(offset..)
            .context("Invalid DEX string offset")?;
        take_uleb(&mut input)?; // UTF-16 length
        let end = input
            .iter()
            .position(|&byte| byte == 0)
            .context("Unterminated DEX string")?;
        Ok(&input[..end])
    }

    fn type_name(&self, index: u32) -> Result<&'a [u8]> {
        self.string(le32(self.entry(64, index, 4)?, 0)?)
    }

    fn field_name(&self, index: u16, owner: u32) -> Result<Option<&'a [u8]>> {
        let field = self.entry(80, index.into(), 8)?;
        if u32::from(le16(field, 0)?) != owner || self.type_name(le16(field, 2)?.into())? != b"[[B"
        {
            return Ok(None);
        }
        self.string(le32(field, 4)?).map(Some)
    }

    fn initializer(&self, offset: usize) -> Result<Vec<u16>> {
        ensure!(offset != 0, "FEBound has no DEX class data");
        let mut input = self
            .bytes
            .get(offset..)
            .context("Invalid FEBound class data offset")?;
        let static_fields = take_uleb(&mut input)?;
        let instance_fields = take_uleb(&mut input)?;
        let direct_methods = take_uleb(&mut input)?;
        take_uleb(&mut input)?; // virtual methods
        for _ in 0..u64::from(static_fields) + u64::from(instance_fields) {
            take_uleb(&mut input)?;
            take_uleb(&mut input)?;
        }
        let mut index = 0_u32;
        for _ in 0..direct_methods {
            index = index
                .checked_add(take_uleb(&mut input)?)
                .context("Invalid DEX method index")?;
            take_uleb(&mut input)?; // access flags
            let code = take_uleb(&mut input)? as usize;
            let method = self.entry(88, index, 8)?;
            if self.string(le32(method, 4)?)? == b"<clinit>" {
                ensure!(code != 0, "FEBound has no static initializer code");
                let header = region(self.bytes, code, 16)?;
                let count = le32(header, 12)? as usize;
                let size = count
                    .checked_mul(2)
                    .context("Invalid FEBound initializer size")?;
                return Ok(region(self.bytes, code + 16, size)?
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect());
            }
        }
        bail!("FEBound has no static initializer")
    }
}

fn take_uleb(input: &mut &[u8]) -> Result<u32> {
    let mut value = 0;
    for shift in (0..32).step_by(7) {
        let (&byte, rest) = input.split_first().context("Truncated DEX ULEB128")?;
        *input = rest;
        ensure!(shift != 28 || byte <= 15, "Invalid DEX ULEB128");
        value |= u32::from(byte & 127) << shift;
        if byte & 128 == 0 {
            return Ok(value);
        }
    }
    bail!("Invalid DEX ULEB128")
}

#[derive(Clone, Copy)]
enum Register {
    Unknown,
    Integer(i32),
    Array(usize),
}

enum Array {
    Row([u8; 16]),
    Table(Vec<Option<usize>>),
}

impl Register {
    fn index(self) -> Option<usize> {
        match self {
            Self::Integer(value) => usize::try_from(value).ok(),
            _ => None,
        }
    }

    fn array(self) -> Option<usize> {
        match self {
            Self::Array(index) => Some(index),
            _ => None,
        }
    }
}

fn read_initializer(dex: &Dex<'_>, class_index: u32, code: Vec<u16>) -> Result<DtConfig> {
    let mut registers = [Register::Unknown; 256];
    let mut arrays = Vec::new();
    let mut encode = None;
    let mut decode = None;
    let mut pc = 0;
    // Walk the literal array assignments. Calls and QFix branches in the initializer
    // are never executed, and table direction comes from the destination field.
    loop {
        let word = |index| {
            code.get(index)
                .copied()
                .context("Truncated FEBound initializer")
        };
        let instruction = word(pc)?;
        let op = instruction as u8;
        let reg = (instruction >> 8) as usize;
        let first = reg & 15;
        let second = reg >> 4;
        pc += match op {
            0x00 | 0x0e => 1, // nop / return-void (QFix early return)
            0x01 | 0x07 => {
                registers[first] = registers[second];
                1
            }
            0x02 | 0x08 => {
                registers[reg] = *registers
                    .get(word(pc + 1)? as usize)
                    .context("Invalid DEX register")?;
                2
            }
            0x0a..=0x0d => {
                registers[reg] = Register::Unknown;
                1
            }
            0x12 => {
                registers[first] = Register::Integer((instruction as i16 >> 12).into());
                1
            }
            0x13 => {
                registers[reg] = Register::Integer((word(pc + 1)? as i16).into());
                2
            }
            0x14 => {
                registers[reg] = Register::Integer(signed_word_pair(word(pc + 1)?, word(pc + 2)?));
                3
            }
            0x15 => {
                registers[reg] = Register::Integer(i32::from(word(pc + 1)?) << 16);
                2
            }
            0x1a | 0x1c | 0x22 | 0x60..=0x66 => {
                registers[reg] = Register::Unknown;
                2
            }
            0x23 => {
                let count = registers[second].index();
                let array = match (dex.type_name(word(pc + 1)?.into())?, count) {
                    (b"[B", Some(16)) => Some(Array::Row([0; 16])),
                    (b"[[B", Some(size @ 1..=4096)) => Some(Array::Table(vec![None; size])),
                    _ => None,
                };
                registers[first] = array.map_or(Register::Unknown, |array| {
                    let index = arrays.len();
                    arrays.push(array);
                    Register::Array(index)
                });
                2
            }
            0x26 => {
                if let Some(index) = registers[reg].array() {
                    let offset = signed_word_pair(word(pc + 1)?, word(pc + 2)?);
                    let start = pc
                        .checked_add_signed(offset as isize)
                        .context("Invalid FEBound array offset")?;
                    let payload = code
                        .get(start..)
                        .and_then(|words| words.get(..12))
                        .context("Truncated FEBound byte array")?;
                    ensure!(
                        payload[..4] == [0x0300, 1, 16, 0],
                        "Invalid FEBound byte array"
                    );
                    let Array::Row(row) = &mut arrays[index] else {
                        bail!("Unexpected nested FEBound array payload");
                    };
                    for (bytes, word) in row.as_chunks_mut::<2>().0.iter_mut().zip(&payload[4..]) {
                        bytes.copy_from_slice(&word.to_le_bytes());
                    }
                }
                3
            }
            0x32..=0x3d => 2, // conditional branches around hot-patch code
            0x4f => {
                let operands = word(pc + 1)?;
                if let (Some(array), Some(position), Register::Integer(value)) = (
                    registers[(operands & 255) as usize].array(),
                    registers[(operands >> 8) as usize].index(),
                    registers[reg],
                ) {
                    let Array::Row(row) = &mut arrays[array] else {
                        bail!("Expected FEBound byte row")
                    };
                    *row.get_mut(position)
                        .context("FEBound byte index out of bounds")? = value as u8;
                }
                2
            }
            0x4d => {
                let operands = word(pc + 1)?;
                if let (Some(row), Some(table), Some(position)) = (
                    registers[reg].array(),
                    registers[(operands & 255) as usize].array(),
                    registers[(operands >> 8) as usize].index(),
                ) {
                    let Array::Table(entries) = &mut arrays[table] else {
                        bail!("Expected FEBound table")
                    };
                    *entries
                        .get_mut(position)
                        .context("FEBound row index out of bounds")? = Some(row);
                }
                2
            }
            0x69 => {
                if let Some(name) = dex.field_name(word(pc + 1)?, class_index)? {
                    let destination = match name {
                        b"mConfigEnCode" => Some(&mut encode),
                        b"mConfigDeCode" => Some(&mut decode),
                        _ => None,
                    };
                    if let Some(destination) = destination {
                        ensure!(destination.is_none(), "Repeated FEBound table assignment");
                        let index = registers[reg]
                            .array()
                            .context("Missing FEBound table value")?;
                        let Array::Table(entries) = &arrays[index] else {
                            bail!("Expected FEBound table")
                        };
                        let mut rows = Vec::with_capacity(entries.len());
                        for entry in entries {
                            let index = entry.context("Missing FEBound row")?;
                            let Array::Row(row) = arrays[index] else {
                                bail!("Expected FEBound row")
                            };
                            rows.push(row);
                        }
                        *destination = Some(rows);
                    }
                }
                2
            }
            0x67..=0x6d => 2,               // unrelated static field assignments
            0x6e..=0x72 | 0x74..=0x78 => 3, // method calls outside literal construction
            other => bail!("Unsupported FEBound initializer opcode {other:#04x} at code unit {pc}"),
        };
        if let (Some(en), Some(de)) = (encode.as_ref(), decode.as_ref()) {
            return Ok(DtConfig {
                en: en.clone(),
                de: de.clone(),
            });
        }
    }
}

fn signed_word_pair(low: u16, high: u16) -> i32 {
    (u32::from(low) | (u32::from(high) << 16)) as i32
}
