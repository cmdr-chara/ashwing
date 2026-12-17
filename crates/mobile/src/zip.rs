use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use thiserror::Error;

const EOCD_SIG: u32 = 0x0605_4b50;
const CENTRAL_SIG: u32 = 0x0201_4b50;
const LOCAL_SIG: u32 = 0x0403_4b50;

#[derive(Debug, Error)]
pub enum ZipError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("end of central directory not found")]
    EndNotFound,
    #[error("multi-disk ZIP archives are unsupported")]
    MultiDisk,
    #[error("ZIP64 records are not supported yet")]
    Zip64Unsupported,
    #[error("malformed ZIP central directory")]
    Malformed,
    #[error("unsupported compression method {0}")]
    UnsupportedCompression(u16),
    #[error("ZIP entry not found: {0}")]
    MissingEntry(String),
    #[error("ZIP output is too large for non-ZIP64 records")]
    TooLarge,
    #[error("unsupported output compression method {0}")]
    UnsupportedOutputCompression(u16),
    #[error("invalid ZIP output input: {0}")]
    InvalidInput(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZipEntry {
    pub name: String,
    pub compression_method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
}

#[derive(Debug)]
pub struct ZipPackage {
    path: PathBuf,
    entries: Vec<ZipEntry>,
    central_directory_offset: u64,
}

impl ZipPackage {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ZipError> {
        let path = path.as_ref().to_path_buf();
        let mut file = File::open(&path)?;
        let len = file.metadata()?.len();
        if len < 22 {
            return Err(ZipError::EndNotFound);
        }
        let tail_len = len.min(22 + 65_535);
        file.seek(SeekFrom::End(-(tail_len as i64)))?;
        let mut tail = vec![0u8; tail_len as usize];
        file.read_exact(&mut tail)?;

        let mut eocd_pos = None;
        for pos in (0..=tail.len() - 22).rev() {
            if u32::from_le_bytes(tail[pos..pos + 4].try_into().expect("eocd sig")) == EOCD_SIG {
                let comment_len = u16::from_le_bytes([tail[pos + 20], tail[pos + 21]]) as usize;
                if pos + 22 + comment_len == tail.len() {
                    eocd_pos = Some(pos);
                    break;
                }
            }
        }
        let eocd_pos = eocd_pos.ok_or(ZipError::EndNotFound)?;
        let eocd = &tail[eocd_pos..eocd_pos + 22];
        let disk = le_u16(eocd, 4);
        let cd_disk = le_u16(eocd, 6);
        if disk != 0 || cd_disk != 0 {
            return Err(ZipError::MultiDisk);
        }
        let total_entries = le_u16(eocd, 10) as usize;
        let cd_size = le_u32(eocd, 12);
        let cd_offset = le_u32(eocd, 16);
        if total_entries == 0xffff || cd_size == u32::MAX || cd_offset == u32::MAX {
            return Err(ZipError::Zip64Unsupported);
        }

        file.seek(SeekFrom::Start(cd_offset as u64))?;
        let mut entries = Vec::with_capacity(total_entries);
        for _ in 0..total_entries {
            let mut header = [0u8; 46];
            file.read_exact(&mut header)?;
            if u32::from_le_bytes(header[0..4].try_into().expect("central sig")) != CENTRAL_SIG {
                return Err(ZipError::Malformed);
            }
            let method = le_u16(&header, 10);
            let compressed_size = le_u32(&header, 20);
            let uncompressed_size = le_u32(&header, 24);
            let name_len = le_u16(&header, 28) as usize;
            let extra_len = le_u16(&header, 30) as usize;
            let comment_len = le_u16(&header, 32) as usize;
            let local_header_offset = le_u32(&header, 42);
            if compressed_size == u32::MAX
                || uncompressed_size == u32::MAX
                || local_header_offset == u32::MAX
            {
                return Err(ZipError::Zip64Unsupported);
            }
            let mut name = vec![0u8; name_len];
            file.read_exact(&mut name)?;
            file.seek(SeekFrom::Current((extra_len + comment_len) as i64))?;
            entries.push(ZipEntry {
                name: String::from_utf8_lossy(&name).into_owned(),
                compression_method: method,
                compressed_size: compressed_size as u64,
                uncompressed_size: uncompressed_size as u64,
                local_header_offset: local_header_offset as u64,
            });
        }
        Ok(Self {
            path,
            entries,
            central_directory_offset: cd_offset as u64,
        })
    }

    pub fn entries(&self) -> &[ZipEntry] {
        &self.entries
    }

    pub fn central_directory_offset(&self) -> u64 {
        self.central_directory_offset
    }

    pub fn entry(&self, name: &str) -> Option<&ZipEntry> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    pub fn read_entry(&self, entry: &ZipEntry) -> Result<Vec<u8>, ZipError> {
        let mut file = File::open(&self.path)?;
        file.seek(SeekFrom::Start(entry.local_header_offset))?;
        let mut header = [0u8; 30];
        file.read_exact(&mut header)?;
        if u32::from_le_bytes(header[0..4].try_into().expect("local sig")) != LOCAL_SIG {
            return Err(ZipError::Malformed);
        }
        let name_len = le_u16(&header, 26) as u64;
        let extra_len = le_u16(&header, 28) as u64;
        file.seek(SeekFrom::Current((name_len + extra_len) as i64))?;
        let mut compressed = vec![0u8; entry.compressed_size as usize];
        file.read_exact(&mut compressed)?;
        match entry.compression_method {
            0 => Ok(compressed),
            8 => {
                let mut out = Vec::with_capacity(entry.uncompressed_size as usize);
                DeflateDecoder::new(&compressed[..]).read_to_end(&mut out)?;
                Ok(out)
            }
            method => Err(ZipError::UnsupportedCompression(method)),
        }
    }

    pub fn read_named_entry(&self, name: &str) -> Result<Vec<u8>, ZipError> {
        let entry = self
            .entry(name)
            .ok_or_else(|| ZipError::MissingEntry(name.to_string()))?;
        self.read_entry(entry)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZipWriteEntry {
    pub name: String,
    pub compression_method: u16,
    pub data: Vec<u8>,
}

/// Streaming non-ZIP64 writer. Stored shared libraries are padded in their
/// local extra field so file data starts on a 4096-byte boundary, and stored
/// resources.arsc data is aligned to four bytes.
pub struct ZipWriter {
    file: File,
    position: u64,
    central: Vec<u8>,
    entries: usize,
}

impl ZipWriter {
    pub fn create(path: impl AsRef<Path>) -> Result<Self, ZipError> {
        Ok(Self {
            file: File::create(path)?,
            position: 0,
            central: Vec::new(),
            entries: 0,
        })
    }

    pub fn write_entry(
        &mut self,
        name: &str,
        compression_method: u16,
        data: &[u8],
    ) -> Result<(), ZipError> {
        if data.len() > u32::MAX as usize {
            return Err(ZipError::TooLarge);
        }
        let compressed = match compression_method {
            0 => data.to_vec(),
            8 => {
                let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
                encoder.write_all(data)?;
                encoder.finish()?
            }
            method => return Err(ZipError::UnsupportedOutputCompression(method)),
        };
        if compressed.len() > u32::MAX as usize {
            return Err(ZipError::TooLarge);
        }
        let crc = crc32fast::hash(data);
        let alignment = if compression_method == 0 && name.ends_with(".so") {
            4096usize
        } else if compression_method == 0 && name == "resources.arsc" {
            4usize
        } else {
            0
        };
        let extra = if alignment == 0 {
            Vec::new()
        } else {
            let base = self.position as usize + 30 + name.len() + 4;
            let padding = (alignment - base % alignment) % alignment;
            let mut extra = Vec::with_capacity(4 + padding);
            extra.extend(0xffffu16.to_le_bytes());
            extra.extend((padding as u16).to_le_bytes());
            extra.resize(4 + padding, 0);
            extra
        };
        if name.len() > u16::MAX as usize || extra.len() > u16::MAX as usize {
            return Err(ZipError::TooLarge);
        }
        if self.position > u32::MAX as u64 {
            return Err(ZipError::TooLarge);
        }
        let local_offset = self.position as u32;

        let mut local = Vec::with_capacity(30 + name.len() + extra.len());
        local.extend(LOCAL_SIG.to_le_bytes());
        local.extend(20u16.to_le_bytes());
        local.extend(0u16.to_le_bytes());
        local.extend(compression_method.to_le_bytes());
        local.extend(0u16.to_le_bytes());
        local.extend(0u16.to_le_bytes());
        local.extend(crc.to_le_bytes());
        local.extend((compressed.len() as u32).to_le_bytes());
        local.extend((data.len() as u32).to_le_bytes());
        local.extend((name.len() as u16).to_le_bytes());
        local.extend((extra.len() as u16).to_le_bytes());
        local.extend(name.as_bytes());
        local.extend(&extra);
        self.write_bytes(&local)?;
        self.write_bytes(&compressed)?;

        self.central.extend(CENTRAL_SIG.to_le_bytes());
        self.central.extend(20u16.to_le_bytes());
        self.central.extend(20u16.to_le_bytes());
        self.central.extend(0u16.to_le_bytes());
        self.central.extend(compression_method.to_le_bytes());
        self.central.extend(0u16.to_le_bytes());
        self.central.extend(0u16.to_le_bytes());
        self.central.extend(crc.to_le_bytes());
        self.central.extend((compressed.len() as u32).to_le_bytes());
        self.central.extend((data.len() as u32).to_le_bytes());
        self.central.extend((name.len() as u16).to_le_bytes());
        self.central.extend((extra.len() as u16).to_le_bytes());
        self.central.extend(0u16.to_le_bytes());
        self.central.extend(0u16.to_le_bytes());
        self.central.extend(0u16.to_le_bytes());
        self.central.extend(0u32.to_le_bytes());
        self.central.extend(local_offset.to_le_bytes());
        self.central.extend(name.as_bytes());
        self.central.extend(&extra);
        self.entries += 1;
        Ok(())
    }

    pub fn finish(mut self) -> Result<(), ZipError> {
        if self.entries > u16::MAX as usize {
            return Err(ZipError::TooLarge);
        }
        let cd_offset = self.position;
        let cd_size = self.central.len();
        if cd_offset > u32::MAX as u64 || cd_size > u32::MAX as usize {
            return Err(ZipError::TooLarge);
        }
        self.write_bytes(&self.central.clone())?;
        let mut eocd = Vec::with_capacity(22);
        eocd.extend(EOCD_SIG.to_le_bytes());
        eocd.extend(0u16.to_le_bytes());
        eocd.extend(0u16.to_le_bytes());
        eocd.extend((self.entries as u16).to_le_bytes());
        eocd.extend((self.entries as u16).to_le_bytes());
        eocd.extend((cd_size as u32).to_le_bytes());
        eocd.extend((cd_offset as u32).to_le_bytes());
        eocd.extend(0u16.to_le_bytes());
        self.write_bytes(&eocd)?;
        Ok(())
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), ZipError> {
        self.file.write_all(bytes)?;
        self.position = self
            .position
            .checked_add(bytes.len() as u64)
            .ok_or(ZipError::TooLarge)?;
        Ok(())
    }
}

/// Convenience helper for small in-memory archives. Large package patching
/// should use ZipWriter directly so only one entry is held at a time.
pub fn write_zip(path: impl AsRef<Path>, entries: &[ZipWriteEntry]) -> Result<(), ZipError> {
    let mut writer = ZipWriter::create(path)?;
    for entry in entries {
        writer.write_entry(&entry.name, entry.compression_method, &entry.data)?;
    }
    writer.finish()
}

fn le_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().expect("u16"))
}

fn le_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("u32"))
}
