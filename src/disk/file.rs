use spin::Mutex;
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom};
use std::os::unix::fs::FileExt;
use std::path::Path;

use syscall::error::{EIO, Error, Result};

use crate::BLOCK_SIZE;
use crate::disk::Disk;

pub struct DiskFile {
    pub file: File,
}

trait ResultExt {
    type T;
    fn or_eio(self) -> Result<Self::T>;
}
impl<T> ResultExt for Result<T> {
    type T = T;
    fn or_eio(self) -> Result<Self::T> {
        match self {
            Ok(t) => Ok(t),
            Err(err) => {
                eprintln!("RedoxFS: IO ERROR: {err}");
                Err(Error::new(EIO))
            }
        }
    }
}
impl<T> ResultExt for std::io::Result<T> {
    type T = T;
    fn or_eio(self) -> Result<Self::T> {
        match self {
            Ok(t) => Ok(t),
            Err(err) => {
                eprintln!("RedoxFS: IO ERROR: {err}");
                Err(Error::new(EIO))
            }
        }
    }
}

impl DiskFile {
    pub fn open(path: impl AsRef<Path>) -> Result<DiskFile> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .or_eio()?;
        Ok(DiskFile { file: file })
    }

    pub fn create(path: impl AsRef<Path>, size: u64) -> Result<DiskFile> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(path)
            .or_eio()?;
        file.set_len(size).or_eio()?;
        Ok(DiskFile { file: file })
    }
}

impl Disk for Mutex<DiskFile> {
    unsafe fn read_at(&self, block: u64, buffer: &mut [u8]) -> Result<usize> {
        self.lock()
            .file
            .read_at(buffer, block * BLOCK_SIZE)
            .or_eio()
    }

    unsafe fn write_at(&self, block: u64, buffer: &[u8]) -> Result<usize> {
        self.lock()
            .file
            .write_at(buffer, block * BLOCK_SIZE)
            .or_eio()
    }

    fn size(&self) -> Result<u64> {
        self.lock().file.seek(SeekFrom::End(0)).or_eio()
    }
}

impl From<File> for DiskFile {
    fn from(file: File) -> Self {
        Self { file: file }
    }
}
