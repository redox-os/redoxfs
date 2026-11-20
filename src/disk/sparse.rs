use spin::Mutex;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use syscall::error::{EIO, Error, Result};

use crate::BLOCK_SIZE;
use crate::disk::Disk;

macro_rules! try_disk {
    ($expr:expr) => {
        match $expr {
            Ok(val) => val,
            Err(err) => {
                eprintln!("Disk I/O Error: {}", err);
                return Err(Error::new(EIO));
            }
        }
    };
}

pub struct DiskSparse {
    pub file: File,
    pub max_size: u64,
}

impl DiskSparse {
    pub fn create<P: AsRef<Path>>(path: P, max_size: u64) -> Result<DiskSparse> {
        let file = try_disk!(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .open(path)
        );
        Ok(DiskSparse {
            file: file,
            max_size,
        })
    }
}

impl Disk for Mutex<DiskSparse> {
    unsafe fn read_at(&self, block: u64, buffer: &mut [u8]) -> Result<usize> {
        let mut me = self.lock();
        try_disk!(me.file.seek(SeekFrom::Start(block * BLOCK_SIZE)));
        let count = try_disk!(me.file.read(buffer));
        Ok(count)
    }

    unsafe fn write_at(&self, block: u64, buffer: &[u8]) -> Result<usize> {
        let mut me = self.lock();

        try_disk!(me.file.seek(SeekFrom::Start(block * BLOCK_SIZE)));
        let count = try_disk!(me.file.write(buffer));
        Ok(count)
    }

    fn size(&self) -> Result<u64> {
        Ok(self.lock().max_size)
    }
}
