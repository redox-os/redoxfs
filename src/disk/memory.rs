use spin::Mutex;

use syscall::error::{EIO, Error, Result};

use crate::BLOCK_SIZE;
use crate::disk::Disk;

pub struct DiskMemory {
    data: Vec<u8>,
}

impl DiskMemory {
    pub fn new(size: u64) -> DiskMemory {
        DiskMemory {
            data: vec![0; size as usize],
        }
    }
}

impl Disk for Mutex<DiskMemory> {
    unsafe fn read_at(&self, block: u64, buffer: &mut [u8]) -> Result<usize> {
        let me = self.lock();

        let offset = (block * BLOCK_SIZE) as usize;
        let end = offset + buffer.len();
        if end > me.data.len() {
            return Err(Error::new(EIO));
        }
        buffer.copy_from_slice(&me.data[offset..end]);
        Ok(buffer.len())
    }

    unsafe fn write_at(&self, block: u64, buffer: &[u8]) -> Result<usize> {
        let mut me = self.lock();

        let offset = (block * BLOCK_SIZE) as usize;
        let end = offset + buffer.len();
        if end > me.data.len() {
            return Err(Error::new(EIO));
        }
        me.data[offset..end].copy_from_slice(buffer);
        Ok(buffer.len())
    }

    fn size(&self) -> Result<u64> {
        Ok(self.lock().data.len() as u64)
    }
}
