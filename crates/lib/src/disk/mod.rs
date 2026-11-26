use syscall::error::Result;

#[cfg(feature = "std")]
pub use self::cache::DiskCache;
#[cfg(feature = "std")]
pub use self::file::DiskFile;
#[cfg(feature = "std")]
pub use self::io::DiskIo;
#[cfg(feature = "std")]
pub use self::memory::DiskMemory;
#[cfg(feature = "std")]
pub use self::sparse::DiskSparse;

#[cfg(feature = "std")]
mod cache;
#[cfg(feature = "std")]
mod file;
#[cfg(feature = "std")]
mod io;
#[cfg(feature = "std")]
mod memory;
#[cfg(all(feature = "std", target_os = "redox"))]
pub mod ring;
#[cfg(feature = "std")]
mod sparse;

/// A disk
#[trait_variant::make(Send)]
pub trait Disk {
    /// Read blocks from disk
    ///
    /// # Safety
    /// Unsafe to discourage use, use filesystem wrappers instead
    async unsafe fn read_at(&mut self, block: u64, buffer: &mut [u8]) -> Result<usize>;

    /// Write blocks to disk
    ///
    /// # Safety
    /// Unsafe to discourage use, use filesystem wrappers instead
    async unsafe fn write_at(&mut self, block: u64, buffer: &[u8]) -> Result<usize>;

    /// Write blocks to the disk
    ///
    /// # Safety
    /// Unsafe to discourage use, use filesystem wrappers instead
    async unsafe fn write_at_batched(&mut self, batch: &[(u64, &[u8])]) -> Result<usize> {
        async move {
            let mut written = 0;
            for (block, buf) in batch {
                written += unsafe { self.write_at(*block, buf).await? };
            }
            Ok(written)
        }
    }

    /// Get size of disk in bytes
    fn size(&mut self) -> Result<u64>;
}

pub enum DynDisk {
    DiskFile(self::file::DiskFile),
    #[cfg(target_os = "redox")]
    DiskRing(self::ring::DiskRing),
}

impl Disk for DynDisk {
    async unsafe fn read_at(&mut self, block: u64, buffer: &mut [u8]) -> Result<usize> {
        match self {
            DynDisk::DiskFile(v) => unsafe { v.read_at(block, buffer).await },
            #[cfg(target_os = "redox")]
            DynDisk::DiskRing(v) => unsafe { v.read_at(block, buffer).await },
        }
    }

    async unsafe fn write_at(&mut self, block: u64, buffer: &[u8]) -> Result<usize> {
        match self {
            DynDisk::DiskFile(v) => unsafe { v.write_at(block, buffer).await },
            #[cfg(target_os = "redox")]
            DynDisk::DiskRing(v) => unsafe { v.write_at(block, buffer).await },
        }
    }

    fn size(&mut self) -> Result<u64> {
        match self {
            DynDisk::DiskFile(v) => v.size(),
            #[cfg(target_os = "redox")]
            DynDisk::DiskRing(v) => v.size(),
        }
    }
}
