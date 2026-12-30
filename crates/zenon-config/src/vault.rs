use std::path::Path;
use std::sync::Mutex;

use zenon_core::{BootstrapHardwareProfile, Result, ZenonError, align_up};

use crate::lkg::{decode_lkg, encode_lkg, load_with_lkg_fallback, write_lkg_bytes};
use crate::schema::{RuntimeKnobs, ZenonConfig, zeroize_bytes};

#[inline]
fn os_page_size() -> usize {
    // SAFETY: sysconf(_SC_PAGESIZE) is a pure OS query with no memory side effects.
    let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if sz <= 0 { 4096 } else { sz as usize }
}

struct ResealGuard {
    data_ptr: *mut libc::c_void,
    data_len: usize,
}

impl Drop for ResealGuard {
    fn drop(&mut self) {
        // SAFETY: data_ptr..data_ptr+data_len is the valid page-aligned vault payload mapping.
        unsafe {
            libc::mprotect(self.data_ptr, self.data_len, libc::PROT_NONE);
        }
    }
}

pub struct ConfigVault {
    base_ptr: *mut libc::c_void,
    data_ptr: *mut libc::c_void,
    total_len: usize,
    data_len: usize,
    payload_len: usize,
    mlocked: bool,
    knobs: RuntimeKnobs,
    gate: Mutex<()>,
}

// SAFETY: ConfigVault uniquely owns its mmap region and serializes all unseal/read/reseal
// transitions through `gate: Mutex<()>` with RAII ResealGuard restoring PROT_NONE before unlock.
unsafe impl Send for ConfigVault {}
unsafe impl Sync for ConfigVault {}

impl ConfigVault {
    pub fn seal(cfg: ZenonConfig) -> Result<Self> {
        let knobs = RuntimeKnobs::from_config(&cfg);
        let mut encoded = encode_lkg(&cfg)?;
        drop(cfg);

        let payload_len = encoded.len();
        let guard_len = os_page_size();
        let data_len = align_up(payload_len.max(1), guard_len);
        let total_len = guard_len
            .checked_add(data_len)
            .and_then(|v| v.checked_add(guard_len))
            .ok_or_else(|| ZenonError::InvalidArg("config vault size overflow".into()))?;

        // SAFETY: Anonymous private mapping with PROT_NONE establishes permanent head/tail guard pages.
        let base_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total_len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if base_ptr == libc::MAP_FAILED {
            zeroize_bytes(&mut encoded);
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }

        // SAFETY: guard_len < total_len and both are page-aligned within the mmap region.
        let data_ptr = unsafe { base_ptr.cast::<u8>().add(guard_len).cast::<libc::c_void>() };

        // SAFETY: data_ptr..data_ptr+data_len is a valid page-aligned subrange of the mmap region.
        let rw_rc = unsafe {
            libc::mprotect(
                data_ptr,
                data_len,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        };
        if rw_rc != 0 {
            let err = std::io::Error::last_os_error();
            zeroize_bytes(&mut encoded);
            // SAFETY: base_ptr..base_ptr+total_len was returned by mmap above.
            unsafe {
                libc::munmap(base_ptr, total_len);
            }
            return Err(ZenonError::Io(err));
        }

        #[cfg(target_os = "linux")]
        // SAFETY: data_ptr..data_ptr+data_len is a valid private anonymous mapping.
        unsafe {
            libc::madvise(data_ptr, data_len, libc::MADV_DONTDUMP);
            libc::madvise(data_ptr, data_len, libc::MADV_WIPEONFORK);
        }

        // SAFETY: data_ptr..data_ptr+data_len is mapped RW; best-effort mlock tolerates RLIMIT_MEMLOCK.
        let mlocked = unsafe { libc::mlock(data_ptr, data_len) } == 0;

        // SAFETY: payload_len <= data_len and encoded/data_ptr do not overlap.
        unsafe {
            std::ptr::copy_nonoverlapping(encoded.as_ptr(), data_ptr.cast::<u8>(), payload_len);
        }
        zeroize_bytes(&mut encoded);

        // SAFETY: Sealing data pages back to PROT_NONE blocks both reads and writes at rest.
        let seal_rc = unsafe { libc::mprotect(data_ptr, data_len, libc::PROT_NONE) };
        if seal_rc != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: data_ptr is still mapped RW because seal mprotect failed.
            unsafe {
                zeroize_bytes(std::slice::from_raw_parts_mut(
                    data_ptr.cast::<u8>(),
                    data_len,
                ));
                if mlocked {
                    libc::munlock(data_ptr, data_len);
                }
                libc::munmap(base_ptr, total_len);
            }
            return Err(ZenonError::Io(err));
        }

        Ok(Self {
            base_ptr,
            data_ptr,
            total_len,
            data_len,
            payload_len,
            mlocked,
            knobs,
            gate: Mutex::new(()),
        })
    }

    pub fn from_toml_str(src: &str, hw: &BootstrapHardwareProfile) -> Result<Self> {
        let cfg = ZenonConfig::from_toml_str(src)?;
        cfg.validate_against_sot(hw)?;
        Self::seal(cfg)
    }

    pub fn from_toml_file(path: &Path, hw: &BootstrapHardwareProfile) -> Result<Self> {
        let cfg = ZenonConfig::from_toml_file(path)?;
        cfg.validate_against_sot(hw)?;
        Self::seal(cfg)
    }

    pub fn load_with_lkg_fallback(
        toml_path: &Path,
        lkg_path: &Path,
        hw: &BootstrapHardwareProfile,
    ) -> Result<(Self, bool)> {
        let (cfg, used_lkg) = load_with_lkg_fallback(toml_path, lkg_path, hw)?;
        let vault = Self::seal(cfg)?;
        Ok((vault, used_lkg))
    }

    #[inline(always)]
    pub const fn knobs(&self) -> RuntimeKnobs {
        self.knobs
    }

    #[inline(always)]
    pub const fn data_pages_len(&self) -> usize {
        self.data_len
    }

    #[inline(always)]
    pub const fn payload_len(&self) -> usize {
        self.payload_len
    }

    #[inline(always)]
    pub const fn is_mlocked(&self) -> bool {
        self.mlocked
    }

    #[cfg(test)]
    pub(crate) fn data_addr(&self) -> usize {
        self.data_ptr as usize
    }

    pub fn with_config<R>(&self, f: impl FnOnce(&ZenonConfig) -> R) -> Result<R> {
        let _lock = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: gate serializes mprotect transitions; ResealGuard restores PROT_NONE on exit/unwind.
        let rc = unsafe { libc::mprotect(self.data_ptr, self.data_len, libc::PROT_READ) };
        if rc != 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        let _reseal = ResealGuard {
            data_ptr: self.data_ptr,
            data_len: self.data_len,
        };
        // SAFETY: data_ptr is PROT_READ for the lifetime of _reseal and payload_len <= data_len.
        let slice = unsafe { std::slice::from_raw_parts(self.data_ptr.cast::<u8>(), self.payload_len) };
        let cfg = decode_lkg(slice)?;
        let out = f(&cfg);
        drop(cfg);
        Ok(out)
    }

    pub fn read_config(&self) -> Result<ZenonConfig> {
        let _lock = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: gate serializes mprotect transitions; ResealGuard restores PROT_NONE on exit/unwind.
        let rc = unsafe { libc::mprotect(self.data_ptr, self.data_len, libc::PROT_READ) };
        if rc != 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        let _reseal = ResealGuard {
            data_ptr: self.data_ptr,
            data_len: self.data_len,
        };
        // SAFETY: data_ptr is PROT_READ for the lifetime of _reseal and payload_len <= data_len.
        let slice = unsafe { std::slice::from_raw_parts(self.data_ptr.cast::<u8>(), self.payload_len) };
        decode_lkg(slice)
    }

    pub fn save_lkg(&self, path: &Path) -> Result<()> {
        let _lock = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: gate serializes mprotect transitions; ResealGuard restores PROT_NONE on exit/unwind.
        let rc = unsafe { libc::mprotect(self.data_ptr, self.data_len, libc::PROT_READ) };
        if rc != 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        let _reseal = ResealGuard {
            data_ptr: self.data_ptr,
            data_len: self.data_len,
        };
        // SAFETY: data_ptr is PROT_READ for the lifetime of _reseal and payload_len <= data_len.
        let slice = unsafe { std::slice::from_raw_parts(self.data_ptr.cast::<u8>(), self.payload_len) };
        write_lkg_bytes(path, slice)
    }
}

impl Drop for ConfigVault {
    fn drop(&mut self) {
        let _lock = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: Exclusive ownership during Drop; unprotect RW, volatile-zeroize, munlock, munmap.
        unsafe {
            if libc::mprotect(
                self.data_ptr,
                self.data_len,
                libc::PROT_READ | libc::PROT_WRITE,
            ) == 0
            {
                zeroize_bytes(std::slice::from_raw_parts_mut(
                    self.data_ptr.cast::<u8>(),
                    self.data_len,
                ));
            }
            if self.mlocked {
                libc::munlock(self.data_ptr, self.data_len);
            }
            libc::munmap(self.base_ptr, self.total_len);
        }
    }
}
