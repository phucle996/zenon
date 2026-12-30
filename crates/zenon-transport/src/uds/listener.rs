use std::fs::{self, Permissions};
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use zenon_core::{Result, ZenonError};

const UDS_STREAM_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdsPeerCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

pub fn peer_cred(stream: &UnixStream) -> Result<UdsPeerCred> {
    // SAFETY: libc::ucred is a plain POD C struct populated by getsockopt(SO_PEERCRED).
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: stream fd is valid and `cred` is writable with byte size `len`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(ZenonError::Io(std::io::Error::last_os_error()));
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(ZenonError::WireProtocol(format!(
            "unexpected SO_PEERCRED length: {len}"
        )));
    }
    Ok(UdsPeerCred {
        pid: cred.pid,
        uid: cred.uid,
        gid: cred.gid,
    })
}

pub struct UdsListener {
    listener: UnixListener,
    path: PathBuf,
    allowed_uid: u32,
}

impl UdsListener {
    pub fn bind(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.file_type().is_socket() {
                    return Err(ZenonError::InvalidArg(format!(
                        "refusing to overwrite non-socket path: {}",
                        path.display()
                    )));
                }
                fs::remove_file(&path)?;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(ZenonError::Io(err)),
        }

        let listener = UnixListener::bind(&path)?;
        if let Err(err) = fs::set_permissions(&path, Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&path);
            return Err(ZenonError::Io(err));
        }
        if let Err(err) = listener.set_nonblocking(true) {
            let _ = fs::remove_file(&path);
            return Err(ZenonError::Io(err));
        }

        // SAFETY: geteuid is always safe to call and has no preconditions.
        let allowed_uid = unsafe { libc::geteuid() };
        Ok(Self {
            listener,
            path,
            allowed_uid,
        })
    }

    pub fn accept_verified(&self) -> Result<Option<(UnixStream, UdsPeerCred)>> {
        let stream = loop {
            match self.listener.accept() {
                Ok((stream, _)) => break stream,
                Err(err) if err.kind() == ErrorKind::WouldBlock => return Ok(None),
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(ZenonError::Io(err)),
            }
        };

        let cred = peer_cred(&stream)?;
        if cred.uid != self.allowed_uid && cred.uid != 0 {
            drop(stream);
            return Err(ZenonError::AuthFailed("uds peer uid denied".into()));
        }

        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(UDS_STREAM_TIMEOUT))?;
        stream.set_write_timeout(Some(UDS_STREAM_TIMEOUT))?;
        Ok(Some((stream, cred)))
    }

    #[inline(always)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[inline(always)]
    pub fn allowed_uid(&self) -> u32 {
        self.allowed_uid
    }

    #[inline(always)]
    pub fn as_raw_fd(&self) -> RawFd {
        self.listener.as_raw_fd()
    }
}

impl Drop for UdsListener {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
