use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use zenon_core::{Result, ZenonError};

use super::proto::{CtlOp, CtlStatus, read_ctl_frame, write_ctl_frame};

const UDS_CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

pub struct UdsClient {
    stream: UnixStream,
    scratch: Vec<u8>,
}

impl UdsClient {
    pub fn connect(path: impl AsRef<Path>) -> Result<Self> {
        let stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(UDS_CLIENT_TIMEOUT))?;
        stream.set_write_timeout(Some(UDS_CLIENT_TIMEOUT))?;
        Ok(Self {
            stream,
            scratch: Vec::with_capacity(1024),
        })
    }

    pub fn set_timeout(&mut self, timeout: Option<Duration>) -> Result<()> {
        self.stream.set_read_timeout(timeout)?;
        self.stream.set_write_timeout(timeout)?;
        Ok(())
    }

    pub fn request(&mut self, op: CtlOp, payload: &[u8]) -> Result<(CtlStatus, Vec<u8>)> {
        write_ctl_frame(
            &mut self.stream,
            op,
            CtlStatus::Ok,
            payload,
            &mut self.scratch,
        )?;
        let mut resp = Vec::new();
        let hdr = read_ctl_frame(&mut self.stream, &mut resp)?;
        if hdr.op != op {
            return Err(ZenonError::WireProtocol(format!(
                "uds control op mismatch: expected {}, got {}",
                op.as_str(),
                hdr.op.as_str()
            )));
        }
        Ok((hdr.status, resp))
    }
}
