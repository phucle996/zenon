use zenon_core::{Result, ZenonError};

const COMPACT_MIN_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ByteSpan {
    pub(crate) off: u32,
    pub(crate) len: u32,
}

impl ByteSpan {
    pub(crate) const EMPTY: Self = Self { off: 0, len: 0 };

    #[inline(always)]
    pub(crate) const fn len_usize(self) -> usize {
        self.len as usize
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ByteArena {
    data: Vec<u8>,
    dead_bytes: usize,
}

impl ByteArena {
    #[inline]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            data: Vec::with_capacity(cap),
            dead_bytes: 0,
        }
    }

    #[inline(always)]
    pub(crate) fn get(&self, span: ByteSpan) -> &[u8] {
        let start = span.off as usize;
        &self.data[start..start + span.len as usize]
    }

    #[inline]
    pub(crate) fn alloc_from_span(&mut self, span: ByteSpan) -> Result<ByteSpan> {
        if span.len == 0 {
            return Ok(ByteSpan::EMPTY);
        }
        let off = u32::try_from(self.data.len())
            .map_err(|_| ZenonError::Full("hot index byte arena exceeded 4 GiB".into()))?;
        let _end = off
            .checked_add(span.len)
            .ok_or_else(|| ZenonError::Full("hot index byte arena offset overflow".into()))?;
        let cap = self.data.capacity();
        let len = span.len as usize;
        if cap >= COMPACT_MIN_BYTES && self.data.len() + len > cap {
            let grow = (cap / 4).max(len);
            self.data.reserve_exact(grow);
        }
        let start = span.off as usize;
        self.data.extend_from_within(start..start + len);
        Ok(ByteSpan { off, len: span.len })
    }

    #[inline]
    pub(crate) fn alloc(&mut self, bytes: &[u8]) -> Result<ByteSpan> {
        if bytes.is_empty() {
            return Ok(ByteSpan::EMPTY);
        }
        let off = u32::try_from(self.data.len())
            .map_err(|_| ZenonError::Full("hot index byte arena exceeded 4 GiB".into()))?;
        let len = u32::try_from(bytes.len())
            .map_err(|_| ZenonError::Full("hot index value exceeded 4 GiB".into()))?;
        let _end = off
            .checked_add(len)
            .ok_or_else(|| ZenonError::Full("hot index byte arena offset overflow".into()))?;
        let cap = self.data.capacity();
        if cap >= COMPACT_MIN_BYTES && self.data.len() + bytes.len() > cap {
            let grow = (cap / 4).max(bytes.len());
            self.data.reserve_exact(grow);
        }
        self.data.extend_from_slice(bytes);
        Ok(ByteSpan { off, len })
    }

    #[inline]
    pub(crate) fn replace_unique(&mut self, old: ByteSpan, bytes: &[u8]) -> Result<ByteSpan> {
        if bytes.is_empty() {
            self.mark_dead(old);
            return Ok(ByteSpan::EMPTY);
        }
        if bytes.len() <= old.len as usize {
            let start = old.off as usize;
            self.data[start..start + bytes.len()].copy_from_slice(bytes);
            self.dead_bytes += old.len as usize - bytes.len();
            return Ok(ByteSpan {
                off: old.off,
                len: bytes.len() as u32,
            });
        }
        self.mark_dead(old);
        self.alloc(bytes)
    }

    #[inline(always)]
    pub(crate) fn mark_dead(&mut self, span: ByteSpan) {
        self.dead_bytes += span.len as usize;
    }

    #[inline(always)]
    pub(crate) fn needs_compact(&self) -> bool {
        self.data.len() >= COMPACT_MIN_BYTES && self.dead_bytes.saturating_mul(2) >= self.data.len()
    }

    #[inline(always)]
    pub(crate) fn live_bytes_estimate(&self) -> usize {
        self.data.len().saturating_sub(self.dead_bytes)
    }

    #[inline(always)]
    pub(crate) fn len(&self) -> usize {
        self.data.len()
    }

    #[inline(always)]
    pub(crate) fn capacity(&self) -> usize {
        self.data.capacity()
    }

    #[inline(always)]
    pub(crate) fn dead_bytes(&self) -> usize {
        self.dead_bytes
    }
}
