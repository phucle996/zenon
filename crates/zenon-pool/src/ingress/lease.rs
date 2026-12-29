use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::cluster::ZenonPoolKey;
use crate::cluster::mux::MuxSlotGuard;
use crate::ingress::CorePool;
use crate::resource::PoolableResource;

pub(crate) struct TenantPermit {
    counter: Arc<AtomicU32>,
}

impl TenantPermit {
    #[inline]
    pub(crate) fn new(counter: Arc<AtomicU32>) -> Self {
        Self { counter }
    }
}

impl Drop for TenantPermit {
    #[inline]
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Release);
    }
}

pub struct TxLease<R: PoolableResource> {
    resource: Option<R>,
    pub key: ZenonPoolKey,
    pub lane: usize,
    pool: Arc<CorePool<ZenonPoolKey, R>>,
    release_ms: u64,
    in_tx: bool,
    poisoned: bool,
    draining: bool,
    _tenant_permit: Option<TenantPermit>,
}

impl<R: PoolableResource> fmt::Debug for TxLease<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxLease")
            .field("key", &self.key)
            .field("lane", &self.lane)
            .field("in_tx", &self.in_tx)
            .field("poisoned", &self.poisoned)
            .field("draining", &self.draining)
            .finish()
    }
}

impl<R: PoolableResource> TxLease<R> {
    pub fn new(
        resource: R,
        key: ZenonPoolKey,
        lane: usize,
        pool: Arc<CorePool<ZenonPoolKey, R>>,
        now_ms: u64,
    ) -> Self {
        Self::with_permit(resource, key, lane, pool, now_ms, None)
    }

    pub(crate) fn with_permit(
        resource: R,
        key: ZenonPoolKey,
        lane: usize,
        pool: Arc<CorePool<ZenonPoolKey, R>>,
        now_ms: u64,
        permit: Option<TenantPermit>,
    ) -> Self {
        Self {
            resource: Some(resource),
            key,
            lane,
            pool,
            release_ms: now_ms,
            in_tx: false,
            poisoned: false,
            draining: false,
            _tenant_permit: permit,
        }
    }

    #[inline(always)]
    pub fn mark_in_tx(&mut self) {
        self.in_tx = true;
    }

    #[inline(always)]
    pub fn mark_tx_clean(&mut self) {
        self.in_tx = false;
    }

    #[inline(always)]
    pub fn mark_poisoned(&mut self) {
        self.poisoned = true;
    }

    #[inline(always)]
    pub fn mark_draining(&mut self) {
        self.draining = true;
    }

    #[inline(always)]
    pub fn set_release_time_ms(&mut self, now_ms: u64) {
        self.release_ms = now_ms;
    }

    #[inline(always)]
    pub fn is_in_tx(&self) -> bool {
        self.in_tx
    }

    #[inline(always)]
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    #[inline(always)]
    pub fn is_draining(&self) -> bool {
        self.draining
    }

    #[inline]
    pub fn into_inner(mut self) -> Option<R> {
        self.resource.take()
    }
}

impl<R: PoolableResource> Deref for TxLease<R> {
    type Target = R;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        self.resource.as_ref().expect("TxLease resource taken")
    }
}

impl<R: PoolableResource> DerefMut for TxLease<R> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.resource.as_mut().expect("TxLease resource taken")
    }
}

impl<R: PoolableResource> Drop for TxLease<R> {
    fn drop(&mut self) {
        let Some(mut resource) = self.resource.take() else {
            return;
        };
        if self.in_tx
            || self.poisoned
            || self.draining
            || !resource.is_tx_clean()
            || !resource.is_healthy()
        {
            resource.close();
            self.pool.record_poisoned_drop(self.lane);
            return;
        }
        if !resource.reset_session() {
            resource.close();
            self.pool.record_poisoned_drop(self.lane);
            return;
        }
        resource.touch_at_ms(self.release_ms);
        let _ = self.pool.release_to_lane(self.lane, self.key, resource);
    }
}

pub struct PeerStreamLease<R: PoolableResource> {
    guard: Option<MuxSlotGuard<R>>,
    pub key: ZenonPoolKey,
    pub lane: usize,
    poisoned: bool,
    draining: bool,
    metrics_pool: Option<Arc<CorePool<ZenonPoolKey, R>>>,
    _tenant_permit: Option<TenantPermit>,
}

impl<R: PoolableResource> fmt::Debug for PeerStreamLease<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerStreamLease")
            .field("key", &self.key)
            .field("lane", &self.lane)
            .field("poisoned", &self.poisoned)
            .field("draining", &self.draining)
            .finish()
    }
}

impl<R: PoolableResource> PeerStreamLease<R> {
    pub fn new(guard: MuxSlotGuard<R>, key: ZenonPoolKey, lane: usize) -> Self {
        Self::with_context(guard, key, lane, None, None)
    }

    pub(crate) fn with_context(
        guard: MuxSlotGuard<R>,
        key: ZenonPoolKey,
        lane: usize,
        metrics_pool: Option<Arc<CorePool<ZenonPoolKey, R>>>,
        permit: Option<TenantPermit>,
    ) -> Self {
        Self {
            guard: Some(guard),
            key,
            lane,
            poisoned: false,
            draining: false,
            metrics_pool,
            _tenant_permit: permit,
        }
    }

    #[inline(always)]
    pub fn mark_poisoned(&mut self) {
        self.poisoned = true;
    }

    #[inline(always)]
    pub fn mark_draining(&mut self) {
        self.draining = true;
    }

    #[inline(always)]
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    #[inline(always)]
    pub fn is_draining(&self) -> bool {
        self.draining
    }

    #[inline(always)]
    pub fn conn_idx(&self) -> u8 {
        self.guard
            .as_ref()
            .expect("PeerStreamLease released")
            .conn_idx
    }

    #[inline(always)]
    pub fn stream_idx(&self) -> u8 {
        self.guard
            .as_ref()
            .expect("PeerStreamLease released")
            .stream_idx
    }

    #[inline(always)]
    pub fn active_streams(&self) -> u32 {
        self.guard
            .as_ref()
            .expect("PeerStreamLease released")
            .active_streams()
    }
}

impl<R: PoolableResource> Deref for PeerStreamLease<R> {
    type Target = R;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("PeerStreamLease released")
    }
}

impl<R: PoolableResource> Drop for PeerStreamLease<R> {
    fn drop(&mut self) {
        let Some(guard) = self.guard.take() else {
            return;
        };
        if self.poisoned || self.draining || !guard.is_healthy() {
            guard.mark_goaway();
            if let Some(pool) = &self.metrics_pool {
                pool.record_poisoned_drop(self.lane);
            }
        }
        guard.release();
    }
}
