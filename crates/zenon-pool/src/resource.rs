use std::fmt;

pub trait PoolableResource: Send + Sync + fmt::Debug + 'static {
    fn is_healthy(&self) -> bool;

    fn is_tx_clean(&self) -> bool;

    fn reset_session(&mut self) -> bool;

    fn close(&mut self);

    fn created_at_ms(&self) -> u64;

    fn last_used_at_ms(&self) -> u64;

    fn touch_at_ms(&mut self, now_ms: u64);
}

impl<T: PoolableResource + ?Sized> PoolableResource for Box<T> {
    #[inline]
    fn is_healthy(&self) -> bool {
        (**self).is_healthy()
    }

    #[inline]
    fn is_tx_clean(&self) -> bool {
        (**self).is_tx_clean()
    }

    #[inline]
    fn reset_session(&mut self) -> bool {
        (**self).reset_session()
    }

    #[inline]
    fn close(&mut self) {
        (**self).close();
    }

    #[inline]
    fn created_at_ms(&self) -> u64 {
        (**self).created_at_ms()
    }

    #[inline]
    fn last_used_at_ms(&self) -> u64 {
        (**self).last_used_at_ms()
    }

    #[inline]
    fn touch_at_ms(&mut self, now_ms: u64) {
        (**self).touch_at_ms(now_ms);
    }
}
