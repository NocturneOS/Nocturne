use core::ops::{Deref, DerefMut};

use crate::interrupt_locker::InterruptLocker;

/// A primitive that synchronizes the execution of multiple threads on multiple CPUs.
pub struct IrqSafeMutex<T> {
    inner: spin::Mutex<T>,
}

pub struct IrqSafeMutexGuard<'a, T> {
    // IMPORTANT: declaration order = drop order.
    // I was wondering that when I was fixing `carousel` project :)
    // The spinlock guard must drop before interrupts are restored.
    guard: Option<spin::MutexGuard<'a, T>>,
    _irq: InterruptLocker,
}

impl<T> IrqSafeMutex<T> {
    pub const fn new(value: T) -> Self {
        Self {
            inner: spin::Mutex::new(value),
        }
    }

    #[must_use]
    pub fn lock(&self) -> IrqSafeMutexGuard<'_, T> {
        // Disable interrupts BEFORE attempting to spin.

        let irq = InterruptLocker::lock();
        let guard = self.inner.lock();

        IrqSafeMutexGuard {
            guard: guard.into(),
            _irq: irq,
        }
    }

    #[must_use]
    pub fn try_lock(&self) -> Option<IrqSafeMutexGuard<'_, T>> {
        let irq = InterruptLocker::lock();
        let guard = self.inner.try_lock()?;

        Some(IrqSafeMutexGuard {
            guard: guard.into(),
            _irq: irq,
        })
    }
}

impl<T> Drop for IrqSafeMutexGuard<'_, T> {
    fn drop(&mut self) {
        let guard = self.guard.take();

        drop(guard);

        // `_irq` drops here automatically.
    }
}

impl<T> Deref for IrqSafeMutexGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.guard
            .as_deref()
            .expect("IrqSafeMutexGuard already dropped")
    }
}

impl<T> DerefMut for IrqSafeMutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.guard
            .as_deref_mut()
            .expect("IrqSafeMutexGuard already dropped")
    }
}
