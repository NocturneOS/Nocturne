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
 
    guard: spin::MutexGuard<'a, T>,
    _irq: InterruptLocker,
}

impl<T> IrqSafeMutex<T> {
    pub const fn new(value: T) -> Self {
        Self {
            inner: spin::Mutex::new(value),
        }
    }

    pub fn lock(&self) -> IrqSafeMutexGuard<'_, T> {
        // Disable interrupts BEFORE attempting to spin.

        let irq = InterruptLocker::lock();
        let guard = self.inner.lock();

        IrqSafeMutexGuard {
            guard,
            _irq: irq,
        }
    }
}

impl<T> Deref for IrqSafeMutexGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> DerefMut for IrqSafeMutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}