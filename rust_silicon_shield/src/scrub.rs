//! Volatile memory zeroization helper resilient against dead-store elimination.

use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

/// Overwrite every byte in `buf` using volatile writes followed by a fence.
pub fn zero_slice(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` comes from an exclusive mutable slice reference.
        unsafe {
            write_volatile(byte as *mut u8, 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::zero_slice;

    #[test]
    fn zeroes_non_empty_and_empty_slices() {
        let mut empty: [u8; 0] = [];
        zero_slice(&mut empty);

        let mut secret = [0xAAu8; 64];
        zero_slice(&mut secret);
        assert!(secret.iter().all(|&b| b == 0));
    }
}
