/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! Secret buffers for credentials and plaintext. Drop wipes the entire
//! allocation, including spare capacity, using volatile writes.
//!
//! Direct `clone()`, `to_owned()` and `to_vec()` calls preserve wipe-on-drop.
//! For borrowed slices, use `SecretVec::from_slice` to keep the copy protected.

use crate::common::constants::ErrorCode;
use crate::traits::log_trace::RustFileId;
use crate::{Box, Vec};
use core::convert::TryFrom;
use core::hint::black_box;
use core::ops::{Deref, DerefMut};
pub(crate) const FILE_ID: u16 = RustFileId::Secret as u16;

/// Zeroize a byte slice with volatile zero stores that the optimizer cannot elide.
pub fn zeroize(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: writing zero through a valid mutable reference is always safe.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    black_box(buf);
    // Count one call per slice wipe, including the live portion of zeroize_vec.
    #[cfg(any(test, feature = "test-utils"))]
    probe::bump();
}

#[cfg(any(test, feature = "test-utils"))]
pub mod probe {
    use core::cell::Cell;

    thread_local! {
        static CALLS: Cell<usize> = Cell::new(0);
    }

    pub(super) fn bump() {
        CALLS.with(|calls| calls.set(calls.get() + 1));
    }

    pub fn take() -> usize {
        CALLS.with(|calls| calls.replace(0))
    }
}

/// Zeroize a vector's whole allocation: live bytes plus spare capacity.
pub fn zeroize_vec(buf: &mut Vec<u8>) {
    zeroize(buf.as_mut_slice());
    for slot in buf.spare_capacity_mut() {
        unsafe { core::ptr::write_volatile(slot.as_mut_ptr(), 0) };
    }
}

/// Owned, boxed fixed-size secret; zeroized on drop.
pub struct SecretBox<const N: usize> {
    buf: Box<[u8; N]>,
}

/// 32-byte secret: an SK row, a token, or a key-agreement output.
pub type SecretBox32 = SecretBox<32>;

const _: () = {
    let _: [(); 32] = [(); crate::common::constants::SHARE_KEY_LEN];
    let _: [(); 32] = [(); crate::common::constants::TOKEN_KEY_LEN];
};

impl<const N: usize> Drop for SecretBox<N> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<const N: usize> SecretBox<N> {
    pub fn zeroed() -> Self {
        Self { buf: Box::new([0u8; N]) }
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, ErrorCode> {
        if slice.len() != N {
            crate::log_e!("secret length mismatch, {} vs {}", slice.len(), N);
            return Err(ErrorCode::GeneralError);
        }
        let mut secret = Self::zeroed();
        secret.as_mut_slice().copy_from_slice(slice);
        Ok(secret)
    }

    pub fn to_vec(&self) -> SecretVec {
        SecretVec::from_slice(self.as_slice())
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..]
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf[..]
    }

    pub fn zeroize(&mut self) {
        zeroize(&mut self.buf[..]);
    }
}

impl<const N: usize> TryFrom<Vec<u8>> for SecretBox<N> {
    type Error = ErrorCode;

    fn try_from(buf: Vec<u8>) -> Result<Self, Self::Error> {
        let source = SecretVec::from(buf);
        Self::from_slice(source.as_slice())
    }
}

impl<const N: usize> TryFrom<SecretVec> for SecretBox<N> {
    type Error = ErrorCode;

    fn try_from(source: SecretVec) -> Result<Self, Self::Error> {
        Self::from_slice(source.as_slice())
    }
}

impl<const N: usize> TryFrom<&[u8]> for SecretBox<N> {
    type Error = ErrorCode;

    fn try_from(buf: &[u8]) -> Result<Self, Self::Error> {
        Self::from_slice(buf)
    }
}

impl<const N: usize> Deref for SecretBox<N> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buf[..]
    }
}

impl<const N: usize> DerefMut for SecretBox<N> {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buf[..]
    }
}

impl<const N: usize> AsRef<[u8]> for SecretBox<N> {
    fn as_ref(&self) -> &[u8] {
        &self.buf[..]
    }
}

impl<const N: usize> Clone for SecretBox<N> {
    fn clone(&self) -> Self {
        let mut cloned = Self::zeroed();
        cloned.as_mut_slice().copy_from_slice(&self.buf[..]);
        cloned
    }
}

// Test-only: comparison is not constant time.
#[cfg(any(test, feature = "test-utils"))]
impl<const N: usize> PartialEq for SecretBox<N> {
    fn eq(&self, other: &Self) -> bool {
        self.buf[..] == other.buf[..]
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl<const N: usize> Eq for SecretBox<N> {}

#[cfg(any(test, feature = "test-utils"))]
impl<const N: usize> SecretBox<N> {
    pub fn new(mut bytes: [u8; N]) -> Self {
        let mut secret = Self::zeroed();
        secret.as_mut_slice().copy_from_slice(&bytes);
        zeroize(&mut bytes);
        secret
    }
}

/// Owned byte buffer holding sensitive material; zeroized on drop, spare capacity included.
pub struct SecretVec {
    buf: Vec<u8>,
}

impl SecretVec {
    pub fn from_slice(slice: &[u8]) -> Self {
        Self::from(slice.to_vec())
    }

    pub fn to_vec(&self) -> Self {
        self.clone()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf
    }

    pub fn capacity(&self) -> usize {
        self.buf.capacity()
    }

    pub fn truncate(&mut self, len: usize) {
        if len >= self.buf.len() {
            return;
        }
        zeroize(&mut self.buf[len..]);
        self.buf.truncate(len);
    }

    pub fn zeroize(&mut self) {
        zeroize_vec(&mut self.buf);
    }
}

impl From<Vec<u8>> for SecretVec {
    fn from(buf: Vec<u8>) -> Self {
        Self { buf }
    }
}

impl From<&[u8]> for SecretVec {
    fn from(slice: &[u8]) -> Self {
        Self::from_slice(slice)
    }
}

impl Drop for SecretVec {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Clone for SecretVec {
    fn clone(&self) -> Self {
        Self { buf: self.buf.clone() }
    }
}

// Test-only: comparison is not constant time.
#[cfg(any(test, feature = "test-utils"))]
impl PartialEq for SecretVec {
    fn eq(&self, other: &Self) -> bool {
        self.buf == other.buf
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl Eq for SecretVec {}

impl Deref for SecretVec {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buf
    }
}

impl DerefMut for SecretVec {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

impl AsRef<[u8]> for SecretVec {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}
