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

use crate::common::constants::SHARE_KEY_LEN;
use crate::common::secret::{probe, zeroize, zeroize_vec, SecretBox32, SecretVec};
use crate::traits::log_trace::RustFileId;
use crate::ut_registry_guard;
use core::hint::black_box;

#[test]
fn zeroize_clears_buffer_test() {
    let mut buf = [0xFFu8; 32];
    zeroize(&mut buf);
    assert!(buf.iter().all(|&byte| byte == 0));
    black_box(&buf);
}

#[test]
fn zeroize_vec_clears_spare_capacity_test() {
    const LIVE_LEN: usize = 16;
    const FILL: u8 = 0xAA;

    let mut buf = vec![FILL; 64];
    buf.truncate(LIVE_LEN);
    zeroize_vec(&mut buf);

    assert_eq!(buf.len(), LIVE_LEN);
    assert!(buf.iter().all(|&byte| byte == 0));
    // SAFETY: zeroize_vec has just written an initialized zero into every spare slot.
    let spare_zeroed = buf.spare_capacity_mut().iter().all(|slot| unsafe { slot.assume_init() == 0 });
    assert!(spare_zeroed);
}

#[test]
fn secret_vec_zeroize_test() {
    // Explicit zeroization lets the test inspect the buffer before Drop frees it.
    let mut secret = SecretVec::from(vec![0xAA; 128]);
    secret.as_mut_slice().fill(0x5A);
    black_box(&secret);
    secret.zeroize();
    assert_eq!(secret.len(), 128);
    assert!(secret.iter().all(|&byte| byte == 0));
}

#[test]
fn secret_box_zeroize_test() {
    let mut key = SecretBox32::new([0x42; SHARE_KEY_LEN]);
    black_box(&key);
    key.zeroize();
    assert_eq!(key.len(), SHARE_KEY_LEN);
    assert!(key.iter().all(|&byte| byte == 0));
}

// The probe verifies Drop wipes without reading freed memory; these cases also
// fail if Drop is removed.
#[test]
fn secret_box_drop_wipes_test() {
    let key = SecretBox32::new([0x42; SHARE_KEY_LEN]);
    probe::take();
    drop(key);
    assert_eq!(probe::take(), 1);
}

#[test]
fn secret_vec_drop_wipes_test() {
    let secret = SecretVec::from(vec![0x5A; 128]);
    probe::take();
    drop(secret);
    assert_eq!(probe::take(), 1);
}

#[test]
fn secret_box_from_slice_checks_length_test() {
    let _guard = ut_registry_guard!();
    assert!(SecretBox32::from_slice(&[0u8; 31]).is_err());
    assert!(SecretBox32::from_slice(&[0u8; 33]).is_err());
    assert!(SecretBox32::from_slice(&[7u8; SHARE_KEY_LEN]).is_ok());
}

#[test]
fn secret_box_try_from_vec_error_wipes_source_test() {
    let _guard = ut_registry_guard!();
    for len in [0, SHARE_KEY_LEN - 1, SHARE_KEY_LEN + 1] {
        let mut bytes = vec![0x42; SHARE_KEY_LEN.max(len)];
        bytes.truncate(len);
        probe::take();
        assert!(SecretBox32::try_from(bytes).is_err());
        assert_eq!(probe::take(), 1);
    }
}

#[test]
#[cfg(panic = "unwind")]
fn secret_box_try_from_vec_wipes_source_on_unwind_test() {
    use crate::traits::logger::{LogLevel, Logger, LoggerRegistry};

    struct PanicLogger;
    impl Logger for PanicLogger {
        fn log(&self, _: LogLevel, file_id: u16, _: u32, _: core::fmt::Arguments<'_>) {
            if file_id == RustFileId::Secret as u16 {
                panic!("simulated secret length log failure");
            }
        }
    }

    let _guard = ut_registry_guard!();
    LoggerRegistry::set(Box::new(PanicLogger));
    let bytes = vec![0x42; SHARE_KEY_LEN - 1];
    probe::take();
    let result = std::panic::catch_unwind(|| SecretBox32::try_from(bytes));
    assert!(result.is_err());
    assert_eq!(probe::take(), 1);
}

#[test]
fn secret_box_try_from_vec_wipes_exact_allocation_test() {
    let bytes = vec![0x42; SHARE_KEY_LEN];
    probe::take();
    let key = SecretBox32::try_from(bytes).unwrap();
    assert_eq!(probe::take(), 1);
    assert_eq!(key.as_slice(), &[0x42; SHARE_KEY_LEN]);
    drop(key);
    assert_eq!(probe::take(), 1);
}

#[test]
fn secret_box_try_from_vec_wipes_oversized_allocation_test() {
    let mut bytes = vec![0x42; SHARE_KEY_LEN * 2];
    bytes.truncate(SHARE_KEY_LEN);
    probe::take();
    let key = SecretBox32::try_from(bytes).unwrap();
    assert_eq!(probe::take(), 1);
    assert_eq!(key.as_slice(), &[0x42; SHARE_KEY_LEN]);
    drop(key);
    assert_eq!(probe::take(), 1);
}

// The SK birth path: the engine hands over a SecretVec and the box copies out of it.
#[test]
fn secret_box_try_from_secret_vec_error_wipes_source_test() {
    let _guard = ut_registry_guard!();
    for len in [0, SHARE_KEY_LEN - 1, SHARE_KEY_LEN + 1] {
        let mut bytes = vec![0x42; SHARE_KEY_LEN.max(len)];
        bytes.truncate(len);
        probe::take();
        assert!(SecretBox32::try_from(SecretVec::from(bytes)).is_err());
        assert_eq!(probe::take(), 1);
    }
}

#[test]
fn secret_box_try_from_secret_vec_wipes_exact_allocation_test() {
    let bytes = SecretVec::from(vec![0x42; SHARE_KEY_LEN]);
    probe::take();
    let key = SecretBox32::try_from(bytes).unwrap();
    assert_eq!(probe::take(), 1);
    assert_eq!(key.as_slice(), &[0x42; SHARE_KEY_LEN]);
    drop(key);
    assert_eq!(probe::take(), 1);
}

#[test]
fn secret_box_try_from_secret_vec_wipes_oversized_allocation_test() {
    let mut bytes = vec![0x42; SHARE_KEY_LEN * 2];
    bytes.truncate(SHARE_KEY_LEN);
    probe::take();
    let key = SecretBox32::try_from(SecretVec::from(bytes)).unwrap();
    assert_eq!(probe::take(), 1);
    assert_eq!(key.as_slice(), &[0x42; SHARE_KEY_LEN]);
    drop(key);
    assert_eq!(probe::take(), 1);
}

#[test]
fn secret_vec_from_slice_copies_test() {
    let mut source = [0x42; SHARE_KEY_LEN];
    let first = SecretVec::from_slice(&source);
    let second = SecretVec::from(source.as_slice());
    zeroize(&mut source);
    assert_eq!(first.as_slice(), &[0x42; SHARE_KEY_LEN]);
    assert!(first == second);
    probe::take();
    drop((first, second));
    assert_eq!(probe::take(), 2);
}

#[test]
fn secret_direct_copies_wipe_on_drop_test() {
    let key = SecretBox32::new([0x42; SHARE_KEY_LEN]);
    let first: SecretVec = key.to_vec();
    let second: SecretVec = first.to_vec();
    assert_eq!(first.as_slice(), key.as_slice());
    assert!(first == second);
    probe::take();
    drop((first, second));
    assert_eq!(probe::take(), 2);
}

#[test]
fn secret_to_owned_preserves_secret_types_test() {
    let key = SecretBox32::new([0x42; SHARE_KEY_LEN]);
    let bytes = key.to_vec();
    let key_copy: SecretBox32 = key.to_owned();
    let bytes_copy: SecretVec = bytes.to_owned();
    assert!(key_copy == key);
    assert!(bytes_copy == bytes);
    probe::take();
    drop((key_copy, bytes_copy));
    assert_eq!(probe::take(), 2);
}

#[test]
fn secret_box_zeroed_test() {
    let secret = SecretBox32::zeroed();
    assert_eq!(secret.len(), SHARE_KEY_LEN);
    assert!(secret.iter().all(|&byte| byte == 0));
}

#[test]
fn secret_vec_truncate_test() {
    // Shrinking keeps the head and wipes the released tail (counted through the probe).
    let mut secret = SecretVec::from(vec![0x5A; 16]);
    probe::take();
    secret.truncate(4);
    assert_eq!(probe::take(), 1);
    assert_eq!(secret.len(), 4);
    assert!(secret.iter().all(|&byte| byte == 0x5A));

    // A length at or above the current one neither grows the buffer nor wipes anything.
    secret.truncate(9);
    assert_eq!(secret.len(), 4);
    secret.truncate(4);
    assert_eq!(probe::take(), 0);
    assert!(secret.iter().all(|&byte| byte == 0x5A));
}

// The secret file must not fall back to "unknown" in logs.
#[test]
fn secret_file_id_has_name_test() {
    assert_eq!(crate::traits::log_trace::file_id_to_name(RustFileId::Secret as u16), "secret.rs");
}

#[test]
fn secret_types_support_clone_and_eq_test() {
    // assert_eq! would need Debug, which secret types deliberately lack.
    let key = SecretBox32::new([1u8; SHARE_KEY_LEN]);
    assert!(key == key.clone());
    assert!(key != SecretBox32::new([2u8; SHARE_KEY_LEN]));

    let secret = SecretVec::from(vec![2u8; 16]);
    assert!(secret == secret.clone());
    assert!(secret != SecretVec::from(vec![3u8; 16]));
}
