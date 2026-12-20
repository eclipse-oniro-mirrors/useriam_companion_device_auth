/*
 * Copyright (C) 2025 Huawei Device Co., Ltd.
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

use crate::test_utils::TEST_FILE_ID as FILE_ID;

use crate::common::constants::*;
use crate::jobs::message_crypto::{
    compute_mac, decrypt_sec_message, derive_session_key, encrypt_sec_message, generate_key_pair, key_agreement,
};
use crate::log_i;
use crate::traits::crypto_engine::{CryptoEngineRegistry, KeyPair, MockCryptoEngine};
use crate::ut_registry_guard;

#[test]
fn decrypt_sec_message_test_tag_len_error() {
    let _guard = ut_registry_guard!();
    log_i!("decrypt_sec_message_test_tag_len_error start");

    let result = decrypt_sec_message(1, &[], &[], &[], &[]);
    assert!(result == Err(ErrorCode::GeneralError));
}

#[test]
fn decrypt_sec_message_test_iv_len_error() {
    let _guard = ut_registry_guard!();
    log_i!("decrypt_sec_message_test_iv_len_error start");

    let result = decrypt_sec_message(1, &[], &[], &[0u8; AES_GCM_TAG_SIZE], &[]);
    assert!(result == Err(ErrorCode::GeneralError));
}

#[test]
fn generate_key_pair_test_unsupported_algorithm() {
    let _guard = ut_registry_guard!();
    log_i!("generate_key_pair_test_unsupported_algorithm start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine
        .expect_generate_x25519_key_pair()
        .returning(|| panic!("unsupported algorithm must be rejected before dispatch"));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    assert!(generate_key_pair(0) == Err(ErrorCode::BadParam));
    assert!(generate_key_pair(2) == Err(ErrorCode::BadParam));
}

#[test]
fn key_agreement_test_unsupported_algorithm() {
    let _guard = ut_registry_guard!();
    log_i!("key_agreement_test_unsupported_algorithm start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine
        .expect_x25519_ecdh()
        .returning(|| panic!("unsupported algorithm must be rejected before dispatch"));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let key_pair = KeyPair::new(Vec::new(), Vec::new().into());
    assert!(key_agreement(0, &key_pair, &[]) == Err(ErrorCode::BadParam));
}

#[test]
fn symmetric_dispatch_test_invalid_algorithm_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("symmetric_dispatch_test_invalid_algorithm_rejected start");

    CryptoEngineRegistry::set(Box::new(MockCryptoEngine::new()));

    assert_eq!(derive_session_key(0, &[], &[]), Err(ErrorCode::BadParam));
    assert_eq!(derive_session_key(2, &[], &[]), Err(ErrorCode::BadParam));
    assert_eq!(encrypt_sec_message(0, &[], &[]), Err(ErrorCode::BadParam));
    assert!(decrypt_sec_message(0, &[], &[], &[], &[]) == Err(ErrorCode::BadParam));
    assert_eq!(compute_mac(0, &[], &[]), Err(ErrorCode::BadParam));
}
