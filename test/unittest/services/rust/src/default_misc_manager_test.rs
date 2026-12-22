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

use crate::common::constants::ErrorCode;
use crate::impls::default_misc_manager::DefaultMiscManager;
use crate::impls::openssl_crypto_engine::OpenSSLCryptoEngine;
use crate::log_i;
use crate::traits::crypto_engine::{CryptoEngineRegistry, KeyPair, MockCryptoEngine};
use crate::traits::misc_manager::MiscManager;
use crate::ut_registry_guard;

fn create_test_key_pair() -> KeyPair {
    KeyPair { pub_key: vec![1u8, 2, 3, 4], pri_key: vec![5u8, 6, 7, 8].into() }
}

#[test]
fn default_misc_manager_set_local_key_pair_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_misc_manager_set_local_key_pair_test_success start");

    let mut manager = DefaultMiscManager::new();
    let key_pair = create_test_key_pair();

    let result = manager.set_local_key_pair(key_pair.clone());
    assert!(result.is_ok());

    // The private key stays internal; only the public key and signing operation are exposed.
    let retrieved = manager.get_local_pub_key();
    assert!(retrieved.is_ok());
    assert_eq!(retrieved.unwrap(), key_pair.pub_key);

    let expected_pri_key = key_pair.pri_key.clone();
    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_ed25519_sign().returning(move |pri_key: &[u8], data: &[u8]| {
        assert_eq!(pri_key, expected_pri_key.as_slice());
        assert_eq!(data, b"payload");
        Ok(vec![9u8; 64])
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));
    let signature = manager.sign_with_local_pri_key(b"payload");
    assert!(signature.is_ok());
    assert_eq!(signature.unwrap(), vec![9u8; 64]);
}

#[test]
fn default_misc_manager_sign_with_local_pri_key_test_verifies_with_local_pub_key() {
    let _guard = ut_registry_guard!();
    CryptoEngineRegistry::set(Box::new(OpenSSLCryptoEngine::new()));

    let mut manager = DefaultMiscManager::new();
    let key_pair = CryptoEngineRegistry::get().generate_ed25519_key_pair();
    assert!(key_pair.is_ok());
    assert!(manager.set_local_key_pair(key_pair.unwrap()).is_ok());

    let signature = manager.sign_with_local_pri_key(b"payload");
    assert!(signature.is_ok());
    let pub_key = manager.get_local_pub_key();
    assert!(pub_key.is_ok());
    let (signature, pub_key) = (signature.unwrap(), pub_key.unwrap());

    let engine = CryptoEngineRegistry::get();
    assert_eq!(engine.ed25519_verify(&pub_key, b"payload", &signature), Ok(()));
    assert!(engine.ed25519_verify(&pub_key, b"payload2", &signature).is_err());

    let other = CryptoEngineRegistry::get().generate_ed25519_key_pair();
    assert!(other.is_ok());
    let other = other.unwrap();
    assert!(engine.ed25519_verify(&other.pub_key, b"payload", &signature).is_err());
}

#[test]
fn default_misc_manager_get_local_pub_key_test_not_set() {
    let _guard = ut_registry_guard!();
    let manager = DefaultMiscManager::new();

    assert_eq!(manager.get_local_pub_key(), Err(ErrorCode::GeneralError));
    assert_eq!(manager.sign_with_local_pri_key(b"payload"), Err(ErrorCode::GeneralError));
}

#[test]
fn default_misc_manager_set_fwk_pub_key_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_misc_manager_set_fwk_pub_key_test_success start");

    let mut manager = DefaultMiscManager::new();
    let pub_key = vec![1u8, 2, 3, 4, 5];

    let result = manager.set_fwk_pub_key(pub_key.clone());
    assert!(result.is_ok());

    let retrieved = manager.get_fwk_pub_key();
    assert!(retrieved.is_ok());
    assert_eq!(retrieved.unwrap(), pub_key);
}

#[test]
fn default_misc_manager_set_fwk_pub_key_test_empty() {
    let _guard = ut_registry_guard!();
    log_i!("default_misc_manager_set_fwk_pub_key_test_empty start");

    let mut manager = DefaultMiscManager::new();
    let pub_key = vec![];

    let result = manager.set_fwk_pub_key(pub_key);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn default_misc_manager_get_fwk_pub_key_test_not_set() {
    let _guard = ut_registry_guard!();
    log_i!("default_misc_manager_get_fwk_pub_key_test_not_set start");

    let manager = DefaultMiscManager::new();

    let result = manager.get_fwk_pub_key();
    assert_eq!(result, Err(ErrorCode::GeneralError));
}
