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
use crate::log_i;
use crate::traits::crypto_engine::{CryptoEngineRegistry, MockCryptoEngine};
use crate::traits::misc_manager::{MiscManagerRegistry, MockMiscManager};
use crate::ut_registry_guard;
use crate::utils::message_codec::{MessageCodec, MessageSignParam};
use crate::utils::{Attribute, AttributeKey};
use std::sync::{Arc, Mutex};

#[test]
fn executor_sign_covers_exact_payload_and_verify_uses_local_pub_key_test() {
    let _guard = ut_registry_guard!();
    let mut attr = Attribute::new();
    attr.set_u32(AttributeKey::AttrData, 1);
    let payload = attr.to_bytes().unwrap();

    let signed_payload = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&signed_payload);
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(move |data| {
        *captured.lock().unwrap() = data.to_vec();
        Ok(vec![0xA5u8; 64])
    });
    MiscManagerRegistry::set(Box::new(mock_misc_manager));
    let message = MessageCodec::new(MessageSignParam::Executor).serialize_attribute(&attr).unwrap();
    assert_eq!(signed_payload.lock().unwrap().as_slice(), payload.as_slice());

    let expected_payload = payload.clone();
    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_ed25519_verify().returning(move |pub_key, data| {
        assert_eq!(pub_key, [1u8, 2, 3]);
        assert_eq!(data, expected_payload.as_slice());
        Ok(())
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_get_local_pub_key().returning(|| Ok(vec![1u8, 2, 3]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));
    let message_codec = MessageCodec::new(MessageSignParam::Executor);
    assert!(message_codec.deserialize_attribute(&message).is_ok());
}

#[test]
fn serialize_attribute_test() {
    let _guard = ut_registry_guard!();
    log_i!("serialize_attribute_test start");

    let mut attr = Attribute::new();
    attr.set_u32(AttributeKey::AttrData, 1);

    let message_codec_no_sign = MessageCodec::new(MessageSignParam::NoSign);
    assert!(message_codec_no_sign.serialize_attribute(&attr).is_ok());

    let message_codec_executor = MessageCodec::new(MessageSignParam::Executor);

    // Serialization signs through MiscManager, not the crypto engine.
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));
    assert_eq!(message_codec_executor.serialize_attribute(&attr), Err(ErrorCode::GeneralError));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));
    assert!(message_codec_executor.serialize_attribute(&attr).is_ok());

    let message_codec_fwk = MessageCodec::new(MessageSignParam::Framework(Vec::<u8>::new()));
    assert_eq!(message_codec_fwk.serialize_attribute(&attr), Err(ErrorCode::GeneralError));
}

#[test]
fn deserialize_attribute_test() {
    let _guard = ut_registry_guard!();
    log_i!("deserialize_attribute_test start");

    let mut attr = Attribute::new();

    let message_codec_nosign = MessageCodec::new(MessageSignParam::NoSign);
    assert_eq!(message_codec_nosign.deserialize_attribute(&[]), Err(ErrorCode::BadParam));
    assert_eq!(message_codec_nosign.deserialize_attribute(&attr.to_bytes().unwrap()), Err(ErrorCode::BadParam));
    attr.set_u8_slice(AttributeKey::AttrRoot, &[0u8; 0]);
    assert_eq!(message_codec_nosign.deserialize_attribute(&attr.to_bytes().unwrap()), Err(ErrorCode::BadParam));

    let mut data_and_sign_attr = Attribute::new();
    attr.set_u8_slice(AttributeKey::AttrRoot, &data_and_sign_attr.to_bytes().unwrap());
    assert_eq!(message_codec_nosign.deserialize_attribute(&attr.to_bytes().unwrap()), Err(ErrorCode::BadParam));

    data_and_sign_attr.set_u8_slice(AttributeKey::AttrData, &[0u8; 32]);
    attr.set_u8_slice(AttributeKey::AttrRoot, &data_and_sign_attr.to_bytes().unwrap());
    assert!(message_codec_nosign.deserialize_attribute(&attr.to_bytes().unwrap()).is_ok());

    let message_codec_executor = MessageCodec::new(MessageSignParam::Executor);
    let message_codec_fwk = MessageCodec::new(MessageSignParam::Framework(Vec::<u8>::new()));
    assert_eq!(message_codec_executor.deserialize_attribute(&attr.to_bytes().unwrap()), Err(ErrorCode::GeneralError));
    assert_eq!(message_codec_fwk.deserialize_attribute(&attr.to_bytes().unwrap()), Err(ErrorCode::GeneralError));

    data_and_sign_attr.set_u8_slice(AttributeKey::AttrSignature, &[0u8; 32]);
    attr.set_u8_slice(AttributeKey::AttrRoot, &data_and_sign_attr.to_bytes().unwrap());
    let mut mock_crypto_engin = MockCryptoEngine::new();
    mock_crypto_engin.expect_ed25519_verify().returning(|_, _| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engin));
    // executor verify fetches the public half before asking the engine to verify
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_get_local_pub_key().returning(|| Ok(vec![1u8, 2, 3]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));
    assert_eq!(message_codec_executor.deserialize_attribute(&attr.to_bytes().unwrap()), Err(ErrorCode::GeneralError));
    assert_eq!(message_codec_fwk.deserialize_attribute(&attr.to_bytes().unwrap()), Err(ErrorCode::GeneralError));

    mock_crypto_engin = MockCryptoEngine::new();
    mock_crypto_engin.expect_ed25519_verify().returning(|_, _| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engin));

    // executor verify fetches the public half from MiscManager first
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_get_local_pub_key().returning(|| Ok(vec![1u8, 2, 3]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));
    assert!(message_codec_executor.deserialize_attribute(&attr.to_bytes().unwrap()).is_ok());
    assert!(message_codec_fwk.deserialize_attribute(&attr.to_bytes().unwrap()).is_ok());
}
