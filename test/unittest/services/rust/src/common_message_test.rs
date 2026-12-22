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
use crate::common::secret::SecretBox;
use crate::impls::openssl_crypto_engine::OpenSSLCryptoEngine;
use crate::jobs::message_crypto;
use crate::log_i;
use crate::request::common::common_message::{SecCommonReply, SecCommonRequest, SecTokenPayload};
use crate::traits::crypto_engine::CryptoEngineRegistry;
use crate::ut_registry_guard;
use crate::utils::{Attribute, AttributeKey};

const CHALLENGE: u64 = 0x1122334455667788;
const SESSION_KEY_FILL: u8 = 0x5A;
const SESSION_KEY_LEN: usize = SHARE_KEY_LEN;
const TOKEN_FILL: u8 = 0xA5;

#[test]
fn sec_common_request_decode_test_miss_message() {
    let _guard = ut_registry_guard!();
    log_i!("sec_common_request_decode_test_miss_message start");

    let mut attribute = Attribute::new();
    attribute.set_u16_vec(AttributeKey::AttrKaAlgoList, &Vec::new());
    let message = attribute.to_bytes().unwrap();

    let result = SecCommonRequest::decode(&message, ProcessorType::Default);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn sec_common_request_decode_test_try_from_bytes_fail() {
    let _guard = ut_registry_guard!();
    log_i!("sec_common_request_decode_test_try_from_bytes_fail start");

    let attribute = Attribute::new();
    let mut final_attribute = Attribute::new();
    final_attribute.set_u8_slice(AttributeKey::AttrMessage, attribute.to_bytes().unwrap().as_slice());
    let message = final_attribute.to_bytes().unwrap();

    let result = SecCommonRequest::decode(&message, ProcessorType::Default);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn sec_common_request_decode_test_miss_salt() {
    let _guard = ut_registry_guard!();
    log_i!("sec_common_request_decode_test_miss_salt start");

    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrPublicKey, &[]);
    let mut final_attribute = Attribute::new();
    final_attribute.set_u8_slice(AttributeKey::AttrMessage, attribute.to_bytes().unwrap().as_slice());
    let message = final_attribute.to_bytes().unwrap();

    let result = SecCommonRequest::decode(&message, ProcessorType::Default);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn sec_common_request_decode_test_miss_tag() {
    let _guard = ut_registry_guard!();
    log_i!("sec_common_request_decode_test_miss_tag start");

    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrSalt, &[]);
    let mut final_attribute = Attribute::new();
    final_attribute.set_u8_slice(AttributeKey::AttrMessage, attribute.to_bytes().unwrap().as_slice());
    let message = final_attribute.to_bytes().unwrap();

    let result = SecCommonRequest::decode(&message, ProcessorType::Default);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn sec_common_request_decode_test_miss_iv() {
    let _guard = ut_registry_guard!();
    log_i!("sec_common_request_decode_test_miss_iv start");

    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrSalt, &[]);
    attribute.set_u8_slice(AttributeKey::AttrTag, &[]);
    let mut final_attribute = Attribute::new();
    final_attribute.set_u8_slice(AttributeKey::AttrMessage, attribute.to_bytes().unwrap().as_slice());
    let message = final_attribute.to_bytes().unwrap();

    let result = SecCommonRequest::decode(&message, ProcessorType::Default);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn sec_common_request_decode_test_miss_encrypt_data() {
    let _guard = ut_registry_guard!();
    log_i!("sec_common_request_decode_test_miss_encrypt_data start");

    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrSalt, &[]);
    attribute.set_u8_slice(AttributeKey::AttrTag, &[]);
    attribute.set_u8_slice(AttributeKey::AttrIv, &[]);
    let mut final_attribute = Attribute::new();
    final_attribute.set_u8_slice(AttributeKey::AttrMessage, attribute.to_bytes().unwrap().as_slice());
    let message = final_attribute.to_bytes().unwrap();

    let result = SecCommonRequest::decode(&message, ProcessorType::Default);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn sec_common_request_decode_test_salt_try_into_fail() {
    let _guard = ut_registry_guard!();
    log_i!("sec_common_request_decode_test_salt_try_into_fail start");

    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrSalt, &[]);
    attribute.set_u8_slice(AttributeKey::AttrTag, &[]);
    attribute.set_u8_slice(AttributeKey::AttrIv, &[]);
    attribute.set_u8_slice(AttributeKey::AttrEncryptData, &[]);
    let mut final_attribute = Attribute::new();
    final_attribute.set_u8_slice(AttributeKey::AttrMessage, attribute.to_bytes().unwrap().as_slice());
    let message = final_attribute.to_bytes().unwrap();

    let result = SecCommonRequest::decode(&message, ProcessorType::Default);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn sec_common_request_decode_test_tag_try_into_fail() {
    let _guard = ut_registry_guard!();
    log_i!("sec_common_request_decode_test_tag_try_into_fail start");

    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrSalt, &[0u8; HKDF_SALT_SIZE]);
    attribute.set_u8_slice(AttributeKey::AttrTag, &[]);
    attribute.set_u8_slice(AttributeKey::AttrIv, &[]);
    attribute.set_u8_slice(AttributeKey::AttrEncryptData, &[]);
    let mut final_attribute = Attribute::new();
    final_attribute.set_u8_slice(AttributeKey::AttrMessage, attribute.to_bytes().unwrap().as_slice());
    let message = final_attribute.to_bytes().unwrap();

    let result = SecCommonRequest::decode(&message, ProcessorType::Default);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn sec_common_request_decode_test_iv_try_into_fail() {
    let _guard = ut_registry_guard!();
    log_i!("sec_common_request_decode_test_iv_try_into_fail start");

    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrSalt, &[0u8; HKDF_SALT_SIZE]);
    attribute.set_u8_slice(AttributeKey::AttrTag, &[0u8; AES_GCM_TAG_SIZE]);
    attribute.set_u8_slice(AttributeKey::AttrIv, &[]);
    attribute.set_u8_slice(AttributeKey::AttrEncryptData, &[]);
    let mut final_attribute = Attribute::new();
    final_attribute.set_u8_slice(AttributeKey::AttrMessage, attribute.to_bytes().unwrap().as_slice());
    let message = final_attribute.to_bytes().unwrap();

    let result = SecCommonRequest::decode(&message, ProcessorType::Default);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn sec_common_reply_decode_test_miss_message() {
    let _guard = ut_registry_guard!();
    log_i!("sec_common_reply_decode_test_miss_message start");

    let mut attribute = Attribute::new();
    attribute.set_u16_vec(AttributeKey::AttrKaAlgoList, &Vec::new());
    let message = attribute.to_bytes().unwrap();

    let result = SecCommonReply::decode(&message, ProcessorType::Default);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn sec_common_reply_decode_test_try_from_bytes_fail() {
    let _guard = ut_registry_guard!();
    log_i!("sec_common_reply_decode_test_try_from_bytes_fail start");

    let attribute = Attribute::new();
    let mut final_attribute = Attribute::new();
    final_attribute.set_u8_slice(AttributeKey::AttrMessage, attribute.to_bytes().unwrap().as_slice());
    let message = final_attribute.to_bytes().unwrap();

    let result = SecCommonReply::decode(&message, ProcessorType::Default);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn sec_common_reply_decode_test_miss_tag() {
    let _guard = ut_registry_guard!();
    log_i!("sec_common_reply_decode_test_miss_tag start");

    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrSalt, &[]);
    let mut final_attribute = Attribute::new();
    final_attribute.set_u8_slice(AttributeKey::AttrMessage, attribute.to_bytes().unwrap().as_slice());
    let message = final_attribute.to_bytes().unwrap();

    let result = SecCommonReply::decode(&message, ProcessorType::Default);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn sec_common_reply_decode_test_miss_iv() {
    let _guard = ut_registry_guard!();
    log_i!("sec_common_reply_decode_test_miss_iv start");

    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrTag, &[]);
    let mut final_attribute = Attribute::new();
    final_attribute.set_u8_slice(AttributeKey::AttrMessage, attribute.to_bytes().unwrap().as_slice());
    let message = final_attribute.to_bytes().unwrap();

    let result = SecCommonReply::decode(&message, ProcessorType::Default);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn sec_common_reply_decode_test_miss_encrypt_data() {
    let _guard = ut_registry_guard!();
    log_i!("sec_common_reply_decode_test_miss_encrypt_data start");

    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrTag, &[]);
    attribute.set_u8_slice(AttributeKey::AttrIv, &[]);
    let mut final_attribute = Attribute::new();
    final_attribute.set_u8_slice(AttributeKey::AttrMessage, attribute.to_bytes().unwrap().as_slice());
    let message = final_attribute.to_bytes().unwrap();

    let result = SecCommonReply::decode(&message, ProcessorType::Default);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn sec_common_reply_decode_test_tag_try_into_fail() {
    let _guard = ut_registry_guard!();
    log_i!("sec_common_reply_decode_test_tag_try_into_fail start");

    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrTag, &[]);
    attribute.set_u8_slice(AttributeKey::AttrIv, &[]);
    attribute.set_u8_slice(AttributeKey::AttrEncryptData, &[]);
    let mut final_attribute = Attribute::new();
    final_attribute.set_u8_slice(AttributeKey::AttrMessage, attribute.to_bytes().unwrap().as_slice());
    let message = final_attribute.to_bytes().unwrap();

    let result = SecCommonReply::decode(&message, ProcessorType::Default);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn sec_common_reply_decode_test_iv_try_into_fail() {
    let _guard = ut_registry_guard!();
    log_i!("sec_common_reply_decode_test_iv_try_into_fail start");

    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrTag, &[0u8; AES_GCM_TAG_SIZE]);
    attribute.set_u8_slice(AttributeKey::AttrIv, &[]);
    attribute.set_u8_slice(AttributeKey::AttrEncryptData, &[]);
    let mut final_attribute = Attribute::new();
    final_attribute.set_u8_slice(AttributeKey::AttrMessage, attribute.to_bytes().unwrap().as_slice());
    let message = final_attribute.to_bytes().unwrap();

    let result = SecCommonReply::decode(&message, ProcessorType::Default);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn sec_issue_token_encrypt_decrypt_roundtrip_test() {
    let _guard = ut_registry_guard!();
    CryptoEngineRegistry::set(Box::new(OpenSSLCryptoEngine::new()));

    let session_key = [SESSION_KEY_FILL; SESSION_KEY_LEN];
    let aead_algorithm = AeadAlgoType::Aes256Gcm as u16;
    let issue_token = SecTokenPayload {
        challenge: CHALLENGE,
        atl: AuthTrustLevel::Atl3 as i32,
        token: SecretBox::new([TOKEN_FILL; TOKEN_KEY_LEN]),
    };

    let sec_message = issue_token
        .encrypt(&[1u8; HKDF_SALT_SIZE], ProcessorType::Default, &session_key, aead_algorithm)
        .unwrap();
    let decoded =
        SecTokenPayload::decrypt(&sec_message, ProcessorType::Default, &session_key, aead_algorithm).unwrap();

    assert!(decoded.token == issue_token.token);
    assert_eq!(decoded.challenge, issue_token.challenge);
    assert_eq!(decoded.atl, issue_token.atl);
}

#[test]
fn sec_issue_token_decode_rejects_wrong_token_length_test() {
    let _guard = ut_registry_guard!();
    CryptoEngineRegistry::set(Box::new(OpenSSLCryptoEngine::new()));

    let session_key = [SESSION_KEY_FILL; SESSION_KEY_LEN];
    let mut inner = Attribute::new();
    inner.set_u64(AttributeKey::AttrCompanionChallenge, CHALLENGE);
    inner.set_i32(AttributeKey::AttrAuthTrustLevel, AuthTrustLevel::Atl3 as i32);
    inner.set_u8_slice(AttributeKey::AttrToken, &[TOKEN_FILL; TOKEN_KEY_LEN - 1]);
    let (encrypt_data, tag, iv) = message_crypto::encrypt_sec_message(
        AeadAlgoType::Aes256Gcm as u16,
        inner.to_secret_bytes().unwrap().as_slice(),
        &session_key,
    )
    .unwrap();
    let sec_message =
        SecCommonRequest { salt: [1u8; HKDF_SALT_SIZE], tag, iv, encrypt_data }.encode(ProcessorType::Default).unwrap();

    let result = SecTokenPayload::decrypt(
        &sec_message,
        ProcessorType::Default,
        &session_key,
        AeadAlgoType::Aes256Gcm as u16,
    );
    assert!(result == Err(ErrorCode::GeneralError));
}
