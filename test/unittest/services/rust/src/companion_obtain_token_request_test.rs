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

use crate::common::identifiers::BindingId;
use crate::test_utils::TEST_FILE_ID as FILE_ID;

use crate::common::constants::*;
use crate::common::secret::SecretBox;
use crate::entry::companion_device_auth_ffi::{
    BindingSignatureProofFfi, CompanionBeginObtainTokenInputFfi, CompanionEndObtainTokenInputFfi,
    CompanionProcessTokenAuthInputFfi, DataArray1024Ffi, PROPERTY_MODE_UNFREEZE,
};
use crate::log_i;
use crate::request::obtain_token::companion_obtain_token_request::CompanionObtainTokenRequest;
use crate::request::obtain_token::obtain_token_message::SecPreObtainTokenReply;
use crate::traits::crypto_engine::{AesGcmResult, CryptoEngineRegistry, KeyPair, MockCryptoEngine};
use crate::traits::db_manager::{DeviceKey, HostBinding, HostBindingSk, UserInfo, UserKey};
use crate::traits::host_binding_db_manager::{HostBindingDbManagerRegistry, MockHostBindingDbManager};
use crate::traits::misc_manager::{MiscManagerRegistry, MockMiscManager};
use crate::traits::request_manager::{Request, RequestParam};
use crate::traits::time_keeper::{MockTimeKeeper, TimeKeeperRegistry};
use crate::ut_registry_guard;
use crate::utils::message_codec::{MessageCodec, MessageSignParam};
use crate::utils::{Attribute, AttributeKey};
use std::boxed::Box;
use crate::jobs::message_crypto;
use crate::request::common::common_message::{SecCommonRequest, SecTokenPayload};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

fn create_mock_key_pair() -> KeyPair {
    KeyPair { pub_key: vec![1u8, 2, 3], pri_key: vec![4u8, 5, 6].into() }
}

fn create_valid_fwk_unlock_obtain_token_request(property_mode: u32, auth_type: u32, atl: i32) -> Vec<u8> {
    let mut attribute = Attribute::new();
    attribute.set_u32(AttributeKey::AttrPropertyMode, property_mode);
    attribute.set_u32(AttributeKey::AttrType, auth_type);
    attribute.set_i32(AttributeKey::AttrAuthTrustLevel, atl);
    attribute.set_u64_vec(AttributeKey::AttrTemplateIdList, &[123u64]);
    attribute.set_u64(AttributeKey::AttrTimeStamp, 5000);

    let message_codec = MessageCodec::new(MessageSignParam::Executor);
    message_codec.serialize_attribute(&attribute).unwrap()
}

fn create_valid_pre_obtain_token_request(salt: &[u8; HKDF_SALT_SIZE], challenge: u64) -> Vec<u8> {
    let request = SecPreObtainTokenReply { salt: *salt, challenge };
    request.encode(ProcessorType::Default).unwrap()
}

fn create_valid_obtain_token_reply(challenge: u64, atl: i32, session_key: &[u8]) -> Vec<u8> {
    let obtain_token_reply = SecTokenPayload { challenge, atl, token: SecretBox::new([1u8; TOKEN_KEY_LEN]) };
    obtain_token_reply.encrypt(&[1u8; HKDF_SALT_SIZE], ProcessorType::Default, session_key, 1).unwrap()
}

fn mock_set_crypto_engine_for_begin() {
    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));
}

fn mock_set_crypto_engine_for_end() {
    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));
}

fn mock_set_misc_manager() {
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Ok(create_mock_key_pair().pub_key.clone()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_system_time().returning(|| Ok(5000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));
}

fn create_mock_host_binding() -> HostBinding {
    HostBinding {
        device_key: DeviceKey::default(),
        binding_id: BindingId(123),
        user_info: UserInfo { user_key: UserKey::default(), user_type: 0 },
        added_time: 0,
        last_used_time: 0,
        enrolled_protocol_id: 1,
        secure_protocol_id: 1,
    }
}

#[test]
fn companion_obtain_token_request_get_request_id_test() {
    let _guard = ut_registry_guard!();
    log_i!("companion_obtain_token_request_get_request_id_test start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let request = CompanionObtainTokenRequest::new(&input).unwrap();
    assert_eq!(request.get_request_id(), 1);
}

#[test]
fn companion_obtain_token_request_prepare_test_not_implemented() {
    let _guard = ut_registry_guard!();
    log_i!("companion_obtain_token_request_prepare_test_not_implemented start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionObtainTokenRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginObtainTokenOutputFfi::default();
    let param = RequestParam::CompanionBeginObtainToken(&input, &mut output);
    let result = request.prepare(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_obtain_token_request_begin_test_wrong_input_type() {
    let _guard = ut_registry_guard!();
    log_i!("companion_obtain_token_request_begin_test_wrong_input_type start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionObtainTokenRequest::new(&input).unwrap();

    let wrong_input = CompanionProcessTokenAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessTokenAuthOutputFfi::default();
    let param = RequestParam::CompanionProcessTokenAuth(&wrong_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn companion_obtain_token_request_begin_test_property_mode_not_unfreeze() {
    let _guard = ut_registry_guard!();
    log_i!("companion_obtain_token_request_begin_test_property_mode_not_unfreeze start");

    mock_set_misc_manager();
    mock_set_crypto_engine_for_begin();

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding()));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let fwk_unlock_message =
        create_valid_fwk_unlock_obtain_token_request(999, AuthType::CompanionDevice as u32, AuthTrustLevel::Atl3 as i32);

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::try_from(fwk_unlock_message).unwrap(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionObtainTokenRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginObtainTokenOutputFfi::default();
    let param = RequestParam::CompanionBeginObtainToken(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_obtain_token_request_begin_test_auth_type_not_companion_device() {
    let _guard = ut_registry_guard!();
    log_i!("companion_obtain_token_request_begin_test_auth_type_not_companion_device start");

    mock_set_misc_manager();
    mock_set_crypto_engine_for_begin();

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding()));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let fwk_unlock_message = create_valid_fwk_unlock_obtain_token_request(PROPERTY_MODE_UNFREEZE, 999, AuthTrustLevel::Atl3 as i32);

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::try_from(fwk_unlock_message).unwrap(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionObtainTokenRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginObtainTokenOutputFfi::default();
    let param = RequestParam::CompanionBeginObtainToken(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_obtain_token_request_begin_test_atl_try_from_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_obtain_token_request_begin_test_atl_try_from_fail start");

    mock_set_misc_manager();
    mock_set_crypto_engine_for_begin();

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding()));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let fwk_unlock_message =
        create_valid_fwk_unlock_obtain_token_request(PROPERTY_MODE_UNFREEZE, AuthType::CompanionDevice as u32, 99999);

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::try_from(fwk_unlock_message).unwrap(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionObtainTokenRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginObtainTokenOutputFfi::default();
    let param = RequestParam::CompanionBeginObtainToken(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_obtain_token_request_begin_test_decode_sec_message_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_obtain_token_request_begin_test_decode_sec_message_fail start");

    mock_set_misc_manager();
    mock_set_crypto_engine_for_begin();

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding()));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let fwk_unlock_message = create_valid_fwk_unlock_obtain_token_request(
        PROPERTY_MODE_UNFREEZE,
        AuthType::CompanionDevice as u32,
        AuthTrustLevel::Atl3 as i32,
    );

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::try_from(fwk_unlock_message).unwrap(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionObtainTokenRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginObtainTokenOutputFfi::default();
    let param = RequestParam::CompanionBeginObtainToken(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn companion_obtain_token_request_begin_test_get_session_key_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_obtain_token_request_begin_test_get_session_key_fail start");

    mock_set_misc_manager();
    mock_set_crypto_engine_for_begin();

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding()));
    mock_host_binding_db_manager.expect_read_sk().returning(|| Err(ErrorCode::NotFound));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let fwk_unlock_message = create_valid_fwk_unlock_obtain_token_request(
        PROPERTY_MODE_UNFREEZE,
        AuthType::CompanionDevice as u32,
        AuthTrustLevel::Atl3 as i32,
    );

    let salt = [1u8; HKDF_SALT_SIZE];
    let sec_message = create_valid_pre_obtain_token_request(&salt, 0);

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::try_from(fwk_unlock_message).unwrap(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut request = CompanionObtainTokenRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginObtainTokenOutputFfi::default();
    let param = RequestParam::CompanionBeginObtainToken(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn companion_obtain_token_request_begin_test_aes_gcm_encrypt_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_obtain_token_request_begin_test_aes_gcm_encrypt_fail start");

    mock_set_misc_manager();

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding()));
    mock_host_binding_db_manager.expect_read_sk().returning(|| {
        Ok(HostBindingSk {
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        })
    });
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|_, _| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let fwk_unlock_message = create_valid_fwk_unlock_obtain_token_request(
        PROPERTY_MODE_UNFREEZE,
        AuthType::CompanionDevice as u32,
        AuthTrustLevel::Atl3 as i32,
    );

    let salt = [1u8; HKDF_SALT_SIZE];
    let sec_message = create_valid_pre_obtain_token_request(&salt, 0);

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::try_from(fwk_unlock_message).unwrap(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut request = CompanionObtainTokenRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginObtainTokenOutputFfi::default();
    let param = RequestParam::CompanionBeginObtainToken(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_obtain_token_request_end_test_wrong_input_type() {
    let _guard = ut_registry_guard!();
    log_i!("companion_obtain_token_request_end_test_wrong_input_type start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionObtainTokenRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginObtainTokenOutputFfi::default();
    let param = RequestParam::CompanionBeginObtainToken(&input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn companion_obtain_token_request_end_test_challenge_mismatch() {
    let _guard = ut_registry_guard!();
    log_i!("companion_obtain_token_request_end_test_challenge_mismatch start");

    mock_set_crypto_engine_for_end();
    let writes = Rc::new(TokenWrites::default());
    mock_host_binding_db_recording_token_writes(&writes);

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionObtainTokenRequest::new(&input).unwrap();
    request.aead_algorithm = 1;
    request.companion_challenge = 999;

    let sec_message = create_valid_obtain_token_reply(0, AuthTrustLevel::Atl3 as i32, &request.session_key);
    let end_input = CompanionEndObtainTokenInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = crate::entry::companion_device_auth_ffi::CompanionEndObtainTokenOutputFfi::default();
    let param = RequestParam::CompanionEndObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
    assert_eq!(writes.count.get(), 0);
}

#[test]
fn companion_obtain_token_request_end_test_atl_try_from_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_obtain_token_request_end_test_atl_try_from_fail start");

    mock_set_crypto_engine_for_end();
    let writes = Rc::new(TokenWrites::default());
    mock_host_binding_db_recording_token_writes(&writes);

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionObtainTokenRequest::new(&input).unwrap();
    request.aead_algorithm = 1;
    request.companion_challenge = 0;

    let sec_message = create_valid_obtain_token_reply(0, 99999, &request.session_key);
    let end_input = CompanionEndObtainTokenInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = crate::entry::companion_device_auth_ffi::CompanionEndObtainTokenOutputFfi::default();
    let param = RequestParam::CompanionEndObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
    assert_eq!(writes.count.get(), 0);
}

#[test]
fn companion_obtain_token_request_end_test_store_token_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_obtain_token_request_end_test_store_token_fail start");

    mock_set_crypto_engine_for_end();

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_write_token().returning(|| Err(ErrorCode::GeneralError));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionObtainTokenRequest::new(&input).unwrap();
    request.aead_algorithm = 1;
    request.companion_challenge = 0;

    let sec_message = create_valid_obtain_token_reply(0, AuthTrustLevel::Atl3 as i32, &request.session_key);
    let end_input = CompanionEndObtainTokenInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = crate::entry::companion_device_auth_ffi::CompanionEndObtainTokenOutputFfi::default();
    let param = RequestParam::CompanionEndObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_obtain_token_request_begin_test_uses_enrolled_secure_protocol() {
    let _guard = ut_registry_guard!();
    log_i!("companion_obtain_token_request_begin_test_uses_enrolled_secure_protocol start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));
    mock_set_misc_manager();

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| {
        let mut host_binding = create_mock_host_binding();
        host_binding.secure_protocol_id = SecureProtocolId::Default as u16;
        Ok(host_binding)
    });
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionObtainTokenRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginObtainTokenOutputFfi::default();
    let param = RequestParam::CompanionBeginObtainToken(&input, &mut output);
    let result = request.begin(param);
    assert!(result.is_err());
    assert_eq!(request.secure_protocol_id, SecureProtocolId::Default as u16);
}

#[test]
fn companion_obtain_token_request_new_test_unsupported_secure_protocol_id() {
    let _guard = ut_registry_guard!();
    log_i!("companion_obtain_token_request_new_test_unsupported_secure_protocol_id start");

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::default(),
        secure_protocol_id: 3,
        sec_message: DataArray1024Ffi::default(),
    };

    let result = CompanionObtainTokenRequest::new(&input);
    assert_eq!(result.err(), Some(ErrorCode::SecureProtocolNotSupported));
}

/// What the host-binding DB mock saw being written.
#[derive(Default)]
struct TokenWrites {
    count: Cell<usize>,
    last_atl: RefCell<Option<AuthTrustLevel>>,
}

/// Accepts token writes and records their ATL for assertions.
fn mock_host_binding_db_recording_token_writes(writes: &Rc<TokenWrites>) {
    let writes = Rc::clone(writes);
    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.observe_write_token(move |_, token| {
        writes.count.set(writes.count.get() + 1);
        *writes.last_atl.borrow_mut() = Some(token.atl);
    });
    mock_host_binding_db_manager.expect_write_token().returning(|| Ok(()));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));
}

/// Encodes an arbitrary-length token to exercise fixed-size decoding.
fn create_obtain_token_reply_with_token_len(challenge: u64, atl: i32, token_len: usize, session_key: &[u8]) -> Vec<u8> {
    let mut attribute = Attribute::new();
    attribute.set_u64(AttributeKey::AttrCompanionChallenge, challenge);
    attribute.set_u8_slice(AttributeKey::AttrToken, &vec![1u8; token_len]);
    attribute.set_i32(AttributeKey::AttrAuthTrustLevel, atl);
    let plaintext = attribute.to_secret_bytes().unwrap();
    let (encrypt_data, tag, iv) = message_crypto::encrypt_sec_message(1, plaintext.as_slice(), session_key).unwrap();
    let request = SecCommonRequest { salt: [1u8; HKDF_SALT_SIZE], tag, iv, encrypt_data };
    request.encode(ProcessorType::Default).unwrap()
}

#[test]
fn companion_obtain_token_request_end_test_token_length_invalid() {
    let _guard = ut_registry_guard!();
    mock_set_crypto_engine_for_end();
    let writes = Rc::new(TokenWrites::default());
    mock_host_binding_db_recording_token_writes(&writes);

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionObtainTokenRequest::new(&input).unwrap();
    request.aead_algorithm = 1;
    request.companion_challenge = 0;

    let sec_message = create_obtain_token_reply_with_token_len(
        0,
        AuthTrustLevel::Atl3 as i32,
        TOKEN_KEY_LEN - 1,
        &request.session_key,
    );
    let end_input = CompanionEndObtainTokenInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = crate::entry::companion_device_auth_ffi::CompanionEndObtainTokenOutputFfi::default();
    let param = RequestParam::CompanionEndObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
    assert_eq!(writes.count.get(), 0);
}

// Begin uses the framework ATL; the verified reply supplies the persisted token ATL.
#[test]
fn companion_obtain_token_request_atl_sources_test() {
    let _guard = ut_registry_guard!();
    const FWK_ATL: AuthTrustLevel = AuthTrustLevel::Atl2;
    const REPLY_ATL: AuthTrustLevel = AuthTrustLevel::Atl3;

    mock_set_misc_manager();

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding()));
    mock_host_binding_db_manager.expect_read_sk().returning(|| {
        Ok(HostBindingSk {
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        })
    });
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let fwk_unlock_message = create_valid_fwk_unlock_obtain_token_request(
        PROPERTY_MODE_UNFREEZE,
        AuthType::CompanionDevice as u32,
        FWK_ATL as i32,
    );

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::try_from(fwk_unlock_message).unwrap(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(create_valid_pre_obtain_token_request(&[1u8; HKDF_SALT_SIZE], 0)).unwrap(),
    };

    let mut request = CompanionObtainTokenRequest::new(&input).unwrap();

    let mut begin_output = crate::entry::companion_device_auth_ffi::CompanionBeginObtainTokenOutputFfi::default();
    let param = RequestParam::CompanionBeginObtainToken(&input, &mut begin_output);
    request.begin(param).unwrap();
    assert_eq!(begin_output.atl, FWK_ATL as i32);

    mock_set_crypto_engine_for_end();
    let writes = Rc::new(TokenWrites::default());
    mock_host_binding_db_recording_token_writes(&writes);

    let sec_message = create_valid_obtain_token_reply(request.companion_challenge, REPLY_ATL as i32, &request.session_key);
    let end_input = CompanionEndObtainTokenInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = crate::entry::companion_device_auth_ffi::CompanionEndObtainTokenOutputFfi::default();
    let param = RequestParam::CompanionEndObtainToken(&end_input, &mut output);
    request.end(param).unwrap();

    assert_eq!(writes.count.get(), 1);
    assert_eq!(writes.last_atl.borrow().unwrap(), REPLY_ATL);
}
