use crate::common::constants::ProcessorInfo;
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

use crate::common::identifiers::TemplateId;
use crate::test_utils::TEST_FILE_ID as FILE_ID;

use crate::common::constants::*;
use crate::common::secret::SecretBox;
use crate::entry::companion_device_auth_ffi::{
    DataArray1024Ffi, HostBeginDelegateAuthInputFfi, HostBeginDelegateAuthOutputFfi, HostEndDelegateAuthInputFfi,
    HostEndDelegateAuthOutputFfi,
};
use crate::log_i;
use crate::request::delegate_auth::host_delegate_auth_request::{HostDelegateAuthRequest, check_strongest_delegate_reply};
use crate::request::common::common_message::SecCommonReply;
use crate::traits::companion_device_db_manager::{CompanionDeviceDbManagerRegistry, MockCompanionDeviceDbManager};
use crate::traits::crypto_engine::{AesGcmResult, CryptoEngineRegistry, KeyPair, MockCryptoEngine};
use crate::traits::db_manager::{CompanionDevice, CompanionDeviceSk, DeviceKey, UserInfo, UserKey};
use crate::traits::misc_manager::{MiscManagerRegistry, MockMiscManager};
use crate::traits::request_manager::{Request, RequestParam};
use crate::ut_registry_guard;
use crate::utils::message_codec::{MessageCodec, MessageSignParam};
use crate::utils::{Attribute, AttributeKey};
use crate::String;
use crate::Vec;
use std::boxed::Box;

fn create_mock_key_pair() -> KeyPair {
    KeyPair { pub_key: vec![1u8, 2, 3], pri_key: vec![4u8, 5, 6].into() }
}

fn create_valid_fwk_message(schedule_id: u64, atl: i32) -> Vec<u8> {
    let mut attribute = Attribute::new();
    attribute.set_u64(AttributeKey::AttrScheduleId, schedule_id);
    attribute.set_i32(AttributeKey::AttrAuthTrustLevel, atl);

    let message_codec = MessageCodec::new(MessageSignParam::Executor);
    message_codec.serialize_attribute(&attribute).unwrap()
}

fn create_valid_sec_reply_message(challenge: u64, atl: i32, auth_type: i32) -> Vec<u8> {
    let mut encrypt_attribute = Attribute::new();
    encrypt_attribute.set_u64(AttributeKey::AttrHostChallenge, challenge);
    encrypt_attribute.set_i32(AttributeKey::AttrType, auth_type);
    encrypt_attribute.set_i32(AttributeKey::AttrAuthTrustLevel, atl);

    let encrypt_data = encrypt_attribute.to_bytes().unwrap();
    let tag = [1u8; AES_GCM_TAG_SIZE];
    let iv = [2u8; AES_GCM_IV_SIZE];

    let reply = SecCommonReply { tag, iv, encrypt_data };
    reply.encode(ProcessorType::Default).unwrap()
}

fn mock_set_crypto_engine() {
    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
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
    mock_misc_manager.expect_get_local_pub_key().returning(|| Ok(create_mock_key_pair().pub_key.clone()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));
}

fn mock_set_companion_device_db_manager() {
    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| {
        Ok(vec![ProcessorInfo {
            processor_type: ProcessorType::Default,
            esl: ExecutorSecurityLevel::Esl3,
            track_ability_level: TrackAbilityLevel::Tal1,
        }])
    });
    mock_companion_device_db_manager.expect_read_sk().returning(|| {
        Ok(vec![CompanionDeviceSk {
            processor_type: ProcessorType::Default,
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        }])
    });
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));
}

fn create_mock_companion_device(template_id: TemplateId) -> CompanionDevice {
    CompanionDevice {
        template_id,
        device_key: DeviceKey {
            device_id: String::from("test_device"),
            device_id_type: 1,
            user_id: 100,
            sub_profile_id: 0,
        },
        user_info: UserInfo { user_key: UserKey { user_id: 100, sub_profile_id: 0 }, user_type: 0 },
        added_time: 123456,
        is_valid: true,
        enrolled_capability_list: vec![1, 2, 3],
        enrolled_protocol_id: 1,
        secure_protocol_id: 1,
    }
}

#[test]
fn host_delegate_auth_request_new_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_new_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };

    let result = HostDelegateAuthRequest::new(&input);
    assert!(result.is_ok());

    let request = result.unwrap();
    assert_eq!(request.get_request_id(), 1);
    assert_eq!(request.delegate_auth_param.schedule_id, 1);
    assert_eq!(request.delegate_auth_param.template_id, TemplateId(123));
    assert_eq!(request.atl, AuthTrustLevel::Atl2);
}

#[test]
fn host_delegate_auth_request_new_test_secure_random_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_new_test_secure_random_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };

    let result = HostDelegateAuthRequest::new(&input);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_delegate_auth_request_prepare_test_not_implemented() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_prepare_test_not_implemented start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };

    let mut request = HostDelegateAuthRequest::new(&input).unwrap();

    let mut output = HostBeginDelegateAuthOutputFfi::default();
    let param = RequestParam::HostBeginDelegateAuth(&input, &mut output);
    let result = request.prepare(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_delegate_auth_request_begin_test_wrong_input_type() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_begin_test_wrong_input_type start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };

    let mut request = HostDelegateAuthRequest::new(&input).unwrap();

    let wrong_input =
        HostEndDelegateAuthInputFfi { request_id: 1, secure_protocol_id: 1, sec_message: DataArray1024Ffi::default() };

    let mut output = HostEndDelegateAuthOutputFfi::default();
    let param = RequestParam::HostEndDelegateAuth(&wrong_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn host_delegate_auth_request_end_test_wrong_input_type() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_end_test_wrong_input_type start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };

    let mut request = HostDelegateAuthRequest::new(&input).unwrap();

    let mut output = HostBeginDelegateAuthOutputFfi::default();
    let param = RequestParam::HostBeginDelegateAuth(&input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn host_delegate_auth_request_end_test_secure_protocol_id_not_support() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_end_test_secure_protocol_id_not_support start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };

    let mut request = HostDelegateAuthRequest::new(&input).unwrap();

    let end_input = HostEndDelegateAuthInputFfi {
        request_id: 1,
        secure_protocol_id: SecureProtocolId::Invalid as u16,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut output = HostEndDelegateAuthOutputFfi::default();
    let param = RequestParam::HostEndDelegateAuth(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}

#[test]
fn host_delegate_auth_request_begin_test_schedule_id_mismatch() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_begin_test_schedule_id_mismatch start");

    mock_set_crypto_engine();
    mock_set_misc_manager();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message = create_valid_fwk_message(99999, AuthTrustLevel::Atl3 as i32);
    let input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
    };

    let mut request = HostDelegateAuthRequest::new(&input).unwrap();

    let mut output = HostBeginDelegateAuthOutputFfi::default();
    let param = RequestParam::HostBeginDelegateAuth(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_delegate_auth_request_begin_test_atl_try_from_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_begin_test_atl_try_from_fail start");

    mock_set_crypto_engine();
    mock_set_misc_manager();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message = create_valid_fwk_message(1, 99999);
    let input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
    };

    let mut request = HostDelegateAuthRequest::new(&input).unwrap();

    let mut output = HostBeginDelegateAuthOutputFfi::default();
    let param = RequestParam::HostBeginDelegateAuth(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_delegate_auth_request_begin_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_begin_test_success start");

    mock_set_crypto_engine();
    mock_set_misc_manager();
    mock_set_companion_device_db_manager();

    let fwk_message = create_valid_fwk_message(1, AuthTrustLevel::Atl3 as i32);
    let input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
    };

    let mut request = HostDelegateAuthRequest::new(&input).unwrap();

    let mut output = HostBeginDelegateAuthOutputFfi::default();
    let param = RequestParam::HostBeginDelegateAuth(&input, &mut output);
    let result = request.begin(param);
    assert!(result.is_ok());
}

#[test]
fn host_delegate_auth_request_begin_test_read_processor_info_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_begin_test_read_processor_info_fail start");

    mock_set_crypto_engine();
    mock_set_misc_manager();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message = create_valid_fwk_message(1, AuthTrustLevel::Atl3 as i32);
    let input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
    };

    let mut request = HostDelegateAuthRequest::new(&input).unwrap();

    let mut output = HostBeginDelegateAuthOutputFfi::default();
    let param = RequestParam::HostBeginDelegateAuth(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_delegate_auth_request_begin_test_get_session_key_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_begin_test_get_session_key_fail start");

    mock_set_crypto_engine();
    mock_set_misc_manager();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| {
        Ok(vec![ProcessorInfo {
            processor_type: ProcessorType::Default,
            esl: ExecutorSecurityLevel::Esl3,
            track_ability_level: TrackAbilityLevel::Tal1,
        }])
    });
    mock_companion_device_db_manager.expect_read_sk().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message = create_valid_fwk_message(1, AuthTrustLevel::Atl3 as i32);
    let input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
    };

    let mut request = HostDelegateAuthRequest::new(&input).unwrap();

    let mut output = HostBeginDelegateAuthOutputFfi::default();
    let param = RequestParam::HostBeginDelegateAuth(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_delegate_auth_request_end_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_end_test_success start");

    mock_set_crypto_engine();
    mock_set_misc_manager();
    mock_set_companion_device_db_manager();

    let input_ffi = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };

    let mut request = HostDelegateAuthRequest::new(&input_ffi).unwrap();
    request.host_challenge = 0;

    let sec_message = create_valid_sec_reply_message(0, AuthTrustLevel::Atl3 as i32, 64);
    let end_input = HostEndDelegateAuthInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndDelegateAuthOutputFfi::default();
    let param = RequestParam::HostEndDelegateAuth(&end_input, &mut output);
    let result = request.end(param);
    assert!(result.is_ok());
}

#[test]
fn host_delegate_auth_request_end_test_challenge_mismatch() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_end_test_challenge_mismatch start");

    mock_set_crypto_engine();
    mock_set_misc_manager();
    mock_set_companion_device_db_manager();

    let input_ffi = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };

    let mut request = HostDelegateAuthRequest::new(&input_ffi).unwrap();
    request.host_challenge = 1;

    let sec_message = create_valid_sec_reply_message(0, AuthTrustLevel::Atl3 as i32, 64);
    let end_input = HostEndDelegateAuthInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndDelegateAuthOutputFfi::default();
    let param = RequestParam::HostEndDelegateAuth(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_delegate_auth_request_end_test_atl_try_from_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_end_test_atl_try_from_fail start");

    mock_set_crypto_engine();
    mock_set_misc_manager();
    mock_set_companion_device_db_manager();

    let input_ffi = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };

    let mut request = HostDelegateAuthRequest::new(&input_ffi).unwrap();
    request.host_challenge = 0;

    let sec_message = create_valid_sec_reply_message(0, 99999, 64);
    let end_input = HostEndDelegateAuthInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndDelegateAuthOutputFfi::default();
    let param = RequestParam::HostEndDelegateAuth(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_delegate_auth_request_end_test_sec_message_decode_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_end_test_sec_message_decode_fail start");

    mock_set_crypto_engine();
    mock_set_misc_manager();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| {
        Ok(vec![ProcessorInfo {
            processor_type: ProcessorType::Default,
            esl: ExecutorSecurityLevel::Esl3,
            track_ability_level: TrackAbilityLevel::Tal1,
        }])
    });
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input_ffi = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };

    let mut request = HostDelegateAuthRequest::new(&input_ffi).unwrap();
    request.host_challenge = 0;

    let end_input =
        HostEndDelegateAuthInputFfi { request_id: 1, secure_protocol_id: 1, sec_message: DataArray1024Ffi::default() };

    let mut output = HostEndDelegateAuthOutputFfi::default();
    let param = RequestParam::HostEndDelegateAuth(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn host_delegate_auth_request_end_test_get_session_key_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_end_test_get_session_key_fail start");

    mock_set_crypto_engine();
    mock_set_misc_manager();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| {
        Ok(vec![ProcessorInfo {
            processor_type: ProcessorType::Default,
            esl: ExecutorSecurityLevel::Esl3,
            track_ability_level: TrackAbilityLevel::Tal1,
        }])
    });
    mock_companion_device_db_manager.expect_read_sk().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input_ffi = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };

    let mut request = HostDelegateAuthRequest::new(&input_ffi).unwrap();
    request.host_challenge = 0;

    let sec_message = create_valid_sec_reply_message(0, AuthTrustLevel::Atl3 as i32, 64);
    let end_input = HostEndDelegateAuthInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndDelegateAuthOutputFfi::default();
    let param = RequestParam::HostEndDelegateAuth(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_delegate_auth_request_end_test_try_from_bytes_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_end_test_try_from_bytes_fail start");

    mock_set_crypto_engine();
    mock_set_misc_manager();
    mock_set_companion_device_db_manager();

    let input_ffi = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };

    let mut request = HostDelegateAuthRequest::new(&input_ffi).unwrap();

    let tag = [1u8; AES_GCM_TAG_SIZE];
    let iv = [2u8; AES_GCM_IV_SIZE];
    let encrypt_data = Vec::new();

    let reply = SecCommonReply { tag, iv, encrypt_data };
    let sec_message = reply.encode(ProcessorType::Default).unwrap();

    let end_input = HostEndDelegateAuthInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndDelegateAuthOutputFfi::default();
    let param = RequestParam::HostEndDelegateAuth(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn host_delegate_auth_request_end_test_get_type_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_end_test_get_type_fail start");

    mock_set_crypto_engine();
    mock_set_misc_manager();
    mock_set_companion_device_db_manager();

    let input_ffi = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };

    let mut request = HostDelegateAuthRequest::new(&input_ffi).unwrap();

    let mut encrypt_attribute = Attribute::new();
    encrypt_attribute.set_u64(AttributeKey::AttrHostChallenge, 0);
    encrypt_attribute.set_i32(AttributeKey::AttrAuthTrustLevel, 30000);

    let encrypt_data = encrypt_attribute.to_bytes().unwrap();
    let tag = [1u8; AES_GCM_TAG_SIZE];
    let iv = [2u8; AES_GCM_IV_SIZE];

    let reply = SecCommonReply { tag, iv, encrypt_data };
    let sec_message = reply.encode(ProcessorType::Default).unwrap();

    let end_input = HostEndDelegateAuthInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndDelegateAuthOutputFfi::default();
    let param = RequestParam::HostEndDelegateAuth(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_delegate_auth_request_end_test_get_atl_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_end_test_get_atl_fail start");

    mock_set_crypto_engine();
    mock_set_misc_manager();
    mock_set_companion_device_db_manager();

    let input_ffi = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };

    let mut request = HostDelegateAuthRequest::new(&input_ffi).unwrap();

    let mut encrypt_attribute = Attribute::new();
    encrypt_attribute.set_u64(AttributeKey::AttrHostChallenge, 0);
    encrypt_attribute.set_i32(AttributeKey::AttrType, 64);

    let encrypt_data = encrypt_attribute.to_bytes().unwrap();
    let tag = [1u8; AES_GCM_TAG_SIZE];
    let iv = [2u8; AES_GCM_IV_SIZE];

    let reply = SecCommonReply { tag, iv, encrypt_data };
    let sec_message = reply.encode(ProcessorType::Default).unwrap();

    let end_input = HostEndDelegateAuthInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndDelegateAuthOutputFfi::default();
    let param = RequestParam::HostEndDelegateAuth(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_delegate_auth_request_end_test_get_challenge_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_delegate_auth_request_end_test_get_challenge_fail start");

    mock_set_crypto_engine();
    mock_set_misc_manager();
    mock_set_companion_device_db_manager();

    let input_ffi = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };

    let mut request = HostDelegateAuthRequest::new(&input_ffi).unwrap();

    let mut encrypt_attribute = Attribute::new();
    encrypt_attribute.set_i32(AttributeKey::AttrType, 64);
    encrypt_attribute.set_i32(AttributeKey::AttrAuthTrustLevel, 30000);

    let encrypt_data = encrypt_attribute.to_bytes().unwrap();
    let tag = [1u8; AES_GCM_TAG_SIZE];
    let iv = [2u8; AES_GCM_IV_SIZE];

    let reply = SecCommonReply { tag, iv, encrypt_data };
    let sec_message = reply.encode(ProcessorType::Default).unwrap();

    let end_input = HostEndDelegateAuthInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndDelegateAuthOutputFfi::default();
    let param = RequestParam::HostEndDelegateAuth(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn check_strongest_delegate_reply_test_takes_strongest_section() {
    let pin = 1;
    let face = 2;
    let sections = [(pin, AuthTrustLevel::Atl1), (face, AuthTrustLevel::Atl3), (pin, AuthTrustLevel::Atl2)];

    let strongest = check_strongest_delegate_reply(&sections, AuthTrustLevel::Atl2).unwrap();
    assert_eq!(strongest, (face, AuthTrustLevel::Atl3));
    assert!(check_strongest_delegate_reply(&sections, AuthTrustLevel::Atl3).is_ok());
    assert_eq!(
        check_strongest_delegate_reply(&sections, AuthTrustLevel::Atl4),
        Err(ErrorCode::GeneralError)
    );
    assert_eq!(check_strongest_delegate_reply(&[], AuthTrustLevel::Atl2), Err(ErrorCode::GeneralError));
}
