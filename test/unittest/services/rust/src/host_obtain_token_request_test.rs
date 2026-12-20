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
    DataArray1024Ffi, HostProcessObtainTokenInputFfi, HostProcessObtainTokenOutputFfi,
    HostPreObtainTokenInputFfi, HostPreObtainTokenOutputFfi,
};
use crate::log_i;
use crate::request::common::token_helper::CompanionTokenInfo;
use crate::request::obtain_token::host_obtain_token_request::HostObtainTokenRequest;
use crate::request::obtain_token::obtain_token_message::SecObtainTokenRequest;
use crate::traits::companion_device_db_manager::{CompanionDeviceDbManagerRegistry, MockCompanionDeviceDbManager};
use crate::traits::crypto_engine::{AesGcmResult, CryptoEngineRegistry, MockCryptoEngine};
use crate::traits::db_manager::{CompanionDevice, CompanionDeviceSk, DeviceKey, UserInfo, UserKey};
use crate::traits::request_manager::{Request, RequestParam};
use crate::traits::time_keeper::{MockTimeKeeper, TimeKeeperRegistry};
use crate::ut_registry_guard;
use crate::utils::{Attribute, AttributeKey};
use crate::String;
use crate::Vec;
use std::boxed::Box;

fn create_valid_obtain_token_request(challenge_server: u64, challenge_client: u64, atl: i32) -> Vec<u8> {
    let mut encrypt_attribute = Attribute::new();
    encrypt_attribute.set_u64(AttributeKey::AttrHostChallenge, challenge_client);
    encrypt_attribute.set_i32(AttributeKey::AttrAuthTrustLevel, atl);

    let encrypt_data = encrypt_attribute.to_bytes().unwrap();
    let tag = [1u8; AES_GCM_TAG_SIZE];
    let iv = [2u8; AES_GCM_IV_SIZE];

    let request = SecObtainTokenRequest { challenge: challenge_server, tag, iv, encrypt_data };
    request.encode(ProcessorType::Default).unwrap()
}

fn create_mock_processor_info() -> ProcessorInfo {
    ProcessorInfo {
        processor_type: ProcessorType::Default,
        esl: ExecutorSecurityLevel::Esl3,
        track_ability_level: TrackAbilityLevel::Tal1,
    }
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

fn mock_set_crypto_engine() {
    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));
}

fn mock_set_companion_device_db_manager() {
    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager
        .expect_read_processor_info()
        .returning(|| Ok(vec![create_mock_processor_info()]));
    mock_companion_device_db_manager.expect_read_sk().returning(|| {
        Ok(vec![CompanionDeviceSk {
            processor_type: ProcessorType::Default,
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        }])
    });
    mock_companion_device_db_manager.expect_set_token().returning(|| Ok(()));
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));
}

// For rounds that must be rejected before storing: set_token is left unmocked, so an unexpected call panics the test.
fn mock_set_companion_device_db_manager_without_add_token() {
    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager
        .expect_read_processor_info()
        .returning(|| Ok(vec![create_mock_processor_info()]));
    mock_companion_device_db_manager.expect_read_sk().returning(|| {
        Ok(vec![CompanionDeviceSk {
            processor_type: ProcessorType::Default,
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        }])
    });
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));
}

fn mock_set_time_keeper() {
    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(1000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));
}

#[test]
fn host_obtain_token_request_new_test_secure_random_challenge_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_new_test_secure_random_challenge_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let result = HostObtainTokenRequest::new(&input);
    assert_eq!(result.err(), Some(ErrorCode::GeneralError));
}

#[test]
fn host_obtain_token_request_new_test_secure_protocol_id_not_support() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_new_test_secure_protocol_id_not_support start");

    let input = HostPreObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Invalid as u16,
    };

    let result = HostObtainTokenRequest::new(&input);
    assert_eq!(result.err(), Some(ErrorCode::SecureProtocolNotSupported));
}

#[test]
fn host_obtain_token_request_get_request_id_test() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_get_request_id_test start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let request = HostObtainTokenRequest::new(&input).unwrap();
    assert_eq!(request.get_request_id(), 1);
}

#[test]
fn host_obtain_token_request_prepare_test_not_implemented() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_prepare_test_not_implemented start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();

    let mut output = HostPreObtainTokenOutputFfi::default();
    let param = RequestParam::HostPreObtainToken(&input, &mut output);
    let result = request.prepare(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_obtain_token_request_begin_test_wrong_input_type() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_begin_test_wrong_input_type start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();

    let wrong_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
        atl: 0,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&wrong_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn host_obtain_token_request_begin_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_begin_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager
        .expect_read_processor_info()
        .returning(|| Ok(vec![create_mock_processor_info()]));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();

    let begin_input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut output = HostPreObtainTokenOutputFfi::default();
    let param = RequestParam::HostPreObtainToken(&begin_input, &mut output);
    let result = request.begin(param);
    assert!(result.is_ok());
}

#[test]
fn host_obtain_token_request_end_test_wrong_input_type() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_wrong_input_type start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();

    let mut output = HostPreObtainTokenOutputFfi::default();
    let param = RequestParam::HostPreObtainToken(&input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn host_obtain_token_request_end_test_read_processor_info_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_read_processor_info_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();

    let end_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
        atl: 0,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_obtain_token_request_end_test_decode_sec_message_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_decode_sec_message_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager
        .expect_read_processor_info()
        .returning(|| Ok(vec![create_mock_processor_info()]));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();

    let end_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
        atl: 0,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn host_obtain_token_request_end_test_get_session_key_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_get_session_key_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager
        .expect_read_processor_info()
        .returning(|| Ok(vec![create_mock_processor_info()]));
    mock_companion_device_db_manager.expect_read_sk().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();

    let sec_message = create_valid_obtain_token_request(1, 0, AuthTrustLevel::Atl3 as i32);
    let end_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
        atl: AuthTrustLevel::Atl3 as i32,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_obtain_token_request_end_test_decrypt_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_decrypt_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|_| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    mock_set_companion_device_db_manager();

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();

    let sec_message = create_valid_obtain_token_request(1, 0, AuthTrustLevel::Atl3 as i32);
    let end_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
        atl: AuthTrustLevel::Atl3 as i32,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_obtain_token_request_end_test_challenge_mismatch() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_challenge_mismatch start");

    mock_set_crypto_engine();
    mock_set_companion_device_db_manager();

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();
    request.host_challenge = 999;

    let sec_message = create_valid_obtain_token_request(1, 0, AuthTrustLevel::Atl3 as i32);
    let end_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
        atl: AuthTrustLevel::Atl3 as i32,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_obtain_token_request_end_test_atl_try_from_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_atl_try_from_fail start");

    mock_set_crypto_engine();
    mock_set_companion_device_db_manager();

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();
    request.host_challenge = 0;

    let sec_message = create_valid_obtain_token_request(1, 0, 99999);
    let end_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
        atl: AuthTrustLevel::Atl3 as i32,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_obtain_token_request_end_test_secure_random_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_secure_random_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_secure_random().returning(|_| Err(ErrorCode::GeneralError));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    mock_set_companion_device_db_manager();

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();
    request.host_challenge = 0;

    let sec_message = create_valid_obtain_token_request(1, 0, AuthTrustLevel::Atl3 as i32);
    let end_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
        atl: AuthTrustLevel::Atl3 as i32,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_obtain_token_request_end_test_generate_token_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_generate_token_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_secure_random().returning(|_| Err(ErrorCode::GeneralError));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    mock_set_companion_device_db_manager();

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();
    request.host_challenge = 0;

    let sec_message = create_valid_obtain_token_request(1, 0, AuthTrustLevel::Atl3 as i32);
    let end_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
        atl: AuthTrustLevel::Atl3 as i32,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_obtain_token_request_end_test_sec_message_get_session_key_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_sec_message_get_session_key_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Err(ErrorCode::GeneralError));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    mock_set_companion_device_db_manager();

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();
    request.host_challenge = 0;

    let sec_message = create_valid_obtain_token_request(1, 0, AuthTrustLevel::Atl3 as i32);
    let end_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
        atl: AuthTrustLevel::Atl3 as i32,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_obtain_token_request_end_test_sec_message_encrypt_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_sec_message_encrypt_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|_, _| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    mock_set_companion_device_db_manager();

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();
    request.host_challenge = 0;

    let sec_message = create_valid_obtain_token_request(1, 0, AuthTrustLevel::Atl3 as i32);
    let end_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
        atl: AuthTrustLevel::Atl3 as i32,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_obtain_token_request_end_test_get_rtc_time_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_get_rtc_time_fail start");

    mock_set_crypto_engine();
    mock_set_companion_device_db_manager();

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Err(ErrorCode::GeneralError));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();
    request.host_challenge = 0;

    let sec_message = create_valid_obtain_token_request(1, 0, AuthTrustLevel::Atl3 as i32);
    let end_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
        atl: AuthTrustLevel::Atl3 as i32,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_obtain_token_request_end_test_add_token_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_add_token_fail start");

    mock_set_crypto_engine();
    mock_set_time_keeper();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager
        .expect_read_processor_info()
        .returning(|| Ok(vec![create_mock_processor_info()]));
    mock_companion_device_db_manager.expect_read_sk().returning(|| {
        Ok(vec![CompanionDeviceSk {
            processor_type: ProcessorType::Default,
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        }])
    });
    mock_companion_device_db_manager.expect_set_token().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();

    let sec_message = create_valid_obtain_token_request(1, 0, AuthTrustLevel::Atl3 as i32);
    let end_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
        atl: AuthTrustLevel::Atl3 as i32,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_obtain_token_request_end_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_success start");

    mock_set_crypto_engine();
    mock_set_companion_device_db_manager();
    mock_set_time_keeper();

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();

    let sec_message = create_valid_obtain_token_request(1, 0, AuthTrustLevel::Atl3 as i32);
    let end_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
        atl: AuthTrustLevel::Atl3 as i32,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert!(result.is_ok());
    assert_eq!(output.atl, AuthTrustLevel::Atl3 as i32);
}

// The plaintext outer ATL must agree with the decrypted section value; a divergence rejects
// the whole obtain round before anything is encoded or stored.
#[test]
fn host_obtain_token_request_end_test_outer_atl_divergence() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_outer_atl_divergence start");

    mock_set_crypto_engine();
    mock_set_time_keeper();
    mock_set_companion_device_db_manager_without_add_token();

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();
    request.host_challenge = 0;

    let sec_message = create_valid_obtain_token_request(1, 0, AuthTrustLevel::Atl3 as i32);
    let end_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
        atl: AuthTrustLevel::Atl2 as i32,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

// Every decrypted section must carry the same ATL. ProcessorType has a single variant, so a second section cannot
// be put on the wire; a seeded token info stands in for that section.
#[test]
fn host_obtain_token_request_end_test_inner_atl_same_across_sections() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_inner_atl_same_across_sections start");

    mock_set_crypto_engine();
    mock_set_companion_device_db_manager();
    mock_set_time_keeper();

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();
    request.host_challenge = 0;
    request.token_infos.push(CompanionTokenInfo {
        processor_type: ProcessorType::Default,
        challenge: 0,
        atl: AuthTrustLevel::Atl3,
        token: SecretBox::new([0u8; TOKEN_KEY_LEN]),
    });

    let sec_message = create_valid_obtain_token_request(1, 0, AuthTrustLevel::Atl3 as i32);
    let end_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
        atl: AuthTrustLevel::Atl3 as i32,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert!(result.is_ok());
    assert_eq!(output.atl, AuthTrustLevel::Atl3 as i32);
}

// The outer ATL equals the section on the wire, so only the cross-section check can reject the round.
#[test]
fn host_obtain_token_request_end_test_inner_atl_differs_across_sections() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_inner_atl_differs_across_sections start");

    mock_set_crypto_engine();
    mock_set_companion_device_db_manager_without_add_token();

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();
    request.host_challenge = 0;
    request.token_infos.push(CompanionTokenInfo {
        processor_type: ProcessorType::Default,
        challenge: 0,
        atl: AuthTrustLevel::Atl2,
        token: SecretBox::new([0u8; TOKEN_KEY_LEN]),
    });

    let sec_message = create_valid_obtain_token_request(1, 0, AuthTrustLevel::Atl3 as i32);
    let end_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
        atl: AuthTrustLevel::Atl3 as i32,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

// An empty capability table has no section to decrypt and therefore no inner atl to check.
#[test]
fn host_obtain_token_request_end_test_empty_capability_table() {
    let _guard = ut_registry_guard!();
    log_i!("host_obtain_token_request_end_test_empty_capability_table start");

    mock_set_crypto_engine();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| Ok(Vec::new()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };

    let mut request = HostObtainTokenRequest::new(&input).unwrap();
    request.host_challenge = 0;

    let sec_message = create_valid_obtain_token_request(1, 0, AuthTrustLevel::Atl3 as i32);
    let end_input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
        atl: AuthTrustLevel::Atl3 as i32,
    };

    let mut output = HostProcessObtainTokenOutputFfi::default();
    let param = RequestParam::HostProcessObtainToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}
