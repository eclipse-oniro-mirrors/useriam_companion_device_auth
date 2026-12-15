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
use crate::traits::log_trace::TestFileId;
const FILE_ID: u16 = TestFileId::HostTokenAuthTest as u16;

use crate::common::constants::TOKEN_VALID_PERIOD;
use crate::common::constants::*;
use crate::common::secret::SecretBox;
use crate::entry::companion_device_auth_ffi::{
    DataArray1024Ffi, HostBeginTokenAuthInputFfi, HostBeginTokenAuthOutputFfi, HostEndTokenAuthInputFfi,
    HostEndTokenAuthOutputFfi,
};
use crate::log_i;
use crate::request::token_auth::host_token_auth::HostTokenAuthRequest;
use crate::request::token_auth::token_auth_message::SecAuthReply;
use crate::traits::companion_device_db_manager::{CompanionDeviceDbManagerRegistry, MockCompanionDeviceDbManager};
use crate::traits::crypto_engine::{CryptoEngineRegistry, KeyPair, MockCryptoEngine};
use crate::traits::db_manager::{
    CompanionDevice, CompanionDeviceSk, CompanionDeviceToken, DeviceKey, UserInfo, UserKey,
};
use crate::traits::misc_manager::{MiscManagerRegistry, MockMiscManager};
use crate::traits::request_manager::{Request, RequestParam};
use crate::traits::time_keeper::{MockTimeKeeper, TimeKeeperRegistry};
use crate::ut_registry_guard;
use crate::utils::message_codec::{MessageCodec, MessageSignParam};
use crate::utils::{Attribute, AttributeKey};
use std::boxed::Box;

fn create_mock_key_pair() -> KeyPair {
    KeyPair { pub_key: vec![1u8, 2, 3], pri_key: vec![4u8, 5, 6].into() }
}

fn create_valid_fwk_auth_request(schedule_id: u64, template_ids: &[u64], atl: i32) -> Vec<u8> {
    let mut attribute = Attribute::new();
    attribute.set_u64(AttributeKey::AttrScheduleId, schedule_id);
    attribute.set_u64_slice(AttributeKey::AttrTemplateIdList, template_ids);
    attribute.set_i32(AttributeKey::AttrAuthTrustLevel, atl);

    let message_codec = MessageCodec::new(MessageSignParam::Executor);
    message_codec.serialize_attribute(&attribute).unwrap()
}

fn create_valid_auth_reply_message(hmac: &[u8]) -> Vec<u8> {
    let reply = SecAuthReply { hmac: hmac.to_vec() };
    reply.encode(ProcessorType::Default).unwrap()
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
        secure_protocol_id: SecureProtocolId::Default as u16,
    }
}

fn create_mock_companion_device_token(expire_time: u64) -> CompanionDeviceToken {
    CompanionDeviceToken {
        template_id: TemplateId(123),
        processor_type: ProcessorType::Default,
        token: SecretBox::new([1u8; TOKEN_KEY_LEN]),
        atl: AuthTrustLevel::Atl3,
        expire_time,
        issue_time: 0,
    }
}

fn mock_set_crypto_engine() {
    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));
}

fn mock_set_misc_manager() {
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Ok(create_mock_key_pair().pub_key.clone()));
    mock_misc_manager.expect_get_local_pub_key().returning(|| Ok(create_mock_key_pair().pub_key.clone()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));
}

fn mock_set_time_keeper(time: u64) {
    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(move || Ok(time));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));
}

#[test]
fn host_token_auth_request_new_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_new_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::default(),
        is_device_selected: true,
    };

    let result = HostTokenAuthRequest::new(&input);
    assert!(result.is_ok());

    let request = result.unwrap();
    assert_eq!(request.get_request_id(), 1);
    assert_eq!(request.auth_param.schedule_id, 1);
    assert_eq!(request.auth_param.template_id, TemplateId(123));
    assert_eq!(request.atl, AuthTrustLevel::Atl0);
    assert_eq!(request.acl, AuthCapabilityLevel::Acl0);
    assert_eq!(request.processor_type, ProcessorType::Default);
    assert!(request.is_device_selected);
}

#[test]
fn host_token_auth_request_new_test_secure_random_salt_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_new_test_secure_random_salt_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::default(),
        is_device_selected: false,
    };

    let result = HostTokenAuthRequest::new(&input);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_token_auth_request_prepare_test_not_implemented() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_prepare_test_not_implemented start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::default(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();

    let mut output = HostBeginTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthBegin(&input, &mut output);
    let result = request.prepare(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_token_auth_request_begin_test_wrong_input_type() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_begin_test_wrong_input_type start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::default(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();

    let wrong_input = HostEndTokenAuthInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut output = HostEndTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthEnd(&wrong_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn host_token_auth_request_begin_test_schedule_id_mismatch() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_begin_test_schedule_id_mismatch start");

    mock_set_crypto_engine();
    mock_set_misc_manager();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message = create_valid_fwk_auth_request(999, &[123u64], AuthTrustLevel::Atl3 as i32);
    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();

    let mut output = HostBeginTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthBegin(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_token_auth_request_begin_test_template_id_not_found() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_begin_test_template_id_not_found start");

    mock_set_crypto_engine();
    mock_set_misc_manager();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message = create_valid_fwk_auth_request(1, &[456u64], AuthTrustLevel::Atl3 as i32);
    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();

    let mut output = HostBeginTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthBegin(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_token_auth_request_begin_test_atl_try_from_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_begin_test_atl_try_from_fail start");

    mock_set_crypto_engine();
    mock_set_misc_manager();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message = create_valid_fwk_auth_request(1, &[123u64], 99999);
    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();

    let mut output = HostBeginTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthBegin(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_token_auth_request_begin_test_get_device_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_begin_test_get_device_fail start");

    mock_set_crypto_engine();
    mock_set_misc_manager();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message = create_valid_fwk_auth_request(1, &[123u64], AuthTrustLevel::Atl3 as i32);
    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();

    let mut output = HostBeginTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthBegin(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_token_auth_request_begin_test_secure_protocol_id_not_support() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_begin_test_secure_protocol_id_not_support start");

    mock_set_crypto_engine();
    mock_set_misc_manager();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| {
        let mut device = create_mock_companion_device(TemplateId(123));
        device.secure_protocol_id = SecureProtocolId::Invalid as u16;
        Ok(device)
    });
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message = create_valid_fwk_auth_request(1, &[123u64], AuthTrustLevel::Atl3 as i32);
    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();

    let mut output = HostBeginTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthBegin(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}

#[test]
fn host_token_auth_request_begin_test_get_token_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_begin_test_get_token_fail start");

    mock_set_crypto_engine();
    mock_set_misc_manager();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_get_token().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message = create_valid_fwk_auth_request(1, &[123u64], AuthTrustLevel::Atl3 as i32);
    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();

    let mut output = HostBeginTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthBegin(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_token_auth_request_begin_test_get_rtc_time_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_begin_test_get_rtc_time_fail start");

    mock_set_crypto_engine();
    mock_set_misc_manager();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_get_token().returning(|| Ok(create_mock_companion_device_token(1000)));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Err(ErrorCode::GeneralError));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let fwk_message = create_valid_fwk_auth_request(1, &[123u64], AuthTrustLevel::Atl3 as i32);
    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();

    let mut output = HostBeginTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthBegin(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_token_auth_request_begin_test_token_expired() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_begin_test_token_expired start");

    mock_set_crypto_engine();
    mock_set_misc_manager();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));
    mock_set_time_keeper(1001 + TOKEN_VALID_PERIOD);

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_get_token().returning(|| Ok(create_mock_companion_device_token(1000)));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message = create_valid_fwk_auth_request(1, &[123u64], AuthTrustLevel::Atl3 as i32);
    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();

    let mut output = HostBeginTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthBegin(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::Timeout));
}

#[test]
fn host_token_auth_request_begin_test_get_session_key_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_begin_test_get_session_key_fail start");

    mock_set_crypto_engine();
    mock_set_misc_manager();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));
    mock_set_time_keeper(500);

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_get_token().returning(|| Ok(create_mock_companion_device_token(1000)));
    mock_companion_device_db_manager.expect_read_device_sk().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message = create_valid_fwk_auth_request(1, &[123u64], AuthTrustLevel::Atl3 as i32);
    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();

    let mut output = HostBeginTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthBegin(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_token_auth_request_begin_test_aes_gcm_encrypt_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_begin_test_aes_gcm_encrypt_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|_, _| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    mock_set_misc_manager();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_get_token().returning(|| Ok(create_mock_companion_device_token(1000)));
    mock_companion_device_db_manager.expect_read_device_sk().returning(|| {
        Ok(vec![CompanionDeviceSk {
            processor_type: ProcessorType::Default,
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        }])
    });
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));
    mock_set_time_keeper(500);

    let fwk_message = create_valid_fwk_auth_request(1, &[123u64], AuthTrustLevel::Atl3 as i32);
    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();

    let mut output = HostBeginTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthBegin(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_token_auth_request_end_test_wrong_input_type() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_end_test_wrong_input_type start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::default(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();

    let mut output = HostBeginTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthBegin(&input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn host_token_auth_request_end_test_get_token_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_end_test_get_token_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_get_token().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    // The framework reply is signed on failure; MiscManager errors fail end().
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        fwk_message: DataArray1024Ffi::default(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();
    request.processor_type = ProcessorType::Default;

    let hmac = vec![1u8, 2, 3, 4, 5];
    let sec_message = create_valid_auth_reply_message(&hmac);
    let end_input = HostEndTokenAuthInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthEnd(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_token_auth_request_end_test_hmac_sha256_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_end_test_hmac_sha256_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hmac_sha256().returning(|_, _| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_get_token().returning(|| Ok(create_mock_companion_device_token(1000)));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    // The framework reply is signed on failure; MiscManager errors fail end().
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::default(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();
    request.processor_type = ProcessorType::Default;

    let hmac = vec![1u8, 2, 3, 4, 5];
    let sec_message = create_valid_auth_reply_message(&hmac);
    let end_input = HostEndTokenAuthInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthEnd(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_token_auth_request_end_test_hmac_verification_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_end_test_hmac_verification_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hmac_sha256().returning(|_, _| Ok(vec![9u8, 9, 9, 9, 9]));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_get_token().returning(|| Ok(create_mock_companion_device_token(1000)));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    // The framework reply is signed on failure; MiscManager errors fail end().
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::default(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();
    request.processor_type = ProcessorType::Default;

    let hmac = vec![1u8, 2, 3, 4, 5];
    let sec_message = create_valid_auth_reply_message(&hmac);
    let end_input = HostEndTokenAuthInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthEnd(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_token_auth_request_end_test_sign_with_local_pri_key_fail() {
    let _guard = ut_registry_guard!();
    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hmac_sha256().returning(|_, _| Ok(vec![1u8, 2, 3, 4, 5]));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_token().returning(|| Ok(create_mock_companion_device_token(1000)));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    // The framework reply is signed on failure; MiscManager errors fail end().
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::default(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();
    request.processor_type = ProcessorType::Default;

    let hmac = vec![1u8, 2, 3, 4, 5];
    let sec_message = create_valid_auth_reply_message(&hmac);
    let end_input = HostEndTokenAuthInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthEnd(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_token_auth_request_begin_test_uses_enrolled_secure_protocol_from_db() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_begin_test_uses_enrolled_secure_protocol_from_db start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| {
        let mut device = create_mock_companion_device(TemplateId(123));
        device.secure_protocol_id = SecureProtocolId::Default as u16;
        Ok(device)
    });
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    // The capability gate passes, so the flow continues into fwk message validation,
    // which needs the framework public key; the empty message then fails validation.
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Ok(vec![1u8, 2, 3]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: SecureProtocolId::Default as u16,
        fwk_message: DataArray1024Ffi::default(),
        is_device_selected: false,
    };

    let mut request = HostTokenAuthRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::HostBeginTokenAuthOutputFfi::default();
    let param = RequestParam::HostTokenAuthBegin(&input, &mut output);
    let result = request.begin(param);
    assert!(result.is_err());
    // begin() re-reads the persisted enrolled protocol from the DB and sets auth_param to it;
    // auth_param never carries the raw FFI input value.
    assert_eq!(request.auth_param.secure_protocol_id, SecureProtocolId::Default as u16);
}

#[test]
fn host_token_auth_request_new_test_secure_protocol_id_not_support() {
    let _guard = ut_registry_guard!();
    log_i!("host_token_auth_request_new_test_secure_protocol_id_not_support start");

    // Boundary check: an FFI input protocol id outside the Rust-declared support set is rejected
    // fail-closed before any state is touched (not even the challenge entropy is consumed).
    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 0,
        fwk_message: DataArray1024Ffi::default(),
        is_device_selected: false,
    };

    let result = HostTokenAuthRequest::new(&input);
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}
