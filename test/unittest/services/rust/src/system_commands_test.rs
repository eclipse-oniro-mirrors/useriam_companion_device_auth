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

use crate::common::identifiers::{BindingId, TemplateId};
use crate::traits::log_trace::TestFileId;
const FILE_ID: u16 = TestFileId::SystemCommandsTest as u16;

use crate::commands::system_commands::*;
use crate::common::constants::*;

const PROTOCOL_VERSION_1: u16 = 1;
const ALL_CAPABILITIES: &[u16] =
    &[Capability::DelegateAuth as u16, Capability::TokenAuth as u16, Capability::ObtainToken as u16];
use crate::common::algorithm::{CryptoAlgorithms, SelectedAlgorithms};
use crate::common::secret::SecretBox;
use crate::entry::companion_device_auth_ffi::*;
use crate::impls::default_request_manager::DefaultRequestManager;
use crate::jobs::binding_challenge_pool;
use crate::log_i;
use crate::request::delegate_auth::host_delegate_auth::HostDelegateAuthRequest;
use crate::request::enroll::companion_enroll::CompanionDeviceEnrollRequest;
use crate::request::enroll::enroll_message::{SecBindingRequest, SecKeyNegoReply, SecKeyNegoRequest};
use crate::request::enroll::host_enroll::HostDeviceEnrollRequest;
use crate::request::jobs::common_message::{SecCommonReply, SecCommonRequest, SecIssueToken};
use crate::request::jobs::token_helper::DeviceTokenInfo;
use crate::request::status_sync::host_sync_status::HostDeviceSyncStatusRequest;
use crate::request::token_auth::host_token_auth::HostTokenAuthRequest;
use crate::request::token_auth::token_auth_message::SecAuthReply;
use crate::request::token_issue::companion_issue_token::CompanionDeviceIssueTokenRequest;
use crate::request::token_issue::host_issue_token::HostDeviceIssueTokenRequest;
use crate::request::token_issue::token_issue_message::SecPreIssueRequest;
use crate::request::token_obtain::companion_obtain_token::CompanionDeviceObtainTokenRequest;
use crate::request::token_obtain::host_obtain_token::HostDeviceObtainTokenRequest;
use crate::request::token_obtain::token_obtain_message::{SecPreObtainTokenReply, SecPreObtainTokenRequest};
use crate::traits::companion_device_db_manager::{CompanionDeviceDbManagerRegistry, MockCompanionDeviceDbManager};
use crate::traits::crypto_engine::{AesGcmResult, CryptoEngineRegistry, KeyPair, MockCryptoEngine};
use crate::traits::db_manager::{CompanionDevice, CompanionDeviceProfile, CompanionDeviceSk, CompanionDeviceToken, DeviceKey, HostBinding, HostBindingSk, HostBindingToken, UserInfo, UserKey};
use crate::traits::host_binding_db_manager::{HostBindingDbManagerRegistry, MockHostBindingDbManager};
use crate::traits::misc_manager::{MiscManagerRegistry, MockMiscManager};
use crate::traits::request_manager::{MockRequestManager, RequestManagerRegistry};
use crate::traits::time_keeper::{MockTimeKeeper, TimeKeeperRegistry};
use crate::ut_registry_guard;
use crate::utils::message_codec::{MessageCodec, MessageSignParam};
use crate::utils::{Attribute, AttributeKey};
use std::{boxed::Box, string::String, vec::Vec};

fn create_mock_key_pair() -> KeyPair {
    KeyPair { pub_key: vec![1u8, 2, 3], pri_key: vec![4u8, 5, 6].into() }
}

fn create_mock_token_issue_reply() -> Vec<u8> {
    let mut attribute = Attribute::new();
    attribute.set_i32(AttributeKey::AttrResultCode, 0);

    let mut final_attribut = Attribute::new();
    final_attribut.set_u8_slice(AttributeKey::AttrMessage, attribute.to_bytes().unwrap().as_slice());
    final_attribut.to_bytes().unwrap()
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

fn create_mock_companion_device_profile() -> CompanionDeviceProfile {
    CompanionDeviceProfile {
        device_model_info: String::from("TestModelInfo"),
        device_name: String::from("TestDevice"),
        device_user_name: String::from("TestUser"),
        business_ids: vec![1, 2, 3],
        device_type: 0,
        supported_business_ids: vec![1, 2, 3],
        device_sub_profile_name: String::new(),
        icon_file_name: String::new(),
    }
}

fn create_mock_host_binding(binding_id: BindingId) -> HostBinding {
    HostBinding {
        device_key: DeviceKey {
            device_id: String::from("host_device"),
            device_id_type: 1,
            user_id: 100,
            sub_profile_id: 0,
        },
        binding_id,
        user_info: UserInfo { user_key: UserKey { user_id: 100, sub_profile_id: 0 }, user_type: 0 },
        binding_time: 123456,
        last_used_time: 123456,
        enrolled_protocol_id: 1,
        secure_protocol_id: 1,
    }
}

fn create_valid_obtain_token_reply(atl: i32) -> Vec<u8> {
    let mut encrypt_attribute = Attribute::new();
    encrypt_attribute.set_u64(AttributeKey::AttrHostChallenge, 0);
    encrypt_attribute.set_i32(AttributeKey::AttrAuthTrustLevel, atl);
    let reply = SecPreObtainTokenReply {
        challenge: 1,
        tag: [1u8; AES_GCM_TAG_SIZE],
        iv: [2u8; AES_GCM_IV_SIZE],
        encrypt_data: encrypt_attribute.to_bytes().unwrap(),
    };
    reply.encode(ProcessorType::Default).unwrap()
}

fn create_mock_companion_device_capability() -> ProcessorInfo {
    ProcessorInfo {
        processor_type: ProcessorType::Default,
        esl: ExecutorSecurityLevel::Esl3,
        track_ability_level: TrackAbilityLevel::Tal1,
    }
}

fn create_mock_companion_device_token(atl: AuthTrustLevel) -> CompanionDeviceToken {
    CompanionDeviceToken {
        template_id: TemplateId(123),
        processor_type: ProcessorType::Default,
        token: SecretBox::new([0u8; TOKEN_KEY_LEN]),
        atl,
        expire_time: 9999999999,
        issue_time: 5000,
    }
}

#[test]
fn init_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("init_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_generate_ed25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_set_local_key_pair().returning(|| Ok(()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_read_device_db().returning(|| Ok(()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_read_device_db().returning(|| Ok(()));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = InitInputFfi::default();
    let mut output = InitOutputFfi::default();
    let result = init(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn init_test_crypto_engine_fail() {
    let _guard = ut_registry_guard!();
    log_i!("init_test_crypto_engine_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_generate_ed25519_key_pair().returning(|| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = InitInputFfi::default();
    let mut output = InitOutputFfi::default();
    let result = init(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn init_test_misc_manager_fail() {
    let _guard = ut_registry_guard!();
    log_i!("init_test_misc_manager_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_generate_ed25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_set_local_key_pair().returning(|| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let input = InitInputFfi::default();
    let mut output = InitOutputFfi::default();
    let result = init(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn init_test_host_db_fail() {
    let _guard = ut_registry_guard!();
    log_i!("init_test_host_db_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_generate_ed25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_set_local_key_pair().returning(|| Ok(()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_read_device_db().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_read_device_db().returning(|| Ok(()));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = InitInputFfi::default();
    let mut output = InitOutputFfi::default();
    let result = init(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn init_test_companion_db_fail() {
    let _guard = ut_registry_guard!();
    log_i!("init_test_companion_db_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_generate_ed25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_set_local_key_pair().returning(|| Ok(()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_read_device_db().returning(|| Err(ErrorCode::GeneralError));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = InitInputFfi::default();
    let mut output = InitOutputFfi::default();
    let result = init(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn get_executor_info_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("get_executor_info_test_success start");

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_local_pub_key().returning(|| Ok(create_mock_key_pair().pub_key.clone()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let input = GetExecutorInfoInputFfi::default();
    let mut output = GetExecutorInfoOutputFfi { esl: 0, max_template_acl: 0, public_key: DataArray1024Ffi::default() };
    let result = get_executor_info(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.esl, ExecutorSecurityLevel::Esl3 as i32);
    assert_eq!(output.max_template_acl, AuthCapabilityLevel::Acl3 as i32);
    assert_eq!(output.public_key, create_mock_key_pair().pub_key.clone().try_into().unwrap());
}

#[test]
fn get_executor_info_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("get_executor_info_test_fail start");

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_get_local_pub_key().returning(|| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let input = GetExecutorInfoInputFfi::default();
    let mut output = GetExecutorInfoOutputFfi { esl: 0, max_template_acl: 0, public_key: DataArray1024Ffi::default() };
    let result = get_executor_info(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_on_register_finish_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_on_register_finish_test_success start");

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_set_fwk_pub_key().returning(|| Ok(()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device_list().returning(|| vec![create_mock_companion_device(TemplateId(123))]);
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut input = HostRegisterFinishInputFfi {
        template_ids: TemplateIdArrayFfi::default(),
        public_key: DataArray1024Ffi::default(),
        fwk_msg: DataArray1024Ffi::default(),
    };
    input.template_ids.data[0] = 123;
    input.template_ids.len = 1;
    let mut output = HostRegisterFinishOutputFfi::default();
    let result = host_on_register_finish(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_on_register_finish_test_misc_manager_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_on_register_finish_test_misc_manager_fail start");

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_set_fwk_pub_key().returning(|| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut input = HostRegisterFinishInputFfi {
        template_ids: TemplateIdArrayFfi::default(),
        public_key: DataArray1024Ffi::default(),
        fwk_msg: DataArray1024Ffi::default(),
    };
    input.template_ids.data[0] = 123;
    input.template_ids.len = 1;
    let mut output = HostRegisterFinishOutputFfi::default();
    let result = host_on_register_finish(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_on_register_finish_test_remove_device_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_on_register_finish_test_remove_device_success start");

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_set_fwk_pub_key().returning(|| Ok(()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device_list().returning(|| vec![create_mock_companion_device(TemplateId(123))]);
    mock_companion_device_db_manager.expect_remove_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut input = HostRegisterFinishInputFfi {
        template_ids: TemplateIdArrayFfi::default(),
        public_key: DataArray1024Ffi::default(),
        fwk_msg: DataArray1024Ffi::default(),
    };
    input.template_ids.data[0] = 456;
    input.template_ids.len = 1;
    let mut output = HostRegisterFinishOutputFfi::default();
    let result = host_on_register_finish(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_on_register_finish_test_remove_device_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_on_register_finish_test_remove_device_fail start");

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_set_fwk_pub_key().returning(|| Ok(()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device_list().returning(|| vec![create_mock_companion_device(TemplateId(123))]);
    mock_companion_device_db_manager.expect_remove_device().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut input = HostRegisterFinishInputFfi {
        template_ids: TemplateIdArrayFfi::default(),
        public_key: DataArray1024Ffi::default(),
        fwk_msg: DataArray1024Ffi::default(),
    };
    input.template_ids.data[0] = 456;
    input.template_ids.len = 1;
    let mut output = HostRegisterFinishOutputFfi::default();
    let result = host_on_register_finish(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_get_persisted_status_test_success_with_devices() {
    let _guard = ut_registry_guard!();
    log_i!("host_get_persisted_status_test_success_with_devices start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device_list().returning(|| vec![create_mock_companion_device(TemplateId(123))]);
    mock_companion_device_db_manager
        .expect_read_device_profile()
        .returning(|| Ok(create_mock_companion_device_profile()));
    mock_companion_device_db_manager
        .expect_read_device_processor_info()
        .returning(|| Ok(vec![create_mock_companion_device_capability()]));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetPersistedStatusInputFfi { user_key: UserKeyFfi { user_id: 100, sub_profile_id: 0 } };
    let mut output = HostGetPersistedStatusOutputFfi { companion_status_list: CompanionStatusArrayFfi::default() };
    let result = host_get_persisted_status(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.companion_status_list.len, 1);
    assert_eq!(output.companion_status_list.data[0].max_auth_trust_level, AuthTrustLevel::Atl4 as i32);
}

#[test]
fn host_get_persisted_status_test_success_no_devices() {
    let _guard = ut_registry_guard!();
    log_i!("host_get_persisted_status_test_success_no_devices start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device_list().returning(|| Vec::new());
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetPersistedStatusInputFfi { user_key: UserKeyFfi { user_id: 100, sub_profile_id: 0 } };
    let mut output = HostGetPersistedStatusOutputFfi { companion_status_list: CompanionStatusArrayFfi::default() };
    let result = host_get_persisted_status(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.companion_status_list.len, 0);
}

#[test]
fn host_get_persisted_status_test_read_device_profile_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_get_persisted_status_test_read_device_profile_fail start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device_list().returning(|| vec![create_mock_companion_device(TemplateId(123))]);
    mock_companion_device_db_manager.expect_read_device_profile().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetPersistedStatusInputFfi { user_key: UserKeyFfi { user_id: 100, sub_profile_id: 0 } };
    let mut output = HostGetPersistedStatusOutputFfi { companion_status_list: CompanionStatusArrayFfi::default() };
    let result = host_get_persisted_status(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_begin_companion_check_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_begin_companion_check_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_add_request().returning(|| Ok(()));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostBeginCompanionCheckInputFfi { request_id: 1, user_id: 0, ..Default::default() };
    let mut output = HostBeginCompanionCheckOutputFfi {
        challenge: 0,
        salt: DataArray32Ffi { data: [0u8; SALT_LEN_FFI], len: SALT_LEN_FFI as u32 },
        ..Default::default()
    };
    let result = host_begin_companion_check(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_begin_companion_check_test_request_new_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_begin_companion_check_test_request_new_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostBeginCompanionCheckInputFfi { request_id: 1, user_id: 0, ..Default::default() };
    let mut output = HostBeginCompanionCheckOutputFfi {
        challenge: 0,
        salt: DataArray32Ffi { data: [0u8; SALT_LEN_FFI], len: SALT_LEN_FFI as u32 },
        ..Default::default()
    };
    let result = host_begin_companion_check(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_begin_companion_check_test_add_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_begin_companion_check_test_add_request_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_add_request().returning(|| Err(ErrorCode::GeneralError));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostBeginCompanionCheckInputFfi { request_id: 1, user_id: 0, ..Default::default() };
    let mut output = HostBeginCompanionCheckOutputFfi {
        challenge: 0,
        salt: DataArray32Ffi { data: [0u8; SALT_LEN_FFI], len: SALT_LEN_FFI as u32 },
        ..Default::default()
    };
    let result = host_begin_companion_check(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_end_companion_check_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_end_companion_check_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_salt, _key| Ok(vec![0u8; SHARE_KEY_LEN]));
    let decrypt_attribute = {
        let mut attribute = Attribute::new();
        attribute.set_u64(AttributeKey::AttrHostChallenge, 0);
        attribute.set_u16_slice(AttributeKey::AttrProtocolList, &[PROTOCOL_VERSION_1]);
        attribute.set_u16_slice(AttributeKey::AttrCapabilityList, ALL_CAPABILITIES);
        attribute.to_bytes().unwrap()
    };
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(move |_| Ok(decrypt_attribute.clone()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let begin_input = HostBeginCompanionCheckInputFfi { request_id: 1, user_id: 0, ..Default::default() };
    let sync_status_request = HostDeviceSyncStatusRequest::new(&begin_input).unwrap();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(sync_status_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_read_device_processor_info().returning(|| {
        Ok(vec![ProcessorInfo {
            processor_type: ProcessorType::Default,
            esl: ExecutorSecurityLevel::Esl0,
            track_ability_level: TrackAbilityLevel::Tal0,
        }])
    });
    mock_companion_device_db_manager.expect_read_device_sk().returning(|| {
        Ok(vec![CompanionDeviceSk {
            processor_type: ProcessorType::Default,
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        }])
    });
    mock_companion_device_db_manager.expect_get_device().returning(|| {
        Ok(CompanionDevice {
            template_id: TemplateId(123),
            device_key: DeviceKey { device_id: String::new(), device_id_type: 0, user_id: 100, sub_profile_id: 0 },
            user_info: UserInfo { user_key: UserKey { user_id: 100, sub_profile_id: 0 }, user_type: 0 },
            added_time: 0,
            is_valid: true,
            enrolled_capability_list: vec![1, 2, 3],
            enrolled_protocol_id: 1,
            secure_protocol_id: 1,
        })
    });
    mock_companion_device_db_manager.expect_update_device().returning(|| Ok(()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let sec_reply =
        SecCommonReply { tag: [0u8; AES_GCM_TAG_SIZE], iv: [0u8; AES_GCM_IV_SIZE], encrypt_data: vec![0u8; 8] };
    let sec_message_bytes = sec_reply.encode(ProcessorType::Default).unwrap();
    let mut sec_message = DataArray1024Ffi::default();
    sec_message.data[..sec_message_bytes.len()].copy_from_slice(&sec_message_bytes);
    sec_message.len = sec_message_bytes.len() as u32;

    let input = HostEndCompanionCheckInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1, sec_message };
    let mut output = HostEndCompanionCheckOutputFfi::default();
    let result = host_end_companion_check(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_end_companion_check_test_remove_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_end_companion_check_test_remove_request_fail start");

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(|| Err(ErrorCode::GeneralError));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostEndCompanionCheckInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = HostEndCompanionCheckOutputFfi::default();
    let result = host_end_companion_check(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_end_companion_check_test_request_end_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_end_companion_check_test_request_end_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let begin_input = HostBeginCompanionCheckInputFfi { request_id: 1, user_id: 0, ..Default::default() };
    let sync_status_request = HostDeviceSyncStatusRequest::new(&begin_input).unwrap();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(sync_status_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_read_device_processor_info().returning(|| Err(ErrorCode::GeneralError));
    mock_companion_device_db_manager.expect_get_device().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostEndCompanionCheckInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = HostEndCompanionCheckOutputFfi::default();
    let result = host_end_companion_check(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_cancel_companion_check_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_cancel_companion_check_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let begin_input = HostBeginCompanionCheckInputFfi { request_id: 1, user_id: 0, ..Default::default() };
    let sync_status_request = HostDeviceSyncStatusRequest::new(&begin_input).unwrap();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(sync_status_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostCancelCompanionCheckInputFfi { request_id: 1 };
    let mut output = HostCancelCompanionCheckOutputFfi::default();
    let result = host_cancel_companion_check(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_cancel_companion_check_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_cancel_companion_check_test_fail start");

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(|| Err(ErrorCode::NotFound));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostCancelCompanionCheckInputFfi { request_id: 1 };
    let mut output = HostCancelCompanionCheckOutputFfi::default();
    let result = host_cancel_companion_check(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_get_init_key_negotiation_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_get_init_key_negotiation_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_add_request().returning(|| Ok(()));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };
    let mut output = HostGetInitKeyNegotiationOutputFfi::default();
    let result = host_get_init_key_negotiation(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_get_init_key_negotiation_test_request_new_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_get_init_key_negotiation_test_request_new_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };
    let mut output = HostGetInitKeyNegotiationOutputFfi::default();
    let result = host_get_init_key_negotiation(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_get_init_key_negotiation_test_add_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_get_init_key_negotiation_test_add_request_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_add_request().returning(|| Err(ErrorCode::GeneralError));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };
    let mut output = HostGetInitKeyNegotiationOutputFfi::default();
    let result = host_get_init_key_negotiation(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_begin_add_companion_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_begin_add_companion_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let host_request_manager = DefaultRequestManager::new();
    RequestManagerRegistry::set(Box::new(host_request_manager));

    let nego_input =
        HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };
    let enroll_request = HostDeviceEnrollRequest::new(&nego_input).unwrap();
    RequestManagerRegistry::get_mut().add_request(Box::new(enroll_request)).unwrap();

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Ok(vec![1u8, 2, 3]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut attr = Attribute::new();
    attr.set_u64(AttributeKey::AttrScheduleId, 1);
    attr.set_i32(AttributeKey::AttrAuthTrustLevel, 30000);

    let fwk_message_codec = MessageCodec::new(MessageSignParam::Executor);
    let fwk_message = fwk_message_codec.serialize_attribute(&attr).unwrap();

    let sec_key_nego_reply = SecKeyNegoReply {
        selected_algorithms: SelectedAlgorithms {
            ka_algorithm: 1,
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
            binding_signature_algorithm: None,
        },
        challenge: 0,
        pub_key: vec![1, 2, 3],
    };
    let sec_message = sec_key_nego_reply.encode(ProcessorType::Default).unwrap();

    let input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
        sec_message: DataArray20000Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = HostBeginAddCompanionOutputFfi::default();
    let result = host_begin_add_companion(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_begin_add_companion_test_get_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_begin_add_companion_test_get_request_fail start");

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_get_request(Ok(())); // No request stored, will return NotFound
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
        sec_message: DataArray20000Ffi::default(),
    };
    let mut output = HostBeginAddCompanionOutputFfi::default();
    let result = host_begin_add_companion(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_begin_add_companion_test_request_begin_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_begin_add_companion_test_request_begin_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let host_request_manager = DefaultRequestManager::new();
    RequestManagerRegistry::set(Box::new(host_request_manager));

    let nego_input =
        HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };
    let enroll_request = HostDeviceEnrollRequest::new(&nego_input).unwrap();
    RequestManagerRegistry::get_mut().add_request(Box::new(enroll_request)).unwrap();

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
        sec_message: DataArray20000Ffi::default(),
    };
    let mut output = HostBeginAddCompanionOutputFfi::default();
    let result = host_begin_add_companion(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_end_add_companion_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_end_add_companion_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let nego_input =
        HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };
    let mut enroll_request = HostDeviceEnrollRequest::new(&nego_input).unwrap();
    enroll_request.key_negotial_param = Vec::new();
    enroll_request.token_infos = Vec::new();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(enroll_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_generate_unique_template_id().returning(|| Ok(TemplateId(123)));
    mock_companion_device_db_manager.expect_add_device().returning(|| Ok(()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(1000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_local_pub_key().returning(|| Ok(create_mock_key_pair().pub_key.clone()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let input = HostEndAddCompanionInputFfi {
        request_id: 1,
        companion_status: PersistedCompanionStatusFfi {
            enrolled_protocol_id: PROTOCOL_VERSION_1,
            ..Default::default()
        },
        secure_protocol_id: 1,
        supported_business_ids: Int32Array64Ffi::default(),
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = HostEndAddCompanionOutputFfi::default();
    let result = host_end_add_companion(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_end_add_companion_test_remove_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_end_add_companion_test_remove_request_fail start");

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(|| Err(ErrorCode::GeneralError));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostEndAddCompanionInputFfi {
        request_id: 1,
        companion_status: PersistedCompanionStatusFfi {
            enrolled_protocol_id: PROTOCOL_VERSION_1,
            ..Default::default()
        },
        secure_protocol_id: 1,
        supported_business_ids: Int32Array64Ffi::default(),
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = HostEndAddCompanionOutputFfi::default();
    let result = host_end_add_companion(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_end_add_companion_test_request_end_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_end_add_companion_test_request_end_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let nego_input =
        HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };
    let mut enroll_request = HostDeviceEnrollRequest::new(&nego_input).unwrap();
    enroll_request.key_negotial_param = Vec::new();
    enroll_request.token_infos = Vec::new();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(enroll_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_generate_unique_template_id().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostEndAddCompanionInputFfi {
        request_id: 1,
        companion_status: PersistedCompanionStatusFfi {
            enrolled_protocol_id: PROTOCOL_VERSION_1,
            ..Default::default()
        },
        secure_protocol_id: 1,
        supported_business_ids: Int32Array64Ffi::default(),
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = HostEndAddCompanionOutputFfi::default();
    let result = host_end_add_companion(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_cancel_add_companion_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_cancel_add_companion_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let nego_input =
        HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };
    let enroll_request = HostDeviceEnrollRequest::new(&nego_input).unwrap();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(enroll_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostCancelAddCompanionInputFfi { request_id: 1 };
    let mut output = HostCancelAddCompanionOutputFfi::default();
    let result = host_cancel_add_companion(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_cancel_add_companion_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_cancel_add_companion_test_fail start");

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(|| Err(ErrorCode::NotFound));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostCancelAddCompanionInputFfi { request_id: 1 };
    let mut output = HostCancelAddCompanionOutputFfi::default();
    let result = host_cancel_add_companion(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_remove_companion_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_remove_companion_test_success start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_remove_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostRemoveCompanionInputFfi { template_id: TemplateId(123) };
    let mut output = HostRemoveCompanionOutputFfi {
        user_id: 0,
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
    };
    let result = host_remove_companion(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.user_id, 100);
}

#[test]
fn host_remove_companion_test_fail_get_device() {
    let _guard = ut_registry_guard!();
    log_i!("host_remove_companion_test_fail_get_device start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostRemoveCompanionInputFfi { template_id: TemplateId(123) };
    let mut output = HostRemoveCompanionOutputFfi {
        user_id: 0,
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
    };
    let result = host_remove_companion(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_remove_companion_test_fail_remove_device() {
    let _guard = ut_registry_guard!();
    log_i!("host_remove_companion_test_fail_remove_device start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_remove_device().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostRemoveCompanionInputFfi { template_id: TemplateId(123) };
    let mut output = HostRemoveCompanionOutputFfi {
        user_id: 0,
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
    };
    let result = host_remove_companion(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_pre_issue_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_pre_issue_token_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_add_request().returning(|| Ok(()));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Ok(vec![1u8, 2, 3]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_device_processor_info().returning(|| Ok(Vec::new()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut attr = Attribute::new();
    attr.set_u32(AttributeKey::AttrPropertyMode, 6);
    attr.set_u32(AttributeKey::AttrType, 64);
    attr.set_i32(AttributeKey::AttrAuthTrustLevel, 30000);
    attr.set_u64_slice(AttributeKey::AttrTemplateIdList, &[123u64; 1]);
    attr.set_u64(AttributeKey::AttrTimeStamp, 5000);

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_system_time().returning(|| Ok(5000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let fwk_message_codec = MessageCodec::new(MessageSignParam::Executor);
    let fwk_message = fwk_message_codec.serialize_attribute(&attr).unwrap();

    let input = HostPreIssueTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
    };
    let mut output = HostPreIssueTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_pre_issue_token(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_pre_issue_token_test_request_new_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_pre_issue_token_test_request_new_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostPreIssueTokenInputFfi { request_id: 1, template_id: TemplateId(123), fwk_message: DataArray1024Ffi::default() };
    let mut output = HostPreIssueTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_pre_issue_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_pre_issue_token_test_request_prepare_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_pre_issue_token_test_request_prepare_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostPreIssueTokenInputFfi { request_id: 1, template_id: TemplateId(123), fwk_message: DataArray1024Ffi::default() };
    let mut output = HostPreIssueTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_pre_issue_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_pre_issue_token_test_add_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_pre_issue_token_test_add_request_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_add_request().returning(|| Err(ErrorCode::GeneralError));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Ok(vec![1u8, 2, 3]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_device_processor_info().returning(|| Ok(Vec::new()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut attr = Attribute::new();
    attr.set_u32(AttributeKey::AttrPropertyMode, 6);
    attr.set_u32(AttributeKey::AttrType, 64);
    attr.set_i32(AttributeKey::AttrAuthTrustLevel, 30000);
    attr.set_u64_slice(AttributeKey::AttrTemplateIdList, &[123u64; 1]);
    attr.set_u64(AttributeKey::AttrTimeStamp, 5000);

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_system_time().returning(|| Ok(5000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let fwk_message_codec = MessageCodec::new(MessageSignParam::Executor);
    let fwk_message = fwk_message_codec.serialize_attribute(&attr).unwrap();

    let input = HostPreIssueTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
    };
    let mut output = HostPreIssueTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_pre_issue_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_begin_issue_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_begin_issue_token_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_device_processor_info().returning(|| Ok(Vec::new()));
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

    let host_request_manager = DefaultRequestManager::new();
    RequestManagerRegistry::set(Box::new(host_request_manager));

    let pre_input =
        HostPreIssueTokenInputFfi { request_id: 1, template_id: TemplateId(123), fwk_message: DataArray1024Ffi::default() };
    let mut issue_token_request = HostDeviceIssueTokenRequest::new(&pre_input).unwrap();
    issue_token_request.token_infos.push(DeviceTokenInfo {
        processor_type: ProcessorType::Default,
        challenge: 0,
        atl: AuthTrustLevel::Atl3,
        token: SecretBox::new([0u8; TOKEN_KEY_LEN]),
    });
    RequestManagerRegistry::get_mut().add_request(Box::new(issue_token_request)).unwrap();

    let input =
        HostBeginIssueTokenInputFfi { request_id: 1, secure_protocol_id: 1, sec_message: DataArray1024Ffi::default() };
    let mut output = HostBeginIssueTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_begin_issue_token(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_begin_issue_token_test_get_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_begin_issue_token_test_get_request_fail start");

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_get_request(Ok(())); // No request stored, will return NotFound
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input =
        HostBeginIssueTokenInputFfi { request_id: 1, secure_protocol_id: 1, sec_message: DataArray1024Ffi::default() };
    let mut output = HostBeginIssueTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_begin_issue_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_begin_issue_token_test_request_begin_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_begin_issue_token_test_request_begin_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_read_device_processor_info().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let host_request_manager = DefaultRequestManager::new();
    RequestManagerRegistry::set(Box::new(host_request_manager));

    let pre_input =
        HostPreIssueTokenInputFfi { request_id: 1, template_id: TemplateId(123), fwk_message: DataArray1024Ffi::default() };
    let issue_token_request = HostDeviceIssueTokenRequest::new(&pre_input).unwrap();
    RequestManagerRegistry::get_mut().add_request(Box::new(issue_token_request)).unwrap();

    let input =
        HostBeginIssueTokenInputFfi { request_id: 1, secure_protocol_id: 1, sec_message: DataArray1024Ffi::default() };
    let mut output = HostBeginIssueTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_begin_issue_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_end_issue_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_end_issue_token_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(2000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_add_token().returning(|| Ok(()));
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let pre_input =
        HostPreIssueTokenInputFfi { request_id: 1, template_id: TemplateId(123), fwk_message: DataArray1024Ffi::default() };
    let mut issue_token_request = HostDeviceIssueTokenRequest::new(&pre_input).unwrap();
    let token_info = DeviceTokenInfo {
        processor_type: ProcessorType::Default,
        challenge: 0,
        atl: AuthTrustLevel::Atl0,
        token: SecretBox::new([0u8; TOKEN_KEY_LEN]),
    };
    issue_token_request.token_infos.push(token_info);

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(issue_token_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostEndIssueTokenInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(create_mock_token_issue_reply()).unwrap(),
    };
    let mut output = HostEndIssueTokenOutputFfi::default();
    let result = host_end_issue_token(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_end_issue_token_test_remove_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_end_issue_token_test_remove_request_fail start");

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(|| Err(ErrorCode::GeneralError));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input =
        HostEndIssueTokenInputFfi { request_id: 1, secure_protocol_id: 1, sec_message: DataArray1024Ffi::default() };
    let mut output = HostEndIssueTokenOutputFfi::default();
    let result = host_end_issue_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_cancel_issue_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_cancel_issue_token_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let pre_input =
        HostPreIssueTokenInputFfi { request_id: 1, template_id: TemplateId(123), fwk_message: DataArray1024Ffi::default() };
    let issue_token_request = HostDeviceIssueTokenRequest::new(&pre_input).unwrap();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(issue_token_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostCancelIssueTokenInputFfi { request_id: 1 };
    let mut output = HostCancelIssueTokenOutputFfi::default();
    let result = host_cancel_issue_token(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_cancel_issue_token_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_cancel_issue_token_test_fail start");

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(|| Err(ErrorCode::NotFound));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostCancelIssueTokenInputFfi { request_id: 1 };
    let mut output = HostCancelIssueTokenOutputFfi::default();
    let result = host_cancel_issue_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_begin_token_auth_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_begin_token_auth_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_add_request().returning(|| Ok(()));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Ok(vec![1u8, 2, 3]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager
        .expect_get_token()
        .returning(|| Ok(create_mock_companion_device_token(AuthTrustLevel::Atl3)));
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

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(2000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let mut attr = Attribute::new();
    attr.set_u64(AttributeKey::AttrScheduleId, 1);
    attr.set_u64_slice(AttributeKey::AttrTemplateIdList, &[123u64; 1]);
    attr.set_i32(AttributeKey::AttrAuthTrustLevel, 30000);

    let fwk_message_codec = MessageCodec::new(MessageSignParam::Executor);
    let fwk_message = fwk_message_codec.serialize_attribute(&attr).unwrap();

    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        is_device_selected: false,
    };
    let mut output = HostBeginTokenAuthOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_begin_token_auth(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_begin_token_auth_test_request_new_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_begin_token_auth_test_request_new_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        fwk_message: DataArray1024Ffi::default(),
        is_device_selected: false,
    };
    let mut output = HostBeginTokenAuthOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_begin_token_auth(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_begin_token_auth_test_request_begin_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_begin_token_auth_test_request_begin_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        fwk_message: DataArray1024Ffi::default(),
        is_device_selected: false,
    };
    let mut output = HostBeginTokenAuthOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_begin_token_auth(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_begin_token_auth_test_add_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_begin_token_auth_test_add_request_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_add_request().returning(|| Err(ErrorCode::GeneralError));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Ok(vec![1u8, 2, 3]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager
        .expect_get_token()
        .returning(|| Ok(create_mock_companion_device_token(AuthTrustLevel::Atl3)));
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

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(2000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let mut attr = Attribute::new();
    attr.set_u64(AttributeKey::AttrScheduleId, 1);
    attr.set_u64_slice(AttributeKey::AttrTemplateIdList, &[123u64; 1]);
    attr.set_i32(AttributeKey::AttrAuthTrustLevel, 30000);

    let fwk_message_codec = MessageCodec::new(MessageSignParam::Executor);
    let fwk_message = fwk_message_codec.serialize_attribute(&attr).unwrap();

    let input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        is_device_selected: false,
    };
    let mut output = HostBeginTokenAuthOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_begin_token_auth(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_end_token_auth_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_end_token_auth_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hmac_sha256().returning(|_, _| Ok(vec![1, 2, 3]));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let begin_input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        fwk_message: DataArray1024Ffi::default(),
        is_device_selected: false,
    };
    let mut token_auth_request = HostTokenAuthRequest::new(&begin_input).unwrap();
    token_auth_request.mac_algorithm = 1;

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(token_auth_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager
        .expect_get_token()
        .returning(|| Ok(create_mock_companion_device_token(AuthTrustLevel::Atl3)));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_local_pub_key().returning(|| Ok(create_mock_key_pair().pub_key.clone()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let sec_auth_reply = SecAuthReply { hmac: vec![1, 2, 3] };
    let sec_message = sec_auth_reply.encode(ProcessorType::Default).unwrap();

    let input = HostEndTokenAuthInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = HostEndTokenAuthOutputFfi { fwk_message: DataArray1024Ffi::default() };
    let result = host_end_token_auth(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_end_token_auth_test_remove_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_end_token_auth_test_remove_request_fail start");

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(|| Err(ErrorCode::GeneralError));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostEndTokenAuthInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = HostEndTokenAuthOutputFfi { fwk_message: DataArray1024Ffi::default() };
    let result = host_end_token_auth(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_end_token_auth_test_request_end_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_end_token_auth_test_request_end_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let begin_input = HostBeginTokenAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        fwk_message: DataArray1024Ffi::default(),
        is_device_selected: false,
    };
    let token_auth_request = HostTokenAuthRequest::new(&begin_input).unwrap();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(token_auth_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    // The framework reply is signed on failure; MiscManager errors fail end().
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let input = HostEndTokenAuthInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = HostEndTokenAuthOutputFfi { fwk_message: DataArray1024Ffi::default() };
    let result = host_end_token_auth(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_revoke_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_revoke_token_test_success start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager
        .expect_read_device_processor_info()
        .returning(|| Ok(vec![create_mock_companion_device_capability()]));
    mock_companion_device_db_manager
        .expect_remove_token()
        .returning(|| Ok(create_mock_companion_device_token(AuthTrustLevel::Atl3)));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostRevokeTokenInputFfi { template_id: TemplateId(123) };
    let mut output = HostRevokeTokenOutputFfi::default();
    let result = host_revoke_token(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_revoke_token_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_revoke_token_test_fail start");

    // An unknown template is a real error: nothing is located, nothing is "already revoked".
    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostRevokeTokenInputFfi { template_id: TemplateId(123) };
    let mut output = HostRevokeTokenOutputFfi::default();
    let result = host_revoke_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_update_companion_status_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_update_companion_status_test_success start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager
        .expect_read_device_profile()
        .returning(|| Ok(create_mock_companion_device_profile()));
    mock_companion_device_db_manager.expect_write_device_profile().returning(|| Ok(()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostUpdateCompanionStatusInputFfi {
        template_id: TemplateId(123),
        device_model_info: DataArray1024Ffi::default(),
        device_name: DataArray256Ffi::default(),
        device_user_name: DataArray256Ffi::default(),
        supported_business_ids: Int32Array64Ffi::default(),
        device_sub_profile_name: DataArray256Ffi::default(),
    };
    let mut output = HostUpdateCompanionStatusOutputFfi::default();
    let result = host_update_companion_status(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_update_companion_status_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_update_companion_status_test_fail start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_read_device_profile().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostUpdateCompanionStatusInputFfi {
        template_id: TemplateId(123),
        device_model_info: DataArray1024Ffi::default(),
        device_name: DataArray256Ffi::default(),
        device_user_name: DataArray256Ffi::default(),
        supported_business_ids: Int32Array64Ffi::default(),
        device_sub_profile_name: DataArray256Ffi::default(),
    };
    let mut output = HostUpdateCompanionStatusOutputFfi::default();
    let result = host_update_companion_status(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_update_companion_enabled_business_ids_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_update_companion_enabled_business_ids_test_success start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager
        .expect_read_device_profile()
        .returning(|| Ok(create_mock_companion_device_profile()));
    mock_companion_device_db_manager.expect_write_device_profile().returning(|| Ok(()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input =
        HostUpdateCompanionEnabledBusinessIdsInputFfi { template_id: TemplateId(123), business_ids: Int32Array64Ffi::default() };
    let mut output = HostUpdateCompanionEnabledBusinessIdsOutputFfi::default();
    let result = host_update_companion_enabled_business_ids(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_update_companion_enabled_business_ids_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_update_companion_enabled_business_ids_test_fail start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input =
        HostUpdateCompanionEnabledBusinessIdsInputFfi { template_id: TemplateId(123), business_ids: Int32Array64Ffi::default() };
    let mut output = HostUpdateCompanionEnabledBusinessIdsOutputFfi::default();
    let result = host_update_companion_enabled_business_ids(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_check_template_enrolled_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_check_template_enrolled_test_success start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostCheckTemplateEnrolledInputFfi { template_id: TemplateId(123) };
    let mut output = HostCheckTemplateEnrolledOutputFfi { enrolled: 10 };
    let result = host_check_template_enrolled(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.enrolled, 1);
}

#[test]
fn host_check_template_enrolled_test_not_found() {
    let _guard = ut_registry_guard!();
    log_i!("host_check_template_enrolled_test_not_found start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostCheckTemplateEnrolledInputFfi { template_id: TemplateId(123) };
    let mut output = HostCheckTemplateEnrolledOutputFfi { enrolled: 10 };
    let result = host_check_template_enrolled(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.enrolled, 0);
}

#[test]
fn host_check_template_enrolled_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_check_template_enrolled_test_fail start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostCheckTemplateEnrolledInputFfi { template_id: TemplateId(123) };
    let mut output = HostCheckTemplateEnrolledOutputFfi { enrolled: 10 };
    let result = host_check_template_enrolled(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
    assert_eq!(output.enrolled, 10);
}

#[test]
fn host_begin_delegate_auth_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_begin_delegate_auth_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_add_request().returning(|| Ok(()));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Ok(vec![1u8, 2, 3]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_device_processor_info().returning(|| Ok(Vec::new()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut attr = Attribute::new();
    attr.set_u64(AttributeKey::AttrScheduleId, 1);
    attr.set_i32(AttributeKey::AttrAuthTrustLevel, 30000);

    let fwk_message_codec = MessageCodec::new(MessageSignParam::Executor);
    let fwk_message = fwk_message_codec.serialize_attribute(&attr).unwrap();

    let input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
    };
    let mut output = HostBeginDelegateAuthOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_begin_delegate_auth(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_begin_delegate_auth_test_request_new_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_begin_delegate_auth_test_request_new_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };
    let mut output = HostBeginDelegateAuthOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_begin_delegate_auth(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_begin_delegate_auth_test_request_begin_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_begin_delegate_auth_test_request_begin_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };
    let mut output = HostBeginDelegateAuthOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_begin_delegate_auth(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_begin_delegate_auth_test_add_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_begin_delegate_auth_test_add_request_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_add_request().returning(|| Err(ErrorCode::GeneralError));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Ok(vec![1u8, 2, 3]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_device_processor_info().returning(|| Ok(Vec::new()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut attr = Attribute::new();
    attr.set_u64(AttributeKey::AttrScheduleId, 1);
    attr.set_i32(AttributeKey::AttrAuthTrustLevel, 30000);

    let fwk_message_codec = MessageCodec::new(MessageSignParam::Executor);
    let fwk_message = fwk_message_codec.serialize_attribute(&attr).unwrap();

    let input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
    };
    let mut output = HostBeginDelegateAuthOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_begin_delegate_auth(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_end_delegate_auth_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_end_delegate_auth_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_salt, _key| Ok(vec![0u8; SHARE_KEY_LEN]));
    let decrypt_attribute = {
        let mut attribute = Attribute::new();
        attribute.set_u64(AttributeKey::AttrHostChallenge, 0);
        attribute.set_i32(AttributeKey::AttrType, 64);
        attribute.set_i32(AttributeKey::AttrAuthTrustLevel, AuthTrustLevel::Atl3 as i32);
        attribute.to_bytes().unwrap()
    };
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(move |_| Ok(decrypt_attribute.clone()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let begin_input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };
    let mut delegate_auth_request = HostDelegateAuthRequest::new(&begin_input).unwrap();
    delegate_auth_request.auth_type = 64;
    delegate_auth_request.atl = AuthTrustLevel::Atl3;

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(delegate_auth_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_device_processor_info().returning(|| {
        Ok(vec![ProcessorInfo {
            processor_type: ProcessorType::Default,
            esl: ExecutorSecurityLevel::Esl0,
            track_ability_level: TrackAbilityLevel::Tal0,
        }])
    });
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

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_local_pub_key().returning(|| Ok(create_mock_key_pair().pub_key.clone()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let sec_reply =
        SecCommonReply { tag: [0u8; AES_GCM_TAG_SIZE], iv: [0u8; AES_GCM_IV_SIZE], encrypt_data: vec![0u8; 8] };
    let sec_message_bytes = sec_reply.encode(ProcessorType::Default).unwrap();
    let mut sec_message = DataArray1024Ffi::default();
    sec_message.data[..sec_message_bytes.len()].copy_from_slice(&sec_message_bytes);
    sec_message.len = sec_message_bytes.len() as u32;

    let input = HostEndDelegateAuthInputFfi { request_id: 1, secure_protocol_id: 1, sec_message };
    let mut output = HostEndDelegateAuthOutputFfi { fwk_message: DataArray1024Ffi::default(), auth_type: 0, atl: 0 };
    let result = host_end_delegate_auth(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.auth_type, 64);
    assert_eq!(output.atl, AuthTrustLevel::Atl3 as i32);
}

#[test]
fn host_end_delegate_auth_test_remove_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_end_delegate_auth_test_remove_request_fail start");

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(|| Err(ErrorCode::NotFound));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input =
        HostEndDelegateAuthInputFfi { request_id: 1, secure_protocol_id: 1, sec_message: DataArray1024Ffi::default() };
    let mut output = HostEndDelegateAuthOutputFfi { fwk_message: DataArray1024Ffi::default(), auth_type: 0, atl: 0 };
    let result = host_end_delegate_auth(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_end_delegate_auth_test_request_end_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_end_delegate_auth_test_request_end_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let begin_input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };
    let delegate_auth_request = HostDelegateAuthRequest::new(&begin_input).unwrap();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(delegate_auth_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_read_device_processor_info().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    // The framework reply is signed on failure; MiscManager errors fail end().
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let input =
        HostEndDelegateAuthInputFfi { request_id: 1, secure_protocol_id: 1, sec_message: DataArray1024Ffi::default() };
    let mut output = HostEndDelegateAuthOutputFfi { fwk_message: DataArray1024Ffi::default(), auth_type: 0, atl: 0 };
    let result = host_end_delegate_auth(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_cancel_delegate_auth_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_cancel_delegate_auth_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let begin_input = HostBeginDelegateAuthInputFfi {
        request_id: 1,
        schedule_id: 1,
        template_id: TemplateId(123),
        fwk_message: DataArray1024Ffi::default(),
    };
    let delegate_auth_request = HostDelegateAuthRequest::new(&begin_input).unwrap();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(delegate_auth_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostCancelDelegateAuthInputFfi { request_id: 1 };
    let mut output = HostCancelDelegateAuthOutputFfi::default();
    let result = host_cancel_delegate_auth(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_cancel_delegate_auth_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_cancel_delegate_auth_test_fail start");

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(|| Err(ErrorCode::NotFound));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostCancelDelegateAuthInputFfi { request_id: 1 };
    let mut output = HostCancelDelegateAuthOutputFfi::default();
    let result = host_cancel_delegate_auth(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_process_pre_obtain_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_process_pre_obtain_token_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_add_request().returning(|| Ok(()));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_device_processor_info().returning(|| {
        Ok(vec![ProcessorInfo {
            processor_type: ProcessorType::Default,
            esl: ExecutorSecurityLevel::Esl3,
            track_ability_level: TrackAbilityLevel::Tal1,
        }])
    });
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostProcessPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };
    let mut output = HostProcessPreObtainTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_process_pre_obtain_token(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_process_pre_obtain_token_test_request_new_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_process_pre_obtain_token_test_request_new_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostProcessPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };
    let mut output = HostProcessPreObtainTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_process_pre_obtain_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_process_pre_obtain_token_test_request_begin_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_process_pre_obtain_token_test_request_begin_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_device_processor_info().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostProcessPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };
    let mut output = HostProcessPreObtainTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_process_pre_obtain_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_process_pre_obtain_token_test_add_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_process_pre_obtain_token_test_add_request_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_add_request().returning(|| Err(ErrorCode::GeneralError));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_device_processor_info().returning(|| Ok(Vec::new()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostProcessPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };
    let mut output = HostProcessPreObtainTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_process_pre_obtain_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_process_obtain_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_process_obtain_token_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let pre_input = HostProcessPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };
    let obtain_token_request = HostDeviceObtainTokenRequest::new(&pre_input).unwrap();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(obtain_token_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager
        .expect_read_device_processor_info()
        .returning(|| Ok(vec![create_mock_companion_device_capability()]));
    mock_companion_device_db_manager.expect_read_device_sk().returning(|| {
        Ok(vec![CompanionDeviceSk {
            processor_type: ProcessorType::Default,
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        }])
    });
    mock_companion_device_db_manager.expect_add_token().returning(|| Ok(()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(1000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(create_valid_obtain_token_reply(AuthTrustLevel::Atl3 as i32)).unwrap(),
        atl: AuthTrustLevel::Atl3 as i32,
    };
    let mut output = HostProcessObtainTokenOutputFfi { sec_message: DataArray1024Ffi::default(), atl: 0 };
    let result = host_process_obtain_token(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.atl, AuthTrustLevel::Atl3 as i32);
}

#[test]
fn host_process_obtain_token_test_remove_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_process_obtain_token_test_remove_request_fail start");

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(|| Err(ErrorCode::NotFound));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
        atl: 0,
    };
    let mut output = HostProcessObtainTokenOutputFfi { sec_message: DataArray1024Ffi::default(), atl: 0 };
    let result = host_process_obtain_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_process_obtain_token_test_request_end_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_process_obtain_token_test_request_end_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let pre_input = HostProcessPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };
    let obtain_token_request = HostDeviceObtainTokenRequest::new(&pre_input).unwrap();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(obtain_token_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_device_processor_info().returning(|| Ok(Vec::new()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostProcessObtainTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
        atl: 0,
    };
    let mut output = HostProcessObtainTokenOutputFfi { sec_message: DataArray1024Ffi::default(), atl: 0 };
    let result = host_process_obtain_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_cancel_obtain_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_cancel_obtain_token_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let pre_input = HostProcessPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };
    let obtain_token_request = HostDeviceObtainTokenRequest::new(&pre_input).unwrap();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(obtain_token_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostCancelObtainTokenInputFfi { request_id: 1 };
    let mut output = HostCancelObtainTokenOutputFfi::default();
    let result = host_cancel_obtain_token(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_cancel_obtain_token_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_cancel_obtain_token_test_fail start");

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(|| Err(ErrorCode::NotFound));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let input = HostCancelObtainTokenInputFfi { request_id: 1 };
    let mut output = HostCancelObtainTokenOutputFfi::default();
    let result = host_cancel_obtain_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

fn create_valid_fwk_refresh_token_request(
    property_mode: u32,
    auth_type: u32,
    atl: i32,
    template_ids: &[u64],
) -> Vec<u8> {
    let mut attribute = Attribute::new();
    attribute.set_u32(AttributeKey::AttrPropertyMode, property_mode);
    attribute.set_u32(AttributeKey::AttrType, auth_type);
    attribute.set_i32(AttributeKey::AttrAuthTrustLevel, atl);
    attribute.set_u64_slice(AttributeKey::AttrTemplateIdList, template_ids);
    attribute.set_u64(AttributeKey::AttrTimeStamp, 5000);

    let message_codec = MessageCodec::new(MessageSignParam::Executor);
    message_codec.serialize_attribute(&attribute).unwrap()
}

fn mock_set_companion_device_db_manager_for_host_refresh_token() {
    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager
        .expect_read_device_processor_info()
        .returning(|| Ok(vec![create_mock_companion_device_capability()]));
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager
        .expect_get_token()
        .returning(|| Ok(create_mock_companion_device_token(AuthTrustLevel::Atl3)));
    mock_companion_device_db_manager
        .expect_get_token()
        .returning(|| Ok(create_mock_companion_device_token(AuthTrustLevel::Atl2)));
    mock_companion_device_db_manager.expect_get_token().returning(|| Err(ErrorCode::GeneralError));
    mock_companion_device_db_manager.expect_update_token().returning(|| Ok(()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));
}

fn mock_set_misc_and_crypto_for_refresh_token() {
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Ok(vec![1u8, 2, 3]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_system_time().returning(|| Ok(5000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));
}

#[test]
fn host_refresh_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_refresh_token_test_success start");

    mock_set_misc_and_crypto_for_refresh_token();
    mock_set_companion_device_db_manager_for_host_refresh_token();

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(5000));
    mock_time_keeper.expect_get_system_time().returning(|| Ok(5000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let fwk_message = create_valid_fwk_refresh_token_request(
        PROPERTY_MODE_UNFREEZE,
        AuthType::CompanionDevice as u32,
        AuthTrustLevel::Atl3 as i32,
        &[123u64],
    );

    let input =
        HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap() };
    let mut output = HostRefreshTokenOutputFfi { need_reissue: false, cached_atl: 0 };
    let result = host_refresh_token(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.need_reissue, false);
    assert_eq!(output.cached_atl, AuthTrustLevel::Atl3 as i32);

    // ATL mismatch -> need_reissue
    let result = host_refresh_token(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.need_reissue, true);

    // ATL mismatch again
    let result = host_refresh_token(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.need_reissue, true);

    // get_token fail -> need_reissue
    let result = host_refresh_token(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.need_reissue, true);
}

#[test]
fn host_refresh_token_test_property_mode_not_unfreeze() {
    let _guard = ut_registry_guard!();
    log_i!("host_refresh_token_test_property_mode_not_unfreeze start");

    mock_set_misc_and_crypto_for_refresh_token();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message = create_valid_fwk_refresh_token_request(
        999,
        AuthType::CompanionDevice as u32,
        AuthTrustLevel::Atl3 as i32,
        &[123u64],
    );

    let input =
        HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap() };
    let mut output = HostRefreshTokenOutputFfi { need_reissue: false, cached_atl: 0 };
    let result = host_refresh_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_refresh_token_test_auth_type_not_companion_device() {
    let _guard = ut_registry_guard!();
    log_i!("host_refresh_token_test_auth_type_not_companion_device start");

    mock_set_misc_and_crypto_for_refresh_token();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message =
        create_valid_fwk_refresh_token_request(PROPERTY_MODE_UNFREEZE, 999, AuthTrustLevel::Atl3 as i32, &[123u64]);

    let input =
        HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap() };
    let mut output = HostRefreshTokenOutputFfi { need_reissue: false, cached_atl: 0 };
    let result = host_refresh_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_refresh_token_test_template_id_not_found() {
    let _guard = ut_registry_guard!();
    log_i!("host_refresh_token_test_template_id_not_found start");

    mock_set_misc_and_crypto_for_refresh_token();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message = create_valid_fwk_refresh_token_request(
        PROPERTY_MODE_UNFREEZE,
        AuthType::CompanionDevice as u32,
        AuthTrustLevel::Atl3 as i32,
        &[456u64],
    );

    let input =
        HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap() };
    let mut output = HostRefreshTokenOutputFfi { need_reissue: false, cached_atl: 0 };
    let result = host_refresh_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_refresh_token_test_atl_try_from_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_refresh_token_test_atl_try_from_fail start");

    mock_set_misc_and_crypto_for_refresh_token();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message = create_valid_fwk_refresh_token_request(
        PROPERTY_MODE_UNFREEZE,
        AuthType::CompanionDevice as u32,
        99999,
        &[123u64],
    );

    let input =
        HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap() };
    let mut output = HostRefreshTokenOutputFfi { need_reissue: false, cached_atl: 0 };
    let result = host_refresh_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_refresh_token_test_get_fwk_pub_key_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_refresh_token_test_get_fwk_pub_key_fail start");

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_message: DataArray1024Ffi::default() };
    let mut output = HostRefreshTokenOutputFfi { need_reissue: false, cached_atl: 0 };
    let result = host_refresh_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_refresh_token_test_deserialize_attribute_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_refresh_token_test_deserialize_attribute_fail start");

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Ok(vec![1u8, 2, 3]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_message: DataArray1024Ffi::default() };
    let mut output = HostRefreshTokenOutputFfi { need_reissue: false, cached_atl: 0 };
    let result = host_refresh_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn host_refresh_token_test_read_device_processor_info_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_refresh_token_test_read_device_processor_info_fail start");

    mock_set_misc_and_crypto_for_refresh_token();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_device_processor_info().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message = create_valid_fwk_refresh_token_request(
        PROPERTY_MODE_UNFREEZE,
        AuthType::CompanionDevice as u32,
        AuthTrustLevel::Atl3 as i32,
        &[123u64],
    );

    let input =
        HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap() };
    let mut output = HostRefreshTokenOutputFfi { need_reissue: false, cached_atl: 0 };
    let result = host_refresh_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_refresh_token_test_fwk_msg_expired() {
    let _guard = ut_registry_guard!();
    log_i!("host_refresh_token_test_fwk_msg_expired start");

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Ok(vec![1u8, 2, 3]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_system_time().returning(|| Ok(20000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_device().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_message = create_valid_fwk_refresh_token_request(
        PROPERTY_MODE_UNFREEZE,
        AuthType::CompanionDevice as u32,
        AuthTrustLevel::Atl3 as i32,
        &[123u64],
    );

    let input =
        HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap() };
    let mut output = HostRefreshTokenOutputFfi { need_reissue: false, cached_atl: 0 };
    let result = host_refresh_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_get_persisted_status_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_get_persisted_status_test_success start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_list().returning(|| vec![create_mock_host_binding(BindingId(123))]);
    mock_host_binding_db_manager.expect_is_device_token_valid().returning(|| Ok(true));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionGetPersistedStatusInputFfi { user_key: UserKeyFfi { user_id: 100, sub_profile_id: 0 } };
    let mut output = CompanionGetPersistedStatusOutputFfi { binding_status_list: HostBindingStatusArrayFfi::default() };
    let result = companion_get_persisted_status(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.binding_status_list.len, 1);
}

#[test]
fn companion_get_persisted_status_test_token_valid_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_get_persisted_status_test_token_valid_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_list().returning(|| vec![create_mock_host_binding(BindingId(123))]);
    mock_host_binding_db_manager.expect_is_device_token_valid().returning(|| Err(ErrorCode::GeneralError));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionGetPersistedStatusInputFfi { user_key: UserKeyFfi { user_id: 100, sub_profile_id: 0 } };
    let mut output = CompanionGetPersistedStatusOutputFfi { binding_status_list: HostBindingStatusArrayFfi::default() };
    let result = companion_get_persisted_status(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_process_check_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_process_check_test_success start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_read_device_sk().returning(|| {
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
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = CompanionProcessCheckInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: 123,
        companion_proof_protocol_list: Uint16Array64Ffi::default(),
        companion_capability_list: Uint16Array64Ffi::default(),
        secure_protocol_id: 1,
        salt: DataArray32Ffi { data: [0u8; SALT_LEN_FFI], len: SALT_LEN_FFI as u32 },
        challenge: 12345,
    };
    let mut output = CompanionProcessCheckOutputFfi::default();
    let result = companion_process_check(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn companion_process_check_test_request_begin_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_process_check_test_request_begin_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_read_device_sk().returning(|| Err(ErrorCode::GeneralError));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionProcessCheckInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: 123,
        companion_proof_protocol_list: Uint16Array64Ffi::default(),
        companion_capability_list: Uint16Array64Ffi::default(),
        secure_protocol_id: 1,
        salt: DataArray32Ffi { data: [0u8; SALT_LEN_FFI], len: SALT_LEN_FFI as u32 },
        challenge: 12345,
    };
    let mut output = CompanionProcessCheckOutputFfi::default();
    let result = companion_process_check(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_init_key_negotiation_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_init_key_negotiation_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_add_request().returning(|| Ok(()));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let sec_key_nego_request = SecKeyNegoRequest {
        crypto_algorithms: CryptoAlgorithms {
            ka_algorithms: vec![1],
            kdf_algorithms: vec![1],
            aead_algorithms: vec![1],
            mac_algorithms: vec![1],
        },
        binding_signature_algorithm_list: Vec::new(),
    };
    let sec_message = sec_key_nego_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionInitKeyNegotiationInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        companion_supported_protocol_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
        companion_capability_list: Uint16Array64Ffi::default(),
        selected_protocol_id: PROTOCOL_VERSION_1,
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = CompanionInitKeyNegotiationOutputFfi::default();
    let result = companion_init_key_negotiation(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn companion_init_key_negotiation_test_request_new_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_init_key_negotiation_test_request_new_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = CompanionInitKeyNegotiationInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        companion_supported_protocol_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
        companion_capability_list: Uint16Array64Ffi::default(),
        selected_protocol_id: PROTOCOL_VERSION_1,
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = CompanionInitKeyNegotiationOutputFfi::default();
    let result = companion_init_key_negotiation(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_init_key_negotiation_test_request_prepare_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_init_key_negotiation_test_request_prepare_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = CompanionInitKeyNegotiationInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        companion_supported_protocol_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
        companion_capability_list: Uint16Array64Ffi::default(),
        selected_protocol_id: PROTOCOL_VERSION_1,
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = CompanionInitKeyNegotiationOutputFfi::default();
    let result = companion_init_key_negotiation(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn companion_init_key_negotiation_test_add_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_init_key_negotiation_test_add_request_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_add_request().returning(|| Err(ErrorCode::GeneralError));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let sec_key_nego_request = SecKeyNegoRequest {
        crypto_algorithms: CryptoAlgorithms {
            ka_algorithms: vec![1],
            kdf_algorithms: vec![1],
            aead_algorithms: vec![1],
            mac_algorithms: vec![1],
        },
        binding_signature_algorithm_list: Vec::new(),
    };
    let sec_message = sec_key_nego_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionInitKeyNegotiationInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        companion_supported_protocol_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
        companion_capability_list: Uint16Array64Ffi::default(),
        selected_protocol_id: PROTOCOL_VERSION_1,
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = CompanionInitKeyNegotiationOutputFfi::default();
    let result = companion_init_key_negotiation(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_begin_add_host_binding_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_begin_add_host_binding_test_success start");
    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_generate_unique_binding_id().returning(|| Ok(BindingId(1)));
    mock_host_binding_db_manager.expect_get_device_by_device_key().returning(|| Err(ErrorCode::NotFound));
    mock_host_binding_db_manager.expect_add_device().returning(|| Ok(None));
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(1))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(1000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let companion_request_manager = DefaultRequestManager::new();
    RequestManagerRegistry::set(Box::new(companion_request_manager));

    let init_input = CompanionInitKeyNegotiationInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        companion_supported_protocol_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
        companion_capability_list: Uint16Array64Ffi::default(),
        selected_protocol_id: PROTOCOL_VERSION_1,
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        sec_message: DataArray1024Ffi::default(),
    };
    let mut enroll_request = CompanionDeviceEnrollRequest::new(&init_input).unwrap();
    enroll_request.key_nego_param.key_pair = Some(create_mock_key_pair());
    enroll_request.key_nego_param.host_device_key.device_id = "test-device-id".to_string();
    enroll_request.key_nego_param.host_device_key.user_id = 100;
    enroll_request.key_nego_param.companion_challenge = 0;
    enroll_request.selected_algorithms.ka_algorithm = KaAlgoType::X25519 as u16;
    enroll_request.selected_algorithms.kdf_algorithm = 1;
    enroll_request.selected_algorithms.aead_algorithm = 1;
    enroll_request.selected_algorithms.mac_algorithm = 1;
    RequestManagerRegistry::get_mut().add_request(Box::new(enroll_request)).unwrap();

    let mut attr = Attribute::new();
    attr.set_string(AttributeKey::AttrDeviceId, "test-device-id".to_string());
    attr.set_i32(AttributeKey::AttrUserId, 100);
    attr.set_i32(AttributeKey::AttrSubProfileId, 0);
    attr.set_u64(AttributeKey::AttrCompanionChallenge, 0);
    // Offer confirmation keys are mandatory; the request keeps the default empty offer view.
    attr.set_u16_slice(AttributeKey::AttrKaAlgoList, &[]);
    attr.set_u16_slice(AttributeKey::AttrKdfAlgoList, &[]);
    attr.set_u16_slice(AttributeKey::AttrAeadAlgoList, &[]);
    attr.set_u16_slice(AttributeKey::AttrMacAlgoList, &[]);
    // Unified exchange leg: [1] recomputes to the selected protocol and the
    // empty host set intersects to [] against the empty local capability list.
    attr.set_u16_slice(AttributeKey::AttrProtocolList, &[PROTOCOL_VERSION_1]);
    attr.set_u16_slice(AttributeKey::AttrCapabilityList, &[]);

    let sec_binding_request = SecBindingRequest {
        pub_key: vec![1, 2, 3],
        challenge: 0,
        salt: [0u8; HKDF_SALT_SIZE],
        tag: [0u8; AES_GCM_TAG_SIZE],
        iv: [0u8; AES_GCM_IV_SIZE],
        encrypt_data: attr.to_bytes().unwrap(),
    };
    let sec_message = sec_binding_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionBeginAddHostBindingInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray20000Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = CompanionBeginAddHostBindingOutputFfi {
        sec_message: DataArray1024Ffi::default(),
        replaced_binding_id: -1,
        binding_status: PersistedHostBindingStatusFfi::default(),
    };
    let result = companion_begin_add_host_binding(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.replaced_binding_id, 0);
}

#[test]
fn companion_begin_add_host_binding_test_replaced_binding() {
    let _guard = ut_registry_guard!();
    log_i!("companion_begin_add_host_binding_test_replaced_binding start");
    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    const OLD_BINDING_ID: i32 = 99;
    const NEW_BINDING_ID: i32 = 1;
    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_generate_unique_binding_id().returning(move || Ok(BindingId::from(NEW_BINDING_ID)));
    mock_host_binding_db_manager
        .expect_get_device_by_device_key()
        .returning(|| Ok(create_mock_host_binding(BindingId::from(OLD_BINDING_ID))));
    mock_host_binding_db_manager.expect_remove_device().returning(|| Ok(create_mock_host_binding(BindingId::from(OLD_BINDING_ID))));
    mock_host_binding_db_manager.expect_add_device().returning(|| Ok(None));
    mock_host_binding_db_manager
        .expect_get_device_by_binding_id()
        .returning(|| Ok(create_mock_host_binding(BindingId::from(NEW_BINDING_ID))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(1000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let companion_request_manager = DefaultRequestManager::new();
    RequestManagerRegistry::set(Box::new(companion_request_manager));

    let init_input = CompanionInitKeyNegotiationInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        companion_supported_protocol_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
        companion_capability_list: Uint16Array64Ffi::default(),
        selected_protocol_id: PROTOCOL_VERSION_1,
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        sec_message: DataArray1024Ffi::default(),
    };
    let mut enroll_request = CompanionDeviceEnrollRequest::new(&init_input).unwrap();
    enroll_request.key_nego_param.key_pair = Some(create_mock_key_pair());
    enroll_request.key_nego_param.host_device_key.device_id = "test-device-id".to_string();
    enroll_request.key_nego_param.host_device_key.user_id = 100;
    enroll_request.key_nego_param.companion_challenge = 0;
    enroll_request.selected_algorithms.ka_algorithm = KaAlgoType::X25519 as u16;
    enroll_request.selected_algorithms.kdf_algorithm = 1;
    enroll_request.selected_algorithms.aead_algorithm = 1;
    enroll_request.selected_algorithms.mac_algorithm = 1;
    RequestManagerRegistry::get_mut().add_request(Box::new(enroll_request)).unwrap();

    let mut attr = Attribute::new();
    attr.set_string(AttributeKey::AttrDeviceId, "test-device-id".to_string());
    attr.set_i32(AttributeKey::AttrUserId, 100);
    attr.set_i32(AttributeKey::AttrSubProfileId, 0);
    attr.set_u64(AttributeKey::AttrCompanionChallenge, 0);
    // Offer confirmation keys are mandatory; the request keeps the default empty offer view.
    attr.set_u16_slice(AttributeKey::AttrKaAlgoList, &[]);
    attr.set_u16_slice(AttributeKey::AttrKdfAlgoList, &[]);
    attr.set_u16_slice(AttributeKey::AttrAeadAlgoList, &[]);
    attr.set_u16_slice(AttributeKey::AttrMacAlgoList, &[]);
    // Unified exchange leg: [1] recomputes to the selected protocol and the
    // empty host set intersects to [] against the empty local capability list.
    attr.set_u16_slice(AttributeKey::AttrProtocolList, &[PROTOCOL_VERSION_1]);
    attr.set_u16_slice(AttributeKey::AttrCapabilityList, &[]);

    let sec_binding_request = SecBindingRequest {
        pub_key: vec![1, 2, 3],
        challenge: 0,
        salt: [0u8; HKDF_SALT_SIZE],
        tag: [0u8; AES_GCM_TAG_SIZE],
        iv: [0u8; AES_GCM_IV_SIZE],
        encrypt_data: attr.to_bytes().unwrap(),
    };
    let sec_message = sec_binding_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionBeginAddHostBindingInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray20000Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = CompanionBeginAddHostBindingOutputFfi {
        sec_message: DataArray1024Ffi::default(),
        replaced_binding_id: -1,
        binding_status: PersistedHostBindingStatusFfi::default(),
    };
    let result = companion_begin_add_host_binding(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.replaced_binding_id, OLD_BINDING_ID);
    assert_eq!(output.binding_status.binding_id, NEW_BINDING_ID);
}

#[test]
fn companion_begin_add_host_binding_test_get_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_begin_add_host_binding_test_get_request_fail start");

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_get_request(Ok(())); // No request stored, will return NotFound
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let input = CompanionBeginAddHostBindingInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray20000Ffi::default(),
    };
    let mut output = CompanionBeginAddHostBindingOutputFfi {
        sec_message: DataArray1024Ffi::default(),
        replaced_binding_id: -1,
        binding_status: PersistedHostBindingStatusFfi::default(),
    };
    let result = companion_begin_add_host_binding(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn companion_begin_add_host_binding_test_request_begin_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_begin_add_host_binding_test_request_begin_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let companion_request_manager = DefaultRequestManager::new();
    RequestManagerRegistry::set(Box::new(companion_request_manager));

    let init_input = CompanionInitKeyNegotiationInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        companion_supported_protocol_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
        companion_capability_list: Uint16Array64Ffi::default(),
        selected_protocol_id: PROTOCOL_VERSION_1,
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        sec_message: DataArray1024Ffi::default(),
    };
    let enroll_request = CompanionDeviceEnrollRequest::new(&init_input).unwrap();
    RequestManagerRegistry::get_mut().add_request(Box::new(enroll_request)).unwrap();

    let input = CompanionBeginAddHostBindingInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray20000Ffi::default(),
    };
    let mut output = CompanionBeginAddHostBindingOutputFfi {
        sec_message: DataArray1024Ffi::default(),
        replaced_binding_id: -1,
        binding_status: PersistedHostBindingStatusFfi::default(),
    };
    let result = companion_begin_add_host_binding(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn companion_end_add_host_binding_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_end_add_host_binding_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_write_device_token().returning(|| Ok(()));
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(1))));
    mock_host_binding_db_manager.expect_update_device().returning(|| Ok(()));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(1000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let init_input = CompanionInitKeyNegotiationInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        companion_supported_protocol_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
        companion_capability_list: Uint16Array64Ffi::default(),
        selected_protocol_id: PROTOCOL_VERSION_1,
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        sec_message: DataArray1024Ffi::default(),
    };
    let mut enroll_request = CompanionDeviceEnrollRequest::new(&init_input).unwrap();
    enroll_request.selected_algorithms.aead_algorithm = 1;

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_remove_request().returning(move || Ok(Box::new(enroll_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    // Enroll end: the issued token is accepted (companion verifies and keeps
    // only the token; capability convergence is host-side business).
    let sec_issue_token =
        SecIssueToken { challenge: 0, atl: 30000, token: SecretBox::new([0u8; TOKEN_KEY_LEN]) };
    let sec_message =
        sec_issue_token.encrypt_issue_token(&[0u8; SALT_LEN_FFI], ProcessorType::Default, &[1, 2, 3], 1).unwrap();

    let input = CompanionEndAddHostBindingInputFfi {
        request_id: 1,
        result: 0,
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = CompanionEndAddHostBindingOutputFfi { atl: 0, esl: 0 };
    let result = companion_end_add_host_binding(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn companion_end_add_host_binding_test_remove_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_end_add_host_binding_test_remove_request_fail start");

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_remove_request().returning(|| Err(ErrorCode::NotFound));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let input =
        CompanionEndAddHostBindingInputFfi { request_id: 1, result: 0, sec_message: DataArray1024Ffi::default() };
    let mut output = CompanionEndAddHostBindingOutputFfi { atl: 0, esl: 0 };
    let result = companion_end_add_host_binding(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn companion_end_add_host_binding_test_request_end_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_end_add_host_binding_test_request_end_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let init_input = CompanionInitKeyNegotiationInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        companion_supported_protocol_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
        companion_capability_list: Uint16Array64Ffi::default(),
        selected_protocol_id: PROTOCOL_VERSION_1,
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        sec_message: DataArray1024Ffi::default(),
    };
    let enroll_request = CompanionDeviceEnrollRequest::new(&init_input).unwrap();

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_remove_request().returning(move || Ok(Box::new(enroll_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let input =
        CompanionEndAddHostBindingInputFfi { request_id: 1, result: 1, sec_message: DataArray1024Ffi::default() };
    let mut output = CompanionEndAddHostBindingOutputFfi { atl: 0, esl: 0 };
    let result = companion_end_add_host_binding(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_remove_host_binding_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_remove_host_binding_test_success start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_remove_device().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionRemoveHostBindingInputFfi { binding_id: 123 };
    let mut output = CompanionRemoveHostBindingOutputFfi::default();
    let result = companion_remove_host_binding(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn companion_remove_host_binding_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_remove_host_binding_test_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_remove_device().returning(|| Err(ErrorCode::NotFound));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionRemoveHostBindingInputFfi { binding_id: 123 };
    let mut output = CompanionRemoveHostBindingOutputFfi::default();
    let result = companion_remove_host_binding(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn companion_pre_issue_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_pre_issue_token_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_add_request().returning(|| Ok(()));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_read_device_sk().returning(|| {
        Ok(HostBindingSk {
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        })
    });
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let sec_pre_issue_request = SecPreIssueRequest { salt: [0u8; HKDF_SALT_SIZE] };
    let sec_message = sec_pre_issue_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: 123,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = CompanionPreIssueTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = companion_pre_issue_token(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn companion_pre_issue_token_test_request_new_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_pre_issue_token_test_request_new_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: 123,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = CompanionPreIssueTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = companion_pre_issue_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_pre_issue_token_test_request_begin_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_pre_issue_token_test_request_begin_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: 123,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = CompanionPreIssueTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = companion_pre_issue_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn companion_pre_issue_token_test_add_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_pre_issue_token_test_add_request_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_add_request().returning(|| Err(ErrorCode::GeneralError));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_read_device_sk().returning(|| {
        Ok(HostBindingSk {
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        })
    });
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let sec_pre_issue_request = SecPreIssueRequest { salt: [0u8; HKDF_SALT_SIZE] };
    let sec_message = sec_pre_issue_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: 123,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = CompanionPreIssueTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = companion_pre_issue_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_process_issue_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_process_issue_token_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_write_device_token().returning(|| Ok(()));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let pre_input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: 123,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut issue_token_request = CompanionDeviceIssueTokenRequest::new(&pre_input).unwrap();
    issue_token_request.pre_issue_param.companion_challenge = 0;
    issue_token_request.aead_algorithm = 1;

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_remove_request().returning(move || Ok(Box::new(issue_token_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let sec_issue_token =
        SecIssueToken { challenge: 0, atl: 30000, token: SecretBox::new([0u8; TOKEN_KEY_LEN]) };
    let sec_message =
        sec_issue_token.encrypt_issue_token(&[0u8; SALT_LEN_FFI], ProcessorType::Default, &[1, 2, 3], 1).unwrap();

    let input = CompanionProcessIssueTokenInputFfi {
        binding_id: 123,
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = CompanionProcessIssueTokenOutputFfi::default();
    let result = companion_process_issue_token(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn companion_process_issue_token_test_remove_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_process_issue_token_test_remove_request_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_remove_request().returning(|| Err(ErrorCode::NotFound));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let input = CompanionProcessIssueTokenInputFfi {
        binding_id: 123,
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = CompanionProcessIssueTokenOutputFfi::default();
    let result = companion_process_issue_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn companion_process_issue_token_test_request_end_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_process_issue_token_test_request_end_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let pre_input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: 123,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let issue_token_request = CompanionDeviceIssueTokenRequest::new(&pre_input).unwrap();

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_remove_request().returning(move || Ok(Box::new(issue_token_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let input = CompanionProcessIssueTokenInputFfi {
        binding_id: 123,
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = CompanionProcessIssueTokenOutputFfi::default();
    let result = companion_process_issue_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn companion_cancel_issue_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_cancel_issue_token_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let pre_input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: 123,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let issue_token_request = CompanionDeviceIssueTokenRequest::new(&pre_input).unwrap();

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_remove_request().returning(move || Ok(Box::new(issue_token_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let input = CompanionCancelIssueTokenInputFfi { request_id: 1 };
    let mut output = CompanionCancelIssueTokenOutputFfi::default();
    let result = companion_cancel_issue_token(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn companion_cancel_issue_token_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_cancel_issue_token_test_fail start");

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_remove_request().returning(|| Err(ErrorCode::NotFound));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let input = CompanionCancelIssueTokenInputFfi { request_id: 1 };
    let mut output = CompanionCancelIssueTokenOutputFfi::default();
    let result = companion_cancel_issue_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn companion_process_token_auth_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_process_token_auth_test_success start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_read_device_sk().returning(|| {
        Ok(HostBindingSk {
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        })
    });
    mock_host_binding_db_manager.expect_read_device_token().returning(|| {
        Ok(HostBindingToken { token: SecretBox::new([0u8; TOKEN_KEY_LEN]), atl: AuthTrustLevel::Atl3 })
    });
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(1))));
    mock_host_binding_db_manager.expect_update_device().returning(|| Ok(()));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(1000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_hmac_sha256().returning(|_, _| Ok(vec![1, 2, 3]));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut attr = Attribute::new();
    attr.set_u64(AttributeKey::AttrHostChallenge, 0);

    let sec_common_request = SecCommonRequest {
        salt: [0u8; HKDF_SALT_SIZE],
        tag: [0u8; AES_GCM_TAG_SIZE],
        iv: [0u8; AES_GCM_IV_SIZE],
        encrypt_data: attr.to_bytes().unwrap(),
    };
    let sec_message = sec_common_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionProcessTokenAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: 123,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = CompanionProcessTokenAuthOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = companion_process_token_auth(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn companion_process_token_auth_test_request_begin_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_process_token_auth_test_request_begin_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionProcessTokenAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: 123,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = CompanionProcessTokenAuthOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = companion_process_token_auth(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_revoke_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_revoke_token_test_success start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_delete_device_token().returning(|| Ok(()));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionRevokeTokenInputFfi { binding_id: 123 };
    let mut output = CompanionRevokeTokenOutputFfi::default();
    let result = companion_revoke_token(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn companion_revoke_token_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_revoke_token_test_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_delete_device_token().returning(|| Err(ErrorCode::NotFound));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionRevokeTokenInputFfi { binding_id: 123 };
    let mut output = CompanionRevokeTokenOutputFfi::default();
    let result = companion_revoke_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn companion_begin_delegate_auth_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_begin_delegate_auth_test_success start");

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_add_request().returning(|| Ok(()));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_read_device_sk().returning(|| {
        Ok(HostBindingSk {
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        })
    });
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut attr = Attribute::new();
    attr.set_u64(AttributeKey::AttrHostChallenge, 0);
    attr.set_i32(AttributeKey::AttrAuthTrustLevel, 30000);

    let sec_common_request = SecCommonRequest {
        salt: [0u8; HKDF_SALT_SIZE],
        tag: [0u8; AES_GCM_TAG_SIZE],
        iv: [0u8; AES_GCM_IV_SIZE],
        encrypt_data: attr.to_bytes().unwrap(),
    };
    let sec_message = sec_common_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionBeginDelegateAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: 123,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = CompanionBeginDelegateAuthOutputFfi { challenge: 1, atl: 0 };
    let result = companion_begin_delegate_auth(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.challenge, 0);
    assert_eq!(output.atl, 30000);
}

#[test]
fn companion_begin_delegate_auth_test_request_begin_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_begin_delegate_auth_test_request_begin_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionBeginDelegateAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: 123,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = CompanionBeginDelegateAuthOutputFfi { challenge: 1, atl: 0 };
    let result = companion_begin_delegate_auth(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn companion_begin_delegate_auth_test_add_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_begin_delegate_auth_test_add_request_fail start");

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_add_request().returning(|| Err(ErrorCode::GeneralError));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_read_device_sk().returning(|| {
        Ok(HostBindingSk {
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        })
    });
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut attr = Attribute::new();
    attr.set_u64(AttributeKey::AttrHostChallenge, 0);
    attr.set_i32(AttributeKey::AttrAuthTrustLevel, 30000);

    let sec_common_request = SecCommonRequest {
        salt: [0u8; HKDF_SALT_SIZE],
        tag: [0u8; AES_GCM_TAG_SIZE],
        iv: [0u8; AES_GCM_IV_SIZE],
        encrypt_data: attr.to_bytes().unwrap(),
    };
    let sec_message = sec_common_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionBeginDelegateAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: 123,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = CompanionBeginDelegateAuthOutputFfi { challenge: 1, atl: 0 };
    let result = companion_begin_delegate_auth(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_begin_obtain_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_begin_obtain_token_test_success start");

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_add_request().returning(|| Ok(()));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Ok(vec![1u8, 2, 3]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_read_device_sk().returning(|| {
        Ok(HostBindingSk {
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        })
    });
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut attr = Attribute::new();
    attr.set_u32(AttributeKey::AttrPropertyMode, 6);
    attr.set_u32(AttributeKey::AttrType, 64);
    attr.set_i32(AttributeKey::AttrAuthTrustLevel, 30000);
    attr.set_u64_slice(AttributeKey::AttrTemplateIdList, &[123u64]);
    attr.set_u64(AttributeKey::AttrTimeStamp, 5000);

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_system_time().returning(|| Ok(5000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let fwk_message_codec = MessageCodec::new(MessageSignParam::Executor);
    let fwk_message = fwk_message_codec.serialize_attribute(&attr).unwrap();

    let sec_pre_obtain_token_request = SecPreObtainTokenRequest { salt: [0u8; HKDF_SALT_SIZE], challenge: 0 };
    let sec_message = sec_pre_obtain_token_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: 123,
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = CompanionBeginObtainTokenOutputFfi::default();
    let result = companion_begin_obtain_token(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn companion_begin_obtain_token_test_request_begin_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_begin_obtain_token_test_request_begin_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: 123,
        fwk_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = CompanionBeginObtainTokenOutputFfi::default();
    let result = companion_begin_obtain_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_begin_obtain_token_test_add_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_begin_obtain_token_test_add_request_fail start");

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_add_request().returning(|| Err(ErrorCode::GeneralError));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Ok(vec![1u8, 2, 3]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_read_device_sk().returning(|| {
        Ok(HostBindingSk {
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        })
    });
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut attr = Attribute::new();
    attr.set_u32(AttributeKey::AttrPropertyMode, 6);
    attr.set_u32(AttributeKey::AttrType, 64);
    attr.set_i32(AttributeKey::AttrAuthTrustLevel, 30000);
    attr.set_u64_slice(AttributeKey::AttrTemplateIdList, &[123u64]);
    attr.set_u64(AttributeKey::AttrTimeStamp, 5000);

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_system_time().returning(|| Ok(5000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let fwk_message_codec = MessageCodec::new(MessageSignParam::Executor);
    let fwk_message = fwk_message_codec.serialize_attribute(&attr).unwrap();

    let sec_pre_obtain_token_request = SecPreObtainTokenRequest { salt: [0u8; HKDF_SALT_SIZE], challenge: 0 };
    let sec_message = sec_pre_obtain_token_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: 123,
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = CompanionBeginObtainTokenOutputFfi::default();
    let result = companion_begin_obtain_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_end_obtain_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_end_obtain_token_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_write_device_token().returning(|| Ok(()));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let begin_input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: 123,
        fwk_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut obtain_token_request = CompanionDeviceObtainTokenRequest::new(&begin_input).unwrap();
    obtain_token_request.obtain_param.host_challenge = 0;
    obtain_token_request.aead_algorithm = 1;

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager
        .expect_remove_request()
        .returning(move || Ok(Box::new(obtain_token_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let sec_issue_token =
        SecIssueToken { challenge: 0, atl: 30000, token: SecretBox::new([0u8; TOKEN_KEY_LEN]) };
    let sec_message =
        sec_issue_token.encrypt_issue_token(&[0u8; SALT_LEN_FFI], ProcessorType::Default, &[1, 2, 3], 1).unwrap();

    let input = CompanionEndObtainTokenInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = CompanionEndObtainTokenOutputFfi::default();
    let result = companion_end_obtain_token(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn companion_end_obtain_token_test_remove_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_end_obtain_token_test_remove_request_fail start");

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_remove_request().returning(|| Err(ErrorCode::NotFound));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let input = CompanionEndObtainTokenInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = CompanionEndObtainTokenOutputFfi::default();
    let result = companion_end_obtain_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn companion_end_obtain_token_test_request_end_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_end_obtain_token_test_request_end_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let begin_input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: 123,
        fwk_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut obtain_token_request = CompanionDeviceObtainTokenRequest::new(&begin_input).unwrap();
    obtain_token_request.obtain_param.host_challenge = 0;

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager
        .expect_remove_request()
        .returning(move || Ok(Box::new(obtain_token_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let input = CompanionEndObtainTokenInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = CompanionEndObtainTokenOutputFfi::default();
    let result = companion_end_obtain_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn companion_cancel_obtain_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_cancel_obtain_token_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let begin_input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: 123,
        fwk_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let obtain_token_request = CompanionDeviceObtainTokenRequest::new(&begin_input).unwrap();

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager
        .expect_remove_request()
        .returning(move || Ok(Box::new(obtain_token_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let input = CompanionCancelObtainTokenInputFfi { request_id: 1 };
    let mut output = CompanionCancelObtainTokenOutputFfi::default();
    let result = companion_cancel_obtain_token(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn companion_cancel_obtain_token_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_cancel_obtain_token_test_fail start");

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_remove_request().returning(|| Err(ErrorCode::NotFound));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let input = CompanionCancelObtainTokenInputFfi { request_id: 1 };
    let mut output = CompanionCancelObtainTokenOutputFfi::default();
    let result = companion_cancel_obtain_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

// Issuing is binding-unlinkable: no key row is read; the challenge lands in the pool and is
// returned to the SA.
#[test]
fn companion_generate_binding_signature_challenge_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_generate_binding_signature_challenge_test_success start");

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_system_time().returning(|| Ok(1000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|buf| {
        for (i, item) in buf.iter_mut().enumerate() {
            *item = i as u8;
        }
        Ok(())
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = CompanionGenerateBindingSignatureChallengeInputFfi::default();
    let mut output = CompanionGenerateBindingSignatureChallengeOutputFfi::default();
    let result = companion_generate_binding_signature_challenge(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.challenge.len, BINDING_SIGNATURE_CHALLENGE_LEN as u32);
    assert_eq!(output.challenge.as_slice().unwrap(), (0u8..BINDING_SIGNATURE_CHALLENGE_LEN as u8).collect::<Vec<u8>>());
    assert_eq!(binding_challenge_pool::validate(output.challenge.as_slice().unwrap()), Ok(true));
}

// Purging drops the caller-tracked challenge: the value stops validating.
#[test]
fn companion_purge_binding_signature_challenge_test_drops_entry() {
    let _guard = ut_registry_guard!();
    log_i!("companion_purge_binding_signature_challenge_test_drops_entry start");

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_system_time().returning(|| Ok(1000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let issue_input = CompanionGenerateBindingSignatureChallengeInputFfi::default();
    let mut issue_output = CompanionGenerateBindingSignatureChallengeOutputFfi::default();
    assert!(companion_generate_binding_signature_challenge(&issue_input, &mut issue_output).is_ok());
    let challenge = issue_output.challenge.as_slice().unwrap().to_vec();
    assert_eq!(binding_challenge_pool::validate(&challenge), Ok(true));

    let mut purge_input = CompanionPurgeBindingSignatureChallengeInputFfi::default();
    purge_input.challenge.copy_from_slice(&challenge).unwrap();
    let mut purge_output = CompanionPurgeBindingSignatureChallengeOutputFfi::default();
    assert!(companion_purge_binding_signature_challenge(&purge_input, &mut purge_output).is_ok());
    assert_eq!(binding_challenge_pool::validate(&challenge), Ok(false));
}
