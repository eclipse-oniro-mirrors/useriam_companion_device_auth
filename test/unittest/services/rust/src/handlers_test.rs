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
use crate::test_utils::TEST_FILE_ID as FILE_ID;

use crate::commands::handlers::*;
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
use crate::request::delegate_auth::host_delegate_auth_request::HostDelegateAuthRequest;
use crate::request::add_companion::companion_add_companion_request::CompanionAddCompanionRequest;
use crate::request::add_companion::add_companion_message::{SecBeginAddHostBindingReply, SecBeginAddHostBindingReplyPlain, SecBeginAddHostBindingRequest, SecInitKeyNegotiationReply, SecInitKeyNegotiationRequest};
use crate::request::add_companion::host_add_companion_request::{HostAddCompanionRequest, KeyNegotiationParam};
use crate::request::common::common_message::{SecCommonReply, SecCommonRequest, SecTokenPayload};
use crate::request::common::token_helper::CompanionTokenInfo;
use crate::request::sync_device_status::host_sync_device_status_request::HostSyncDeviceStatusRequest;
use crate::request::token_auth::host_token_auth_request::HostTokenAuthRequest;
use crate::request::token_auth::token_auth_message::SecTokenAuthReply;
use crate::request::issue_token::companion_issue_token_request::CompanionIssueTokenRequest;
use crate::request::issue_token::host_issue_token_request::HostIssueTokenRequest;
use crate::request::issue_token::issue_token_message::SecPreIssueTokenRequest;
use crate::request::obtain_token::companion_obtain_token_request::CompanionObtainTokenRequest;
use crate::request::obtain_token::host_obtain_token_request::HostObtainTokenRequest;
use crate::request::obtain_token::obtain_token_message::{SecObtainTokenRequest, SecPreObtainTokenReply};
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

fn create_device_key(device_id: &str, user_id: i32) -> DeviceKey {
    DeviceKey { device_id: device_id.to_string(), device_id_type: 1, user_id, sub_profile_id: 0 }
}

fn create_key_negotiation_param() -> KeyNegotiationParam {
    KeyNegotiationParam {
        processor_type: ProcessorType::Default,
        selected_algorithms: SelectedAlgorithms {
            ka_algorithm: KaAlgoType::X25519 as u16,
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
            binding_signature_algorithm: None,
        },
        companion_challenge: 0,
        key_pair: Some(create_mock_key_pair()),
        sk: SecretBox::new([1u8; SHARE_KEY_LEN]),
    }
}

fn create_valid_begin_add_host_binding_reply(device_id: &str, user_id: i32, protocol: &[u16], capability: &[u16], esl: i32) -> Vec<u8>
{
    let reply_info = SecBeginAddHostBindingReplyPlain {
        device_id: device_id.to_string(),
        user_key: UserKey { user_id, sub_profile_id: 0 },
        esl,
        track_ability_level: 0,
        challenge: 0,
        companion_reply_protocol_list: protocol.to_vec(),
        companion_capability_list: capability.to_vec(),
        selected_algorithms: SelectedAlgorithms {
            ka_algorithm: KaAlgoType::X25519 as u16,
            kdf_algorithm: KdfAlgoType::HkdfSha256 as u16,
            aead_algorithm: AeadAlgoType::Aes256Gcm as u16,
            mac_algorithm: MacAlgoType::HmacSha256 as u16,
            binding_signature_algorithm: None,
        },
        companion_supported_algorithms: crate::common::algorithm::get_supported_algorithms(),
    };

    let encrypt_data = reply_info.encode().unwrap();
    let reply = SecBeginAddHostBindingReply {
        challenge: 0,
        tag: [2u8; AES_GCM_TAG_SIZE],
        iv: [3u8; AES_GCM_IV_SIZE],
        encrypt_data,
    };
    reply.encode(ProcessorType::Default).unwrap()
}

fn create_mock_issue_token_reply() -> Vec<u8> {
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
        enabled_business_ids: vec![1, 2, 3],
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
        added_time: 123456,
        last_used_time: 123456,
        enrolled_protocol_id: 1,
        secure_protocol_id: 1,
    }
}

fn create_valid_obtain_token_reply(atl: i32) -> Vec<u8> {
    let mut encrypt_attribute = Attribute::new();
    encrypt_attribute.set_u64(AttributeKey::AttrHostChallenge, 0);
    encrypt_attribute.set_i32(AttributeKey::AttrAuthTrustLevel, atl);
    let reply = SecObtainTokenRequest {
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
    mock_companion_device_db_manager.expect_read_db().returning(|| Ok(()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_read_db().returning(|| Ok(()));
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
    mock_companion_device_db_manager.expect_read_db().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_read_db().returning(|| Ok(()));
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
    mock_host_binding_db_manager.expect_read_db().returning(|| Err(ErrorCode::GeneralError));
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
    let mut output = GetExecutorInfoOutputFfi { esl: 0, max_template_acl: 0, fwk_public_key: DataArray1024Ffi::default() };
    let result = get_executor_info(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.esl, ExecutorSecurityLevel::Esl3 as i32);
    assert_eq!(output.max_template_acl, AuthCapabilityLevel::Acl3 as i32);
    assert_eq!(output.fwk_public_key, create_mock_key_pair().pub_key.clone().try_into().unwrap());
}

#[test]
fn get_executor_info_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("get_executor_info_test_fail start");

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_get_local_pub_key().returning(|| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let input = GetExecutorInfoInputFfi::default();
    let mut output = GetExecutorInfoOutputFfi { esl: 0, max_template_acl: 0, fwk_public_key: DataArray1024Ffi::default() };
    let result = get_executor_info(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn on_register_finish_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("on_register_finish_test_success start");

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_set_fwk_pub_key().returning(|| Ok(()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_list().returning(|| vec![create_mock_companion_device(TemplateId(123))]);
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut input = OnRegisterFinishInputFfi {
        template_ids: TemplateIdArrayFfi::default(),
        fwk_public_key: DataArray1024Ffi::default(),
        fwk_message: DataArray1024Ffi::default(),
    };
    input.template_ids.data[0] = 123;
    input.template_ids.len = 1;
    let mut output = OnRegisterFinishOutputFfi::default();
    let result = on_register_finish(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn on_register_finish_test_misc_manager_fail() {
    let _guard = ut_registry_guard!();
    log_i!("on_register_finish_test_misc_manager_fail start");

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_set_fwk_pub_key().returning(|| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut input = OnRegisterFinishInputFfi {
        template_ids: TemplateIdArrayFfi::default(),
        fwk_public_key: DataArray1024Ffi::default(),
        fwk_message: DataArray1024Ffi::default(),
    };
    input.template_ids.data[0] = 123;
    input.template_ids.len = 1;
    let mut output = OnRegisterFinishOutputFfi::default();
    let result = on_register_finish(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn on_register_finish_test_remove_success() {
    let _guard = ut_registry_guard!();
    log_i!("on_register_finish_test_remove_success start");

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_set_fwk_pub_key().returning(|| Ok(()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_list().returning(|| vec![create_mock_companion_device(TemplateId(123))]);
    mock_companion_device_db_manager.expect_remove().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut input = OnRegisterFinishInputFfi {
        template_ids: TemplateIdArrayFfi::default(),
        fwk_public_key: DataArray1024Ffi::default(),
        fwk_message: DataArray1024Ffi::default(),
    };
    input.template_ids.data[0] = 456;
    input.template_ids.len = 1;
    let mut output = OnRegisterFinishOutputFfi::default();
    let result = on_register_finish(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn on_register_finish_test_remove_fail() {
    let _guard = ut_registry_guard!();
    log_i!("on_register_finish_test_remove_fail start");

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_set_fwk_pub_key().returning(|| Ok(()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_list().returning(|| vec![create_mock_companion_device(TemplateId(123))]);
    mock_companion_device_db_manager.expect_remove().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut input = OnRegisterFinishInputFfi {
        template_ids: TemplateIdArrayFfi::default(),
        fwk_public_key: DataArray1024Ffi::default(),
        fwk_message: DataArray1024Ffi::default(),
    };
    input.template_ids.data[0] = 456;
    input.template_ids.len = 1;
    let mut output = OnRegisterFinishOutputFfi::default();
    let result = on_register_finish(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_get_persisted_status_test_success_with_devices() {
    let _guard = ut_registry_guard!();
    log_i!("host_get_persisted_status_test_success_with_devices start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_list().returning(|| vec![create_mock_companion_device(TemplateId(123))]);
    mock_companion_device_db_manager
        .expect_read_profile()
        .returning(|| Ok(create_mock_companion_device_profile()));
    mock_companion_device_db_manager
        .expect_read_processor_info()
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
    mock_companion_device_db_manager.expect_get_list().returning(|| Vec::new());
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetPersistedStatusInputFfi { user_key: UserKeyFfi { user_id: 100, sub_profile_id: 0 } };
    let mut output = HostGetPersistedStatusOutputFfi { companion_status_list: CompanionStatusArrayFfi::default() };
    let result = host_get_persisted_status(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.companion_status_list.len, 0);
}

#[test]
fn host_get_persisted_status_test_read_profile_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_get_persisted_status_test_read_profile_fail start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get_list().returning(|| vec![create_mock_companion_device(TemplateId(123))]);
    mock_companion_device_db_manager.expect_read_profile().returning(|| Err(ErrorCode::GeneralError));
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
        salt: DataArray32Ffi { data: [0u8; HKDF_SALT_SIZE], len: HKDF_SALT_SIZE as u32 },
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
        salt: DataArray32Ffi { data: [0u8; HKDF_SALT_SIZE], len: HKDF_SALT_SIZE as u32 },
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
        salt: DataArray32Ffi { data: [0u8; HKDF_SALT_SIZE], len: HKDF_SALT_SIZE as u32 },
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
        attribute.set_u16_vec(AttributeKey::AttrProtocolList, &[PROTOCOL_VERSION_1]);
        attribute.set_u16_vec(AttributeKey::AttrCapabilityList, ALL_CAPABILITIES);
        attribute.to_bytes().unwrap()
    };
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(move |_| Ok(decrypt_attribute.clone()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let begin_input = HostBeginCompanionCheckInputFfi { request_id: 1, user_id: 0, ..Default::default() };
    let sync_device_status_request = HostSyncDeviceStatusRequest::new(&begin_input).unwrap();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(sync_device_status_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| {
        Ok(vec![ProcessorInfo {
            processor_type: ProcessorType::Default,
            esl: ExecutorSecurityLevel::Esl0,
            track_ability_level: TrackAbilityLevel::Tal0,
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
    mock_companion_device_db_manager.expect_get().returning(|| {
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
    mock_companion_device_db_manager.expect_update().returning(|| Ok(()));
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
    let sync_device_status_request = HostSyncDeviceStatusRequest::new(&begin_input).unwrap();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(sync_device_status_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| Err(ErrorCode::GeneralError));
    mock_companion_device_db_manager.expect_get().returning(|| Err(ErrorCode::GeneralError));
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
    let add_companion_request = HostAddCompanionRequest::new(&nego_input).unwrap();
    RequestManagerRegistry::get_mut().add_request(Box::new(add_companion_request)).unwrap();

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Ok(vec![1u8, 2, 3]));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let mut attr = Attribute::new();
    attr.set_u64(AttributeKey::AttrScheduleId, 1);
    attr.set_i32(AttributeKey::AttrAuthTrustLevel, 30000);

    let fwk_message_codec = MessageCodec::new(MessageSignParam::Executor);
    let fwk_message = fwk_message_codec.serialize_attribute(&attr).unwrap();

    let sec_init_key_negotiation_reply = SecInitKeyNegotiationReply {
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
    let sec_message = sec_init_key_negotiation_reply.encode(ProcessorType::Default).unwrap();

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
    let add_companion_request = HostAddCompanionRequest::new(&nego_input).unwrap();
    RequestManagerRegistry::get_mut().add_request(Box::new(add_companion_request)).unwrap();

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
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let nego_input =
        HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };
    let mut add_companion_request = HostAddCompanionRequest::new(&nego_input).unwrap();
    add_companion_request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    add_companion_request.key_negotiation_param.push(create_key_negotiation_param());
    add_companion_request.acl = AuthCapabilityLevel::Acl2;
    add_companion_request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    add_companion_request.host_capability_list = ALL_CAPABILITIES.to_vec();
    add_companion_request.token_infos = Vec::new();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(add_companion_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_generate_unique_template_id().returning(|| Ok(TemplateId(123)));
    mock_companion_device_db_manager.expect_add().returning(|| Ok(()));
    mock_companion_device_db_manager.expect_set_token().returning(|| Ok(()));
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

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(1000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_local_pub_key().returning(|| Ok(create_mock_key_pair().pub_key.clone()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let input = HostEndAddCompanionInputFfi {
        request_id: 1,
        companion_status: PersistedCompanionStatusFfi {
            enrolled_protocol_id: PROTOCOL_VERSION_1,
            ..Default::default()
        },
        secure_protocol_id: 1,
        supported_business_ids: Int32Array64Ffi::default(),
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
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
    let mut add_companion_request = HostAddCompanionRequest::new(&nego_input).unwrap();
    add_companion_request.key_negotiation_param = Vec::new();
    add_companion_request.token_infos = Vec::new();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(add_companion_request.clone())));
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
fn host_remove_companion_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_remove_companion_test_success start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_remove().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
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
fn host_remove_companion_test_fail_get() {
    let _guard = ut_registry_guard!();
    log_i!("host_remove_companion_test_fail_get start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Err(ErrorCode::NotFound));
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
fn host_remove_companion_test_fail_remove() {
    let _guard = ut_registry_guard!();
    log_i!("host_remove_companion_test_fail_remove start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_remove().returning(|| Err(ErrorCode::GeneralError));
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| Ok(Vec::new()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut attr = Attribute::new();
    attr.set_u32(AttributeKey::AttrPropertyMode, 6);
    attr.set_u32(AttributeKey::AttrType, 64);
    attr.set_i32(AttributeKey::AttrAuthTrustLevel, 30000);
    attr.set_u64_vec(AttributeKey::AttrTemplateIdList, &[123u64; 1]);
    attr.set_u64(AttributeKey::AttrTimeStamp, 5000);

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_system_time().returning(|| Ok(5000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let fwk_unlock_message_codec = MessageCodec::new(MessageSignParam::Executor);
    let fwk_unlock_message = fwk_unlock_message_codec.serialize_attribute(&attr).unwrap();

    let input = HostPreIssueTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        fwk_unlock_message: DataArray1024Ffi::try_from(&fwk_unlock_message).unwrap(),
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

    let input = HostPreIssueTokenInputFfi { request_id: 1, template_id: TemplateId(123), fwk_unlock_message: DataArray1024Ffi::default() };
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostPreIssueTokenInputFfi { request_id: 1, template_id: TemplateId(123), fwk_unlock_message: DataArray1024Ffi::default() };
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| Ok(Vec::new()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut attr = Attribute::new();
    attr.set_u32(AttributeKey::AttrPropertyMode, 6);
    attr.set_u32(AttributeKey::AttrType, 64);
    attr.set_i32(AttributeKey::AttrAuthTrustLevel, 30000);
    attr.set_u64_vec(AttributeKey::AttrTemplateIdList, &[123u64; 1]);
    attr.set_u64(AttributeKey::AttrTimeStamp, 5000);

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_system_time().returning(|| Ok(5000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let fwk_unlock_message_codec = MessageCodec::new(MessageSignParam::Executor);
    let fwk_unlock_message = fwk_unlock_message_codec.serialize_attribute(&attr).unwrap();

    let input = HostPreIssueTokenInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        fwk_unlock_message: DataArray1024Ffi::try_from(&fwk_unlock_message).unwrap(),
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| Ok(Vec::new()));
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

    let host_request_manager = DefaultRequestManager::new();
    RequestManagerRegistry::set(Box::new(host_request_manager));

    let pre_input =
        HostPreIssueTokenInputFfi { request_id: 1, template_id: TemplateId(123), fwk_unlock_message: DataArray1024Ffi::default() };
    let mut issue_token_request = HostIssueTokenRequest::new(&pre_input).unwrap();
    issue_token_request.token_infos.push(CompanionTokenInfo {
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
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let host_request_manager = DefaultRequestManager::new();
    RequestManagerRegistry::set(Box::new(host_request_manager));

    let pre_input =
        HostPreIssueTokenInputFfi { request_id: 1, template_id: TemplateId(123), fwk_unlock_message: DataArray1024Ffi::default() };
    let issue_token_request = HostIssueTokenRequest::new(&pre_input).unwrap();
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
    mock_companion_device_db_manager.expect_set_token().returning(|| Ok(()));
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let pre_input =
        HostPreIssueTokenInputFfi { request_id: 1, template_id: TemplateId(123), fwk_unlock_message: DataArray1024Ffi::default() };
    let mut issue_token_request = HostIssueTokenRequest::new(&pre_input).unwrap();
    let token_info = CompanionTokenInfo {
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
        sec_message: DataArray1024Ffi::try_from(create_mock_issue_token_reply()).unwrap(),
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager
        .expect_get_token()
        .returning(|| Ok(create_mock_companion_device_token(AuthTrustLevel::Atl3)));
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

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(2000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let mut attr = Attribute::new();
    attr.set_u64(AttributeKey::AttrScheduleId, 1);
    attr.set_u64_vec(AttributeKey::AttrTemplateIdList, &[123u64; 1]);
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager
        .expect_get_token()
        .returning(|| Ok(create_mock_companion_device_token(AuthTrustLevel::Atl3)));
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

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(2000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let mut attr = Attribute::new();
    attr.set_u64(AttributeKey::AttrScheduleId, 1);
    attr.set_u64_vec(AttributeKey::AttrTemplateIdList, &[123u64; 1]);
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

    let sec_auth_reply = SecTokenAuthReply { hmac: vec![1, 2, 3] };
    let sec_message = sec_auth_reply.encode(ProcessorType::Default).unwrap();

    let input = HostEndTokenAuthInputFfi {
        request_id: 1,
        template_id: TemplateId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = HostEndTokenAuthOutputFfi { fwk_result_message: DataArray1024Ffi::default() };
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
    let mut output = HostEndTokenAuthOutputFfi { fwk_result_message: DataArray1024Ffi::default() };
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
    let mut output = HostEndTokenAuthOutputFfi { fwk_result_message: DataArray1024Ffi::default() };
    let result = host_end_token_auth(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_revoke_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_revoke_token_test_success start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager
        .expect_read_processor_info()
        .returning(|| Ok(vec![create_mock_companion_device_capability()]));
    mock_companion_device_db_manager
        .expect_remove_token()
        .returning(|| Ok(()));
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
    mock_companion_device_db_manager.expect_get().returning(|| Err(ErrorCode::NotFound));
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
        .expect_read_profile()
        .returning(|| Ok(create_mock_companion_device_profile()));
    mock_companion_device_db_manager.expect_write_profile().returning(|| Ok(()));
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
fn host_update_companion_status_test_invalid_utf8_names_stored_empty() {
    let _guard = ut_registry_guard!();
    log_i!("host_update_companion_status_test_invalid_utf8_names_stored_empty start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager
        .expect_read_profile()
        .returning(|| Ok(create_mock_companion_device_profile()));
    mock_companion_device_db_manager.expect_write_profile().returning(|| Ok(()));
    let written_profiles = mock_companion_device_db_manager.written_profiles();
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    // 0xFF is never valid UTF-8: the update must still succeed and store empty names.
    let invalid_name = vec![0xFFu8, 0xFE];
    let input = HostUpdateCompanionStatusInputFfi {
        template_id: TemplateId(123),
        device_model_info: DataArray1024Ffi::default(),
        device_name: DataArray256Ffi::try_from(invalid_name.clone()).unwrap(),
        device_user_name: DataArray256Ffi::try_from(invalid_name.clone()).unwrap(),
        supported_business_ids: Int32Array64Ffi::default(),
        device_sub_profile_name: DataArray256Ffi::try_from(invalid_name).unwrap(),
    };
    let mut output = HostUpdateCompanionStatusOutputFfi::default();
    let result = host_update_companion_status(&input, &mut output);
    assert_eq!(result, Ok(()));
    let written_profiles = written_profiles.borrow();
    assert_eq!(written_profiles.len(), 1);
    assert_eq!(written_profiles[0].1.device_name, "");
    assert_eq!(written_profiles[0].1.device_sub_profile_name, "");
}

#[test]
fn host_update_companion_status_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_update_companion_status_test_fail start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_read_profile().returning(|| Err(ErrorCode::GeneralError));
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager
        .expect_read_profile()
        .returning(|| Ok(create_mock_companion_device_profile()));
    mock_companion_device_db_manager.expect_write_profile().returning(|| Ok(()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input =
        HostUpdateCompanionEnabledBusinessIdsInputFfi { template_id: TemplateId(123), enabled_business_ids: Int32Array64Ffi::default() };
    let mut output = HostUpdateCompanionEnabledBusinessIdsOutputFfi::default();
    let result = host_update_companion_enabled_business_ids(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_update_companion_enabled_business_ids_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_update_companion_enabled_business_ids_test_fail start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input =
        HostUpdateCompanionEnabledBusinessIdsInputFfi { template_id: TemplateId(123), enabled_business_ids: Int32Array64Ffi::default() };
    let mut output = HostUpdateCompanionEnabledBusinessIdsOutputFfi::default();
    let result = host_update_companion_enabled_business_ids(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_check_template_enrolled_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_check_template_enrolled_test_success start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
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
    mock_companion_device_db_manager.expect_get().returning(|| Err(ErrorCode::NotFound));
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
    mock_companion_device_db_manager.expect_get().returning(|| Err(ErrorCode::GeneralError));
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| Ok(Vec::new()));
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| Ok(Vec::new()));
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| {
        Ok(vec![ProcessorInfo {
            processor_type: ProcessorType::Default,
            esl: ExecutorSecurityLevel::Esl0,
            track_ability_level: TrackAbilityLevel::Tal0,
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
    let mut output = HostEndDelegateAuthOutputFfi { fwk_result_message: DataArray1024Ffi::default(), auth_type: 0, atl: 0 };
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
    let mut output = HostEndDelegateAuthOutputFfi { fwk_result_message: DataArray1024Ffi::default(), auth_type: 0, atl: 0 };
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
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    // The framework reply is signed on failure; MiscManager errors fail end().
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let input =
        HostEndDelegateAuthInputFfi { request_id: 1, secure_protocol_id: 1, sec_message: DataArray1024Ffi::default() };
    let mut output = HostEndDelegateAuthOutputFfi { fwk_result_message: DataArray1024Ffi::default(), auth_type: 0, atl: 0 };
    let result = host_end_delegate_auth(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_pre_obtain_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_pre_obtain_token_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_add_request().returning(|| Ok(()));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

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

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };
    let mut output = HostPreObtainTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_pre_obtain_token(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn host_pre_obtain_token_test_request_new_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_pre_obtain_token_test_request_new_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };
    let mut output = HostPreObtainTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_pre_obtain_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_pre_obtain_token_test_request_begin_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_pre_obtain_token_test_request_begin_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };
    let mut output = HostPreObtainTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_pre_obtain_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_pre_obtain_token_test_add_request_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_pre_obtain_token_test_add_request_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_add_request().returning(|| Err(ErrorCode::GeneralError));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| Ok(Vec::new()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };
    let mut output = HostPreObtainTokenOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = host_pre_obtain_token(&input, &mut output);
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

    let pre_input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };
    let obtain_token_request = HostObtainTokenRequest::new(&pre_input).unwrap();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(obtain_token_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager
        .expect_read_processor_info()
        .returning(|| Ok(vec![create_mock_companion_device_capability()]));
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

    let pre_input = HostPreObtainTokenInputFfi { request_id: 1, template_id: TemplateId(123), secure_protocol_id: 1 };
    let obtain_token_request = HostObtainTokenRequest::new(&pre_input).unwrap();

    let mut mock_host_request_manager = MockRequestManager::new();
    mock_host_request_manager.expect_remove_request().returning(move || Ok(Box::new(obtain_token_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_host_request_manager));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| Ok(Vec::new()));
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

fn create_valid_fwk_unlock_refresh_token_request(
    property_mode: u32,
    auth_type: u32,
    atl: i32,
    template_ids: &[u64],
) -> Vec<u8> {
    let mut attribute = Attribute::new();
    attribute.set_u32(AttributeKey::AttrPropertyMode, property_mode);
    attribute.set_u32(AttributeKey::AttrType, auth_type);
    attribute.set_i32(AttributeKey::AttrAuthTrustLevel, atl);
    attribute.set_u64_vec(AttributeKey::AttrTemplateIdList, template_ids);
    attribute.set_u64(AttributeKey::AttrTimeStamp, 5000);

    let message_codec = MessageCodec::new(MessageSignParam::Executor);
    message_codec.serialize_attribute(&attribute).unwrap()
}

fn mock_set_companion_device_db_manager_for_host_refresh_token() {
    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager
        .expect_read_processor_info()
        .returning(|| Ok(vec![create_mock_companion_device_capability()]));
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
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

    let fwk_unlock_message = create_valid_fwk_unlock_refresh_token_request(
        PROPERTY_MODE_UNFREEZE,
        AuthType::CompanionDevice as u32,
        AuthTrustLevel::Atl3 as i32,
        &[123u64],
    );

    let input =
        HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_unlock_message: DataArray1024Ffi::try_from(&fwk_unlock_message).unwrap() };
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_unlock_message = create_valid_fwk_unlock_refresh_token_request(
        999,
        AuthType::CompanionDevice as u32,
        AuthTrustLevel::Atl3 as i32,
        &[123u64],
    );

    let input =
        HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_unlock_message: DataArray1024Ffi::try_from(&fwk_unlock_message).unwrap() };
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_unlock_message =
        create_valid_fwk_unlock_refresh_token_request(PROPERTY_MODE_UNFREEZE, 999, AuthTrustLevel::Atl3 as i32, &[123u64]);

    let input =
        HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_unlock_message: DataArray1024Ffi::try_from(&fwk_unlock_message).unwrap() };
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_unlock_message = create_valid_fwk_unlock_refresh_token_request(
        PROPERTY_MODE_UNFREEZE,
        AuthType::CompanionDevice as u32,
        AuthTrustLevel::Atl3 as i32,
        &[456u64],
    );

    let input =
        HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_unlock_message: DataArray1024Ffi::try_from(&fwk_unlock_message).unwrap() };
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_unlock_message = create_valid_fwk_unlock_refresh_token_request(
        PROPERTY_MODE_UNFREEZE,
        AuthType::CompanionDevice as u32,
        99999,
        &[123u64],
    );

    let input =
        HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_unlock_message: DataArray1024Ffi::try_from(&fwk_unlock_message).unwrap() };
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_unlock_message: DataArray1024Ffi::default() };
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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_unlock_message: DataArray1024Ffi::default() };
    let mut output = HostRefreshTokenOutputFfi { need_reissue: false, cached_atl: 0 };
    let result = host_refresh_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn host_refresh_token_test_read_processor_info_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_refresh_token_test_read_processor_info_fail start");

    mock_set_misc_and_crypto_for_refresh_token();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_unlock_message = create_valid_fwk_unlock_refresh_token_request(
        PROPERTY_MODE_UNFREEZE,
        AuthType::CompanionDevice as u32,
        AuthTrustLevel::Atl3 as i32,
        &[123u64],
    );

    let input =
        HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_unlock_message: DataArray1024Ffi::try_from(&fwk_unlock_message).unwrap() };
    let mut output = HostRefreshTokenOutputFfi { need_reissue: false, cached_atl: 0 };
    let result = host_refresh_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_refresh_token_test_fwk_unlock_message_expired() {
    let _guard = ut_registry_guard!();
    log_i!("host_refresh_token_test_fwk_unlock_message_expired start");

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
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let fwk_unlock_message = create_valid_fwk_unlock_refresh_token_request(
        PROPERTY_MODE_UNFREEZE,
        AuthType::CompanionDevice as u32,
        AuthTrustLevel::Atl3 as i32,
        &[123u64],
    );

    let input =
        HostRefreshTokenInputFfi { template_id: TemplateId(123), fwk_unlock_message: DataArray1024Ffi::try_from(&fwk_unlock_message).unwrap() };
    let mut output = HostRefreshTokenOutputFfi { need_reissue: false, cached_atl: 0 };
    let result = host_refresh_token(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_get_persisted_status_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_get_persisted_status_test_success start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_list().returning(|| vec![create_mock_host_binding(BindingId(123))]);
    mock_host_binding_db_manager.expect_is_token_valid().returning(|| Ok(true));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionGetPersistedStatusInputFfi { user_key: UserKeyFfi { user_id: 100, sub_profile_id: 0 } };
    let mut output = CompanionGetPersistedStatusOutputFfi { host_binding_status_list: HostBindingStatusArrayFfi::default() };
    let result = companion_get_persisted_status(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.host_binding_status_list.len, 1);
}

#[test]
fn companion_get_persisted_status_test_token_valid_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_get_persisted_status_test_token_valid_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_list().returning(|| vec![create_mock_host_binding(BindingId(123))]);
    mock_host_binding_db_manager.expect_is_token_valid().returning(|| Err(ErrorCode::GeneralError));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionGetPersistedStatusInputFfi { user_key: UserKeyFfi { user_id: 100, sub_profile_id: 0 } };
    let mut output = CompanionGetPersistedStatusOutputFfi { host_binding_status_list: HostBindingStatusArrayFfi::default() };
    let result = companion_get_persisted_status(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_process_check_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_process_check_test_success start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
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
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = CompanionProcessCheckInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        companion_proof_protocol_id_list: Uint16Array64Ffi::default(),
        companion_capability_list: Uint16Array64Ffi::default(),
        secure_protocol_id: 1,
        salt: DataArray32Ffi { data: [0u8; HKDF_SALT_SIZE], len: HKDF_SALT_SIZE as u32 },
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
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_read_sk().returning(|| Err(ErrorCode::GeneralError));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionProcessCheckInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        companion_proof_protocol_id_list: Uint16Array64Ffi::default(),
        companion_capability_list: Uint16Array64Ffi::default(),
        secure_protocol_id: 1,
        salt: DataArray32Ffi { data: [0u8; HKDF_SALT_SIZE], len: HKDF_SALT_SIZE as u32 },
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

    let sec_init_key_negotiation_request = SecInitKeyNegotiationRequest {
        crypto_algorithms: CryptoAlgorithms {
            ka_algorithms: vec![1],
            kdf_algorithms: vec![1],
            aead_algorithms: vec![1],
            mac_algorithms: vec![1],
        },
        binding_signature_algorithm_list: Vec::new(),
    };
    let sec_message = sec_init_key_negotiation_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionInitKeyNegotiationInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        companion_supported_protocol_id_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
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
        companion_supported_protocol_id_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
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
        companion_supported_protocol_id_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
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

    let sec_init_key_negotiation_request = SecInitKeyNegotiationRequest {
        crypto_algorithms: CryptoAlgorithms {
            ka_algorithms: vec![1],
            kdf_algorithms: vec![1],
            aead_algorithms: vec![1],
            mac_algorithms: vec![1],
        },
        binding_signature_algorithm_list: Vec::new(),
    };
    let sec_message = sec_init_key_negotiation_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionInitKeyNegotiationInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        companion_supported_protocol_id_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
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
    mock_host_binding_db_manager.expect_get_by_device_key().returning(|| Err(ErrorCode::NotFound));
    mock_host_binding_db_manager.expect_add().returning(|| Ok(None));
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(1))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(1000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let companion_request_manager = DefaultRequestManager::new();
    RequestManagerRegistry::set(Box::new(companion_request_manager));

    let init_input = CompanionInitKeyNegotiationInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        companion_supported_protocol_id_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
        companion_capability_list: Uint16Array64Ffi::default(),
        selected_protocol_id: PROTOCOL_VERSION_1,
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        sec_message: DataArray1024Ffi::default(),
    };
    let mut add_companion_request = CompanionAddCompanionRequest::new(&init_input).unwrap();
    add_companion_request.key_negotiation_param.key_pair = Some(create_mock_key_pair());
    add_companion_request.key_negotiation_param.host_device_key.device_id = "test-device-id".to_string();
    add_companion_request.key_negotiation_param.host_device_key.user_id = 100;
    add_companion_request.key_negotiation_param.companion_challenge = 0;
    add_companion_request.selected_algorithms.ka_algorithm = KaAlgoType::X25519 as u16;
    add_companion_request.selected_algorithms.kdf_algorithm = 1;
    add_companion_request.selected_algorithms.aead_algorithm = 1;
    add_companion_request.selected_algorithms.mac_algorithm = 1;
    RequestManagerRegistry::get_mut().add_request(Box::new(add_companion_request)).unwrap();

    let mut attr = Attribute::new();
    attr.set_string(AttributeKey::AttrDeviceId, "test-device-id".to_string());
    attr.set_i32(AttributeKey::AttrUserId, 100);
    attr.set_i32(AttributeKey::AttrSubProfileId, 0);
    attr.set_u64(AttributeKey::AttrCompanionChallenge, 0);
    // Offer confirmation keys are mandatory; the request keeps the default empty offer view.
    attr.set_u16_vec(AttributeKey::AttrKaAlgoList, &[]);
    attr.set_u16_vec(AttributeKey::AttrKdfAlgoList, &[]);
    attr.set_u16_vec(AttributeKey::AttrAeadAlgoList, &[]);
    attr.set_u16_vec(AttributeKey::AttrMacAlgoList, &[]);
    // Unified exchange leg: [1] recomputes to the selected protocol and the
    // empty host set intersects to [] against the empty local capability list.
    attr.set_u16_vec(AttributeKey::AttrProtocolList, &[PROTOCOL_VERSION_1]);
    attr.set_u16_vec(AttributeKey::AttrCapabilityList, &[]);

    let sec_begin_add_host_binding_request = SecBeginAddHostBindingRequest {
        pub_key: vec![1, 2, 3],
        challenge: 0,
        salt: [0u8; HKDF_SALT_SIZE],
        tag: [0u8; AES_GCM_TAG_SIZE],
        iv: [0u8; AES_GCM_IV_SIZE],
        encrypt_data: attr.to_bytes().unwrap(),
    };
    let sec_message = sec_begin_add_host_binding_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionBeginAddHostBindingInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray20000Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = CompanionBeginAddHostBindingOutputFfi {
        sec_message: DataArray1024Ffi::default(),
        replaced_binding_id: BindingId::from(-1i32),
        host_binding_status: PersistedHostBindingStatusFfi::default(),
    };
    let result = companion_begin_add_host_binding(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.replaced_binding_id.0, 0);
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
        .expect_get_by_device_key()
        .returning(|| Ok(create_mock_host_binding(BindingId::from(OLD_BINDING_ID))));
    mock_host_binding_db_manager.expect_remove().returning(|| Ok(create_mock_host_binding(BindingId::from(OLD_BINDING_ID))));
    mock_host_binding_db_manager.expect_add().returning(|| Ok(None));
    mock_host_binding_db_manager
        .expect_get_by_binding_id()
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
        companion_supported_protocol_id_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
        companion_capability_list: Uint16Array64Ffi::default(),
        selected_protocol_id: PROTOCOL_VERSION_1,
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        sec_message: DataArray1024Ffi::default(),
    };
    let mut add_companion_request = CompanionAddCompanionRequest::new(&init_input).unwrap();
    add_companion_request.key_negotiation_param.key_pair = Some(create_mock_key_pair());
    add_companion_request.key_negotiation_param.host_device_key.device_id = "test-device-id".to_string();
    add_companion_request.key_negotiation_param.host_device_key.user_id = 100;
    add_companion_request.key_negotiation_param.companion_challenge = 0;
    add_companion_request.selected_algorithms.ka_algorithm = KaAlgoType::X25519 as u16;
    add_companion_request.selected_algorithms.kdf_algorithm = 1;
    add_companion_request.selected_algorithms.aead_algorithm = 1;
    add_companion_request.selected_algorithms.mac_algorithm = 1;
    RequestManagerRegistry::get_mut().add_request(Box::new(add_companion_request)).unwrap();

    let mut attr = Attribute::new();
    attr.set_string(AttributeKey::AttrDeviceId, "test-device-id".to_string());
    attr.set_i32(AttributeKey::AttrUserId, 100);
    attr.set_i32(AttributeKey::AttrSubProfileId, 0);
    attr.set_u64(AttributeKey::AttrCompanionChallenge, 0);
    // Offer confirmation keys are mandatory; the request keeps the default empty offer view.
    attr.set_u16_vec(AttributeKey::AttrKaAlgoList, &[]);
    attr.set_u16_vec(AttributeKey::AttrKdfAlgoList, &[]);
    attr.set_u16_vec(AttributeKey::AttrAeadAlgoList, &[]);
    attr.set_u16_vec(AttributeKey::AttrMacAlgoList, &[]);
    // Unified exchange leg: [1] recomputes to the selected protocol and the
    // empty host set intersects to [] against the empty local capability list.
    attr.set_u16_vec(AttributeKey::AttrProtocolList, &[PROTOCOL_VERSION_1]);
    attr.set_u16_vec(AttributeKey::AttrCapabilityList, &[]);

    let sec_begin_add_host_binding_request = SecBeginAddHostBindingRequest {
        pub_key: vec![1, 2, 3],
        challenge: 0,
        salt: [0u8; HKDF_SALT_SIZE],
        tag: [0u8; AES_GCM_TAG_SIZE],
        iv: [0u8; AES_GCM_IV_SIZE],
        encrypt_data: attr.to_bytes().unwrap(),
    };
    let sec_message = sec_begin_add_host_binding_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionBeginAddHostBindingInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray20000Ffi::try_from(&sec_message).unwrap(),
    };
    let mut output = CompanionBeginAddHostBindingOutputFfi {
        sec_message: DataArray1024Ffi::default(),
        replaced_binding_id: BindingId::from(-1i32),
        host_binding_status: PersistedHostBindingStatusFfi::default(),
    };
    let result = companion_begin_add_host_binding(&input, &mut output);
    assert!(result.is_ok());
    assert_eq!(output.replaced_binding_id, BindingId::from(OLD_BINDING_ID));
    assert_eq!(output.host_binding_status.binding_id, BindingId::from(NEW_BINDING_ID));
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
        replaced_binding_id: BindingId::from(-1i32),
        host_binding_status: PersistedHostBindingStatusFfi::default(),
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
        companion_supported_protocol_id_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
        companion_capability_list: Uint16Array64Ffi::default(),
        selected_protocol_id: PROTOCOL_VERSION_1,
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        sec_message: DataArray1024Ffi::default(),
    };
    let add_companion_request = CompanionAddCompanionRequest::new(&init_input).unwrap();
    RequestManagerRegistry::get_mut().add_request(Box::new(add_companion_request)).unwrap();

    let input = CompanionBeginAddHostBindingInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray20000Ffi::default(),
    };
    let mut output = CompanionBeginAddHostBindingOutputFfi {
        sec_message: DataArray1024Ffi::default(),
        replaced_binding_id: BindingId::from(-1i32),
        host_binding_status: PersistedHostBindingStatusFfi::default(),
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
    mock_host_binding_db_manager.expect_write_token().returning(|| Ok(()));
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(1))));
    mock_host_binding_db_manager.expect_update().returning(|| Ok(()));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(1000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let init_input = CompanionInitKeyNegotiationInputFfi {
        request_id: 1,
        secure_protocol_id: 1,
        companion_supported_protocol_id_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
        companion_capability_list: Uint16Array64Ffi::default(),
        selected_protocol_id: PROTOCOL_VERSION_1,
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        sec_message: DataArray1024Ffi::default(),
    };
    let mut add_companion_request = CompanionAddCompanionRequest::new(&init_input).unwrap();
    add_companion_request.selected_algorithms.aead_algorithm = 1;

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_remove_request().returning(move || Ok(Box::new(add_companion_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    // Enroll end: the issued token is accepted (companion verifies and keeps
    // only the token; capability convergence is host-side business).
    let sec_issue_token =
        SecTokenPayload { challenge: 0, atl: 30000, token: SecretBox::new([0u8; TOKEN_KEY_LEN]) };
    let sec_message =
        sec_issue_token.encrypt(&[0u8; HKDF_SALT_SIZE], ProcessorType::Default, &[1, 2, 3], 1).unwrap();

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
        companion_supported_protocol_id_list: Uint16Array64Ffi::try_from(vec![PROTOCOL_VERSION_1]).unwrap(),
        companion_capability_list: Uint16Array64Ffi::default(),
        selected_protocol_id: PROTOCOL_VERSION_1,
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        sec_message: DataArray1024Ffi::default(),
    };
    let add_companion_request = CompanionAddCompanionRequest::new(&init_input).unwrap();

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_remove_request().returning(move || Ok(Box::new(add_companion_request.clone())));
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
    mock_host_binding_db_manager.expect_remove().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionRemoveHostBindingInputFfi { binding_id: BindingId(123) };
    let mut output = CompanionRemoveHostBindingOutputFfi::default();
    let result = companion_remove_host_binding(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn companion_remove_host_binding_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_remove_host_binding_test_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_remove().returning(|| Err(ErrorCode::NotFound));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionRemoveHostBindingInputFfi { binding_id: BindingId(123) };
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
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_read_sk().returning(|| {
        Ok(HostBindingSk {
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        })
    });
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let sec_pre_issue_token_request = SecPreIssueTokenRequest { salt: [0u8; HKDF_SALT_SIZE] };
    let sec_message = sec_pre_issue_token_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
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
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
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
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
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
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_read_sk().returning(|| {
        Ok(HostBindingSk {
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        })
    });
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let sec_pre_issue_token_request = SecPreIssueTokenRequest { salt: [0u8; HKDF_SALT_SIZE] };
    let sec_message = sec_pre_issue_token_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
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
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_write_token().returning(|| Ok(()));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let pre_input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut issue_token_request = CompanionIssueTokenRequest::new(&pre_input).unwrap();
    issue_token_request.pre_issue_token_param.companion_challenge = 0;
    issue_token_request.aead_algorithm = 1;

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_remove_request().returning(move || Ok(Box::new(issue_token_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let sec_issue_token =
        SecTokenPayload { challenge: 0, atl: 30000, token: SecretBox::new([0u8; TOKEN_KEY_LEN]) };
    let sec_message =
        sec_issue_token.encrypt(&[0u8; HKDF_SALT_SIZE], ProcessorType::Default, &[1, 2, 3], 1).unwrap();

    let input = CompanionProcessIssueTokenInputFfi {
        binding_id: BindingId(123),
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
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_remove_request().returning(|| Err(ErrorCode::NotFound));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let input = CompanionProcessIssueTokenInputFfi {
        binding_id: BindingId(123),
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
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let pre_input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let issue_token_request = CompanionIssueTokenRequest::new(&pre_input).unwrap();

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_remove_request().returning(move || Ok(Box::new(issue_token_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let input = CompanionProcessIssueTokenInputFfi {
        binding_id: BindingId(123),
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
fn companion_process_token_auth_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_process_token_auth_test_success start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_read_sk().returning(|| {
        Ok(HostBindingSk {
            sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
        })
    });
    mock_host_binding_db_manager.expect_read_token().returning(|| {
        Ok(HostBindingToken { token: SecretBox::new([0u8; TOKEN_KEY_LEN]), atl: AuthTrustLevel::Atl3 })
    });
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(1))));
    mock_host_binding_db_manager.expect_update().returning(|| Ok(()));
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
        binding_id: BindingId(123),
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
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionProcessTokenAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut output = CompanionProcessTokenAuthOutputFfi { sec_message: DataArray1024Ffi::default() };
    let result = companion_process_token_auth(&input, &mut output);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn companion_revoke_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_revoke_token_test_success start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_delete_token().returning(|| Ok(()));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionRevokeTokenInputFfi { binding_id: BindingId(123) };
    let mut output = CompanionRevokeTokenOutputFfi::default();
    let result = companion_revoke_token(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn companion_revoke_token_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_revoke_token_test_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_delete_token().returning(|| Err(ErrorCode::NotFound));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionRevokeTokenInputFfi { binding_id: BindingId(123) };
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
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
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
        binding_id: BindingId(123),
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
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionBeginDelegateAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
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
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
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
        binding_id: BindingId(123),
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
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_read_sk().returning(|| {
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
    attr.set_u64_vec(AttributeKey::AttrTemplateIdList, &[123u64]);
    attr.set_u64(AttributeKey::AttrTimeStamp, 5000);

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_system_time().returning(|| Ok(5000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let fwk_message_codec = MessageCodec::new(MessageSignParam::Executor);
    let fwk_message = fwk_message_codec.serialize_attribute(&attr).unwrap();

    let sec_pre_obtain_token_request = SecPreObtainTokenReply { salt: [0u8; HKDF_SALT_SIZE], challenge: 0 };
    let sec_message = sec_pre_obtain_token_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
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
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::default(),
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
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_read_sk().returning(|| {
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
    attr.set_u64_vec(AttributeKey::AttrTemplateIdList, &[123u64]);
    attr.set_u64(AttributeKey::AttrTimeStamp, 5000);

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_system_time().returning(|| Ok(5000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let fwk_message_codec = MessageCodec::new(MessageSignParam::Executor);
    let fwk_message = fwk_message_codec.serialize_attribute(&attr).unwrap();

    let sec_pre_obtain_token_request = SecPreObtainTokenReply { salt: [0u8; HKDF_SALT_SIZE], challenge: 0 };
    let sec_message = sec_pre_obtain_token_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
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
    mock_host_binding_db_manager.expect_write_token().returning(|| Ok(()));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let begin_input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut obtain_token_request = CompanionObtainTokenRequest::new(&begin_input).unwrap();
    obtain_token_request.obtain_token_param.host_challenge = 0;
    obtain_token_request.aead_algorithm = 1;

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager
        .expect_remove_request()
        .returning(move || Ok(Box::new(obtain_token_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let obtain_token_reply =
        SecTokenPayload { challenge: 0, atl: 30000, token: SecretBox::new([0u8; TOKEN_KEY_LEN]) };
    let sec_message =
        obtain_token_reply.encrypt(&[0u8; HKDF_SALT_SIZE], ProcessorType::Default, &[1, 2, 3], 1).unwrap();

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
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let mut obtain_token_request = CompanionObtainTokenRequest::new(&begin_input).unwrap();
    obtain_token_request.obtain_token_param.host_challenge = 0;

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
fn cancel_request_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("cancel_request_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let begin_input = CompanionBeginObtainTokenInputFfi {
        request_id: 1,
        binding_id: BindingId(123),
        fwk_unlock_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };
    let obtain_token_request = CompanionObtainTokenRequest::new(&begin_input).unwrap();

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager
        .expect_remove_request()
        .returning(move || Ok(Box::new(obtain_token_request.clone())));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let input = CancelRequestInputFfi { request_id: 1 };
    let mut output = CancelRequestOutputFfi::default();
    let result = cancel_request(&input, &mut output);
    assert!(result.is_ok());
}

#[test]
fn cancel_request_test_not_found_is_idempotent() {
    let _guard = ut_registry_guard!();
    log_i!("cancel_request_test_not_found_is_idempotent start");

    let mut mock_companion_request_manager = MockRequestManager::new();
    mock_companion_request_manager.expect_remove_request().returning(|| Err(ErrorCode::NotFound));
    RequestManagerRegistry::set(Box::new(mock_companion_request_manager));

    let input = CancelRequestInputFfi { request_id: 1 };
    let mut output = CancelRequestOutputFfi::default();
    let result = cancel_request(&input, &mut output);
    assert!(result.is_ok());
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
