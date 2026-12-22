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

// Values higher-version peers may advertise; this host either ignores or must reject them.
const HIGHER_PROTOCOL_VERSION: u16 = 2;
const UNOFFERED_ALGORITHM: u16 = 2;

use crate::common::constants::*;

const PROTOCOL_VERSION_1: u16 = 1;
const ALL_CAPABILITIES: &[u16] =
    &[Capability::DelegateAuth as u16, Capability::TokenAuth as u16, Capability::ObtainToken as u16];
use crate::common::algorithm::SelectedAlgorithms;
use crate::common::secret::SecretBox;
use crate::entry::companion_device_auth_ffi::{
    DataArray1024Ffi, DataArray20000Ffi, DeviceKeyFfi, HostBeginAddCompanionInputFfi, HostBeginAddCompanionOutputFfi,
    HostEndAddCompanionInputFfi, HostEndAddCompanionOutputFfi, HostGetInitKeyNegotiationInputFfi,
    HostGetInitKeyNegotiationOutputFfi, Int32Array64Ffi, PersistedCompanionStatusFfi, Uint16Array64Ffi,
};
use crate::log_i;
use crate::request::add_companion::add_companion_message::{
    SecBeginAddHostBindingReply, SecBeginAddHostBindingReplyPlain, SecInitKeyNegotiationReply, SecInitKeyNegotiationRequest,
};
use crate::request::add_companion::host_add_companion_request::{HostAddCompanionRequest, KeyNegotiationParam};
use crate::traits::companion_device_db_manager::{CompanionDeviceDbManagerRegistry, MockCompanionDeviceDbManager};
use crate::traits::crypto_engine::{AesGcmResult, CryptoEngineRegistry, KeyPair, MockCryptoEngine};
use crate::traits::db_manager::{CompanionDevice, CompanionDeviceSk, DeviceKey, UserInfo, UserKey};
use crate::traits::misc_manager::{MiscManagerRegistry, MockMiscManager};
use crate::traits::request_manager::{Request, RequestParam};
use crate::traits::time_keeper::{MockTimeKeeper, TimeKeeperRegistry};
use crate::ut_registry_guard;
use crate::utils::message_codec::{MessageCodec, MessageSignParam};
use crate::utils::{Attribute, AttributeKey};
use std::boxed::Box;

fn create_mock_key_pair() -> KeyPair {
    KeyPair { pub_key: vec![1u8, 2, 3, 4, 5], pri_key: vec![4u8, 5, 6].into() }
}

fn create_valid_fwk_enroll_message(schedule_id: u64, atl: i32) -> Vec<u8> {
    let mut attribute = Attribute::new();
    attribute.set_u64(AttributeKey::AttrScheduleId, schedule_id);
    attribute.set_i32(AttributeKey::AttrAuthTrustLevel, atl);

    let message_codec = MessageCodec::new(MessageSignParam::Executor);
    message_codec.serialize_attribute(&attribute).unwrap()
}

fn create_valid_init_key_negotiation_reply(challenge: u64) -> Vec<u8> {
    let reply = SecInitKeyNegotiationReply {
        selected_algorithms: SelectedAlgorithms {
            ka_algorithm: KaAlgoType::X25519 as u16,
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
            binding_signature_algorithm: None,
        },
        challenge,
        pub_key: vec![1u8, 2, 3, 4, 5],
    };
    reply.encode(ProcessorType::Default).unwrap()
}

fn create_begin_add_host_binding_reply_with_selected_algorithms(
    device_id: &str,
    user_id: i32,
    protocol: &[u16],
    capability: &[u16],
    esl: i32,
    selected_algorithms: SelectedAlgorithms,
) -> Vec<u8> {
    create_begin_add_host_binding_reply_with_companion_algorithms(
        device_id,
        user_id,
        protocol,
        capability,
        esl,
        selected_algorithms,
        crate::common::algorithm::get_supported_algorithms(),
    )
}

fn create_begin_add_host_binding_reply_with_companion_algorithms(
    device_id: &str,
    user_id: i32,
    protocol: &[u16],
    capability: &[u16],
    esl: i32,
    selected_algorithms: SelectedAlgorithms,
    companion_supported_algorithms: crate::common::algorithm::CryptoAlgorithms,
) -> Vec<u8> {
    let reply_info = SecBeginAddHostBindingReplyPlain {
        device_id: device_id.to_string(),
        user_key: UserKey { user_id, sub_profile_id: 0 },
        esl,
        track_ability_level: 0,
        challenge: 0,
        companion_reply_protocol_list: protocol.to_vec(),
        companion_capability_list: capability.to_vec(),
        selected_algorithms,
        companion_supported_algorithms,
    };

    let encrypt_data = reply_info.encode().unwrap();
    let reply =
        SecBeginAddHostBindingReply { challenge: 0, tag: [2u8; AES_GCM_TAG_SIZE], iv: [3u8; AES_GCM_IV_SIZE], encrypt_data };
    reply.encode(ProcessorType::Default).unwrap()
}

// Selected algorithms must equal the selection recomputed from the negotiated
// sections, i.e. the first entry of each supported list (the v1 algorithm set).
fn create_valid_begin_add_host_binding_reply(
    device_id: &str,
    user_id: i32,
    protocol: &[u16],
    capability: &[u16],
    esl: i32,
) -> Vec<u8> {
    create_begin_add_host_binding_reply_with_selected_algorithms(
        device_id,
        user_id,
        protocol,
        capability,
        esl,
        SelectedAlgorithms {
            ka_algorithm: KaAlgoType::X25519 as u16,
            kdf_algorithm: KdfAlgoType::HkdfSha256 as u16,
            aead_algorithm: AeadAlgoType::Aes256Gcm as u16,
            mac_algorithm: MacAlgoType::HmacSha256 as u16,
            binding_signature_algorithm: None,
        },
    )
}

// Malformed reply: the binding reply carries no capability attribute at all.
fn create_begin_add_host_binding_reply_without_capability(device_id: &str, user_id: i32, protocol: &[u16], esl: i32) -> Vec<u8> {
    let mut attribute = Attribute::new();
    attribute.set_string(AttributeKey::AttrDeviceId, device_id.to_string());
    attribute.set_i32(AttributeKey::AttrUserId, user_id);
    attribute.set_i32(AttributeKey::AttrSubProfileId, 0);
    attribute.set_i32(AttributeKey::AttrEsl, esl);
    attribute.set_i32(AttributeKey::AttrTrackAbilityLevel, 0);
    attribute.set_u64(AttributeKey::AttrHostChallenge, 0);
    attribute.set_u16_vec(AttributeKey::AttrProtocolList, protocol);

    let encrypt_data = attribute.to_bytes().unwrap();
    let reply =
        SecBeginAddHostBindingReply { challenge: 0, tag: [2u8; AES_GCM_TAG_SIZE], iv: [3u8; AES_GCM_IV_SIZE], encrypt_data };
    reply.encode(ProcessorType::Default).unwrap()
}

// Legacy layout (2026-10-14 baseline companion) 0x0303 encrypted reply: legacy fields only (no
// selected-algorithm restatement, no support lists, no maxAtl).
fn create_old_format_begin_add_host_binding_reply(
    device_id: &str,
    user_id: i32,
    protocol: &[u16],
    capability: &[u16],
    esl: i32,
) -> Vec<u8> {
    let mut attribute = Attribute::new();
    attribute.set_string(AttributeKey::AttrDeviceId, device_id.to_string());
    attribute.set_i32(AttributeKey::AttrUserId, user_id);
    attribute.set_i32(AttributeKey::AttrSubProfileId, 0);
    attribute.set_i32(AttributeKey::AttrEsl, esl);
    attribute.set_i32(AttributeKey::AttrTrackAbilityLevel, 0);
    attribute.set_u64(AttributeKey::AttrHostChallenge, 0);
    attribute.set_u16_vec(AttributeKey::AttrProtocolList, protocol);
    attribute.set_u16_vec(AttributeKey::AttrCapabilityList, capability);

    let encrypt_data = attribute.to_bytes().unwrap();
    let reply =
        SecBeginAddHostBindingReply { challenge: 0, tag: [2u8; AES_GCM_TAG_SIZE], iv: [3u8; AES_GCM_IV_SIZE], encrypt_data };
    reply.encode(ProcessorType::Default).unwrap()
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
        sk: SecretBox::new([1u8; 32]),
    }
}

// Host protocol list (priority-ordered) announced inside the encrypted binding
// request; begin() rejects an empty list.
fn create_host_protocol_id_list_ffi() -> Uint16Array64Ffi {
    let mut list = Uint16Array64Ffi::default();
    list.data[0] = PROTOCOL_VERSION_1;
    list.len = 1;
    list
}

fn create_device_key(device_id: &str, user_id: i32) -> DeviceKey {
    DeviceKey { device_id: device_id.to_string(), device_id_type: 1, user_id, sub_profile_id: 0 }
}

fn mock_set_crypto_engine() {
    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));
}

fn mock_set_time_keeper() {
    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(1000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));
}

fn mock_set_misc_manager() {
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Ok(vec![0xA5u8; 64]));
    mock_misc_manager.expect_get_fwk_pub_key().returning(|| Ok(create_mock_key_pair().pub_key.clone()));
    mock_misc_manager.expect_get_local_pub_key().returning(|| Ok(create_mock_key_pair().pub_key.clone()));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));
}

fn create_mock_companion_device() -> CompanionDevice {
    CompanionDevice {
        template_id: TemplateId(123),
        device_key: DeviceKey::default(),
        user_info: UserInfo { user_key: UserKey::default(), user_type: 0 },
        added_time: 0,
        is_valid: true,
        enrolled_capability_list: vec![1, 2, 3],
        enrolled_protocol_id: 1,
        secure_protocol_id: 0,
    }
}

#[test]
fn host_add_companion_request_prepare_test_wrong_input_type() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_prepare_test_wrong_input_type start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let mut output = HostGetInitKeyNegotiationOutputFfi::default();
    let param = RequestParam::HostGetInitKeyNegotiation(&input, &mut output);
    let result = request.prepare(param);
    assert!(result.is_ok());
}

#[test]
fn host_add_companion_request_prepare_test_secure_protocol_id_out_of_range() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_prepare_test_secure_protocol_id_out_of_range start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 100, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let mut output = HostGetInitKeyNegotiationOutputFfi::default();
    let param = RequestParam::HostGetInitKeyNegotiation(&input, &mut output);
    let result = request.prepare(param);
    // Same gate as from_secure_protocol_id: every rejection on this axis surfaces as
    // SecureProtocolNotSupported (20013), never BadParam.
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}

#[test]
fn host_add_companion_request_prepare_test_secure_protocol_id_invalid() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_prepare_test_secure_protocol_id_invalid start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 0, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let mut output = HostGetInitKeyNegotiationOutputFfi::default();
    let param = RequestParam::HostGetInitKeyNegotiation(&input, &mut output);
    let result = request.prepare(param);
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}

#[test]
fn host_add_companion_request_begin_test_wrong_input_type() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_wrong_input_type start");

    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine
        .expect_aes_gcm_encrypt()
        .returning(|_, _| Ok(AesGcmResult { ciphertext: Vec::new(), authentication_tag: [0u8; 16] }));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let fwk_message = create_valid_fwk_enroll_message(1, AuthTrustLevel::Atl2 as i32);
    let sec_message = create_valid_init_key_negotiation_reply(0);
    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    let result = request.begin(param);
    assert!(result.is_ok());
}

#[test]
fn host_add_companion_request_begin_test_schedule_id_mismatch() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_schedule_id_mismatch start");

    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let fwk_message = create_valid_fwk_enroll_message(2, AuthTrustLevel::Atl2 as i32);
    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::default(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_add_companion_request_begin_test_atl_try_from_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_atl_try_from_fail start");

    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let fwk_message = create_valid_fwk_enroll_message(1, 99999);
    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::default(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_add_companion_request_begin_test_capability_value_not_support() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_capability_value_not_support start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    // Boundary check: a host capability value outside the Capability enum fails the
    // FFI-boundary validation before the fwk message is even decoded.
    let mut host_capability_list = Uint16Array64Ffi::default();
    host_capability_list.data[0] = 99;
    host_capability_list.len = 1;
    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        host_capability_list,
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::default(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}

#[test]
fn host_add_companion_request_begin_test_secure_protocol_id_out_of_range() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_secure_protocol_id_out_of_range start");

    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 100, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let fwk_message = create_valid_fwk_enroll_message(1, AuthTrustLevel::Atl2 as i32);
    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::default(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    let result = request.begin(param);
    // Same gate as from_secure_protocol_id: every rejection on this axis surfaces as
    // SecureProtocolNotSupported (20013), never BadParam.
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}

#[test]
fn host_add_companion_request_begin_test_secure_protocol_id_invalid() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_secure_protocol_id_invalid start");

    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 0, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let fwk_message = create_valid_fwk_enroll_message(1, AuthTrustLevel::Atl2 as i32);
    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::default(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}

#[test]
fn host_add_companion_request_begin_test_sec_message_decode_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_sec_message_decode_fail start");

    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let fwk_message = create_valid_fwk_enroll_message(1, AuthTrustLevel::Atl2 as i32);
    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::default(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn host_add_companion_request_begin_test_generate_key_pair_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_generate_key_pair_fail start");

    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let fwk_message = create_valid_fwk_enroll_message(1, AuthTrustLevel::Atl2 as i32);
    let sec_message = create_valid_init_key_negotiation_reply(0);

    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_add_companion_request_begin_test_x25519_ecdh_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_x25519_ecdh_fail start");

    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let fwk_message = create_valid_fwk_enroll_message(1, AuthTrustLevel::Atl2 as i32);
    let sec_message = create_valid_init_key_negotiation_reply(0);

    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_add_companion_request_begin_test_hkdf_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_hkdf_fail start");

    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let fwk_message = create_valid_fwk_enroll_message(1, AuthTrustLevel::Atl2 as i32);
    let sec_message = create_valid_init_key_negotiation_reply(0);

    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_add_companion_request_begin_test_encrypt_sec_message_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_encrypt_sec_message_fail start");

    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|_, _| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let fwk_message = create_valid_fwk_enroll_message(1, AuthTrustLevel::Atl2 as i32);
    let sec_message = create_valid_init_key_negotiation_reply(0);

    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_add_companion_request_end_test_wrong_input_type() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_wrong_input_type start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let wrong_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::default(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::default(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&wrong_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn host_add_companion_request_end_test_sec_message_decode_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_sec_message_decode_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];

    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}
#[test]
fn host_add_companion_request_end_test_without_begin_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_without_begin_rejected start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };
    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    assert_eq!(request.end(param), Err(ErrorCode::GeneralError));
}
#[test]
fn host_add_companion_request_end_test_hkdf_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_hkdf_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_add_companion_request_end_test_decrypt_sec_message_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_decrypt_sec_message_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|_| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_add_companion_request_end_test_rejects_changed_companion_challenge() {
    let _guard = ut_registry_guard!();
    mock_set_crypto_engine();

    for protocol in [PROTOCOL_VERSION_1, PROTOCOL_VERSION_2] {
        let input = HostGetInitKeyNegotiationInputFfi {
            request_id: 1,
            secure_protocol_id: 1,
            selected_protocol_id: protocol,
        };
        let mut request = HostAddCompanionRequest::new(&input).unwrap();
        request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
        let mut param = if protocol == PROTOCOL_VERSION_2 {
            request.selected_algorithms.binding_signature_algorithm = Some(P256);
            request.binding_signature_key_pair = Some(create_binding_signature_key_pair());
            create_binding_signature_key_negotiation_param()
        } else {
            create_key_negotiation_param()
        };
        param.companion_challenge = 42; // The reply fixture carries zero.
        let selected = param.selected_algorithms;
        request.key_negotiation_param.push(param);
        request.host_capability_list = ALL_CAPABILITIES.to_vec();
        request.host_protocol_id_list = vec![protocol];
        let reply = create_begin_add_host_binding_reply_with_selected_algorithms(
            "companion_device",
            100,
            &[protocol],
            ALL_CAPABILITIES,
            ExecutorSecurityLevel::Esl2 as i32,
            selected,
        );
        let end = HostEndAddCompanionInputFfi {
            request_id: 1,
            companion_status: PersistedCompanionStatusFfi { enrolled_protocol_id: protocol, ..Default::default() },
            secure_protocol_id: 1,
            supported_business_ids: Int32Array64Ffi::default(),
            sec_message: DataArray1024Ffi::try_from(reply).unwrap(),
        };
        let mut output = HostEndAddCompanionOutputFfi::default();
        assert_eq!(request.end(RequestParam::HostEndAddCompanion(&end, &mut output)), Err(ErrorCode::GeneralError));
        assert_eq!(request.key_negotiation_param[0].companion_challenge, 42);
        assert!(request.token_infos.is_empty());
    }
}

#[test]
fn host_add_companion_request_end_test_device_id_mismatch() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_device_id_mismatch start");

    mock_set_crypto_engine();

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];

    let sec_message = create_valid_begin_add_host_binding_reply(
        "wrong_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_add_companion_request_end_test_invalid_device_name_utf8_stored_empty() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_invalid_device_name_utf8_stored_empty start");

    mock_set_time_keeper();
    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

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
    let added_profiles = mock_companion_device_db_manager.added_profiles();
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.acl = AuthCapabilityLevel::Acl2;
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    request.host_capability_list = ALL_CAPABILITIES.to_vec();

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    // 0xFF is never valid UTF-8: the enrollment must still succeed and store an empty name.
    let mut companion_status =
        PersistedCompanionStatusFfi { enrolled_protocol_id: PROTOCOL_VERSION_1, ..Default::default() };
    companion_status.device_name.data[0] = 0xFF;
    companion_status.device_name.data[1] = 0xFE;
    companion_status.device_name.len = 2;
    let end_input = HostEndAddCompanionInputFfi {
        request_id: 1,
        companion_status,
        secure_protocol_id: 1,
        supported_business_ids: Int32Array64Ffi::default(),
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndAddCompanionOutputFfi::default();
    let result = request.end(RequestParam::HostEndAddCompanion(&end_input, &mut output));
    assert_eq!(result, Ok(()));
    let added_profiles = added_profiles.borrow();
    assert_eq!(added_profiles.len(), 1);
    assert_eq!(added_profiles[0].device_name, "");
}

#[test]
fn host_add_companion_request_end_test_user_id_mismatch() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_user_id_mismatch start");

    mock_set_crypto_engine();

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        -1,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_add_companion_request_end_test_protocol_list_mismatch() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_protocol_list_mismatch start");

    mock_set_crypto_engine();

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[2u16],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::ProtocolNegotiationFailed));
}

// The selected protocol is 1, yet the recompute over the encrypted-announced offer
// picks the higher-priority protocol 2: C++/Rust preference drift, rejected with 20011.
#[test]
fn host_add_companion_request_end_test_protocol_recompute_divergence_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_protocol_recompute_divergence_rejected start");

    mock_set_crypto_engine();

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    // Host priority order prefers protocol 2; the companion's selection is protocol 1.
    request.host_protocol_id_list = vec![2u16, PROTOCOL_VERSION_1];

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[2u16, PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::ProtocolNegotiationFailed));
}

// A tampered selected-algorithms echo (not matching the plaintext key nego reply) fails with
// 20015 regardless of the negotiated protocol: a V1 (2026-10-14 baseline) peer restates nothing
// and is verified over the legacy defaults instead.
#[test]
fn host_add_companion_request_end_test_selected_algorithms_mismatch() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_selected_algorithms_mismatch start");

    mock_set_crypto_engine();

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 2 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_2];

    let sec_message = create_begin_add_host_binding_reply_with_selected_algorithms(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_2],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
        SelectedAlgorithms {
            ka_algorithm: UNOFFERED_ALGORITHM,
            kdf_algorithm: KdfAlgoType::HkdfSha256 as u16,
            aead_algorithm: AeadAlgoType::Aes256Gcm as u16,
            mac_algorithm: MacAlgoType::HmacSha256 as u16,
            binding_signature_algorithm: None,
        },
    );
    let end_input = HostEndAddCompanionInputFfi {
        request_id: 1,
        companion_status: PersistedCompanionStatusFfi {
            enrolled_protocol_id: PROTOCOL_VERSION_2,
            ..Default::default()
        },
        secure_protocol_id: 1,
        supported_business_ids: Int32Array64Ffi::default(),
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndAddCompanionOutputFfi::default();
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::AlgorithmNegotiationFailed));
}

// The recompute candidate set is host ∩ companion: an announced set with no overlap fails with
// 20015 regardless of the negotiated protocol (the V1 old-format peer is verified over the
// legacy defaults, see the tolerated test below).
#[test]
fn host_add_companion_request_end_test_companion_support_set_without_intersection_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_companion_support_set_without_intersection_rejected start");

    mock_set_crypto_engine();

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 2 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_2];

    let sec_message = create_begin_add_host_binding_reply_with_companion_algorithms(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_2],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
        SelectedAlgorithms {
            ka_algorithm: KaAlgoType::X25519 as u16,
            kdf_algorithm: KdfAlgoType::HkdfSha256 as u16,
            aead_algorithm: AeadAlgoType::Aes256Gcm as u16,
            mac_algorithm: MacAlgoType::HmacSha256 as u16,
            binding_signature_algorithm: None,
        },
        crate::common::algorithm::CryptoAlgorithms {
            ka_algorithms: vec![UNOFFERED_ALGORITHM],
            kdf_algorithms: vec![KdfAlgoType::HkdfSha256 as u16],
            aead_algorithms: vec![AeadAlgoType::Aes256Gcm as u16],
            mac_algorithms: vec![MacAlgoType::HmacSha256 as u16],
        },
    );
    let end_input = HostEndAddCompanionInputFfi {
        request_id: 1,
        companion_status: PersistedCompanionStatusFfi {
            enrolled_protocol_id: PROTOCOL_VERSION_2,
            ..Default::default()
        },
        secure_protocol_id: 1,
        supported_business_ids: Int32Array64Ffi::default(),
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndAddCompanionOutputFfi::default();
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::AlgorithmNegotiationFailed));
}

// Legacy layout (2026-10-14 baseline companion) 0x0303 encrypted reply restates neither the
// selected algorithm nor the support lists: the absent fields decode to the legacy defaults,
// the verification runs over them and the binding completes under legacy behavior
// (AGENTS.md rules 2/12).
#[test]
fn host_add_companion_request_end_test_old_format_v1_tolerated() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_old_format_v1_tolerated start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));
    mock_set_misc_manager();
    mock_set_time_keeper();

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
    let added_companion_devices = mock_companion_device_db_manager.added_companion_devices();
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    request.acl = AuthCapabilityLevel::Acl2;

    let sec_message = create_old_format_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Ok(()));
    // SK rows keep the section algorithms negotiated over the plaintext 0x0301 channel.
    assert_eq!(added_companion_devices.borrow().len(), 1);
    assert_eq!(added_companion_devices.borrow()[0].enrolled_protocol_id, PROTOCOL_VERSION_1);
}

// The companion announces its local set as-is; values beyond the host offer are cut by the
// host-side convergence, the round succeeds and the selection is the intersection.
#[test]
fn host_add_companion_request_end_test_capability_beyond_offer_clamped() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_capability_beyond_offer_clamped start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));
    mock_set_misc_manager();
    mock_set_time_keeper();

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
    let added_companion_devices = mock_companion_device_db_manager.added_companion_devices();
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    request.acl = AuthCapabilityLevel::Acl2;

    // TokenAuth is covered by the offer, Invalid is not: the selection keeps only TokenAuth.
    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        &[Capability::TokenAuth as u16, Capability::Invalid as u16],
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Ok(()));
    assert_eq!(added_companion_devices.borrow().len(), 1);
    assert_eq!(added_companion_devices.borrow()[0].enrolled_capability_list, vec![Capability::TokenAuth as u16]);
    assert_eq!(
        output.enrolled_capability_list.data[..output.enrolled_capability_list.len as usize],
        [Capability::TokenAuth as u16][..]
    );
}

#[test]
fn host_add_companion_request_end_test_unsupported_selected_protocol() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_unsupported_selected_protocol start");

    mock_set_crypto_engine();

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];

    let sec_message =
        create_valid_begin_add_host_binding_reply("companion_device", 100, &[], ALL_CAPABILITIES, ExecutorSecurityLevel::Esl2 as i32);
    let end_input = HostEndAddCompanionInputFfi {
        request_id: 1,
        companion_status: PersistedCompanionStatusFfi { enrolled_protocol_id: 0, ..Default::default() },
        secure_protocol_id: 1,
        supported_business_ids: Int32Array64Ffi::default(),
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndAddCompanionOutputFfi::default();
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}

// §5.2 invariant 4: an empty intersection is a legal result — the binding completes and
// an empty list is persisted ("no usable capability"), it never fails the round.
#[test]
fn host_add_companion_request_end_test_empty_capability_list() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_empty_capability_list start");

    // Full-success end path: key nego reply decrypt + token issue encrypt + fwk reply sign.
    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));
    mock_set_misc_manager();
    mock_set_time_keeper();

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
    let added_companion_devices = mock_companion_device_db_manager.added_companion_devices();
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    request.acl = AuthCapabilityLevel::Acl2;

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        &[],
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Ok(()));
    // Empty intersection is persisted as an empty selection and returned for the Companion image.
    assert_eq!(added_companion_devices.borrow().len(), 1);
    assert!(added_companion_devices.borrow()[0].enrolled_capability_list.is_empty());
    assert_eq!(output.enrolled_capability_list.len, 0);
}

// A proper subset (order-insensitive, duplicates ignored) passes and the persisted value
// is the canonicalized intersection.
#[test]
fn host_add_companion_request_end_test_capability_strict_subset_passes() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_capability_strict_subset_passes start");

    // Full-success end path: key nego reply decrypt + token issue encrypt + fwk reply sign.
    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));
    mock_set_misc_manager();
    mock_set_time_keeper();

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
    let added_companion_devices = mock_companion_device_db_manager.added_companion_devices();
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    request.acl = AuthCapabilityLevel::Acl2;

    // Unordered subset of the offer with a duplicate entry.
    let negotiated = [Capability::TokenAuth as u16, Capability::DelegateAuth as u16, Capability::TokenAuth as u16];
    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        &negotiated,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Ok(()));
    // Canonicalized intersection: sorted, deduplicated; persisted and returned in lockstep.
    assert_eq!(added_companion_devices.borrow().len(), 1);
    assert_eq!(
        added_companion_devices.borrow()[0].enrolled_capability_list,
        vec![Capability::DelegateAuth as u16, Capability::TokenAuth as u16]
    );
    assert_eq!(
        output.enrolled_capability_list.data[..output.enrolled_capability_list.len as usize],
        [Capability::DelegateAuth as u16, Capability::TokenAuth as u16][..]
    );
}

// The capability attribute is mandatory: a reply without it fails to decode.
#[test]
fn host_add_companion_request_end_test_capability_absent_fails() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_capability_absent_fails start");

    mock_set_crypto_engine();
    mock_set_misc_manager();
    mock_set_time_keeper();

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

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    request.acl = AuthCapabilityLevel::Acl2;

    let sec_message = create_begin_add_host_binding_reply_without_capability(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

// Replies across processor types must agree on the negotiated capability set. Only
// ProcessorType::Default exists today, so the "earlier processor already negotiated"
// state is seeded directly.
#[test]
fn host_add_companion_request_end_test_capability_diverges_across_processor_types() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_capability_diverges_across_processor_types start");

    mock_set_crypto_engine();

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    // Simulate what an earlier processor type already negotiated.
    request.negotiated_capability_list = Some(vec![Capability::DelegateAuth as u16]);

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        &[Capability::TokenAuth as u16],
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::CapabilityNegotiationFailed));
}

#[test]
fn host_add_companion_request_end_test_secure_random_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_secure_random_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];

    mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Err(ErrorCode::GeneralError));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_add_companion_request_end_test_get_rtc_time_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_get_rtc_time_fail start");

    mock_set_crypto_engine();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_generate_unique_template_id().returning(|| Ok(TemplateId(123)));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Err(ErrorCode::GeneralError));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    request.acl = AuthCapabilityLevel::Acl0;

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_add_companion_request_end_test_add_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_add_fail start");

    // Full-success end path: key nego reply decrypt + token issue encrypt + fwk reply sign.
    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));
    mock_set_misc_manager();
    mock_set_time_keeper();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_generate_unique_template_id().returning(|| Ok(TemplateId(123)));
    mock_companion_device_db_manager.expect_add().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    request.acl = AuthCapabilityLevel::Acl2;

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_add_companion_request_end_test_add_token_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_add_token_fail start");

    // Full-success end path: key nego reply decrypt + token issue encrypt + fwk reply sign.
    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));
    mock_set_misc_manager();
    mock_set_time_keeper();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_generate_unique_template_id().returning(|| Ok(TemplateId(123)));
    mock_companion_device_db_manager.expect_add().returning(|| Ok(()));
    mock_companion_device_db_manager.expect_remove().returning(|| Ok(create_mock_companion_device()));
    mock_companion_device_db_manager.expect_set_token().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    request.acl = AuthCapabilityLevel::Acl2;

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_add_companion_request_end_test_fwk_message_encode_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_fwk_message_encode_fail start");

    // Full-success end path: key nego reply decrypt + token issue encrypt + fwk reply sign.
    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));
    mock_set_misc_manager();
    mock_set_time_keeper();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_generate_unique_template_id().returning(|| Ok(TemplateId(123)));
    mock_companion_device_db_manager.expect_add().returning(|| Ok(()));
    mock_companion_device_db_manager.expect_remove().returning(|| Ok(create_mock_companion_device()));
    mock_companion_device_db_manager.expect_set_token().returning(|| Ok(()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    // The fwk reply is signed via MiscManager; a sign failure fails end().
    let mut mock_misc_manager = MockMiscManager::new();
    mock_misc_manager.expect_sign_with_local_pri_key().returning(|_| Err(ErrorCode::GeneralError));
    MiscManagerRegistry::set(Box::new(mock_misc_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    request.acl = AuthCapabilityLevel::Acl2;

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_add_companion_request_end_test_get_session_key_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_get_session_key_fail start");

    mock_set_crypto_engine();
    mock_set_time_keeper();
    mock_set_misc_manager();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device()));
    mock_companion_device_db_manager.expect_generate_unique_template_id().returning(|| Ok(TemplateId(123)));
    mock_companion_device_db_manager.expect_add().returning(|| Ok(()));
    mock_companion_device_db_manager.expect_remove().returning(|| Ok(create_mock_companion_device()));
    mock_companion_device_db_manager.expect_set_token().returning(|| Ok(()));
    mock_companion_device_db_manager.expect_read_sk().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    request.acl = AuthCapabilityLevel::Acl2;

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_add_companion_request_end_test_encrypt_issue_token_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_encrypt_issue_token_fail start");

    mock_set_time_keeper();
    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|_, _| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device()));
    mock_companion_device_db_manager.expect_generate_unique_template_id().returning(|| Ok(TemplateId(123)));
    mock_companion_device_db_manager.expect_add().returning(|| Ok(()));
    mock_companion_device_db_manager.expect_remove().returning(|| Ok(create_mock_companion_device()));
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

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    request.acl = AuthCapabilityLevel::Acl2;

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn host_add_companion_request_end_test_higher_version_companion_accepted() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_higher_version_companion_accepted start");

    mock_set_crypto_engine();
    mock_set_time_keeper();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    // A distinctive error code proves the flow got past list verification and reached
    // template-id generation instead of failing earlier with GeneralError.
    mock_companion_device_db_manager.expect_generate_unique_template_id().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    request.acl = AuthCapabilityLevel::Acl2;

    // The companion advertises a newer protocol on top of the negotiated one (accepted: the
    // check only requires the selected version); the selected capability list is the announced set
    // intersected with our own offer.
    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1, HIGHER_PROTOCOL_VERSION],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    // NotFound is the distinctive probe from generate_unique_template_id: reaching it proves the
    // higher-version lists passed verification.
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn host_add_companion_request_end_test_capability_echo_subset_persists_intersection() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_capability_echo_subset_persists_intersection start");

    const TEMPLATE_ID: u64 = 123;
    const COMPANION_USER_ID: i32 = 100;

    mock_set_time_keeper();
    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine
        .expect_aes_gcm_encrypt()
        .returning(|bytes, _| Ok(AesGcmResult::new(bytes.to_vec(), [0u8; AES_GCM_TAG_SIZE])));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    let added_companion_devices = mock_companion_device_db_manager.added_companion_devices();
    let companion_devices_for_read = added_companion_devices.clone();
    mock_companion_device_db_manager.expect_generate_unique_template_id().returning(|| Ok(TemplateId::from(TEMPLATE_ID)));
    mock_companion_device_db_manager.expect_add().returning(|| Ok(()));
    mock_companion_device_db_manager.expect_set_token().returning(|| Ok(()));
    mock_companion_device_db_manager
        .expect_get()
        .returning(move || companion_devices_for_read.borrow().last().cloned().ok_or(ErrorCode::NotFound));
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

    let input = HostGetInitKeyNegotiationInputFfi {
        request_id: 1,
        secure_protocol_id: SecureProtocolId::Default as u16,
        selected_protocol_id: 1,
    };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", COMPANION_USER_ID);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    request.acl = AuthCapabilityLevel::Acl2;

    // Discovery offered all capabilities, but the authenticated reply grants only token auth.
    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        COMPANION_USER_ID,
        &[PROTOCOL_VERSION_1],
        &[Capability::TokenAuth as u16],
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
        request_id: 1,
        companion_status: PersistedCompanionStatusFfi {
            enrolled_protocol_id: PROTOCOL_VERSION_1,
            ..Default::default()
        },
        secure_protocol_id: SecureProtocolId::Default as u16,
        supported_business_ids: Int32Array64Ffi::default(),
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndAddCompanionOutputFfi::default();
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Ok(()));
    assert_eq!(added_companion_devices.borrow().len(), 1);
    let persisted_companion_device = added_companion_devices.borrow()[0].clone();
    assert_eq!(persisted_companion_device.template_id, TemplateId::from(TEMPLATE_ID));
    // The processor type backs ACL3, so the derived device tier is ATL4.
    assert_eq!(output.max_atl, AuthTrustLevel::Atl4 as i32);
    assert_eq!(output.template_id, TemplateId::from(TEMPLATE_ID));
    assert!(!output.fwk_result_message.as_slice().unwrap().is_empty());
    assert!(!output.sec_message.as_slice().unwrap().is_empty());

    // Authorization must use the written row even after the enrollment request is gone.
    drop(request);
    let mut reloaded_db_manager = MockCompanionDeviceDbManager::new();
    reloaded_db_manager.expect_get().returning(move || Ok(persisted_companion_device.clone()));
    CompanionDeviceDbManagerRegistry::set(Box::new(reloaded_db_manager));
}

// Multi-processor max: the device tier is the strongest tier any processor can back; an empty
// capability list falls back to ATL0.
#[test]
fn max_atl_aggregates_over_processors_test() {
    let _guard = ut_registry_guard!();
    log_i!("max_atl_aggregates_over_processors_test start");

    let capabilities = vec![
        ProcessorInfo {
            processor_type: ProcessorType::Default,
            esl: ExecutorSecurityLevel::Esl1,
            track_ability_level: TrackAbilityLevel::default(),
        },
        ProcessorInfo {
            processor_type: ProcessorType::Default,
            esl: ExecutorSecurityLevel::Esl3,
            track_ability_level: TrackAbilityLevel::default(),
        },
    ];
    assert_eq!(max_atl_from_processor_infos(&capabilities), AuthTrustLevel::Atl4);
    assert_eq!(max_atl_from_processor_infos(&[]), AuthTrustLevel::Atl0);
}

// The enrolled device tier is capability-derived: max over processors of
// get_atl(processor_type.acl(), esl) — ACL comes from the processor type, the ESL from the
// SecBeginAddHostBindingReplyPlain announcement. The token axis travels separately as output.token_auth_atl.
#[test]
fn host_add_companion_request_end_test_device_row_tier_from_processor_type_acl() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_device_row_tier_from_esl_acl start");

    const TEMPLATE_ID: u64 = 123;
    const COMPANION_USER_ID: i32 = 100;

    mock_set_time_keeper();
    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine
        .expect_aes_gcm_encrypt()
        .returning(|bytes, _| Ok(AesGcmResult::new(bytes.to_vec(), [0u8; AES_GCM_TAG_SIZE])));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    let added_companion_devices = mock_companion_device_db_manager.added_companion_devices();
    mock_companion_device_db_manager.expect_generate_unique_template_id().returning(|| Ok(TemplateId::from(TEMPLATE_ID)));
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

    let run_end = |esl: i32| -> (Result<(), ErrorCode>, Option<CompanionDevice>, HostEndAddCompanionOutputFfi) {
        let input = HostGetInitKeyNegotiationInputFfi {
            request_id: 1,
            secure_protocol_id: SecureProtocolId::Default as u16,
            selected_protocol_id: 1,
        };
        let mut request = HostAddCompanionRequest::new(&input).unwrap();
        request.add_companion_param.companion_device_key = create_device_key("companion_device", COMPANION_USER_ID);
        request.key_negotiation_param.push(create_key_negotiation_param());
        request.host_capability_list = ALL_CAPABILITIES.to_vec();
        request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];

        let sec_message = create_valid_begin_add_host_binding_reply(
            "companion_device",
            COMPANION_USER_ID,
            &[PROTOCOL_VERSION_1],
            &[Capability::TokenAuth as u16],
            esl,
        );
        let end_input = HostEndAddCompanionInputFfi {
            request_id: 1,
            companion_status: PersistedCompanionStatusFfi {
                enrolled_protocol_id: PROTOCOL_VERSION_1,
                ..Default::default()
            },
            secure_protocol_id: SecureProtocolId::Default as u16,
            supported_business_ids: Int32Array64Ffi::default(),
            sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
        };
        let mut output = HostEndAddCompanionOutputFfi::default();
        let result = request.end(RequestParam::HostEndAddCompanion(&end_input, &mut output));
        let persisted = added_companion_devices.borrow().last().cloned();
        (result, persisted, output)
    };

    // Processor type backs Acl3, esl2 announcement: ATL4.
    let (result, _, output) = run_end(ExecutorSecurityLevel::Esl2 as i32);
    assert_eq!(result, Ok(()));
    assert_eq!(output.max_atl, AuthTrustLevel::Atl4 as i32);
    assert_eq!(output.token_auth_atl, AuthTrustLevel::Atl0 as i32);

    // Processor type backs Acl3, esl1 announcement: ATL2.
    let (result, _, output) = run_end(ExecutorSecurityLevel::Esl1 as i32);
    assert_eq!(result, Ok(()));
    assert_eq!(output.max_atl, AuthTrustLevel::Atl2 as i32);
}

#[test]
fn host_add_companion_request_begin_test_selected_algorithm_not_offered() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_selected_algorithm_not_offered start");

    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let fwk_message = create_valid_fwk_enroll_message(1, AuthTrustLevel::Atl2 as i32);
    let reply = SecInitKeyNegotiationReply {
        selected_algorithms: SelectedAlgorithms {
            ka_algorithm: UNOFFERED_ALGORITHM,
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
            binding_signature_algorithm: None,
        },
        challenge: 0,
        pub_key: vec![1u8, 2, 3, 4, 5],
    };
    let sec_message = reply.encode(ProcessorType::Default).unwrap();
    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::AlgorithmNegotiationFailed));
}

#[test]
fn host_add_companion_request_end_test_empty_reply_protocol_list_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_empty_reply_protocol_list_rejected start");

    mock_set_crypto_engine();

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];

    // A higher-version or degenerate companion replying with no protocol at all must be rejected;
    // the host's expected list can never be covered by an empty offer.
    let sec_message =
        create_valid_begin_add_host_binding_reply("companion_device", 100, &[], ALL_CAPABILITIES, ExecutorSecurityLevel::Esl2 as i32);
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::ProtocolNegotiationFailed));
}

// ===================== protocol V2 binding-signature tests =====================

fn create_begin_add_host_binding_reply_with_encrypt_data(encrypt_data: Vec<u8>) -> Vec<u8> {
    let reply =
        SecBeginAddHostBindingReply { challenge: 0, tag: [2u8; AES_GCM_TAG_SIZE], iv: [3u8; AES_GCM_IV_SIZE], encrypt_data };
    reply.encode(ProcessorType::Default).unwrap()
}

fn create_init_key_negotiation_reply_with_binding_signature_selection(binding_signature_algorithm: Option<u16>) -> Vec<u8> {
    let reply = SecInitKeyNegotiationReply {
        selected_algorithms: SelectedAlgorithms {
            ka_algorithm: KaAlgoType::X25519 as u16,
            kdf_algorithm: 1,
            aead_algorithm: 1,
            mac_algorithm: 1,
            binding_signature_algorithm,
        },
        challenge: 0,
        pub_key: vec![1u8, 2, 3, 4, 5],
    };
    reply.encode(ProcessorType::Default).unwrap()
}

fn create_binding_signature_key_pair() -> KeyPair {
    // 65B SEC1 uncompressed P-256 point: 0x04 prefix followed by X and Y coordinates.
    let mut pub_key = vec![0x04u8];
    pub_key.extend([7u8; BINDING_SIGNATURE_PUB_KEY_LEN - 1]);
    KeyPair { pub_key, pri_key: vec![8u8; BINDING_SIGNATURE_PRI_KEY_LEN].into() }
}

// Per-section snapshot after adopting the companion's binding-signature selection: the reply
// decode carries it on every section (and the request-level summary).
fn create_binding_signature_key_negotiation_param() -> KeyNegotiationParam {
    let mut param = create_key_negotiation_param();
    param.selected_algorithms.binding_signature_algorithm = Some(P256);
    param
}

fn create_begin_add_host_binding_reply_with_binding_signature(
    device_id: &str,
    user_id: i32,
    protocol: &[u16],
    capability: &[u16],
    esl: i32,
) -> Vec<u8> {
    create_begin_add_host_binding_reply_with_selected_algorithms(
        device_id,
        user_id,
        protocol,
        capability,
        esl,
        // The 0x0302 reply restates the binding-signature selection like the four roles.
        SelectedAlgorithms {
            ka_algorithm: KaAlgoType::X25519 as u16,
            kdf_algorithm: KdfAlgoType::HkdfSha256 as u16,
            aead_algorithm: AeadAlgoType::Aes256Gcm as u16,
            mac_algorithm: MacAlgoType::HmacSha256 as u16,
            binding_signature_algorithm: Some(P256),
        },
    )
}

// Injects a mismatched algorithm restatement into the encrypted reply payload by hand to
// prove the host rejects any value that disagrees with the adopted selection.
fn create_begin_add_host_binding_reply_with_foreign_alg_attribute(
    device_id: &str,
    user_id: i32,
    protocol: &[u16],
    capability: &[u16],
    esl: i32,
    alg_id: u16,
) -> Vec<u8> {
    let reply = SecBeginAddHostBindingReply::decode(
        &create_begin_add_host_binding_reply_with_binding_signature(device_id, user_id, protocol, capability, esl),
        ProcessorType::Default,
    )
    .unwrap();
    let mut attribute = Attribute::try_from_bytes(&reply.encrypt_data).unwrap();
    attribute.set_u16(AttributeKey::AttrBindingSignatureAlgoId, alg_id);
    create_begin_add_host_binding_reply_with_encrypt_data(attribute.to_bytes().unwrap())
}

#[test]
fn host_add_companion_request_prepare_test_binding_signature_algorithm_list() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_prepare_test_binding_signature_algorithm_list start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let enable_input =
        HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 2 };
    let mut enable_request = HostAddCompanionRequest::new(&enable_input).unwrap();
    let mut enable_output = HostGetInitKeyNegotiationOutputFfi::default();
    let param = RequestParam::HostGetInitKeyNegotiation(&enable_input, &mut enable_output);
    let result = enable_request.prepare(param);
    assert!(result.is_ok());
    let enable_wire =
        SecInitKeyNegotiationRequest::decode(&enable_output.sec_message.to_vec().unwrap(), ProcessorType::Default).unwrap();
    assert_eq!(enable_wire.binding_signature_algorithm_list, vec![P256]);

    let disable_input =
        HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };
    let mut disable_request = HostAddCompanionRequest::new(&disable_input).unwrap();
    let mut disable_output = HostGetInitKeyNegotiationOutputFfi::default();
    let param = RequestParam::HostGetInitKeyNegotiation(&disable_input, &mut disable_output);
    let result = disable_request.prepare(param);
    assert!(result.is_ok());
    let disable_wire =
        SecInitKeyNegotiationRequest::decode(&disable_output.sec_message.to_vec().unwrap(), ProcessorType::Default).unwrap();
    assert!(disable_wire.binding_signature_algorithm_list.is_empty());
}

#[test]
fn host_add_companion_request_begin_test_binding_signature_adopt_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_binding_signature_adopt_success start");

    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_p256_key_pair().returning(|| Ok(create_binding_signature_key_pair()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine
        .expect_aes_gcm_encrypt()
        .returning(|_, _| Ok(AesGcmResult { ciphertext: Vec::new(), authentication_tag: [0u8; 16] }));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 2 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let fwk_message = create_valid_fwk_enroll_message(1, AuthTrustLevel::Atl2 as i32);
    let sec_message = create_init_key_negotiation_reply_with_binding_signature_selection(Some(P256));
    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    let result = request.begin(param);
    assert!(result.is_ok());
    assert_eq!(request.selected_algorithms.binding_signature_algorithm, Some(P256));
    let key_pair = request.binding_signature_key_pair.unwrap();
    assert_eq!(key_pair.pub_key.len(), BINDING_SIGNATURE_PUB_KEY_LEN);
    assert_eq!(key_pair.pub_key[0], 0x04);
    assert!(key_pair.pri_key.as_slice() == [8u8; BINDING_SIGNATURE_PRI_KEY_LEN]);
}

// The companion could never honestly select a value outside the shared support table; the
// decode-level membership check rejects it before the adoption (tampered or bogus reply).
#[test]
fn host_add_companion_request_begin_test_binding_signature_selection_not_supported_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_binding_signature_selection_not_supported_rejected start");

    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 2 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let fwk_message = create_valid_fwk_enroll_message(1, AuthTrustLevel::Atl2 as i32);
    let sec_message = create_init_key_negotiation_reply_with_binding_signature_selection(Some(P256 + 1));
    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::AlgorithmNegotiationFailed));
}

// A stripped 0x0301 reply (binding-signature attribute missing) decodes to None; an enabled
// host must reject it — this is the silent-downgrade guard for the "companion selects, host
// verifies" mode (the single-algorithm shape of the recalc row: a stripped plaintext host list
// makes the companion honestly select none, which fails here).
#[test]
fn host_add_companion_request_begin_test_binding_signature_selection_absent_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_binding_signature_selection_absent_rejected start");

    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 2 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let fwk_message = create_valid_fwk_enroll_message(1, AuthTrustLevel::Atl2 as i32);
    let sec_message = create_init_key_negotiation_reply_with_binding_signature_selection(None);
    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    assert_eq!(request.begin(param), Err(ErrorCode::AlgorithmNegotiationFailed));
}

// An explicit wire 0 decodes to Some(0), distinct from absence: 0 is never a table member, so
// the decode-level membership validation rejects it before adoption (same terminal error as
// absence, independent log signature).
#[test]
fn host_add_companion_request_begin_test_binding_signature_explicit_zero_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_binding_signature_explicit_zero_rejected start");

    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 2 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let fwk_message = create_valid_fwk_enroll_message(1, AuthTrustLevel::Atl2 as i32);
    let sec_message = create_init_key_negotiation_reply_with_binding_signature_selection(Some(0));
    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    assert_eq!(request.begin(param), Err(ErrorCode::AlgorithmNegotiationFailed));
}

// Mirror of the disabled-host branch: a host with the axis disabled sent no list at 0x0301,
// so the companion must select none — a carried selection is a protocol violation.
#[test]
fn host_add_companion_request_begin_test_binding_signature_disabled_selection_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_binding_signature_disabled_selection_rejected start");

    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let fwk_message = create_valid_fwk_enroll_message(1, AuthTrustLevel::Atl2 as i32);
    let sec_message = create_init_key_negotiation_reply_with_binding_signature_selection(Some(P256));
    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    assert_eq!(request.begin(param), Err(ErrorCode::AlgorithmNegotiationFailed));
}

#[test]
fn host_add_companion_request_begin_test_binding_signature_generate_key_pair_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_begin_test_binding_signature_generate_key_pair_fail start");

    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_generate_p256_key_pair().returning(|| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 2 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    let fwk_message = create_valid_fwk_enroll_message(1, AuthTrustLevel::Atl2 as i32);
    let sec_message = create_init_key_negotiation_reply_with_binding_signature_selection(Some(P256));
    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list: create_host_protocol_id_list_ffi(),
        sec_message: DataArray20000Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

// The 0x0302 encrypted reply restates the binding-signature selection; a restated value that
// disagrees with the adopted selection fails the enroll (first comparison of the machinery).
#[test]
fn host_add_companion_request_end_test_binding_signature_reply_restatement_mismatch_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_binding_signature_reply_restatement_mismatch_rejected start");

    mock_set_time_keeper();
    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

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
    mock_companion_device_db_manager.expect_write_binding_signature_key().returning(|| Ok(()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 2 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_binding_signature_key_negotiation_param());
    request.acl = AuthCapabilityLevel::Acl2;
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_2];
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.selected_algorithms.binding_signature_algorithm = Some(P256);
    request.binding_signature_key_pair = Some(create_binding_signature_key_pair());

    // The reply restates a value that disagrees with the adopted selection.
    let sec_message = create_begin_add_host_binding_reply_with_foreign_alg_attribute(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_2],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
        P256 + 1,
    );
    let end_input = HostEndAddCompanionInputFfi {
        request_id: 1,
        companion_status: PersistedCompanionStatusFfi {
            enrolled_protocol_id: PROTOCOL_VERSION_2,
            ..Default::default()
        },
        secure_protocol_id: 1,
        supported_business_ids: Int32Array64Ffi::default(),
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndAddCompanionOutputFfi::default();
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    assert_eq!(request.end(param), Err(ErrorCode::AlgorithmNegotiationFailed));
}

#[test]
fn host_add_companion_request_end_test_binding_signature_store_key_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_binding_signature_store_key_success start");

    mock_set_time_keeper();
    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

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
    mock_companion_device_db_manager.expect_write_binding_signature_key().returning(|| Ok(()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 2 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_binding_signature_key_negotiation_param());
    request.acl = AuthCapabilityLevel::Acl2;
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_2];
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.selected_algorithms.binding_signature_algorithm = Some(P256);
    request.binding_signature_key_pair = Some(create_binding_signature_key_pair());

    let sec_message = create_begin_add_host_binding_reply_with_binding_signature(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_2],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
        request_id: 1,
        companion_status: PersistedCompanionStatusFfi {
            enrolled_protocol_id: PROTOCOL_VERSION_2,
            ..Default::default()
        },
        secure_protocol_id: 1,
        supported_business_ids: Int32Array64Ffi::default(),
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndAddCompanionOutputFfi::default();
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert!(result.is_ok());
}

// The binding signature key is stored in the same add wave as the template and SK rows:
// a failing wave fails the enrollment with no device record left behind.
#[test]
fn host_add_companion_request_end_test_binding_signature_store_key_fail() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_binding_signature_store_key_fail start");

    mock_set_time_keeper();
    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_generate_unique_template_id().returning(|| Ok(TemplateId(123)));
    mock_companion_device_db_manager.expect_add().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 2 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_binding_signature_key_negotiation_param());
    request.acl = AuthCapabilityLevel::Acl2;
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_2];
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.selected_algorithms.binding_signature_algorithm = Some(P256);
    request.binding_signature_key_pair = Some(create_binding_signature_key_pair());

    let sec_message = create_begin_add_host_binding_reply_with_binding_signature(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_2],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
        request_id: 1,
        companion_status: PersistedCompanionStatusFfi {
            enrolled_protocol_id: PROTOCOL_VERSION_2,
            ..Default::default()
        },
        secure_protocol_id: 1,
        supported_business_ids: Int32Array64Ffi::default(),
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndAddCompanionOutputFfi::default();
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

// A V1 enrollment (binding signature disabled) succeeds without a binding signature key pair.
#[test]
fn host_add_companion_request_end_test_v1_add_companion_succeeds() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_v1_add_companion_succeeds start");

    mock_set_time_keeper();
    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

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

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.acl = AuthCapabilityLevel::Acl2;
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    request.host_capability_list = ALL_CAPABILITIES.to_vec();

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert!(result.is_ok());
}

#[test]
fn host_add_companion_request_end_test_binding_signature_key_length_invalid() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_binding_signature_key_length_invalid start");

    mock_set_time_keeper();
    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_generate_unique_template_id().returning(|| Ok(TemplateId(123)));
    mock_companion_device_db_manager.expect_add().returning(|| Ok(()));
    mock_companion_device_db_manager.expect_remove().returning(|| Ok(create_mock_companion_device()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 2 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_binding_signature_key_negotiation_param());
    request.acl = AuthCapabilityLevel::Acl2;
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_2];
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.selected_algorithms.binding_signature_algorithm = Some(P256);
    // Mock key pair lengths do not match the binding-signature algorithm's key sizes.
    request.binding_signature_key_pair = Some(create_mock_key_pair());

    let sec_message = create_begin_add_host_binding_reply_with_binding_signature(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_2],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
        request_id: 1,
        companion_status: PersistedCompanionStatusFfi {
            enrolled_protocol_id: PROTOCOL_VERSION_2,
            ..Default::default()
        },
        secure_protocol_id: 1,
        supported_business_ids: Int32Array64Ffi::default(),
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndAddCompanionOutputFfi::default();
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

// Full V2 chain: the 0x0301 reply and the 0x0302 encrypted echo both carry the
// binding-signature selection; the enroll must succeed and persist a V2 device row
// together with the sign key pair. Before the binding-signature axis was excluded from
// the recomputed expectation this configuration always failed with 20015.
#[test]
fn host_add_companion_request_end_test_binding_signature_v2_full_chain_success() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_binding_signature_v2_full_chain_success start");

    mock_set_time_keeper();
    mock_set_misc_manager();

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    mock_crypto_engine.expect_ed25519_verify().returning(|_, _| Ok(()));
    mock_crypto_engine.expect_generate_p256_key_pair().returning(|| Ok(create_binding_signature_key_pair()));
    mock_crypto_engine.expect_generate_x25519_key_pair().returning(|| Ok(create_mock_key_pair()));
    mock_crypto_engine.expect_x25519_ecdh().returning(|| Ok([0u8; SHARE_KEY_LEN].to_vec()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    let added_companion_devices = mock_companion_device_db_manager.added_companion_devices();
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
    mock_companion_device_db_manager.expect_write_binding_signature_key().returning(|| Ok(()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 2 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();

    // begin(): real 0x0301 decode, binding-signature negotiation and binding-request encode.
    let fwk_message = create_valid_fwk_enroll_message(1, AuthTrustLevel::Atl2 as i32);
    let init_key_negotiation_reply = create_init_key_negotiation_reply_with_binding_signature_selection(Some(P256));
    let mut host_protocol_id_list = create_host_protocol_id_list_ffi();
    host_protocol_id_list.data[0] = PROTOCOL_VERSION_2;
    let begin_input = HostBeginAddCompanionInputFfi {
        request_id: 1,
        schedule_id: 1,
        host_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        companion_device_key: DeviceKeyFfi { device_id_type: 1, ..Default::default() },
        fwk_message: DataArray1024Ffi::try_from(&fwk_message).unwrap(),
        secure_protocol_id: 1,
        host_capability_list: Uint16Array64Ffi::default(),
        host_protocol_id_list,
        sec_message: DataArray20000Ffi::try_from(init_key_negotiation_reply).unwrap(),
    };

    let mut begin_output = HostBeginAddCompanionOutputFfi::default();
    let param = RequestParam::HostBeginAddCompanion(&begin_input, &mut begin_output);
    assert!(request.begin(param).is_ok());
    assert_eq!(request.selected_algorithms.binding_signature_algorithm, Some(P256));

    // end(): the 0x0302 encrypted payload echoes the same selection.
    let sec_message = create_begin_add_host_binding_reply_with_binding_signature(
        "",
        0,
        &[PROTOCOL_VERSION_2],
        &[],
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
        request_id: 1,
        companion_status: PersistedCompanionStatusFfi {
            enrolled_protocol_id: PROTOCOL_VERSION_2,
            ..Default::default()
        },
        secure_protocol_id: 1,
        supported_business_ids: Int32Array64Ffi::default(),
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndAddCompanionOutputFfi::default();
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    assert!(request.end(param).is_ok());
    assert_eq!(added_companion_devices.borrow().len(), 1);
    assert_eq!(added_companion_devices.borrow()[0].enrolled_protocol_id, PROTOCOL_VERSION_2);
    let binding_signature_key_pair = request.binding_signature_key_pair.as_ref().unwrap();
    assert_eq!(binding_signature_key_pair.pri_key.len(), BINDING_SIGNATURE_PRI_KEY_LEN);
}

// A V2 protocol with the binding-signature axis disabled must not persist a binding that
// could never produce a challenge signature. The NotFound probe proves the failure
// happens before any DB write.
#[test]
fn host_add_companion_request_end_test_v2_protocol_without_binding_signature_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_v2_protocol_without_binding_signature_rejected start");

    mock_set_crypto_engine();
    mock_set_time_keeper();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_generate_unique_template_id().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.acl = AuthCapabilityLevel::Acl2;
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_2];
    request.host_capability_list = ALL_CAPABILITIES.to_vec();

    let sec_message = create_valid_begin_add_host_binding_reply(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_2],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
        request_id: 1,
        companion_status: PersistedCompanionStatusFfi {
            enrolled_protocol_id: PROTOCOL_VERSION_2,
            ..Default::default()
        },
        secure_protocol_id: 1,
        supported_business_ids: Int32Array64Ffi::default(),
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = HostEndAddCompanionOutputFfi::default();
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::AlgorithmNegotiationFailed));
}

// Mirror invariant: a V1 binding never carries a sign key pair.
#[test]
fn host_add_companion_request_end_test_v1_protocol_with_binding_signature_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_v1_protocol_with_binding_signature_rejected start");

    mock_set_crypto_engine();
    mock_set_time_keeper();

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_generate_unique_template_id().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 2 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_binding_signature_key_negotiation_param());
    request.acl = AuthCapabilityLevel::Acl2;
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.selected_algorithms.binding_signature_algorithm = Some(P256);
    request.binding_signature_key_pair = Some(create_binding_signature_key_pair());

    let sec_message = create_begin_add_host_binding_reply_with_binding_signature(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::AlgorithmNegotiationFailed));
}

// The selected-algorithms verification is not gated on the protocol version: a V1-binding
// companion that restates a selected algorithm disagreeing with the plaintext key nego reply
// fails with 20015 like its V2 counterpart.
#[test]
fn host_add_companion_request_end_test_v1_selected_algorithms_mismatch_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_v1_selected_algorithms_mismatch_rejected start");

    mock_set_crypto_engine();

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];

    let sec_message = create_begin_add_host_binding_reply_with_selected_algorithms(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
        SelectedAlgorithms {
            ka_algorithm: UNOFFERED_ALGORITHM,
            kdf_algorithm: KdfAlgoType::HkdfSha256 as u16,
            aead_algorithm: AeadAlgoType::Aes256Gcm as u16,
            mac_algorithm: MacAlgoType::HmacSha256 as u16,
            binding_signature_algorithm: None,
        },
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::AlgorithmNegotiationFailed));
}

// The support-set recompute runs for V1 too: a restated companion set with no overlap with the
// host table leaves no candidates and fails with 20015.
#[test]
fn host_add_companion_request_end_test_v1_companion_support_set_without_intersection_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_v1_companion_support_set_without_intersection_rejected start");

    mock_set_crypto_engine();

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];

    let sec_message = create_begin_add_host_binding_reply_with_companion_algorithms(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
        SelectedAlgorithms {
            ka_algorithm: KaAlgoType::X25519 as u16,
            kdf_algorithm: KdfAlgoType::HkdfSha256 as u16,
            aead_algorithm: AeadAlgoType::Aes256Gcm as u16,
            mac_algorithm: MacAlgoType::HmacSha256 as u16,
            binding_signature_algorithm: None,
        },
        crate::common::algorithm::CryptoAlgorithms {
            ka_algorithms: vec![UNOFFERED_ALGORITHM],
            kdf_algorithms: vec![KdfAlgoType::HkdfSha256 as u16],
            aead_algorithms: vec![AeadAlgoType::Aes256Gcm as u16],
            mac_algorithms: vec![MacAlgoType::HmacSha256 as u16],
        },
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::AlgorithmNegotiationFailed));
}

// A V1-binding companion that restates the honest selection over the full support lists passes
// the unconditional verification and the binding completes.
#[test]
fn host_add_companion_request_end_test_v1_restatement_honest_completes() {
    let _guard = ut_registry_guard!();
    log_i!("host_add_companion_request_end_test_v1_restatement_honest_completes start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|data, _| {
        Ok(AesGcmResult { ciphertext: data.to_vec(), authentication_tag: [0u8; AES_GCM_TAG_SIZE] })
    });
    mock_crypto_engine.expect_ed25519_sign().returning(|_, bytes| Ok(bytes.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));
    mock_set_misc_manager();
    mock_set_time_keeper();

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
    let added_companion_devices = mock_companion_device_db_manager.added_companion_devices();
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let input = HostGetInitKeyNegotiationInputFfi { request_id: 1, secure_protocol_id: 1, selected_protocol_id: 1 };

    let mut request = HostAddCompanionRequest::new(&input).unwrap();
    request.add_companion_param.companion_device_key = create_device_key("companion_device", 100);
    request.key_negotiation_param.push(create_key_negotiation_param());
    request.host_capability_list = ALL_CAPABILITIES.to_vec();
    request.host_protocol_id_list = vec![PROTOCOL_VERSION_1];
    request.acl = AuthCapabilityLevel::Acl2;

    let sec_message = create_begin_add_host_binding_reply_with_selected_algorithms(
        "companion_device",
        100,
        &[PROTOCOL_VERSION_1],
        ALL_CAPABILITIES,
        ExecutorSecurityLevel::Esl2 as i32,
        SelectedAlgorithms {
            ka_algorithm: KaAlgoType::X25519 as u16,
            kdf_algorithm: KdfAlgoType::HkdfSha256 as u16,
            aead_algorithm: AeadAlgoType::Aes256Gcm as u16,
            mac_algorithm: MacAlgoType::HmacSha256 as u16,
            binding_signature_algorithm: None,
        },
    );
    let end_input = HostEndAddCompanionInputFfi {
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
    let param = RequestParam::HostEndAddCompanion(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Ok(()));
    assert_eq!(added_companion_devices.borrow().len(), 1);
    assert_eq!(added_companion_devices.borrow()[0].enrolled_protocol_id, PROTOCOL_VERSION_1);
}
