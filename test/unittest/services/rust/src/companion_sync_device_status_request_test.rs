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

const PROTOCOL_VERSION_1: u16 = 1;
const BINDING_ID: i32 = 123;
use crate::common::secret::SecretBox;
use crate::entry::companion_device_auth_ffi::{
    BindingSignatureProofFfi, CompanionProcessCheckInputFfi, CompanionProcessTokenAuthInputFfi, DataArray1024Ffi,
    DataArray32Ffi, Uint16Array64Ffi,
};
use crate::log_i;
use crate::request::sync_device_status::companion_sync_device_status_request::CompanionSyncDeviceStatusRequest;
use crate::traits::crypto_engine::{CryptoEngineRegistry, MockCryptoEngine};
use crate::traits::db_manager::{DeviceKey, HostBinding, HostBindingSk, UserInfo, UserKey};
use crate::traits::host_binding_db_manager::{HostBindingDbManagerRegistry, MockHostBindingDbManager};
use crate::traits::request_manager::{Request, RequestParam};
use crate::ut_registry_guard;
use crate::utils::{Attribute, AttributeKey};
use std::boxed::Box;
use std::sync::{Arc, Mutex};

fn create_mock_host_binding(binding_id: BindingId, secure_protocol_id: u16) -> HostBinding {
    HostBinding {
        device_key: DeviceKey::default(),
        binding_id,
        user_info: UserInfo { user_key: UserKey::default(), user_type: 0 },
        added_time: 0,
        last_used_time: 0,
        enrolled_protocol_id: PROTOCOL_VERSION_1,
        secure_protocol_id,
    }
}

fn create_valid_input(binding_id: BindingId, challenge: u64) -> CompanionProcessCheckInputFfi {
    let mut companion_proof_protocol_id_list = Uint16Array64Ffi::default();
    companion_proof_protocol_id_list.data[0] = PROTOCOL_VERSION_1;
    companion_proof_protocol_id_list.len = 1;

    let mut companion_capability_list = Uint16Array64Ffi::default();
    companion_capability_list.data[0] = 0x01;
    companion_capability_list.data[1] = 0x02;
    companion_capability_list.len = 2;

    CompanionProcessCheckInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id,
        companion_proof_protocol_id_list,
        companion_capability_list,
        secure_protocol_id: 1,
        salt: DataArray32Ffi { data: [1u8; HKDF_SALT_SIZE], len: HKDF_SALT_SIZE as u32 },
        challenge,
    }
}

#[test]
fn companion_sync_device_status_request_new_test_unsupported_secure_protocol_id() {
    let _guard = ut_registry_guard!();
    log_i!("companion_sync_device_status_request_new_test_unsupported_secure_protocol_id start");

    let mut input = create_valid_input(BindingId(123), 0);
    input.secure_protocol_id = 3;
    let result = CompanionSyncDeviceStatusRequest::new(&input);
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}

#[test]
fn companion_sync_device_status_request_new_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_sync_device_status_request_new_test_success start");

    let input = create_valid_input(BindingId(123), 0);
    let result = CompanionSyncDeviceStatusRequest::new(&input);
    assert!(result.is_ok());

    let request = result.unwrap();
    assert_eq!(request.get_request_id(), 0);
    assert_eq!(request.host_challenge, 0);
    assert_eq!(request.companion_proof_protocol_id_list, vec![PROTOCOL_VERSION_1]);
    assert_eq!(request.companion_capability_list, vec![0x01, 0x02]);
}

#[test]
fn companion_sync_device_status_request_new_test_announces_local_capabilities_verbatim() {
    let _guard = ut_registry_guard!();
    log_i!("companion_sync_device_status_request_new_test_announces_local_capabilities_verbatim start");

    let mut input = create_valid_input(BindingId(123), 0);
    input.companion_capability_list = Uint16Array64Ffi::try_from(vec![0x03, 0x02, 0x01, 0x01]).unwrap();

    let request = CompanionSyncDeviceStatusRequest::new(&input).unwrap();
    assert_eq!(request.companion_capability_list, vec![0x03, 0x02, 0x01, 0x01]);
}

#[test]
fn companion_sync_device_status_request_new_test_companion_capability_list_convert_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_sync_device_status_request_new_test_companion_capability_list_convert_fail start");

    let mut companion_capability_list = Uint16Array64Ffi::default();
    companion_capability_list.len = 65;

    let input = CompanionProcessCheckInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        companion_proof_protocol_id_list: Uint16Array64Ffi::default(),
        companion_capability_list,
        secure_protocol_id: 1,
        salt: DataArray32Ffi { data: [1u8; HKDF_SALT_SIZE], len: HKDF_SALT_SIZE as u32 },
        challenge: 0,
    };
    let result = CompanionSyncDeviceStatusRequest::new(&input);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_sync_device_status_request_new_test_capability_value_not_support() {
    let _guard = ut_registry_guard!();
    log_i!("companion_sync_device_status_request_new_test_capability_value_not_support start");

    // Boundary check: a capability value outside the Capability enum is rejected fail-closed.
    let mut input = create_valid_input(BindingId(123), 0);
    input.companion_capability_list = Uint16Array64Ffi::try_from(vec![0x01, 99]).unwrap();

    let result = CompanionSyncDeviceStatusRequest::new(&input);
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}

#[test]
fn companion_sync_device_status_request_new_test_capability_value_invalid_zero() {
    let _guard = ut_registry_guard!();
    log_i!("companion_sync_device_status_request_new_test_capability_value_invalid_zero start");

    // Boundary check: the explicit Invalid(0) capability value is rejected like unknown values.
    let mut input = create_valid_input(BindingId(123), 0);
    input.companion_capability_list = Uint16Array64Ffi::try_from(vec![0x02, 0]).unwrap();

    let result = CompanionSyncDeviceStatusRequest::new(&input);
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}

#[test]
fn companion_sync_device_status_request_prepare_test_not_implemented() {
    let _guard = ut_registry_guard!();
    log_i!("companion_sync_device_status_request_prepare_test_not_implemented start");

    let input = create_valid_input(BindingId(123), 0);
    let mut request = CompanionSyncDeviceStatusRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessCheckOutputFfi::default();
    let param = RequestParam::CompanionProcessCheck(&input, &mut output);
    let result = request.prepare(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_sync_device_status_request_begin_test_wrong_input_type() {
    let _guard = ut_registry_guard!();
    log_i!("companion_sync_device_status_request_begin_test_wrong_input_type start");

    let input = create_valid_input(BindingId(123), 0);
    let mut request = CompanionSyncDeviceStatusRequest::new(&input).unwrap();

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
fn companion_sync_device_status_request_begin_test_encrypt_sec_message_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_sync_device_status_request_begin_test_encrypt_sec_message_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager
        .expect_get_by_binding_id()
        .returning(|| Ok(create_mock_host_binding(BindingId(123), SecureProtocolId::Default as u16)));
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
    mock_crypto_engine.expect_secure_random().returning(|_buf| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = create_valid_input(BindingId(123), 0);
    let mut request = CompanionSyncDeviceStatusRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessCheckOutputFfi::default();
    let param = RequestParam::CompanionProcessCheck(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_sync_device_status_request_begin_test_binding_without_persisted_secure_protocol_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("companion_sync_device_status_request_begin_test_binding_without_persisted_secure_protocol_rejected start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123), 0)));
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
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|_data, _| {
        Ok(crate::traits::crypto_engine::AesGcmResult {
            ciphertext: Vec::new(),
            authentication_tag: [0u8; AES_GCM_TAG_SIZE],
        })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = create_valid_input(BindingId(123), 0);
    let mut request = CompanionSyncDeviceStatusRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessCheckOutputFfi::default();
    let param = RequestParam::CompanionProcessCheck(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}

#[test]
fn companion_sync_device_status_request_begin_test_uses_enrolled_secure_protocol() {
    let _guard = ut_registry_guard!();
    log_i!("companion_sync_device_status_request_begin_test_uses_enrolled_secure_protocol start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    // A new enrollment protocol must not change the framing of an existing binding;
    // an SA input outside SUPPORTED_PROTOCOL_VERSIONS is rejected at the boundary instead.
    mock_host_binding_db_manager
        .expect_get_by_binding_id()
        .returning(|| Ok(create_mock_host_binding(BindingId(123), SecureProtocolId::Default as u16)));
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
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_aes_gcm_encrypt().returning(|_data, _| {
        Ok(crate::traits::crypto_engine::AesGcmResult {
            ciphertext: Vec::new(),
            authentication_tag: [0u8; AES_GCM_TAG_SIZE],
        })
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = create_valid_input(BindingId(123), 0);
    let mut request = CompanionSyncDeviceStatusRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessCheckOutputFfi::default();
    let param = RequestParam::CompanionProcessCheck(&input, &mut output);
    let result = request.begin(param);
    assert!(result.is_ok());
    assert_eq!(request.secure_protocol_id, SecureProtocolId::Default as u16);
}

// The proof's protocol list is whatever the SA handed in. The SA narrows it to the host's offer
// before the call (a legacy host only ever offers VERSION_1); the security layer consults no
// stored list of its own and keeps the binding's version out of it.
#[test]
fn companion_sync_device_status_request_begin_test_proof_carries_input_protocol_list_verbatim() {
    let _guard = ut_registry_guard!();
    log_i!("companion_sync_device_status_request_begin_test_proof_carries_input_protocol_list_verbatim start");

    let proof_protocol_list = |input_list: Vec<u16>| -> Vec<u16> {
        let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
        mock_host_binding_db_manager
            .expect_get_by_binding_id()
            .returning(|| Ok(create_mock_host_binding(BindingId::from(BINDING_ID), SecureProtocolId::Default as u16)));
        mock_host_binding_db_manager.expect_read_sk().returning(|| {
            Ok(HostBindingSk {
                sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
                kdf_algorithm: 1,
                aead_algorithm: 1,
                mac_algorithm: 1,
            })
        });
        HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

        let encrypted = Arc::new(Mutex::new(Vec::new()));
        let mut mock_crypto_engine = MockCryptoEngine::new();
        mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
        mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
        {
            let encrypted = Arc::clone(&encrypted);
            mock_crypto_engine.expect_aes_gcm_encrypt().returning(move |data, _| {
                *encrypted.lock().unwrap() = data.to_vec();
                Ok(crate::traits::crypto_engine::AesGcmResult {
                    ciphertext: Vec::new(),
                    authentication_tag: [0u8; AES_GCM_TAG_SIZE],
                })
            });
        }
        CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

        let mut input = create_valid_input(BindingId::from(BINDING_ID), 0);
        input.companion_proof_protocol_id_list = Uint16Array64Ffi::try_from(input_list).unwrap();
        let mut request = CompanionSyncDeviceStatusRequest::new(&input).unwrap();
        let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessCheckOutputFfi::default();
        assert_eq!(request.begin(RequestParam::CompanionProcessCheck(&input, &mut output)), Ok(()));

        let attribute = Attribute::try_from_bytes(&encrypted.lock().unwrap()).unwrap();
        attribute.get_u16_vec(AttributeKey::AttrProtocolList).unwrap()
    };

    assert_eq!(proof_protocol_list(vec![PROTOCOL_VERSION_1]), vec![PROTOCOL_VERSION_1]);
    assert_eq!(
        proof_protocol_list(vec![PROTOCOL_VERSION_2, PROTOCOL_VERSION_1]),
        vec![PROTOCOL_VERSION_2, PROTOCOL_VERSION_1]
    );
}

#[test]
fn companion_sync_device_status_request_begin_test_get_binding_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_sync_device_status_request_begin_test_get_binding_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Err(ErrorCode::NotFound));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = create_valid_input(BindingId(123), 0);
    let mut request = CompanionSyncDeviceStatusRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessCheckOutputFfi::default();
    let param = RequestParam::CompanionProcessCheck(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn companion_sync_device_status_request_end_test_not_implemented() {
    let _guard = ut_registry_guard!();
    log_i!("companion_sync_device_status_request_end_test_not_implemented start");

    let input = create_valid_input(BindingId(123), 0);
    let mut request = CompanionSyncDeviceStatusRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessCheckOutputFfi::default();
    let param = RequestParam::CompanionProcessCheck(&input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_sync_device_status_request_new_test_salt_len_exceeds_array() {
    let _guard = ut_registry_guard!();
    log_i!("companion_sync_device_status_request_new_test_salt_len_exceeds_array start");

    let mut input = create_valid_input(BindingId(123), 0);
    input.salt.len = (HKDF_SALT_SIZE as u32) + 1;

    let result = CompanionSyncDeviceStatusRequest::new(&input);
    assert_eq!(result, Err(ErrorCode::BadParam));
}
