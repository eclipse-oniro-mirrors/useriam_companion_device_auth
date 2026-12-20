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
    BindingSignatureProofFfi, CompanionBeginDelegateAuthInputFfi, CompanionEndDelegateAuthInputFfi, DataArray1024Ffi,
};
use crate::log_i;
use crate::request::delegate_auth::companion_delegate_auth_request::CompanionDelegateAuthRequest;
use crate::request::common::common_message::SecCommonRequest;
use crate::traits::crypto_engine::{CryptoEngineRegistry, MockCryptoEngine};
use crate::traits::db_manager::{DeviceKey, HostBinding, HostBindingSk, UserInfo, UserKey};
use crate::traits::host_binding_db_manager::{HostBindingDbManagerRegistry, MockHostBindingDbManager};
use crate::traits::request_manager::{Request, RequestParam};
use crate::ut_registry_guard;
use crate::utils::{Attribute, AttributeKey};
use std::boxed::Box;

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
fn companion_delegate_auth_request_new_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("companion_delegate_auth_request_new_test_success start");

    let input = CompanionBeginDelegateAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let result = CompanionDelegateAuthRequest::new(&input);
    assert!(result.is_ok());

    let request = result.unwrap();
    assert_eq!(request.get_request_id(), 1);
    assert_eq!(request.binding_id, BindingId(123));
    assert_eq!(request.host_challenge, 0);
    assert_eq!(request.atl, AuthTrustLevel::Atl2);
    assert_eq!(request.auth_type, 1);
}

#[test]
fn companion_delegate_auth_request_prepare_test_not_implemented() {
    let _guard = ut_registry_guard!();
    log_i!("companion_delegate_auth_request_prepare_test_not_implemented start");

    let input = CompanionBeginDelegateAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionDelegateAuthRequest::new(&input).unwrap();
    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginDelegateAuthOutputFfi::default();
    let param = RequestParam::CompanionBeginDelegateAuth(&input, &mut output);
    let result = request.prepare(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_delegate_auth_request_begin_test_wrong_input_type() {
    let _guard = ut_registry_guard!();
    log_i!("companion_delegate_auth_request_begin_test_wrong_input_type start");

    let input = CompanionBeginDelegateAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionDelegateAuthRequest::new(&input).unwrap();

    let wrong_input =
        CompanionEndDelegateAuthInputFfi { request_id: 1, result: 0, auth_token: DataArray1024Ffi::default() };

    let mut output = crate::entry::companion_device_auth_ffi::CompanionEndDelegateAuthOutputFfi::default();
    let param = RequestParam::CompanionEndDelegateAuth(&wrong_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn companion_delegate_auth_request_end_test_wrong_input_type() {
    let _guard = ut_registry_guard!();
    log_i!("companion_delegate_auth_request_end_test_wrong_input_type start");

    let input = CompanionBeginDelegateAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionDelegateAuthRequest::new(&input).unwrap();

    let wrong_input = CompanionBeginDelegateAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginDelegateAuthOutputFfi::default();
    let param = RequestParam::CompanionBeginDelegateAuth(&wrong_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn companion_delegate_auth_request_end_test_wrong_auth_token_len() {
    let _guard = ut_registry_guard!();
    log_i!("companion_delegate_auth_request_end_test_wrong_auth_token_len start");

    let input = CompanionBeginDelegateAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionDelegateAuthRequest::new(&input).unwrap();

    let end_input =
        CompanionEndDelegateAuthInputFfi { request_id: 1, result: 0, auth_token: DataArray1024Ffi::default() };

    let mut output = crate::entry::companion_device_auth_ffi::CompanionEndDelegateAuthOutputFfi::default();
    let param = RequestParam::CompanionEndDelegateAuth(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_delegate_auth_request_end_test_fail_result() {
    let _guard = ut_registry_guard!();
    log_i!("companion_delegate_auth_request_end_test_fail_result start");

    let input = CompanionBeginDelegateAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionDelegateAuthRequest::new(&input).unwrap();

    let end_input = CompanionEndDelegateAuthInputFfi {
        request_id: 1,
        result: ErrorCode::Fail as i32,
        auth_token: DataArray1024Ffi::default(),
    };

    let mut output = crate::entry::companion_device_auth_ffi::CompanionEndDelegateAuthOutputFfi::default();
    let param = RequestParam::CompanionEndDelegateAuth(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Ok(()));
    assert_eq!(output.sec_message.len, 0);
}

#[test]
fn parse_begin_sec_message_test_get_session_key_fail() {
    let _guard = ut_registry_guard!();
    log_i!("parse_begin_sec_message_test_get_session_key_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding()));
    mock_host_binding_db_manager.expect_read_sk().returning(|| Err(ErrorCode::NotFound));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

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

    let mut request = CompanionDelegateAuthRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginDelegateAuthOutputFfi::default();
    let param = RequestParam::CompanionBeginDelegateAuth(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn parse_begin_sec_message_test_decrypt_sec_message_fail() {
    let _guard = ut_registry_guard!();
    log_i!("parse_begin_sec_message_test_decrypt_sec_message_fail start");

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
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|_| Err(ErrorCode::GeneralError));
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

    let mut request = CompanionDelegateAuthRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginDelegateAuthOutputFfi::default();
    let param = RequestParam::CompanionBeginDelegateAuth(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn parse_begin_sec_message_test_try_from_bytes_fail() {
    let _guard = ut_registry_guard!();
    log_i!("parse_begin_sec_message_test_try_from_bytes_fail start");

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
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let sec_common_request = SecCommonRequest {
        salt: [0u8; HKDF_SALT_SIZE],
        tag: [0u8; AES_GCM_TAG_SIZE],
        iv: [0u8; AES_GCM_IV_SIZE],
        encrypt_data: Vec::new(),
    };
    let sec_message = sec_common_request.encode(ProcessorType::Default).unwrap();

    let input = CompanionBeginDelegateAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };

    let mut request = CompanionDelegateAuthRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginDelegateAuthOutputFfi::default();
    let param = RequestParam::CompanionBeginDelegateAuth(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn parse_begin_sec_message_test_get_challenge_fail() {
    let _guard = ut_registry_guard!();
    log_i!("parse_begin_sec_message_test_get_challenge_fail start");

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
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut attr = Attribute::new();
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

    let mut request = CompanionDelegateAuthRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginDelegateAuthOutputFfi::default();
    let param = RequestParam::CompanionBeginDelegateAuth(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn parse_begin_sec_message_test_get_atl_fail() {
    let _guard = ut_registry_guard!();
    log_i!("parse_begin_sec_message_test_get_atl_fail start");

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
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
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

    let input = CompanionBeginDelegateAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };

    let mut request = CompanionDelegateAuthRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginDelegateAuthOutputFfi::default();
    let param = RequestParam::CompanionBeginDelegateAuth(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn parse_begin_sec_message_test_atl_try_from_fail() {
    let _guard = ut_registry_guard!();
    log_i!("parse_begin_sec_message_test_atl_try_from_fail start");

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
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut attr = Attribute::new();
    attr.set_u64(AttributeKey::AttrHostChallenge, 0);
    attr.set_i32(AttributeKey::AttrAuthTrustLevel, 99999);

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

    let mut request = CompanionDelegateAuthRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginDelegateAuthOutputFfi::default();
    let param = RequestParam::CompanionBeginDelegateAuth(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_delegate_auth_request_begin_test_uses_enrolled_secure_protocol() {
    let _guard = ut_registry_guard!();
    log_i!("companion_delegate_auth_request_begin_test_uses_enrolled_secure_protocol start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| {
        let mut host_binding = create_mock_host_binding();
        host_binding.secure_protocol_id = SecureProtocolId::Default as u16;
        Ok(host_binding)
    });
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionBeginDelegateAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionDelegateAuthRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionBeginDelegateAuthOutputFfi::default();
    let param = RequestParam::CompanionBeginDelegateAuth(&input, &mut output);
    let result = request.begin(param);
    assert!(result.is_err());
    assert_eq!(request.secure_protocol_id, SecureProtocolId::Default as u16);
}

#[test]
fn companion_delegate_auth_request_new_test_unsupported_secure_protocol_id() {
    let _guard = ut_registry_guard!();
    log_i!("companion_delegate_auth_request_new_test_unsupported_secure_protocol_id start");

    let input = CompanionBeginDelegateAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 3,
        sec_message: DataArray1024Ffi::default(),
    };

    let result = CompanionDelegateAuthRequest::new(&input);
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}
