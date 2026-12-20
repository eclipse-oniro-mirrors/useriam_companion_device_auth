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
    BindingSignatureProofFfi, CompanionProcessCheckInputFfi, CompanionProcessTokenAuthInputFfi, DataArray1024Ffi,
    DataArray32Ffi, Uint16Array64Ffi,
};
use crate::log_i;
use crate::request::common::common_message::SecCommonRequest;
use crate::request::token_auth::companion_token_auth_request::CompanionTokenAuthRequest;
use crate::traits::crypto_engine::{CryptoEngineRegistry, MockCryptoEngine};
use crate::traits::db_manager::{DeviceKey, HostBinding, HostBindingSk, HostBindingToken, UserInfo, UserKey};
use crate::traits::host_binding_db_manager::{HostBindingDbManagerRegistry, MockHostBindingDbManager};
use crate::traits::request_manager::{Request, RequestParam};
use crate::ut_registry_guard;
use crate::utils::{Attribute, AttributeKey};
use std::boxed::Box;

fn create_valid_auth_request_message(challenge: u64) -> Vec<u8> {
    let mut encrypt_attribute = Attribute::new();
    encrypt_attribute.set_u64(AttributeKey::AttrHostChallenge, challenge);

    let encrypt_data = encrypt_attribute.to_bytes().unwrap();
    let salt = [0u8; HKDF_SALT_SIZE];
    let tag = [1u8; AES_GCM_TAG_SIZE];
    let iv = [2u8; AES_GCM_IV_SIZE];

    let request = SecCommonRequest { salt, tag, iv, encrypt_data };
    request.encode(ProcessorType::Default).unwrap()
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
fn companion_token_auth_request_get_request_id_test() {
    let _guard = ut_registry_guard!();
    log_i!("companion_token_auth_request_get_request_id_test start");

    let input = CompanionProcessTokenAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let request = CompanionTokenAuthRequest::new(&input).unwrap();
    assert_eq!(request.get_request_id(), 0);
}

#[test]
fn companion_token_auth_request_prepare_test_not_implemented() {
    let _guard = ut_registry_guard!();
    log_i!("companion_token_auth_request_prepare_test_not_implemented start");

    let input = CompanionProcessTokenAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionTokenAuthRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessTokenAuthOutputFfi::default();
    let param = RequestParam::CompanionProcessTokenAuth(&input, &mut output);
    let result = request.prepare(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_token_auth_request_begin_test_wrong_input_type() {
    let _guard = ut_registry_guard!();
    log_i!("companion_token_auth_request_begin_test_wrong_input_type start");

    let input = CompanionProcessTokenAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionTokenAuthRequest::new(&input).unwrap();

    let wrong_input = CompanionProcessCheckInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        challenge: 0,
        salt: DataArray32Ffi { data: [0u8; HKDF_SALT_SIZE], len: HKDF_SALT_SIZE as u32 },
        companion_proof_protocol_id_list: Uint16Array64Ffi::default(),
        companion_capability_list: Uint16Array64Ffi::default(),
    };

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessCheckOutputFfi::default();
    let param = RequestParam::CompanionProcessCheck(&wrong_input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn companion_token_auth_request_begin_test_get_session_key_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_token_auth_request_begin_test_get_session_key_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding()));
    mock_host_binding_db_manager.expect_read_sk().returning(|| Err(ErrorCode::NotFound));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let sec_message = create_valid_auth_request_message(0);
    let input = CompanionProcessTokenAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut request = CompanionTokenAuthRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessTokenAuthOutputFfi::default();
    let param = RequestParam::CompanionProcessTokenAuth(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn companion_token_auth_request_begin_test_aes_gcm_decrypt_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_token_auth_request_begin_test_aes_gcm_decrypt_fail start");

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

    let sec_message = create_valid_auth_request_message(0);
    let input = CompanionProcessTokenAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut request = CompanionTokenAuthRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessTokenAuthOutputFfi::default();
    let param = RequestParam::CompanionProcessTokenAuth(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_token_auth_request_begin_test_attribute_try_from_bytes_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_token_auth_request_begin_test_attribute_try_from_bytes_fail start");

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
    mock_host_binding_db_manager.expect_read_token().returning(|| {
        Ok(HostBindingToken { token: SecretBox::new([0u8; TOKEN_KEY_LEN]), atl: AuthTrustLevel::Atl3 })
    });
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|_| Ok(Vec::new()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let sec_message = create_valid_auth_request_message(0);
    let input = CompanionProcessTokenAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut request = CompanionTokenAuthRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessTokenAuthOutputFfi::default();
    let param = RequestParam::CompanionProcessTokenAuth(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn companion_token_auth_request_begin_test_get_challenge_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_token_auth_request_begin_test_get_challenge_fail start");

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

    let mut encrypt_attribute = Attribute::new();
    encrypt_attribute.set_i32(AttributeKey::AttrAuthTrustLevel, 30000);

    let encrypt_data = encrypt_attribute.to_bytes().unwrap();
    let salt = [0u8; HKDF_SALT_SIZE];
    let tag = [1u8; AES_GCM_TAG_SIZE];
    let iv = [2u8; AES_GCM_IV_SIZE];

    let request_msg = SecCommonRequest { salt, tag, iv, encrypt_data };
    let sec_message = request_msg.encode(ProcessorType::Default).unwrap();

    let input = CompanionProcessTokenAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut request = CompanionTokenAuthRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessTokenAuthOutputFfi::default();
    let param = RequestParam::CompanionProcessTokenAuth(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_token_auth_request_begin_test_read_token_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_token_auth_request_begin_test_read_token_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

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
    mock_host_binding_db_manager.expect_read_token().returning(|| Err(ErrorCode::NotFound));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let sec_message = create_valid_auth_request_message(0);
    let input = CompanionProcessTokenAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut request = CompanionTokenAuthRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessTokenAuthOutputFfi::default();
    let param = RequestParam::CompanionProcessTokenAuth(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn companion_token_auth_request_begin_test_hmac_sha256_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_token_auth_request_begin_test_hmac_sha256_fail start");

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
    mock_host_binding_db_manager.expect_read_token().returning(|| {
        Ok(HostBindingToken { token: SecretBox::new([0u8; TOKEN_KEY_LEN]), atl: AuthTrustLevel::Atl3 })
    });
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_hkdf().returning(|_, _| Ok(Vec::new()));
    mock_crypto_engine.expect_aes_gcm_decrypt().returning(|ciphertext| Ok(ciphertext.to_vec()));
    mock_crypto_engine.expect_hmac_sha256().returning(|_, _| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let sec_message = create_valid_auth_request_message(0);
    let input = CompanionProcessTokenAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut request = CompanionTokenAuthRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessTokenAuthOutputFfi::default();
    let param = RequestParam::CompanionProcessTokenAuth(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_token_auth_request_end_test_not_implemented() {
    let _guard = ut_registry_guard!();
    log_i!("companion_token_auth_request_end_test_not_implemented start");

    let input = CompanionProcessTokenAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionTokenAuthRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessTokenAuthOutputFfi::default();
    let param = RequestParam::CompanionProcessTokenAuth(&input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_token_auth_request_begin_test_uses_enrolled_secure_protocol() {
    let _guard = ut_registry_guard!();
    log_i!("companion_token_auth_request_begin_test_uses_enrolled_secure_protocol start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| {
        let mut host_binding = create_mock_host_binding();
        host_binding.secure_protocol_id = SecureProtocolId::Default as u16;
        Ok(host_binding)
    });
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionProcessTokenAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionTokenAuthRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessTokenAuthOutputFfi::default();
    let param = RequestParam::CompanionProcessTokenAuth(&input, &mut output);
    let result = request.begin(param);
    assert!(result.is_err());
    assert_eq!(request.secure_protocol_id, SecureProtocolId::Default as u16);
}

#[test]
fn companion_token_auth_request_new_test_unsupported_secure_protocol_id() {
    let _guard = ut_registry_guard!();
    log_i!("companion_token_auth_request_new_test_unsupported_secure_protocol_id start");

    let input = CompanionProcessTokenAuthInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        binding_id: BindingId(123),
        secure_protocol_id: 3,
        sec_message: DataArray1024Ffi::default(),
    };

    let result = CompanionTokenAuthRequest::new(&input);
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}
