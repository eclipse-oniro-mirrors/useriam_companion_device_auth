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
    BindingSignatureProofFfi, CompanionPreIssueTokenInputFfi, CompanionProcessIssueTokenInputFfi,
    CompanionProcessTokenAuthInputFfi, DataArray1024Ffi,
};
use crate::log_i;
use crate::request::issue_token::companion_issue_token_request::CompanionIssueTokenRequest;
use crate::request::issue_token::issue_token_message::SecPreIssueTokenRequest;
use crate::traits::crypto_engine::{AesGcmResult, CryptoEngineRegistry, MockCryptoEngine};
use crate::traits::db_manager::{DeviceKey, HostBinding, HostBindingSk, UserInfo, UserKey};
use crate::traits::host_binding_db_manager::{HostBindingDbManagerRegistry, MockHostBindingDbManager};
use crate::traits::request_manager::{Request, RequestParam};
use crate::ut_registry_guard;
use std::boxed::Box;
use crate::jobs::message_crypto;
use crate::request::common::common_message::{SecCommonRequest, SecTokenPayload};
use crate::utils::{Attribute, AttributeKey};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

fn create_valid_pre_issue_token_request(salt: &[u8; HKDF_SALT_SIZE]) -> Vec<u8> {
    let request = SecPreIssueTokenRequest { salt: *salt };
    request.encode(ProcessorType::Default).unwrap()
}

fn create_valid_issue_token_message(challenge: u64, atl: i32, session_key: &[u8]) -> Vec<u8> {
    let issue_token = SecTokenPayload { challenge, atl, token: SecretBox::new([1u8; TOKEN_KEY_LEN]) };
    issue_token.encrypt(&[1u8; HKDF_SALT_SIZE], ProcessorType::Default, session_key, 1).unwrap()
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
fn companion_issue_token_request_get_request_id_test() {
    let _guard = ut_registry_guard!();
    log_i!("companion_issue_token_request_get_request_id_test start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let request = CompanionIssueTokenRequest::new(&input).unwrap();
    assert_eq!(request.get_request_id(), 1);
}

#[test]
fn companion_issue_token_request_prepare_test_not_implemented() {
    let _guard = ut_registry_guard!();
    log_i!("companion_issue_token_request_prepare_test_not_implemented start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionIssueTokenRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionPreIssueTokenOutputFfi::default();
    let param = RequestParam::CompanionPreIssueToken(&input, &mut output);
    let result = request.prepare(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_issue_token_request_begin_test_wrong_input_type() {
    let _guard = ut_registry_guard!();
    log_i!("companion_issue_token_request_begin_test_wrong_input_type start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionIssueTokenRequest::new(&input).unwrap();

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
fn companion_issue_token_request_begin_test_get_session_key_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_issue_token_request_begin_test_get_session_key_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_by_binding_id().returning(|| Ok(create_mock_host_binding()));
    mock_host_binding_db_manager.expect_read_sk().returning(|| Err(ErrorCode::NotFound));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let salt = [1u8; HKDF_SALT_SIZE];
    let sec_message = create_valid_pre_issue_token_request(&salt);

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };
    let mut request = CompanionIssueTokenRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionPreIssueTokenOutputFfi::default();
    let param = RequestParam::CompanionPreIssueToken(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn companion_issue_token_request_begin_test_hkdf_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_issue_token_request_begin_test_hkdf_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    mock_crypto_engine.expect_hkdf().returning(|_, _| Err(ErrorCode::GeneralError));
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
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let salt = [1u8; HKDF_SALT_SIZE];
    let sec_message = create_valid_pre_issue_token_request(&salt);

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(&sec_message).unwrap(),
    };
    let mut request = CompanionIssueTokenRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionPreIssueTokenOutputFfi::default();
    let param = RequestParam::CompanionPreIssueToken(&input, &mut output);
    let result = request.begin(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_issue_token_request_end_test_wrong_input_type() {
    let _guard = ut_registry_guard!();
    log_i!("companion_issue_token_request_end_test_wrong_input_type start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionIssueTokenRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionPreIssueTokenOutputFfi::default();
    let param = RequestParam::CompanionPreIssueToken(&input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn companion_issue_token_request_end_test_challenge_mismatch() {
    let _guard = ut_registry_guard!();
    log_i!("companion_issue_token_request_end_test_challenge_mismatch start");

    mock_set_crypto_engine();
    let writes = Rc::new(TokenWrites::default());
    mock_host_binding_db_recording_token_writes(&writes);

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionIssueTokenRequest::new(&input).unwrap();
    request.aead_algorithm = 1;
    request.pre_issue_token_param.companion_challenge = 999;

    let sec_message = create_valid_issue_token_message(0, AuthTrustLevel::Atl3 as i32, &request.session_key);
    let end_input = CompanionProcessIssueTokenInputFfi {
        binding_id: BindingId(123),
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessIssueTokenOutputFfi::default();
    let param = RequestParam::CompanionProcessIssueToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
    assert_eq!(writes.count.get(), 0);
}

#[test]
fn companion_issue_token_request_end_test_atl_try_from_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_issue_token_request_end_test_atl_try_from_fail start");

    mock_set_crypto_engine();
    let writes = Rc::new(TokenWrites::default());
    mock_host_binding_db_recording_token_writes(&writes);

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionIssueTokenRequest::new(&input).unwrap();
    request.aead_algorithm = 1;
    request.pre_issue_token_param.companion_challenge = 0;

    let sec_message = create_valid_issue_token_message(0, 99999, &request.session_key);
    let end_input = CompanionProcessIssueTokenInputFfi {
        binding_id: BindingId(123),
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessIssueTokenOutputFfi::default();
    let param = RequestParam::CompanionProcessIssueToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
    assert_eq!(writes.count.get(), 0);
}

#[test]
fn companion_issue_token_request_end_test_store_token_fail() {
    let _guard = ut_registry_guard!();
    log_i!("companion_issue_token_request_end_test_store_token_fail start");

    mock_set_crypto_engine();

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_write_token().returning(|| Err(ErrorCode::GeneralError));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionIssueTokenRequest::new(&input).unwrap();
    request.aead_algorithm = 1;
    request.pre_issue_token_param.companion_challenge = 0;

    let sec_message = create_valid_issue_token_message(0, AuthTrustLevel::Atl3 as i32, &request.session_key);
    let end_input = CompanionProcessIssueTokenInputFfi {
        binding_id: BindingId(123),
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessIssueTokenOutputFfi::default();
    let param = RequestParam::CompanionProcessIssueToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn companion_issue_token_request_begin_test_uses_enrolled_secure_protocol() {
    let _guard = ut_registry_guard!();
    log_i!("companion_issue_token_request_begin_test_uses_enrolled_secure_protocol start");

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

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionIssueTokenRequest::new(&input).unwrap();

    let mut output = crate::entry::companion_device_auth_ffi::CompanionPreIssueTokenOutputFfi::default();
    let param = RequestParam::CompanionPreIssueToken(&input, &mut output);
    let result = request.begin(param);
    assert!(result.is_err());
    assert_eq!(request.secure_protocol_id, SecureProtocolId::Default as u16);
}

#[test]
fn companion_issue_token_request_new_test_unsupported_secure_protocol_id() {
    let _guard = ut_registry_guard!();
    log_i!("companion_issue_token_request_new_test_unsupported_secure_protocol_id start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 3,
        sec_message: DataArray1024Ffi::default(),
    };

    let result = CompanionIssueTokenRequest::new(&input);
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
fn create_issue_token_message_with_token_len(challenge: u64, atl: i32, token_len: usize, session_key: &[u8]) -> Vec<u8> {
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
fn companion_issue_token_request_end_test_token_length_invalid() {
    let _guard = ut_registry_guard!();
    mock_set_crypto_engine();
    let writes = Rc::new(TokenWrites::default());
    mock_host_binding_db_recording_token_writes(&writes);

    let input = CompanionPreIssueTokenInputFfi {
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        binding_id: BindingId(123),
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::default(),
    };

    let mut request = CompanionIssueTokenRequest::new(&input).unwrap();
    request.aead_algorithm = 1;
    request.pre_issue_token_param.companion_challenge = 0;

    let sec_message = create_issue_token_message_with_token_len(
        0,
        AuthTrustLevel::Atl3 as i32,
        TOKEN_KEY_LEN - 1,
        &request.session_key,
    );

    let end_input = CompanionProcessIssueTokenInputFfi {
        binding_id: BindingId(123),
        binding_signature_proof: BindingSignatureProofFfi::default(),
        request_id: 1,
        secure_protocol_id: 1,
        sec_message: DataArray1024Ffi::try_from(sec_message).unwrap(),
    };

    let mut output = crate::entry::companion_device_auth_ffi::CompanionProcessIssueTokenOutputFfi::default();
    let param = RequestParam::CompanionProcessIssueToken(&end_input, &mut output);
    let result = request.end(param);
    assert_eq!(result, Err(ErrorCode::GeneralError));
    assert_eq!(writes.count.get(), 0);
}
