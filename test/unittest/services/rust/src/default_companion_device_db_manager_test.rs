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
use crate::traits::log_trace::TestFileId;
const FILE_ID: u16 = TestFileId::DefaultCompanionDeviceDbManagerTest as u16;

// Distinct from the VERSION_1 default so a lost field cannot pass the round-trip assert.
const NON_DEFAULT_PROTOCOL_ID: u16 = 7;

use crate::common::constants::*;
use crate::common::secret::SecretBox;
use crate::common::secret::SecretVec;
use crate::impls::default_companion_device_db_manager::{
    DefaultCompanionDeviceDbManager, COMPANION_DEVICE_DB, COMPANION_DEVICE_SIGN_PRI_KEY, CURRENT_VERSION,
};
use crate::log_i;
use crate::traits::companion_device_db_manager::CompanionDeviceDbManager;
use crate::traits::crypto_engine::{CryptoEngineRegistry, MockCryptoEngine};
use crate::traits::db_manager::{CompanionDevice, CompanionDeviceProfile, CompanionDeviceSignPriKey, CompanionDeviceSk, CompanionDeviceToken, DeviceKey, UserInfo, UserKey};
use crate::traits::storage_io::{MockStorageIo, StorageIoRegistry};
use crate::ut_registry_guard;
use crate::utils::parcel::Parcel;
use std::boxed::Box;

const MAX_DEVICE_NUM: usize = 1;

fn create_test_companion_device(template_id: TemplateId, device_id: &str, user_id: i32) -> CompanionDevice {
    CompanionDevice {
        template_id,
        device_key: DeviceKey { device_id: device_id.to_string(), device_id_type: 1, user_id, sub_profile_id: 0 },
        user_info: UserInfo { user_key: UserKey { user_id, sub_profile_id: 0 }, user_type: 1 },
        added_time: 1000,
        is_valid: true,
        enrolled_capability_list: vec![1, 2, 3],
        enrolled_protocol_id: 1,
        secure_protocol_id: 0,
    }
}

fn create_test_base_info() -> CompanionDeviceProfile {
    CompanionDeviceProfile {
        device_model_info: "TestModelInfo".to_string(),
        device_name: "TestDevice".to_string(),
        device_user_name: "TestUser".to_string(),
        business_ids: vec![1, 2, 3],
        supported_business_ids: vec![1, 2, 3],
        device_type: 0,
        device_sub_profile_name: String::new(),
        icon_file_name: String::new(),
    }
}

fn create_test_processor_info() -> Vec<ProcessorInfo> {
    vec![ProcessorInfo {
        processor_type: ProcessorType::Default,
        esl: ExecutorSecurityLevel::Esl0,
        track_ability_level: TrackAbilityLevel::Tal1,
    }]
}

fn create_test_sk_info() -> Vec<CompanionDeviceSk> {
    vec![CompanionDeviceSk {
        processor_type: ProcessorType::Default,
        sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
        kdf_algorithm: 1,
        aead_algorithm: 1,
        mac_algorithm: 1,
    }]
}

fn create_test_token_info(template_id: TemplateId) -> CompanionDeviceToken {
    CompanionDeviceToken {
        template_id,
        processor_type: ProcessorType::Default,
        token: SecretBox::new([0u8; TOKEN_KEY_LEN]),
        atl: AuthTrustLevel::Atl3,
        expire_time: 1000,
        issue_time: 0,
    }
}

fn mock_set_storage_io_success() {
    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_write().returning(|_, _| Ok(()));
    mock_storage_io.expect_read().returning(|| Ok(Vec::new()));
    mock_storage_io.expect_delete().returning(|| Ok(()));
    mock_storage_io.expect_exists().returning(|| Ok(true));
    StorageIoRegistry::set(Box::new(mock_storage_io));
}

#[test]
fn default_companion_device_db_manager_new_test() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_new_test start");

    let manager = DefaultCompanionDeviceDbManager::new();
    assert_eq!(manager.companion_device_infos.len(), 0);
    assert_eq!(manager.companion_token_infos.len(), 0);
}

#[test]
fn default_companion_device_db_manager_add_device_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_add_device_test_success start");

    mock_set_storage_io_success();

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let device_info = create_test_companion_device(TemplateId(123), "device1", 100);
    let base_info = create_test_base_info();
    let processor_info = create_test_processor_info();
    let sk_info = create_test_sk_info();

    let result = manager.add_device(&device_info, &base_info, &processor_info, &sk_info, None);
    assert!(result.is_ok());
    assert_eq!(manager.companion_device_infos.len(), 1);
    assert!(manager.get_device(TemplateId(123)).is_ok());
}

#[test]
fn default_companion_device_db_manager_add_device_test_empty_device_id() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_add_device_test_empty_device_id start");

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let device_info = create_test_companion_device(TemplateId(123), "", 100);
    let base_info = create_test_base_info();
    let processor_info = create_test_processor_info();
    let sk_info = create_test_sk_info();

    let result = manager.add_device(&device_info, &base_info, &processor_info, &sk_info, None);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn default_companion_device_db_manager_add_device_test_reach_max() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_add_device_test_reach_max start");

    mock_set_storage_io_success();

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let base_info = create_test_base_info();
    let processor_info = create_test_processor_info();
    let sk_info = create_test_sk_info();

    for i in 0..MAX_DEVICE_NUM {
        let device_info = create_test_companion_device(TemplateId((100 + i) as u64), &format!("device{}", i), 100);
        let _ = manager.add_device(&device_info, &base_info, &processor_info, &sk_info, None);
    }

    assert_eq!(manager.companion_device_infos.len(), MAX_DEVICE_NUM);

    let new_device = create_test_companion_device(TemplateId(999), "new_device", 100);
    let result = manager.add_device(&new_device, &base_info, &processor_info, &sk_info, None);
    assert_eq!(result, Err(ErrorCode::ExceedLimit));
}

#[test]
fn default_companion_device_db_manager_add_device_test_write_extra_file_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_add_device_test_write_extra_file_fail start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_write().returning(|_, _| Err(ErrorCode::GeneralError));
    mock_storage_io.expect_delete().returning(|| Ok(()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let device_info = create_test_companion_device(TemplateId(123), "device1", 100);
    let base_info = create_test_base_info();
    let processor_info = create_test_processor_info();
    let sk_info = create_test_sk_info();

    let result = manager.add_device(&device_info, &base_info, &processor_info, &sk_info, None);
    assert_eq!(result, Err(ErrorCode::GeneralError));
    assert_eq!(manager.companion_device_infos.len(), 0);
}

#[test]
fn default_companion_device_db_manager_add_device_test_write_db_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_add_device_test_write_db_fail start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_write().returning(move |file_name, _| {
        if file_name.contains("companion_device_db") {
            Err(ErrorCode::GeneralError)
        } else {
            Ok(())
        }
    });
    mock_storage_io.expect_delete().returning(|| Ok(()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let device_info = create_test_companion_device(TemplateId(123), "device1", 100);
    let base_info = create_test_base_info();
    let processor_info = create_test_processor_info();
    let sk_info = create_test_sk_info();

    let result = manager.add_device(&device_info, &base_info, &processor_info, &sk_info, None);
    assert_eq!(result, Err(ErrorCode::GeneralError));
    assert_eq!(manager.companion_device_infos.len(), 0);
}

#[test]
fn default_companion_device_db_manager_get_device_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_get_device_test_success start");

    mock_set_storage_io_success();

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let device_info = create_test_companion_device(TemplateId(123), "device1", 100);
    let base_info = create_test_base_info();
    let processor_info = create_test_processor_info();
    let sk_info = create_test_sk_info();

    let _ = manager.add_device(&device_info, &base_info, &processor_info, &sk_info, None);

    let result = manager.get_device(TemplateId(123));
    assert!(result.is_ok());
    let retrieved_device = result.unwrap();
    assert_eq!(retrieved_device.template_id, TemplateId(123));
    assert_eq!(retrieved_device.device_key.device_id, "device1");
}

#[test]
fn default_companion_device_db_manager_get_device_test_not_found() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_get_device_test_not_found start");

    let manager = DefaultCompanionDeviceDbManager::new();

    let result = manager.get_device(TemplateId(999));
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn default_companion_device_db_manager_get_device_list_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_get_device_list_test_success start");

    mock_set_storage_io_success();

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let base_info = create_test_base_info();
    let processor_info = create_test_processor_info();
    let sk_info = create_test_sk_info();

    let device_info1 = create_test_companion_device(TemplateId(123), "device1", 100);
    let device_info2 = create_test_companion_device(TemplateId(456), "device2", 200);

    let _ = manager.add_device(&device_info1, &base_info, &processor_info, &sk_info, None);
    let _ = manager.add_device(&device_info2, &base_info, &processor_info, &sk_info, None);

    let filter = Box::new(|device: &CompanionDevice| device.user_info.user_key.user_id == 100);
    let devices = manager.get_device_list(filter);
    assert_eq!(devices.len(), 1);
}

#[test]
fn default_companion_device_db_manager_get_device_list_test_empty() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_get_device_list_test_empty start");

    let manager = DefaultCompanionDeviceDbManager::new();

    let filter = Box::new(|_device: &CompanionDevice| true);
    let devices = manager.get_device_list(filter);
    assert_eq!(devices.len(), 0);
}

#[test]
fn default_companion_device_db_manager_remove_device_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_remove_device_test_success start");

    mock_set_storage_io_success();

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let device_info = create_test_companion_device(TemplateId(123), "device1", 100);
    let base_info = create_test_base_info();
    let processor_info = create_test_processor_info();
    let sk_info = create_test_sk_info();

    let _ = manager.add_device(&device_info, &base_info, &processor_info, &sk_info, None);
    assert_eq!(manager.companion_device_infos.len(), 1);

    let result = manager.remove_device(TemplateId(123));
    assert!(result.is_ok());
    assert_eq!(manager.companion_device_infos.len(), 0);
}

#[test]
fn default_companion_device_db_manager_remove_device_test_not_found() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_remove_device_test_not_found start");

    let mut manager = DefaultCompanionDeviceDbManager::new();

    let result = manager.remove_device(TemplateId(999));
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn default_companion_device_db_manager_remove_device_test_write_db_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_remove_device_test_write_db_fail start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_write().returning(|_, _| Ok(()));
    mock_storage_io.expect_delete().returning(|| Ok(()));
    mock_storage_io.expect_read().returning(|| Ok(Vec::new()));
    mock_storage_io.expect_exists().returning(|| Ok(true));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let device_info = create_test_companion_device(TemplateId(123), "device1", 100);
    let base_info = create_test_base_info();
    let processor_info = create_test_processor_info();
    let sk_info = create_test_sk_info();

    let _ = manager.add_device(&device_info, &base_info, &processor_info, &sk_info, None);
    assert_eq!(manager.companion_device_infos.len(), 1);

    // Set up mock to fail on write
    let mut mock_storage_io_fail = MockStorageIo::new();
    mock_storage_io_fail.expect_write().returning(|_, _| Err(ErrorCode::GeneralError));
    mock_storage_io_fail.expect_delete().returning(|| Ok(()));
    mock_storage_io_fail.expect_read().returning(|| Ok(Vec::new()));
    mock_storage_io_fail.expect_exists().returning(|| Ok(true));
    StorageIoRegistry::set(Box::new(mock_storage_io_fail));

    let result = manager.remove_device(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::GeneralError));
    assert_eq!(manager.companion_device_infos.len(), 1);
}

#[test]
fn default_companion_device_db_manager_update_device_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_update_device_test_success start");

    mock_set_storage_io_success();

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let device_info = create_test_companion_device(TemplateId(123), "device1", 100);
    let base_info = create_test_base_info();
    let processor_info = create_test_processor_info();
    let sk_info = create_test_sk_info();

    let _ = manager.add_device(&device_info, &base_info, &processor_info, &sk_info, None);

    let mut updated_device = device_info.clone();
    updated_device.is_valid = false;

    let result = manager.update_device(&updated_device);
    assert!(result.is_ok());
    let retrieved = manager.get_device(TemplateId(123)).unwrap();
    assert_eq!(retrieved.is_valid, false);
}

#[test]
fn default_companion_device_db_manager_update_device_test_not_found() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_update_device_test_not_found start");

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let device_info = create_test_companion_device(TemplateId(999), "device1", 100);

    let result = manager.update_device(&device_info);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn default_companion_device_db_manager_update_device_test_write_db_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_update_device_test_write_db_fail start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_write().returning(|_, _| Ok(()));
    mock_storage_io.expect_delete().returning(|| Ok(()));
    mock_storage_io.expect_read().returning(|| Ok(Vec::new()));
    mock_storage_io.expect_exists().returning(|| Ok(true));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let device_info = create_test_companion_device(TemplateId(123), "device1", 100);
    let base_info = create_test_base_info();
    let processor_info = create_test_processor_info();
    let sk_info = create_test_sk_info();

    let _ = manager.add_device(&device_info, &base_info, &processor_info, &sk_info, None);

    // Set up mock to fail on write
    let mut mock_storage_io_fail = MockStorageIo::new();
    mock_storage_io_fail.expect_write().returning(|_, _| Err(ErrorCode::GeneralError));
    mock_storage_io_fail.expect_delete().returning(|| Ok(()));
    mock_storage_io_fail.expect_read().returning(|| Ok(Vec::new()));
    mock_storage_io_fail.expect_exists().returning(|| Ok(true));
    StorageIoRegistry::set(Box::new(mock_storage_io_fail));

    let mut updated_device = device_info.clone();
    updated_device.is_valid = false;

    let result = manager.update_device(&updated_device);
    assert_eq!(result, Err(ErrorCode::GeneralError));
    let retrieved = manager.get_device(TemplateId(123)).unwrap();
    assert_eq!(retrieved.is_valid, true);
}

#[test]
fn default_companion_device_db_manager_generate_unique_template_id_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_generate_unique_template_id_test_success start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Ok(()));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let manager = DefaultCompanionDeviceDbManager::new();

    let result = manager.generate_unique_template_id();
    assert!(result.is_ok());
}

#[test]
fn default_companion_device_db_manager_generate_unique_template_id_test_crypto_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_generate_unique_template_id_test_crypto_fail start");

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|_buf| Err(ErrorCode::GeneralError));
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let manager = DefaultCompanionDeviceDbManager::new();

    let result = manager.generate_unique_template_id();
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn default_companion_device_db_manager_generate_unique_template_id_test_collision() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_generate_unique_template_id_test_collision start");

    mock_set_storage_io_success();

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let device_info = create_test_companion_device(TemplateId(123), "device1", 100);
    let base_info = create_test_base_info();
    let processor_info = create_test_processor_info();
    let sk_info = create_test_sk_info();
    let _ = manager.add_device(&device_info, &base_info, &processor_info, &sk_info, None);

    let mut mock_crypto_engine = MockCryptoEngine::new();
    // First call returns 123 (collision), second call returns 200
    mock_crypto_engine.expect_secure_random().returning(|buf| {
        buf[0] = 123;
        buf[1] = 0;
        buf[2] = 0;
        buf[3] = 0;
        buf[4] = 0;
        buf[5] = 0;
        buf[6] = 0;
        buf[7] = 0;
        Ok(())
    });
    mock_crypto_engine.expect_secure_random().returning(|buf| {
        buf[0] = 200;
        buf[1] = 0;
        buf[2] = 0;
        buf[3] = 0;
        buf[4] = 0;
        buf[5] = 0;
        buf[6] = 0;
        buf[7] = 0;
        Ok(())
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let result = manager.generate_unique_template_id();
    assert!(result.is_ok());
    let unique_id = result.unwrap();
    assert_eq!(unique_id, TemplateId(200));
}

#[test]
fn default_companion_device_db_manager_generate_unique_template_id_test_max_attempts() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_generate_unique_template_id_test_max_attempts start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_write().returning(|_, _| Ok(()));
    mock_storage_io.expect_exists().returning(|| Ok(true));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut mock_crypto_engine = MockCryptoEngine::new();
    mock_crypto_engine.expect_secure_random().returning(|buf| {
        // Always return 123 to trigger max attempts
        buf[0] = 123;
        buf[1] = 0;
        buf[2] = 0;
        buf[3] = 0;
        buf[4] = 0;
        buf[5] = 0;
        buf[6] = 0;
        buf[7] = 0;
        Ok(())
    });
    CryptoEngineRegistry::set(Box::new(mock_crypto_engine));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    // Add device with template_id=123, so secure_random will always collide
    let device_info = create_test_companion_device(TemplateId(123), "device1", 100);
    let base_info = create_test_base_info();
    let processor_info = create_test_processor_info();
    let sk_info = create_test_sk_info();
    let _ = manager.add_device(&device_info, &base_info, &processor_info, &sk_info, None);

    let result = manager.generate_unique_template_id();
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn default_companion_device_db_manager_add_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_add_token_test_success start");

    mock_set_storage_io_success();

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let device_info = create_test_companion_device(TemplateId(123), "device1", 100);
    let base_info = create_test_base_info();
    let processor_info = create_test_processor_info();
    let sk_info = create_test_sk_info();

    let _ = manager.add_device(&device_info, &base_info, &processor_info, &sk_info, None);

    let token_info = create_test_token_info(TemplateId(123));
    let result = manager.add_token(&token_info);
    assert!(result.is_ok());
    assert_eq!(manager.companion_token_infos.len(), 1);
}

#[test]
fn default_companion_device_db_manager_add_token_test_template_id_not_exists() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_add_token_test_template_id_not_exists start");

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let token_info = create_test_token_info(TemplateId(999));

    let result = manager.add_token(&token_info);
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn default_companion_device_db_manager_get_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_get_token_test_success start");

    mock_set_storage_io_success();

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let device_info = create_test_companion_device(TemplateId(123), "device1", 100);
    let base_info = create_test_base_info();
    let processor_info = create_test_processor_info();
    let sk_info = create_test_sk_info();

    let _ = manager.add_device(&device_info, &base_info, &processor_info, &sk_info, None);

    let token_info = create_test_token_info(TemplateId(123));
    let _ = manager.add_token(&token_info);

    let result = manager.get_token(TemplateId(123), ProcessorType::Default);
    assert!(result.is_ok());
    let retrieved = result.unwrap();
    assert_eq!(retrieved.template_id, TemplateId(123));
    assert!(retrieved.token == SecretBox::new([0u8; TOKEN_KEY_LEN]));
}

#[test]
fn default_companion_device_db_manager_get_token_test_not_found() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_get_token_test_not_found start");

    let manager = DefaultCompanionDeviceDbManager::new();

    let result = manager.get_token(TemplateId(999), ProcessorType::Default);
    assert!(result == Err(ErrorCode::NotFound));
}

#[test]
fn default_companion_device_db_manager_remove_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_remove_token_test_success start");

    mock_set_storage_io_success();

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let device_info = create_test_companion_device(TemplateId(123), "device1", 100);
    let base_info = create_test_base_info();
    let processor_info = create_test_processor_info();
    let sk_info = create_test_sk_info();

    let _ = manager.add_device(&device_info, &base_info, &processor_info, &sk_info, None);

    let token_info = create_test_token_info(TemplateId(123));
    let _ = manager.add_token(&token_info);
    assert_eq!(manager.companion_token_infos.len(), 1);

    let result = manager.remove_token(TemplateId(123), ProcessorType::Default);
    assert!(result.is_ok());
    assert_eq!(manager.companion_token_infos.len(), 0);
}

#[test]
fn default_companion_device_db_manager_remove_token_test_not_found() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_remove_token_test_not_found start");

    let mut manager = DefaultCompanionDeviceDbManager::new();

    let result = manager.remove_token(TemplateId(999), ProcessorType::Default);
    assert!(result == Err(ErrorCode::NotFound));
}

#[test]
fn default_companion_device_db_manager_update_token_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_update_token_test_success start");

    mock_set_storage_io_success();

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let device_info = create_test_companion_device(TemplateId(123), "device1", 100);
    let base_info = create_test_base_info();
    let processor_info = create_test_processor_info();
    let sk_info = create_test_sk_info();

    let _ = manager.add_device(&device_info, &base_info, &processor_info, &sk_info, None);

    let token_info = create_test_token_info(TemplateId(123));
    let _ = manager.add_token(&token_info);

    let mut updated_token = token_info.clone();
    updated_token.token = SecretBox::new([1u8; TOKEN_KEY_LEN]);

    let result = manager.update_token(&updated_token);
    assert!(result.is_ok());
    let retrieved = manager.get_token(TemplateId(123), ProcessorType::Default).unwrap();
    assert!(retrieved.token == SecretBox::new([1u8; TOKEN_KEY_LEN]));
}

#[test]
fn default_companion_device_db_manager_update_token_test_not_found() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_update_token_test_not_found start");

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let token_info = create_test_token_info(TemplateId(999));

    let result = manager.update_token(&token_info);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn default_companion_device_db_manager_read_device_db_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_db_test_success start");

    let mut parcel = Parcel::new();
    parcel.write_i32(CURRENT_VERSION);
    parcel.write_u32(1);
    parcel.write_u64(123);
    parcel.write_string("device1");
    parcel.write_i32(1);
    parcel.write_i32(100);
    parcel.write_i32(0);
    parcel.write_i32(100);
    parcel.write_i32(1);
    parcel.write_i32(0);
    parcel.write_u64(1000);
    parcel.write_u32(1);
    // enrolled_capability_list
    parcel.write_i32(3);
    parcel.write_u16(1);
    parcel.write_u16(2);
    parcel.write_u16(3);
    parcel.write_u16(PROTOCOL_ID_INVALID);
    parcel.write_u16(SECURE_PROTOCOL_ID_INVALID);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_db();
    assert!(result.is_ok());
    assert_eq!(manager.companion_device_infos.len(), 1);
    assert!(manager.get_device(TemplateId(123)).is_ok());
    assert_eq!(manager.get_device(TemplateId(123)).unwrap().enrolled_protocol_id, PROTOCOL_ID_INVALID);
}

#[test]
fn default_companion_device_db_manager_read_device_db_test_empty() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_db_test_empty start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(|| Ok(Vec::new()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_db();
    assert!(result.is_ok());
}

#[test]
fn default_companion_device_db_manager_read_device_db_test_storage_error() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_db_test_storage_error start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(|| Err(ErrorCode::GeneralError));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_db();
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn default_companion_device_db_manager_read_device_db_test_deserialize_version_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_db_test_deserialize_version_fail start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(|| Ok(vec![1, 2, 3]));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_db();
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_db_test_deserialize_count_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_db_test_deserialize_count_fail start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_db();
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_db_test_deserialize_template_id_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_db_test_deserialize_template_id_fail start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_db();
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_db_test_deserialize_device_id_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_db_test_deserialize_device_id_fail start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_u64(123);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_db();
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_db_test_deserialize_device_id_type_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_db_test_deserialize_device_id_type_fail start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_u64(123);
    parcel.write_string("device1");

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_db();
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_db_test_deserialize_user_id_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_db_test_deserialize_user_id_fail start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_u64(123);
    parcel.write_string("device1");
    parcel.write_i32(1);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_db();
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_db_test_deserialize_user_info_user_id_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_db_test_deserialize_user_info_user_id_fail start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_u64(123);
    parcel.write_string("device1");
    parcel.write_i32(1);
    parcel.write_i32(100);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_db();
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_db_test_deserialize_user_info_user_type_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_db_test_deserialize_user_info_user_type_fail start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_u64(123);
    parcel.write_string("device1");
    parcel.write_i32(1);
    parcel.write_i32(100);
    parcel.write_i32(100);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_db();
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_db_test_deserialize_expire_time_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_db_test_deserialize_expire_time_fail start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_u64(123);
    parcel.write_string("device1");
    parcel.write_i32(1);
    parcel.write_i32(100);
    parcel.write_i32(100);
    parcel.write_i32(1);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_db();
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_db_test_deserialize_secure_protocol_id_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_db_test_deserialize_secure_protocol_id_fail start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_u64(123);
    parcel.write_string("device1");
    parcel.write_i32(1);
    parcel.write_i32(100);
    parcel.write_i32(100);
    parcel.write_i32(1);
    parcel.write_u64(1000);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_db();
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_db_test_deserialize_is_valid_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_db_test_deserialize_is_valid_fail start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_u64(123);
    parcel.write_string("device1");
    parcel.write_i32(1);
    parcel.write_i32(100);
    parcel.write_i32(100);
    parcel.write_i32(1);
    parcel.write_u64(1000);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_db();
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_profile_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_profile_test_success start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_string("TestModel");
    parcel.write_string("TestDevice");
    parcel.write_string("TestUser");
    parcel.write_i32(3);
    parcel.write_i32(1);
    parcel.write_i32(2);
    parcel.write_i32(3);
    parcel.write_i32(0); // device_type
    parcel.write_i32(0); // supported_business_ids_len
    parcel.write_string(""); // device_sub_profile_name
    parcel.write_string(""); // icon_file_name

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_profile(TemplateId(123));
    assert!(result.is_ok());
}

#[test]
fn default_companion_device_db_manager_read_device_profile_test_icon_file_name_round_trip() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_profile_test_icon_file_name_round_trip start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_string("TestModel");
    parcel.write_string("TestDevice");
    parcel.write_string("TestUser");
    parcel.write_i32(0); // business_ids_len
    parcel.write_i32(0); // device_type
    parcel.write_i32(0); // supported_business_ids_len
    parcel.write_string(""); // device_sub_profile_name
    parcel.write_string("watch_logo.png"); // icon_file_name

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_profile(TemplateId(123));
    assert!(result.is_ok());
    assert_eq!(result.unwrap().icon_file_name, "watch_logo.png");
}

#[test]
fn default_companion_device_db_manager_read_device_profile_test_empty() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_profile_test_empty start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(|| Ok(Vec::new()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_profile(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn default_companion_device_db_manager_read_device_profile_test_storage_error() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_profile_test_storage_error start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(|| Err(ErrorCode::GeneralError));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_profile(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn default_companion_device_db_manager_read_device_profile_test_deserialize_missing_version() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_profile_test_deserialize_missing_version start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(|| Ok(vec![1, 2, 3]));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_profile(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_profile_test_deserialize_missing_model() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_profile_test_deserialize_missing_model start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_profile(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_profile_test_deserialize_missing_name() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_profile_test_deserialize_missing_name start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_string("TestModel");

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_profile(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_profile_test_deserialize_missing_user_name() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_profile_test_deserialize_missing_user_name start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_string("TestModel");
    parcel.write_string("TestDevice");

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_profile(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_profile_test_deserialize_missing_len() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_profile_test_deserialize_missing_len start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_string("TestModel");
    parcel.write_string("TestDevice");
    parcel.write_string("TestUser");

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_profile(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_profile_test_deserialize_missing_business_id() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_profile_test_deserialize_missing_business_id start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_string("TestModel");
    parcel.write_string("TestDevice");
    parcel.write_string("TestUser");
    parcel.write_i32(3);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_profile(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_write_device_profile_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_write_device_profile_test_success start");

    mock_set_storage_io_success();

    let manager = DefaultCompanionDeviceDbManager::new();
    let base_info = create_test_base_info();

    let result = manager.write_device_profile(TemplateId(123), &base_info);
    assert!(result.is_ok());
}

#[test]
fn default_companion_device_db_manager_write_device_profile_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_write_device_profile_test_fail start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_write().returning(|_, _| Err(ErrorCode::GeneralError));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let base_info = create_test_base_info();

    let result = manager.write_device_profile(TemplateId(123), &base_info);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn default_companion_device_db_manager_delete_device_profile_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_delete_device_profile_test_success start");

    mock_set_storage_io_success();

    let manager = DefaultCompanionDeviceDbManager::new();

    let result = manager.delete_device_profile(TemplateId(123));
    assert!(result.is_ok());
}

#[test]
fn default_companion_device_db_manager_delete_device_profile_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_delete_device_profile_test_fail start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_delete().returning(|| Err(ErrorCode::GeneralError));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();

    let result = manager.delete_device_profile(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn default_companion_device_db_manager_read_device_processor_info_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_processor_info_test_success start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_i32(ProcessorType::Default as i32);
    parcel.write_i32(ExecutorSecurityLevel::Esl0 as i32);
    parcel.write_i32(1);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_processor_info(TemplateId(123));
    assert!(result.is_ok());
}

#[test]
fn default_companion_device_db_manager_read_device_processor_info_test_empty() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_processor_info_test_empty start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(|| Ok(Vec::new()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_processor_info(TemplateId(123));
    assert!(result.is_ok());
}

#[test]
fn default_companion_device_db_manager_read_device_processor_info_test_storage_error() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_processor_info_test_storage_error start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(|| Err(ErrorCode::GeneralError));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_processor_info(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn default_companion_device_db_manager_read_device_processor_info_test_deserialize_miss_version() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_processor_info_test_deserialize_miss_version start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(|| Ok(vec![1, 2, 3]));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_processor_info(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_processor_info_test_deserialize_miss_count() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_processor_info_test_deserialize_miss_count start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_processor_info(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_processor_info_test_deserialize_miss_type() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_processor_info_test_deserialize_miss_type start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_processor_info(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_processor_info_test_deserialize_miss_esl() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_processor_info_test_deserialize_miss_esl start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_i32(ProcessorType::Default as i32);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_processor_info(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_processor_info_test_deserialize_miss_level() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_processor_info_test_deserialize_miss_level start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_i32(ProcessorType::Default as i32);
    parcel.write_i32(ExecutorSecurityLevel::Esl0 as i32);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_processor_info(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_processor_info_test_deserialize_type_convert_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_processor_info_test_deserialize_type_convert_fail start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_i32(999);
    parcel.write_i32(ExecutorSecurityLevel::Esl0 as i32);
    parcel.write_i32(1);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_processor_info(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn default_companion_device_db_manager_read_device_processor_info_test_deserialize_esl_convert_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_processor_info_test_deserialize_esl_convert_fail start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_i32(ProcessorType::Default as i32);
    parcel.write_i32(999);
    parcel.write_i32(1);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_processor_info(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn default_companion_device_db_manager_write_device_processor_info_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_write_device_processor_info_test_success start");

    mock_set_storage_io_success();

    let manager = DefaultCompanionDeviceDbManager::new();
    let processor_info = create_test_processor_info();

    let result = manager.write_device_processor_info(TemplateId(123), &processor_info);
    assert!(result.is_ok());
}

#[test]
fn default_companion_device_db_manager_write_device_processor_info_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_write_device_processor_info_test_fail start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_write().returning(|_, _| Err(ErrorCode::GeneralError));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let processor_info = create_test_processor_info();

    let result = manager.write_device_processor_info(TemplateId(123), &processor_info);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn default_companion_device_db_manager_delete_device_processor_info_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_delete_device_processor_info_test_success start");

    mock_set_storage_io_success();

    let manager = DefaultCompanionDeviceDbManager::new();

    let result = manager.delete_device_processor_info(TemplateId(123));
    assert!(result.is_ok());
}

#[test]
fn default_companion_device_db_manager_delete_device_processor_info_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_delete_device_processor_info_test_fail start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_delete().returning(|| Err(ErrorCode::GeneralError));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();

    let result = manager.delete_device_processor_info(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn default_companion_device_db_manager_read_device_sk_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_sk_test_success start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_i32(ProcessorType::Default as i32);
    parcel.write_u16(1);
    parcel.write_u16(1);
    parcel.write_u16(1);
    parcel.write_bytes(&[0u8; TOKEN_KEY_LEN]);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_sk(TemplateId(123));
    assert!(result.is_ok());
    let sk_infos = result.unwrap();
    assert_eq!(sk_infos.len(), 1);
    assert_eq!(sk_infos[0].kdf_algorithm, 1);
    assert_eq!(sk_infos[0].aead_algorithm, 1);
    assert_eq!(sk_infos[0].mac_algorithm, 1);
}

#[test]
fn default_companion_device_db_manager_read_device_sk_test_deserialize_miss_algorithms() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_sk_test_deserialize_miss_algorithms start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_i32(ProcessorType::Default as i32);
    parcel.write_u16(1);
    parcel.write_u16(1);
    parcel.write_u16(1);
    parcel.write_u16(1);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_sk(TemplateId(123));
    assert!(result.is_err());
}

#[test]
fn default_companion_device_db_manager_read_device_sk_test_empty() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_sk_test_empty start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(|| Ok(Vec::new()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_sk(TemplateId(123));
    assert!(result == Err(ErrorCode::GeneralError));
}

#[test]
fn default_companion_device_db_manager_read_device_sk_test_storage_error() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_sk_test_storage_error start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(|| Err(ErrorCode::GeneralError));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_sk(TemplateId(123));
    assert!(result == Err(ErrorCode::GeneralError));
}

#[test]
fn default_companion_device_db_manager_read_device_sk_test_deserialize_miss_version() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_sk_test_deserialize_miss_version start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(|| Ok(vec![1, 2, 3]));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_sk(TemplateId(123));
    assert!(result == Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_sk_test_deserialize_miss_count() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_sk_test_deserialize_miss_count start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_sk(TemplateId(123));
    assert!(result == Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_sk_test_deserialize_miss_type() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_sk_test_deserialize_miss_type start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_sk(TemplateId(123));
    assert!(result == Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_sk_test_deserialize_type_convert_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_sk_test_deserialize_type_convert_fail start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_i32(999);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_sk(TemplateId(123));
    assert!(result == Err(ErrorCode::BadParam));
}

#[test]
fn default_companion_device_db_manager_read_device_sk_test_deserialize_miss_len() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_sk_test_deserialize_miss_len start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_i32(ProcessorType::Default as i32);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_sk(TemplateId(123));
    assert!(result == Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_read_device_sk_test_deserialize_miss_sk() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_sk_test_deserialize_miss_sk start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_i32(1);
    parcel.write_i32(ProcessorType::Default as i32);
    parcel.write_i32(4);

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_sk(TemplateId(123));
    assert!(result == Err(ErrorCode::ReadParcelError));
}

#[test]
fn default_companion_device_db_manager_write_device_sk_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_write_device_sk_test_success start");

    mock_set_storage_io_success();

    let manager = DefaultCompanionDeviceDbManager::new();
    let sk_info = create_test_sk_info();

    let result = manager.write_device_sk(TemplateId(123), &sk_info);
    assert!(result.is_ok());
}

#[test]
fn default_companion_device_db_manager_write_device_sk_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_write_device_sk_test_fail start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_write().returning(|_, _| Err(ErrorCode::GeneralError));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let sk_info = create_test_sk_info();

    let result = manager.write_device_sk(TemplateId(123), &sk_info);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn default_companion_device_db_manager_delete_device_sk_test_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_delete_device_sk_test_success start");

    mock_set_storage_io_success();

    let manager = DefaultCompanionDeviceDbManager::new();

    let result = manager.delete_device_sk(TemplateId(123));
    assert!(result.is_ok());
}

#[test]
fn default_companion_device_db_manager_delete_device_sk_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_delete_device_sk_test_fail start");

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_delete().returning(|| Err(ErrorCode::GeneralError));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();

    let result = manager.delete_device_sk(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn default_companion_device_db_manager_read_db_test_protocol_roundtrip() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_db_test_protocol_roundtrip start");

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let mut device_info = create_test_companion_device(TemplateId(123), "device1", 100);
    device_info.enrolled_protocol_id = NON_DEFAULT_PROTOCOL_ID;

    let written_db = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    {
        let capture = written_db.clone();
        let mut mock_storage_io = MockStorageIo::new();
        mock_storage_io.expect_write().returning(move |name, data| {
            if name == COMPANION_DEVICE_DB {
                *capture.borrow_mut() = data.to_vec();
            }
            Ok(())
        });
        mock_storage_io.expect_read().returning(|| Ok(Vec::new()));
        mock_storage_io.expect_delete().returning(|| Ok(()));
        mock_storage_io.expect_exists().returning(|| Ok(true));
        StorageIoRegistry::set(Box::new(mock_storage_io));

        let result = manager.add_device(
            &device_info,
            &create_test_base_info(),
            &create_test_processor_info(),
            &create_test_sk_info(),
            None,
        );
        assert!(result.is_ok());
    }

    let mut reloaded = DefaultCompanionDeviceDbManager::new();
    {
        let db_bytes = written_db.borrow().clone();
        let mut mock_storage_io = MockStorageIo::new();
        mock_storage_io.expect_read().returning(move || Ok(db_bytes.clone()));
        mock_storage_io.expect_write().returning(|_, _| Ok(()));
        mock_storage_io.expect_delete().returning(|| Ok(()));
        mock_storage_io.expect_exists().returning(|| Ok(true));
        StorageIoRegistry::set(Box::new(mock_storage_io));
        assert!(reloaded.read_device_db().is_ok());
    }
    assert_eq!(reloaded.get_device(TemplateId(123)).unwrap().enrolled_protocol_id, NON_DEFAULT_PROTOCOL_ID);
}

#[test]
fn default_companion_device_db_manager_read_db_test_security_params_roundtrip() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_db_test_security_params_roundtrip start");

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let mut device_info = create_test_companion_device(TemplateId(123), "device1", 100);
    device_info.secure_protocol_id = 1;

    let written_db = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    {
        let capture = written_db.clone();
        let mut mock_storage_io = MockStorageIo::new();
        mock_storage_io.expect_write().returning(move |name, data| {
            if name == COMPANION_DEVICE_DB {
                *capture.borrow_mut() = data.to_vec();
            }
            Ok(())
        });
        mock_storage_io.expect_read().returning(|| Ok(Vec::new()));
        mock_storage_io.expect_delete().returning(|| Ok(()));
        mock_storage_io.expect_exists().returning(|| Ok(true));
        StorageIoRegistry::set(Box::new(mock_storage_io));

        let result = manager.add_device(
            &device_info,
            &create_test_base_info(),
            &create_test_processor_info(),
            &create_test_sk_info(),
            None,
        );
        assert!(result.is_ok());
    }

    let mut reloaded = DefaultCompanionDeviceDbManager::new();
    {
        let db_bytes = written_db.borrow().clone();
        let mut mock_storage_io = MockStorageIo::new();
        mock_storage_io.expect_read().returning(move || Ok(db_bytes.clone()));
        mock_storage_io.expect_write().returning(|_, _| Ok(()));
        mock_storage_io.expect_delete().returning(|| Ok(()));
        mock_storage_io.expect_exists().returning(|| Ok(true));
        StorageIoRegistry::set(Box::new(mock_storage_io));
        assert!(reloaded.read_device_db().is_ok());
    }
    let retrieved = reloaded.get_device(TemplateId(123)).unwrap();
    assert_eq!(retrieved.secure_protocol_id, 1);
}

#[test]
fn default_companion_device_db_manager_binding_signature_key_roundtrip_test() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_binding_signature_key_roundtrip_test start");

    // stateful storage: the bytes written by write_device_binding_signature_key are served
    // back to read_device_binding_signature_key, exercising the real serialize/deserialize pair
    let shared: std::rc::Rc<std::cell::RefCell<Vec<u8>>> = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_write().returning({
        let shared = shared.clone();
        move |_path, data| {
            *shared.borrow_mut() = data.to_vec();
            Ok(())
        }
    });
    mock_storage_io.expect_read().returning({
        let shared = shared.clone();
        move || Ok(shared.borrow().clone())
    });
    mock_storage_io.expect_exists().returning(|| Ok(true));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    // host side persists the algorithm and the 32B private key only (no public key)
    let key = CompanionDeviceSignPriKey {
        alg_id: P256,
        pri_key: SecretVec::from(vec![0x77u8; BINDING_SIGNATURE_PRI_KEY_LEN]),
    };

    assert!(manager.write_device_binding_signature_key(TemplateId(0x1234), &key).is_ok());
    let read = manager.read_device_binding_signature_key(TemplateId(0x1234));
    assert!(read.is_ok());
    let read_key = read.unwrap();
    assert_eq!(read_key.alg_id, P256);
    assert!(read_key.pri_key == key.pri_key);
}

fn mock_storage_io_capture_writes(written: &std::rc::Rc<std::cell::RefCell<Vec<String>>>) {
    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_write().returning({
        let written = written.clone();
        move |path, _data| {
            written.borrow_mut().push(path.to_string());
            Ok(())
        }
    });
    mock_storage_io.expect_exists().returning(|| Ok(true));
    mock_storage_io.expect_read().returning(|| Ok(Vec::new()));
    StorageIoRegistry::set(Box::new(mock_storage_io));
}

// The binding signature key file is written in the same add_device wave as the
// profile/capability/SK files, under the template-scoped file name.
#[test]
fn default_companion_device_db_manager_add_device_binding_signature_key_test_written() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_add_device_binding_signature_key_test_written start");

    let written = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    mock_storage_io_capture_writes(&written);

    let mut manager = DefaultCompanionDeviceDbManager::new();
    let key = CompanionDeviceSignPriKey {
        alg_id: P256,
        pri_key: SecretVec::from(vec![0x77u8; BINDING_SIGNATURE_PRI_KEY_LEN]),
    };

    let result = manager.add_device(
        &create_test_companion_device(TemplateId(0x1234), "device1", 100),
        &create_test_base_info(),
        &create_test_processor_info(),
        &create_test_sk_info(),
        Some(&key),
    );
    assert!(result.is_ok());
    let expected = format!("{:x}_{}", 0x1234, COMPANION_DEVICE_SIGN_PRI_KEY);
    assert!(written.borrow().iter().any(|path| path == &expected));
}

// A V1 enrollment passes None: the wave must not touch the signature key file.
#[test]
fn default_companion_device_db_manager_add_device_binding_signature_key_test_absent() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_add_device_binding_signature_key_test_absent start");

    let written = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    mock_storage_io_capture_writes(&written);

    let mut manager = DefaultCompanionDeviceDbManager::new();

    let result = manager.add_device(
        &create_test_companion_device(TemplateId(0x1234), "device1", 100),
        &create_test_base_info(),
        &create_test_processor_info(),
        &create_test_sk_info(),
        None,
    );
    assert!(result.is_ok());
    assert!(written.borrow().iter().all(|path| !path.contains(COMPANION_DEVICE_SIGN_PRI_KEY)));
}

// Per-processor DB rows (capability info / SK) are bounded by MAX_PROCESSOR_NUM, not
// MAX_DEVICE_NUM: one companion device may carry multiple processors.

#[test]
fn default_companion_device_db_manager_add_device_test_processor_num_exceed() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_add_device_test_processor_num_exceed start");

    let sk_info = vec![
        create_test_sk_info()[0].clone(),
        create_test_sk_info()[0].clone(),
        create_test_sk_info()[0].clone(),
    ];

    let mut manager = DefaultCompanionDeviceDbManager::new();

    let result = manager.add_device(
        &create_test_companion_device(TemplateId(0x1234), "device1", 100),
        &create_test_base_info(),
        &create_test_processor_info(),
        &sk_info,
        None,
    );
    assert_eq!(result, Err(ErrorCode::BadParam));
}

#[test]
fn default_companion_device_db_manager_read_device_sk_test_multi_processor_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_sk_test_multi_processor_success start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_u32(2);
    for _ in 0..2 {
        parcel.write_i32(ProcessorType::Default as i32);
        parcel.write_u16(1);
        parcel.write_u16(1);
        parcel.write_u16(1);
        parcel.write_bytes(&[0u8; SHARE_KEY_LEN]);
    }

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_sk(TemplateId(123));
    assert!(result.is_ok());
    assert_eq!(result.unwrap().len(), 2);
}

#[test]
fn default_companion_device_db_manager_read_device_sk_test_processor_num_exceed() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_sk_test_processor_num_exceed start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_u32(3);
    for _ in 0..3 {
        parcel.write_i32(ProcessorType::Default as i32);
        parcel.write_u16(1);
        parcel.write_u16(1);
        parcel.write_u16(1);
        parcel.write_bytes(&[0u8; SHARE_KEY_LEN]);
    }

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_sk(TemplateId(123));
    assert!(matches!(result, Err(ErrorCode::GeneralError)));
}

#[test]
fn default_companion_device_db_manager_read_device_processor_info_test_multi_processor_success() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_processor_info_test_multi_processor_success start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_u32(2);
    for _ in 0..2 {
        parcel.write_i32(ProcessorType::Default as i32);
        parcel.write_i32(ExecutorSecurityLevel::Esl0 as i32);
        parcel.write_i32(TrackAbilityLevel::Tal1 as i32);
    }

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_processor_info(TemplateId(123));
    assert!(result.is_ok());
    assert_eq!(result.unwrap().len(), 2);
}

#[test]
fn default_companion_device_db_manager_read_device_processor_info_test_processor_num_exceed() {
    let _guard = ut_registry_guard!();
    log_i!("default_companion_device_db_manager_read_device_processor_info_test_processor_num_exceed start");

    let mut parcel = Parcel::new();
    parcel.write_i32(0);
    parcel.write_u32(3);
    for _ in 0..3 {
        parcel.write_i32(ProcessorType::Default as i32);
        parcel.write_i32(ExecutorSecurityLevel::Esl0 as i32);
        parcel.write_i32(TrackAbilityLevel::Tal1 as i32);
    }

    let serialized_data = parcel.as_slice().to_vec();

    let mut mock_storage_io = MockStorageIo::new();
    mock_storage_io.expect_read().returning(move || Ok(serialized_data.clone()));
    StorageIoRegistry::set(Box::new(mock_storage_io));

    let manager = DefaultCompanionDeviceDbManager::new();
    let result = manager.read_device_processor_info(TemplateId(123));
    assert!(matches!(result, Err(ErrorCode::GeneralError)));
}
