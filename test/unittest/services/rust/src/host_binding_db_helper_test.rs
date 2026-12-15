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
use crate::traits::log_trace::TestFileId;
const FILE_ID: u16 = TestFileId::HostBindingDbHelperTest as u16;

use crate::common::constants::*;
use crate::common::secret::SecretBox;
use crate::jobs::host_binding_db_helper::{add_host_binding, update_host_binding_last_used_time};
use crate::log_i;
use crate::traits::db_manager::{DeviceKey, HostBinding, HostBindingSignaturePubKey, HostBindingSk, UserInfo, UserKey};
use crate::traits::host_binding_db_manager::{HostBindingDbManagerRegistry, MockHostBindingDbManager};
use crate::traits::time_keeper::{MockTimeKeeper, TimeKeeperRegistry};
use crate::ut_registry_guard;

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
        secure_protocol_id: 0,
    }
}

#[test]
fn add_host_binding_test() {
    let _guard = ut_registry_guard!();
    log_i!("add_host_binding_test start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_device_key().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_remove_device().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_add_device().returning(|| Ok(None));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let device_info = create_mock_host_binding(BindingId(456));
    let sk_info = HostBindingSk {
        sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
        kdf_algorithm: 1,
        aead_algorithm: 1,
        mac_algorithm: 1,
    };

    let result = add_host_binding(&device_info, &sk_info, None);
    assert!(result.is_ok());
}

// A failed signature key write rolls the half-written binding back: no V1 ghost row survives.
#[test]
fn add_host_binding_test_signature_key_write_fail_rolls_back() {
    let _guard = ut_registry_guard!();
    log_i!("add_host_binding_test_signature_key_write_fail_rolls_back start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_device_key().returning(|| Err(ErrorCode::NotFound));
    mock_host_binding_db_manager.expect_add_device().returning(|| Ok(None));
    mock_host_binding_db_manager.expect_write_binding_signature_key().returning(|| Err(ErrorCode::GeneralError));
    mock_host_binding_db_manager.expect_remove_device().returning(|| Ok(create_mock_host_binding(BindingId(456))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let device_info = create_mock_host_binding(BindingId(456));
    let sk_info = HostBindingSk {
        sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
        kdf_algorithm: 1,
        aead_algorithm: 1,
        mac_algorithm: 1,
    };
    let binding_signature_key =
        HostBindingSignaturePubKey { alg_id: P256, pub_key: vec![0x04u8; BINDING_SIGNATURE_PUB_KEY_LEN] };

    let result = add_host_binding(&device_info, &sk_info, Some(&binding_signature_key));
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn update_host_binding_last_used_time_test_get_device_by_binding_id_fail() {
    let _guard = ut_registry_guard!();
    log_i!("update_host_binding_last_used_time_test_get_device_by_binding_id_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Err(ErrorCode::NotFound));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let result = update_host_binding_last_used_time(BindingId(123));
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn update_host_binding_last_used_time_test_get_rtc_time_fail() {
    let _guard = ut_registry_guard!();
    log_i!("update_host_binding_last_used_time_test_get_rtc_time_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Err(ErrorCode::GeneralError));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let result = update_host_binding_last_used_time(BindingId(123));
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn update_host_binding_last_used_time_test_update_device_fail() {
    let _guard = ut_registry_guard!();
    log_i!("update_host_binding_last_used_time_test_update_device_fail start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| Ok(create_mock_host_binding(BindingId(123))));
    mock_host_binding_db_manager.expect_update_device().returning(|| Err(ErrorCode::GeneralError));
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let mut mock_time_keeper = MockTimeKeeper::new();
    mock_time_keeper.expect_get_rtc_time().returning(|| Ok(1000));
    TimeKeeperRegistry::set(Box::new(mock_time_keeper));

    let result = update_host_binding_last_used_time(BindingId(123));
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn get_binding_secure_protocol_id_test_invalid_persisted_value_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("get_binding_secure_protocol_id_test_invalid_persisted_value_rejected start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| {
        let mut binding = create_mock_host_binding(BindingId(123));
        binding.secure_protocol_id = 0;
        Ok(binding)
    });
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let result = crate::jobs::host_binding_db_helper::get_binding_secure_protocol_id(BindingId(123));
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}

#[test]
fn get_binding_secure_protocol_id_test_out_of_domain_persisted_value_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("get_binding_secure_protocol_id_test_out_of_domain_persisted_value_rejected start");

    let mut mock_host_binding_db_manager = MockHostBindingDbManager::new();
    mock_host_binding_db_manager.expect_get_device_by_binding_id().returning(|| {
        let mut binding = create_mock_host_binding(BindingId(123));
        binding.secure_protocol_id = 9999;
        Ok(binding)
    });
    HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));

    let result = crate::jobs::host_binding_db_helper::get_binding_secure_protocol_id(BindingId(123));
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}
