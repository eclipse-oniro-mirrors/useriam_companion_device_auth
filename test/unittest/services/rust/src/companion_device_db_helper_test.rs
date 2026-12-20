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

use crate::common::constants::*;
use crate::common::secret::SecretBox;
use crate::jobs::companion_device_db_helper::{
    get_session_key, update_profile, update_enabled_business_ids,
};
use crate::log_i;
use crate::traits::companion_device_db_manager::{CompanionDeviceDbManagerRegistry, MockCompanionDeviceDbManager};
use crate::traits::db_manager::{CompanionDevice, CompanionDeviceProfile, CompanionDeviceToken, DeviceKey, UserInfo, UserKey};
use crate::ut_registry_guard;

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
        secure_protocol_id: 0,
    }
}

#[test]
fn update_profile_test_write_profile_fail() {
    let _guard = ut_registry_guard!();
    log_i!("update_profile_test_write_profile_fail start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager
        .expect_read_profile()
        .returning(|| Ok(create_mock_companion_device_profile()));
    mock_companion_device_db_manager.expect_write_profile().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let result = update_profile(
        TemplateId(123),
        "model_info".to_string(),
        "name".to_string(),
        "user_name".to_string(),
        vec![1, 2, 3],
        "sub_profile_name".to_string(),
    );
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn update_enabled_business_ids_test_read_profile_fail() {
    let _guard = ut_registry_guard!();
    log_i!("update_enabled_business_ids_test_read_profile_fail start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_profile().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let result = update_enabled_business_ids(TemplateId(123), vec![1, 2, 3]);
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn get_session_key_test_fail() {
    let _guard = ut_registry_guard!();
    log_i!("get_session_key_test_fail start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_sk().returning(|| Ok(Vec::new()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let result = get_session_key(TemplateId(123), ProcessorType::Default, &[]);
    assert_eq!(result, Err(ErrorCode::GeneralError));
}

#[test]
fn get_secure_protocol_id_test_invalid_persisted_value_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("get_secure_protocol_id_test_invalid_persisted_value_rejected start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| {
        let mut companion_device = create_mock_companion_device(TemplateId(123));
        companion_device.secure_protocol_id = 0;
        Ok(companion_device)
    });
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let result = crate::jobs::companion_device_db_helper::get_secure_protocol_id(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}

#[test]
fn get_secure_protocol_id_test_out_of_domain_persisted_value_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("get_secure_protocol_id_test_out_of_domain_persisted_value_rejected start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| {
        let mut companion_device = create_mock_companion_device(TemplateId(123));
        companion_device.secure_protocol_id = 9999;
        Ok(companion_device)
    });
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let result = crate::jobs::companion_device_db_helper::get_secure_protocol_id(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::SecureProtocolNotSupported));
}

// Token revocation is template-wide and idempotent: every processor row is cleaned, an absent
// row means "already revoked", and a real delete error only logs and best-effort continues (the
// result is report-only; leaked rows are covered by later disable paths or unbind cleanup); an
// unknown template still fails.
#[test]
fn remove_all_tokens_test_all_processor_rows_removed() {
    let _guard = ut_registry_guard!();
    log_i!("remove_all_tokens_test_all_processor_rows_removed start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| {
        Ok(vec![ProcessorInfo {
            processor_type: ProcessorType::Default,
            esl: ExecutorSecurityLevel::Esl3,
            track_ability_level: TrackAbilityLevel::Tal1,
        }])
    });
    mock_companion_device_db_manager.expect_remove_token().returning(|| Ok(()));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let result = crate::jobs::companion_device_db_helper::remove_all_tokens(TemplateId(123));
    assert_eq!(result, Ok(()));
}

#[test]
fn remove_all_tokens_test_absent_row_is_success() {
    let _guard = ut_registry_guard!();
    log_i!("remove_all_tokens_test_absent_row_is_success start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| {
        Ok(vec![ProcessorInfo {
            processor_type: ProcessorType::Default,
            esl: ExecutorSecurityLevel::Esl3,
            track_ability_level: TrackAbilityLevel::Tal1,
        }])
    });
    mock_companion_device_db_manager.expect_remove_token().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let result = crate::jobs::companion_device_db_helper::remove_all_tokens(TemplateId(123));
    assert_eq!(result, Ok(()));
}

#[test]
fn remove_all_tokens_test_unknown_template_rejected() {
    let _guard = ut_registry_guard!();
    log_i!("remove_all_tokens_test_unknown_template_rejected start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Err(ErrorCode::NotFound));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let result = crate::jobs::companion_device_db_helper::remove_all_tokens(TemplateId(123));
    assert_eq!(result, Err(ErrorCode::NotFound));
}

#[test]
fn remove_all_tokens_test_real_delete_error_best_effort_continues() {
    let _guard = ut_registry_guard!();
    log_i!("remove_all_tokens_test_real_delete_error_best_effort_continues start");

    let mut mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
    mock_companion_device_db_manager.expect_get().returning(|| Ok(create_mock_companion_device(TemplateId(123))));
    mock_companion_device_db_manager.expect_read_processor_info().returning(|| {
        Ok(vec![ProcessorInfo {
            processor_type: ProcessorType::Default,
            esl: ExecutorSecurityLevel::Esl3,
            track_ability_level: TrackAbilityLevel::Tal1,
        }])
    });
    mock_companion_device_db_manager.expect_remove_token().returning(|| Err(ErrorCode::GeneralError));
    CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));

    let result = crate::jobs::companion_device_db_helper::remove_all_tokens(TemplateId(123));
    assert_eq!(result, Ok(()));
}
