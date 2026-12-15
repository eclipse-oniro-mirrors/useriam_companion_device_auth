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
const FILE_ID: u16 = TestFileId::CompanionDeviceDbManagerTest as u16;

use crate::common::constants::*;
use crate::common::secret::SecretBox;
use crate::log_i;
use crate::traits::companion_device_db_manager::{CompanionDeviceDbManager, DummyCompanionDeviceDbManager};
use crate::traits::db_manager::{CompanionDevice, CompanionDeviceProfile, CompanionDeviceSk, CompanionDeviceToken, DeviceKey, UserInfo, UserKey};
use crate::ut_registry_guard;

fn create_mock_companion_device() -> CompanionDevice {
    CompanionDevice {
        template_id: TemplateId(0),
        device_key: DeviceKey::default(),
        user_info: UserInfo { user_key: UserKey { user_id: 0, sub_profile_id: 0 }, user_type: 0 },
        added_time: 0,
        is_valid: false,
        enrolled_capability_list: Vec::new(),
        enrolled_protocol_id: 1,
        secure_protocol_id: 0,
    }
}

fn create_mock_companion_device_profile() -> CompanionDeviceProfile {
    CompanionDeviceProfile {
        device_model_info: String::default(),
        device_name: String::default(),
        device_user_name: String::default(),
        business_ids: Vec::<i32>::new(),
        device_type: 0,
        supported_business_ids: Vec::<i32>::new(),
        device_sub_profile_name: String::default(),
        icon_file_name: String::default(),
    }
}

fn create_mock_companion_device_token() -> CompanionDeviceToken {
    CompanionDeviceToken {
        template_id: TemplateId(0),
        processor_type: ProcessorType::Default,
        token: SecretBox::new([0u8; TOKEN_KEY_LEN]),
        atl: AuthTrustLevel::Atl0,
        expire_time: 0,
        issue_time: 0,
    }
}

#[test]
fn dummy_companion_device_db_manager_test() {
    let _guard = ut_registry_guard!();
    log_i!("dummy_companion_device_db_manager_test start");

    let mut dummy_companion_device_db_manager = DummyCompanionDeviceDbManager;
    let device_info = create_mock_companion_device();
    let base_info = create_mock_companion_device_profile();
    let token = create_mock_companion_device_token();

    assert_eq!(
        dummy_companion_device_db_manager.add_device(
            &device_info,
            &base_info,
            &Vec::<ProcessorInfo>::new(),
            &Vec::<CompanionDeviceSk>::new(),
            None
        ),
        Err(ErrorCode::GeneralError)
    );
    assert!(dummy_companion_device_db_manager.get_device(TemplateId(0)).is_err());
    assert!(dummy_companion_device_db_manager.get_device_list(Box::new(|_| true)).is_empty());
    assert!(dummy_companion_device_db_manager.remove_device(TemplateId(0)).is_err());
    assert!(dummy_companion_device_db_manager.update_device(&device_info).is_err());
    assert!(dummy_companion_device_db_manager.generate_unique_template_id().is_err());
    assert!(dummy_companion_device_db_manager.add_token(&token).is_err());
    assert!(dummy_companion_device_db_manager.get_token(TemplateId(0), ProcessorType::Default).is_err());
    assert!(dummy_companion_device_db_manager.remove_token(TemplateId(0), ProcessorType::Default).is_err());
    assert!(dummy_companion_device_db_manager.update_token(&token).is_err());
    assert!(dummy_companion_device_db_manager.read_device_db().is_err());
    assert!(dummy_companion_device_db_manager.read_device_profile(TemplateId(0)).is_err());
    assert!(dummy_companion_device_db_manager.write_device_profile(TemplateId(0), &base_info).is_err());
    assert!(dummy_companion_device_db_manager.delete_device_profile(TemplateId(0)).is_err());
    assert!(dummy_companion_device_db_manager.read_device_processor_info(TemplateId(0)).is_err());
    assert!(dummy_companion_device_db_manager
        .write_device_processor_info(TemplateId(0), &Vec::<ProcessorInfo>::new())
        .is_err());
    assert!(dummy_companion_device_db_manager.delete_device_processor_info(TemplateId(0)).is_err());
    assert!(dummy_companion_device_db_manager.read_device_sk(TemplateId(0)).is_err());
    assert!(dummy_companion_device_db_manager.write_device_sk(TemplateId(0), &Vec::<CompanionDeviceSk>::new()).is_err());
    assert!(dummy_companion_device_db_manager.delete_device_sk(TemplateId(0)).is_err());
}
