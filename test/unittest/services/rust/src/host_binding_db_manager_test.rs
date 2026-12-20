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
use crate::log_i;
use crate::traits::db_manager::{DeviceKey, HostBinding, HostBindingSk, HostBindingToken, UserInfo, UserKey};
use crate::traits::host_binding_db_manager::{DummyHostBindingDbManager, HostBindingDbManager, HostBindingFilter};
use crate::ut_registry_guard;
use std::boxed::Box;

#[test]
fn dummy_host_binding_db_manager_test() {
    let _guard = ut_registry_guard!();
    log_i!("dummy_host_binding_db_manager_test start");

    let mut dummy_host_binding_db_manager = DummyHostBindingDbManager;
    let host_binding = HostBinding {
        device_key: DeviceKey::default(),
        binding_id: BindingId(0),
        user_info: UserInfo { user_key: UserKey { user_id: 0, sub_profile_id: 0 }, user_type: 0 },
        added_time: 0,
        last_used_time: 0,
        enrolled_protocol_id: 1,
        secure_protocol_id: 0,
    };
    let sk_info = HostBindingSk {
        sk: SecretBox::new([0u8; SHARE_KEY_LEN]),
        kdf_algorithm: 1,
        aead_algorithm: 1,
        mac_algorithm: 1,
    };
    let token = HostBindingToken { token: SecretBox::new([0u8; TOKEN_KEY_LEN]), atl: AuthTrustLevel::Atl0 };

    assert_eq!(dummy_host_binding_db_manager.add(&host_binding, &sk_info), Err(ErrorCode::GeneralError));
    assert!(dummy_host_binding_db_manager.get_by_binding_id(BindingId(0)).is_err());
    assert!(dummy_host_binding_db_manager
        .get_by_device_key(UserKey { user_id: 100, sub_profile_id: 0 }, &DeviceKey::default())
        .is_err());
    assert!(dummy_host_binding_db_manager.remove(BindingId(0)).is_err());
    assert!(dummy_host_binding_db_manager.update(&host_binding).is_err());
    assert!(dummy_host_binding_db_manager.generate_unique_binding_id().is_err());
    assert!(dummy_host_binding_db_manager.read_db().is_err());
    assert!(dummy_host_binding_db_manager.read_token(BindingId(0)).is_err());
    assert!(dummy_host_binding_db_manager.write_token(BindingId(0), &token).is_err());
    assert!(dummy_host_binding_db_manager.delete_token(BindingId(0)).is_err());
    assert!(dummy_host_binding_db_manager.is_token_valid(BindingId(0)).is_err());
    assert!(dummy_host_binding_db_manager.read_sk(BindingId(0)).is_err());
    assert!(dummy_host_binding_db_manager.write_sk(BindingId(0), &sk_info).is_err());
    assert!(dummy_host_binding_db_manager.delete_sk(BindingId(0)).is_err());
    assert!(dummy_host_binding_db_manager
        .get_list(Box::new(|_: &HostBinding| true) as HostBindingFilter)
        .is_empty());
}
