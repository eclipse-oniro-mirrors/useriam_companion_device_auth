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

use crate::common::constants::{ErrorCode, validate_secure_protocol_id};
use crate::common::identifiers::BindingId;
use crate::jobs::message_crypto;
use crate::common::algorithm::validate_sk_algorithms;
use crate::traits::db_manager::{HostBinding, HostBindingSignaturePubKey, HostBindingSk, SessionKeyParam};
use crate::traits::host_binding_db_manager::HostBindingDbManagerRegistry;
use crate::traits::log_trace::RustFileId;
use crate::traits::time_keeper::TimeKeeperRegistry;
use crate::{log_e, p};
pub(crate) const FILE_ID: u16 = RustFileId::HostBindingDbHelper as u16;
pub fn add_host_binding(
    device_info: &HostBinding,
    sk_info: &HostBindingSk,
    binding_signature_key: Option<&HostBindingSignaturePubKey>,
) -> Result<Option<BindingId>, ErrorCode> {
    let mut same_device_replaced_binding_id = None;
    if let Ok(info) = HostBindingDbManagerRegistry::get()
        .get_device_by_device_key(device_info.user_info.user_key, &device_info.device_key)
    {
        if HostBindingDbManagerRegistry::get_mut().remove_device(info.binding_id).is_ok() {
            same_device_replaced_binding_id = Some(info.binding_id);
        } else {
            log_e!("remove device fail");
        }
    }

    let cross_device_replaced_binding_id = HostBindingDbManagerRegistry::get_mut().add_device(device_info, sk_info)?;
    if let Some(binding_signature_key) = binding_signature_key {
        if let Err(e) =
            HostBindingDbManagerRegistry::get_mut().write_binding_signature_key(device_info.binding_id, binding_signature_key)
        {
            log_e!("write_binding_signature_key fail, rollback binding:{}, err:{:?}", device_info.binding_id, e);
            if let Err(remove_err) = HostBindingDbManagerRegistry::get_mut().remove_device(device_info.binding_id) {
                log_e!("rollback fail, binding:{}, err:{:?}", device_info.binding_id, remove_err);
            }
            return Err(e);
        }
    }
    if same_device_replaced_binding_id.is_some() && cross_device_replaced_binding_id.is_some() {
        log_e!(
            "unexpected: both same-device replacement ({:?}) and cross-device eviction ({:?}) occurred",
            same_device_replaced_binding_id,
            cross_device_replaced_binding_id
        );
    }
    Ok(same_device_replaced_binding_id.or(cross_device_replaced_binding_id))
}

pub fn update_host_binding_last_used_time(binding_id: BindingId) -> Result<(), ErrorCode> {
    let mut device_info = HostBindingDbManagerRegistry::get_mut().get_device_by_binding_id(binding_id)?;
    device_info.last_used_time = TimeKeeperRegistry::get().get_rtc_time().map_err(|e| p!(e))?;
    HostBindingDbManagerRegistry::get_mut().update_device(&device_info)?;
    Ok(())
}

pub fn get_session_key(binding_id: BindingId, salt: &[u8]) -> Result<SessionKeyParam, ErrorCode> {
    let sk = HostBindingDbManagerRegistry::get_mut().read_device_sk(binding_id).map_err(|e| p!(e))?;
    validate_sk_algorithms(sk.kdf_algorithm, sk.aead_algorithm, sk.mac_algorithm)?;
    let session_key = message_crypto::derive_session_key(sk.kdf_algorithm, salt, &sk.sk).map_err(|e| p!(e))?;
    Ok(SessionKeyParam {
        session_key,
        aead_algorithm: sk.aead_algorithm,
        mac_algorithm: sk.mac_algorithm,
    })
}

pub fn get_binding_secure_protocol_id(binding_id: BindingId) -> Result<u16, ErrorCode> {
    let binding = HostBindingDbManagerRegistry::get().get_device_by_binding_id(binding_id).map_err(|e| p!(e))?;
    validate_secure_protocol_id(binding.secure_protocol_id)?;
    Ok(binding.secure_protocol_id)
}
