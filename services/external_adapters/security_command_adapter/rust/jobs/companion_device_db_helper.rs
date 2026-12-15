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

use crate::common::constants::{Capability, ErrorCode, ProcessorType, validate_secure_protocol_id};
use crate::common::identifiers::TemplateId;
use crate::jobs::message_crypto;
use crate::traits::companion_device_db_manager::CompanionDeviceDbManagerRegistry;
use crate::common::algorithm::validate_sk_algorithms;
use crate::traits::db_manager::{CompanionDevice, SessionKeyParam, UserKey};
use crate::traits::log_trace::RustFileId;
use crate::{log_e, log_i, p, Box, String, Vec};
pub(crate) const FILE_ID: u16 = RustFileId::CompanionDeviceDbHelper as u16;
pub fn check_device_capability(template_id: TemplateId, required_capability: Capability) -> Result<(), ErrorCode> {
    let device_info = CompanionDeviceDbManagerRegistry::get().get_device(template_id).map_err(|e| {
        log_e!("get_device failed for template_id:{}, err:{:?}", template_id, e);
        e
    })?;

    let capability_value = required_capability as u16;
    if !device_info.enrolled_capability_list.contains(&capability_value) {
        log_e!(
            "Device does not have required capability, template_id:{}, required:{:?}",
            template_id,
            required_capability
        );
        return Err(ErrorCode::GeneralError);
    }

    log_i!(
        "Device capability check passed, template_id:{}, capability:{:?}",
        template_id,
        required_capability
    );
    Ok(())
}

pub fn update_companion_device_valid_flag(template_id: TemplateId, is_valid: bool) -> Result<(), ErrorCode> {
    let mut device_info = CompanionDeviceDbManagerRegistry::get_mut().get_device(template_id)?;
    device_info.is_valid = is_valid;
    CompanionDeviceDbManagerRegistry::get_mut().update_device(&device_info)?;
    Ok(())
}

pub fn get_companion_device_by_user_key(user_key: UserKey) -> Result<Vec<CompanionDevice>, ErrorCode> {
    let filter = Box::new(move |device_info: &CompanionDevice| {
        device_info.user_info.user_key.user_id == user_key.user_id
            && device_info.user_info.user_key.sub_profile_id == user_key.sub_profile_id
    });
    let device_info = CompanionDeviceDbManagerRegistry::get_mut().get_device_list(filter);
    Ok(device_info)
}

pub fn delete_companion_device_token(template_id: TemplateId) -> Result<(), ErrorCode> {
    CompanionDeviceDbManagerRegistry::get().get_device(template_id)?;
    let processor_infos =
        CompanionDeviceDbManagerRegistry::get_mut().read_device_processor_info(template_id)?;
    for processor_info in &processor_infos {
        match CompanionDeviceDbManagerRegistry::get_mut()
            .remove_token(template_id, processor_info.processor_type)
        {
            Ok(_) | Err(ErrorCode::NotFound) => {
                log_i!(
                    "token row removed or already absent: template_id:{}, processor_type:{:?}",
                    template_id,
                    processor_info.processor_type
                );
            },
            Err(e) => {
                log_e!(
                    "remove_token failed, best-effort continue: template_id:{}, processor_type:{:?}, err:{:?}",
                    template_id,
                    processor_info.processor_type,
                    e
                );
            },
        }
    }
    Ok(())
}

pub fn update_companion_device_info(
    template_id: TemplateId,
    device_model_info: String,
    device_name: String,
    device_user_name: String,
    supported_business_ids: Vec<i32>,
    device_sub_profile_name: String,
) -> Result<(), ErrorCode> {
    let mut device_profile = CompanionDeviceDbManagerRegistry::get_mut().read_device_profile(template_id)?;
    device_profile.device_model_info = device_model_info;
    device_profile.device_name = device_name;
    device_profile.device_user_name = device_user_name;
    device_profile.supported_business_ids = supported_business_ids;
    device_profile.device_sub_profile_name = device_sub_profile_name;
    CompanionDeviceDbManagerRegistry::get_mut().write_device_profile(template_id, &device_profile)?;
    Ok(())
}

pub fn update_device_business_id(template_id: TemplateId, business_ids: Vec<i32>) -> Result<(), ErrorCode> {
    let _device_info = CompanionDeviceDbManagerRegistry::get().get_device(template_id).map_err(|e| {
        log_e!("get_device failed for template_id:{}, err:{:?}", template_id, e);
        e
    })?;

    let mut device_profile = CompanionDeviceDbManagerRegistry::get_mut().read_device_profile(template_id)?;
    device_profile.business_ids = business_ids;
    CompanionDeviceDbManagerRegistry::get_mut().write_device_profile(template_id, &device_profile)
}

pub fn get_session_key(
    template_id: TemplateId,
    processor_type: ProcessorType,
    salt: &[u8],
) -> Result<SessionKeyParam, ErrorCode> {
    let sk_infos = CompanionDeviceDbManagerRegistry::get_mut().read_device_sk(template_id).map_err(|e| p!(e))?;
    for sk_info in sk_infos {
        if sk_info.processor_type == processor_type {
            validate_sk_algorithms(sk_info.kdf_algorithm, sk_info.aead_algorithm, sk_info.mac_algorithm)?;
            let session_key =
                message_crypto::derive_session_key(sk_info.kdf_algorithm, salt, &sk_info.sk).map_err(|e| p!(e))?;
            return Ok(SessionKeyParam {
                session_key,
                aead_algorithm: sk_info.aead_algorithm,
                mac_algorithm: sk_info.mac_algorithm,
            });
        }
    }
    log_e!("get_session_key fail");
    Err(ErrorCode::GeneralError)
}

pub fn get_device_secure_protocol_id(template_id: TemplateId) -> Result<u16, ErrorCode> {
    let device_info = CompanionDeviceDbManagerRegistry::get().get_device(template_id).map_err(|e| p!(e))?;
    validate_secure_protocol_id(device_info.secure_protocol_id)?;
    Ok(device_info.secure_protocol_id)
}

pub fn verify_template(template_ids: Vec<u64>) -> Result<(), ErrorCode> {
    log_i!("verify_template start");
    let device_info_list = CompanionDeviceDbManagerRegistry::get().get_device_list(Box::new(|_| true));
    for device_info in device_info_list {
        if !template_ids.contains(&device_info.template_id.0) {
            if let Err(err) = CompanionDeviceDbManagerRegistry::get_mut().remove_device(device_info.template_id) {
                log_e!("remove_device failed, err: {:?}", err);
            }
        }
    }
    Ok(())
}
