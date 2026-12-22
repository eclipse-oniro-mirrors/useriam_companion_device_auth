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

use crate::common::constants::{ErrorCode, ExecutorSecurityLevel, ProcessorInfo, ProcessorType, TrackAbilityLevel, MAX_PROCESSOR_NUM, SECURE_RANDOM_MAX_ATTEMPTS};
use crate::common::identifiers::TemplateId;
use crate::common::secret::{SecretBox32, SecretVec};
use crate::jobs::binding_signature_crypto;
use crate::traits::companion_device_db_manager::{CompanionDeviceDbManager, CompanionDeviceFilter};
use crate::traits::crypto_engine::CryptoEngineRegistry;
use crate::traits::db_manager::{CompanionDevice, CompanionDeviceSignPriKey, CompanionDeviceSk, CompanionDeviceProfile, CompanionDeviceToken, DeviceKey, UserInfo, UserKey};
use crate::traits::log_trace::RustFileId;
use crate::traits::storage_io::StorageIoRegistry;
use crate::utils::parcel::Parcel;
use crate::{log_e, log_i, p, Vec};
#[cfg(not(any(test, feature = "test-utils")))]
use alloc::{format, vec};
use core::mem;
#[cfg(any(test, feature = "test-utils"))]
use std::format;
pub(crate) const FILE_ID: u16 = RustFileId::DefaultCompanionDeviceDbManager as u16;
pub const CURRENT_VERSION: i32 = 0;
pub const COMPANION_DEVICE_DB: &str = "companion_device_db";
pub const COMPANION_DEVICE_PROFILE: &str = "companion_device_profile";
pub const COMPANION_DEVICE_PROCESSOR_INFO: &str = "companion_device_processor_info";
pub const COMPANION_DEVICE_SK: &str = "companion_device_sk";
pub const COMPANION_DEVICE_SIGN_PRI_KEY: &str = "companion_device_sign_pri_key";

const MAX_COMPANION_NUM: usize = 1;
const MAX_TOKEN_NUM: usize = 1;
const MAX_CAPABILITY_NUM: usize = 64;
const MAX_BUSINESS_ID_NUM: usize = 64;

pub struct DefaultCompanionDeviceDbManager {
    pub companion_devices: Vec<CompanionDevice>,
    pub companion_tokens: Vec<CompanionDeviceToken>,
}

impl DefaultCompanionDeviceDbManager {
    pub fn new() -> Self {
        DefaultCompanionDeviceDbManager {
            companion_devices: Vec::with_capacity(MAX_COMPANION_NUM),
            companion_tokens: Vec::with_capacity(MAX_TOKEN_NUM),
        }
    }

    fn get_index_by_template_id(&self, template_id: TemplateId) -> Option<usize> {
        self.companion_devices.iter().position(|companion_device| template_id == companion_device.template_id)
    }

    fn get_token_index(&self, template_id: TemplateId, processor_type: ProcessorType) -> Option<usize> {
        self.companion_tokens
            .iter()
            .position(|token| token.template_id == template_id && token.processor_type == processor_type)
    }

    fn generate_unique_id<'a, T, F, G>(&'a self, collection: F, id_extractor: G) -> Result<u64, ErrorCode>
    where
        T: 'a,
        F: Fn() -> &'a [T] + 'a,
        G: Fn(&T) -> u64 + 'a,
    {
        let mut attempts = 0;
        loop {
            let mut random_bytes = [0u8; mem::size_of::<u64>()];
            CryptoEngineRegistry::get().secure_random(&mut random_bytes).map_err(|_| {
                log_e!("secure_random fail");
                ErrorCode::GeneralError
            })?;
            let random = u64::from_ne_bytes(random_bytes);

            let exists = collection().iter().any(|item| id_extractor(item) == random);
            if !exists {
                return Ok(random);
            }

            attempts += 1;
            if attempts >= SECURE_RANDOM_MAX_ATTEMPTS {
                log_e!("Failed to generate unique ID after {} attempts", SECURE_RANDOM_MAX_ATTEMPTS);
                return Err(ErrorCode::GeneralError);
            }
        }
    }

    fn serialize_db(&self, parcel: &mut Parcel) {
        parcel.write_i32(CURRENT_VERSION);
        parcel.write_u32(self.companion_devices.len() as u32);

        for companion_device in &self.companion_devices {
            parcel.write_u64(companion_device.template_id.0);
            parcel.write_string(&companion_device.device_key.device_id);
            parcel.write_i32(companion_device.device_key.device_id_type);
            parcel.write_i32(companion_device.device_key.user_id);
            parcel.write_i32(companion_device.device_key.sub_profile_id);
            parcel.write_i32(companion_device.user_info.user_key.user_id);
            parcel.write_i32(companion_device.user_info.user_type);
            parcel.write_i32(companion_device.user_info.user_key.sub_profile_id);
            parcel.write_u64(companion_device.added_time);
            parcel.write_u32(companion_device.is_valid as u32);
            parcel.write_i32(companion_device.enrolled_capability_list.len() as i32);
            for &capability in &companion_device.enrolled_capability_list {
                parcel.write_u16(capability);
            }
            parcel.write_u16(companion_device.enrolled_protocol_id);
            parcel.write_u16(companion_device.secure_protocol_id);
        }
    }

    fn deserialize_db(&mut self, parcel: &mut Parcel) -> Result<(), ErrorCode> {
        let version = parcel.read_i32().map_err(|e| p!(e))?;
        if version > CURRENT_VERSION {
            log_e!("db_version is error, db_version:{}, current_version:{}", version, CURRENT_VERSION);
            return Err(ErrorCode::GeneralError);
        }
        self.companion_devices.clear();

        let count = parcel.read_u32().map_err(|e| p!(e))? as usize;
        if count > MAX_COMPANION_NUM {
            log_e!("count is error, count:{}", count);
            return Err(ErrorCode::GeneralError);
        }

        for _ in 0..count {
            let template_id = TemplateId(parcel.read_u64().map_err(|e| p!(e))?);
            let device_id = parcel.read_string().map_err(|e| p!(e))?;
            let device_id_type = parcel.read_i32().map_err(|e| p!(e))?;
            let user_id = parcel.read_i32().map_err(|e| p!(e))?;
            let sub_profile_id = parcel.read_i32().map_err(|e| p!(e))?;
            let user_info_user_id = parcel.read_i32().map_err(|e| p!(e))?;
            let user_info_user_type = parcel.read_i32().map_err(|e| p!(e))?;
            let user_info_sub_profile_id = parcel.read_i32().map_err(|e| p!(e))?;
            let added_time = parcel.read_u64().map_err(|e| p!(e))?;
            let is_valid_u32 = parcel.read_u32().map_err(|e| p!(e))?;
            let capability_list_len_raw = parcel.read_i32().map_err(|e| p!(e))?;
            if capability_list_len_raw < 0 || capability_list_len_raw as usize > MAX_CAPABILITY_NUM {
                log_e!("capability_list_len is invalid: {}", capability_list_len_raw);
                return Err(ErrorCode::GeneralError);
            }
            let capability_list_len = capability_list_len_raw as usize;
            let mut enrolled_capability_list = Vec::with_capacity(capability_list_len);
            for _ in 0..capability_list_len {
                let capability = parcel.read_u16().map_err(|e| p!(e))?;
                enrolled_capability_list.push(capability);
            }
            let enrolled_protocol_id = parcel.read_u16().map_err(|e| p!(e))?;
            let secure_protocol_id = parcel.read_u16().map_err(|e| p!(e))?;

            let companion_device = CompanionDevice {
                template_id,
                device_key: DeviceKey { device_id, device_id_type, user_id, sub_profile_id },
                user_info: UserInfo {
                    user_key: UserKey {
                        user_id: user_info_user_id,
                        sub_profile_id: user_info_sub_profile_id,
                    },
                    user_type: user_info_user_type,
                },
                added_time,
                is_valid: is_valid_u32 != 0,
                enrolled_capability_list,
                enrolled_protocol_id,
                secure_protocol_id,
            };

            self.companion_devices.push(companion_device);
        }

        Ok(())
    }

    fn serialize_profile(profile: &CompanionDeviceProfile, parcel: &mut Parcel) {
        parcel.write_i32(CURRENT_VERSION);
        parcel.write_string(&profile.device_model_info);
        parcel.write_string(&profile.device_name);
        parcel.write_string(&profile.device_user_name);
        parcel.write_i32(profile.enabled_business_ids.len() as i32);
        for &business_id in &profile.enabled_business_ids {
            parcel.write_i32(business_id);
        }
        parcel.write_i32(profile.device_type);
        parcel.write_i32(profile.supported_business_ids.len() as i32);
        for &supported_business_id in &profile.supported_business_ids {
            parcel.write_i32(supported_business_id);
        }
        parcel.write_string(&profile.device_sub_profile_name);
        parcel.write_string(&profile.icon_file_name);
    }

    fn deserialize_profile(parcel: &mut Parcel) -> Result<CompanionDeviceProfile, ErrorCode> {
        let version = parcel.read_i32().map_err(|e| p!(e))?;
        if version > CURRENT_VERSION {
            log_e!("db_version is error, db_version:{}, current_version:{}", version, CURRENT_VERSION);
            return Err(ErrorCode::GeneralError);
        }

        let device_model_info = parcel.read_string().map_err(|e| p!(e))?;
        let device_name = parcel.read_string().map_err(|e| p!(e))?;
        let device_user_name = parcel.read_string().map_err(|e| p!(e))?;
        let enabled_business_ids_len_raw = parcel.read_i32().map_err(|e| p!(e))?;
        if enabled_business_ids_len_raw < 0 || enabled_business_ids_len_raw as usize > MAX_BUSINESS_ID_NUM {
            log_e!("enabled_business_ids_len is invalid: {}", enabled_business_ids_len_raw);
            return Err(ErrorCode::BadParam);
        }
        let enabled_business_ids_len = enabled_business_ids_len_raw as usize;
        let mut enabled_business_ids = Vec::with_capacity(enabled_business_ids_len);
        for _ in 0..enabled_business_ids_len {
            let business_id = parcel.read_i32().map_err(|e| p!(e))?;
            enabled_business_ids.push(business_id);
        }

        let device_type = parcel.read_i32().map_err(|e| p!(e))?;

        let supported_business_ids_len_raw = parcel.read_i32().map_err(|e| p!(e))?;
        if supported_business_ids_len_raw < 0 || supported_business_ids_len_raw as usize > MAX_BUSINESS_ID_NUM {
            log_e!("supported_business_ids_len is invalid: {}", supported_business_ids_len_raw);
            return Err(ErrorCode::BadParam);
        }
        let supported_business_ids_len = supported_business_ids_len_raw as usize;
        let mut supported_business_ids = Vec::with_capacity(supported_business_ids_len);
        for _ in 0..supported_business_ids_len {
            let supported_business_id = parcel.read_i32().map_err(|e| p!(e))?;
            supported_business_ids.push(supported_business_id);
        }

        let device_sub_profile_name = parcel.read_string().map_err(|e| p!(e))?;
        let icon_file_name = parcel.read_string().map_err(|e| p!(e))?;

        Ok(CompanionDeviceProfile {
            device_model_info,
            device_name,
            device_user_name,
            enabled_business_ids,
            device_type,
            supported_business_ids,
            device_sub_profile_name,
            icon_file_name,
        })
    }

    fn serialize_processor_info(processor_infos: &[ProcessorInfo], parcel: &mut Parcel) {
        parcel.write_i32(CURRENT_VERSION);
        parcel.write_u32(processor_infos.len() as u32);
        for processor_info in processor_infos {
            parcel.write_i32(processor_info.processor_type as i32);
            parcel.write_i32(processor_info.esl as i32);
            parcel.write_i32(processor_info.track_ability_level as i32);
        }
    }

    fn deserialize_processor_info(parcel: &mut Parcel) -> Result<Vec<ProcessorInfo>, ErrorCode> {
        let version = parcel.read_i32().map_err(|e| p!(e))?;
        if version > CURRENT_VERSION {
            log_e!("db_version is error, db_version:{}, current_version:{}", version, CURRENT_VERSION);
            return Err(ErrorCode::GeneralError);
        }
        let count = parcel.read_u32().map_err(|e| p!(e))? as usize;
        if count > MAX_PROCESSOR_NUM {
            log_e!("capability processor count is error, count:{}", count);
            return Err(ErrorCode::GeneralError);
        }

        let mut processor_infos: Vec<ProcessorInfo> = Vec::with_capacity(count);
        for _ in 0..count {
            let processor_type_value = parcel.read_i32().map_err(|e| p!(e))?;
            let esl_value = parcel.read_i32().map_err(|e| p!(e))?;
            let track_ability_level_value = parcel.read_i32().map_err(|e| p!(e))?;
            let processor_type = ProcessorType::try_from(processor_type_value).map_err(|e| p!(e))?;
            let track_ability_level = TrackAbilityLevel::try_from(track_ability_level_value).map_err(|e| p!(e))?;
            let esl = ExecutorSecurityLevel::try_from(esl_value).map_err(|e| p!(e))?;
            let processor_info = ProcessorInfo { processor_type, esl, track_ability_level };

            processor_infos.push(processor_info);
        }

        Ok(processor_infos)
    }

    fn serialize_sk(sk_infos: &[CompanionDeviceSk], parcel: &mut Parcel) {
        parcel.write_i32(CURRENT_VERSION);
        parcel.write_u32(sk_infos.len() as u32);

        for sk_info in sk_infos {
            parcel.write_i32(sk_info.processor_type as i32);
            parcel.write_u16(sk_info.kdf_algorithm);
            parcel.write_u16(sk_info.aead_algorithm);
            parcel.write_u16(sk_info.mac_algorithm);
            parcel.write_bytes(&sk_info.sk);
        }
    }

    fn deserialize_sk(parcel: &mut Parcel) -> Result<Vec<CompanionDeviceSk>, ErrorCode> {
        let version = parcel.read_i32().map_err(|e| p!(e))?;
        if version > CURRENT_VERSION {
            log_e!("db_version is error, db_version:{}, current_version:{}", version, CURRENT_VERSION);
            return Err(ErrorCode::GeneralError);
        }

        let count = parcel.read_u32().map_err(|e| p!(e))? as usize;
        if count > MAX_PROCESSOR_NUM {
            log_e!("sk processor count is error, count:{}", count);
            return Err(ErrorCode::GeneralError);
        }
        let mut sk_infos: Vec<CompanionDeviceSk> = Vec::with_capacity(count);

        for _ in 0..count {
            let processor_type_value = parcel.read_i32().map_err(|e| p!(e))?;
            let processor_type = ProcessorType::try_from(processor_type_value).map_err(|e| p!(e))?;
            let kdf_algorithm = parcel.read_u16().map_err(|e| p!(e))?;
            let aead_algorithm = parcel.read_u16().map_err(|e| p!(e))?;
            let mac_algorithm = parcel.read_u16().map_err(|e| p!(e))?;
            let mut sk = SecretBox32::zeroed();
            parcel.read_bytes(sk.as_mut_slice()).map_err(|e| p!(e))?;

            let sk_info =
                CompanionDeviceSk { processor_type, kdf_algorithm, aead_algorithm, mac_algorithm, sk };
            sk_infos.push(sk_info);
        }

        Ok(sk_infos)
    }

    fn write_db(&self) -> Result<(), ErrorCode> {
        log_i!("write_db start");
        let mut parcel = Parcel::new();
        self.serialize_db(&mut parcel);
        StorageIoRegistry::get().write(COMPANION_DEVICE_DB, parcel.as_slice()).map_err(|e| p!(e))?;
        Ok(())
    }

    fn write_extra_file(
        &self,
        template_id: TemplateId,
        profile: &CompanionDeviceProfile,
        processor_info: &[ProcessorInfo],
        sk_info: &[CompanionDeviceSk],
        binding_signature_key: Option<&CompanionDeviceSignPriKey>,
    ) -> Result<(), ErrorCode> {
        self.write_profile(template_id, profile)?;
        self.write_processor_info(template_id, processor_info)?;
        self.write_sk(template_id, sk_info)?;
        if let Some(binding_signature_key) = binding_signature_key {
            self.write_binding_signature_key(template_id, binding_signature_key)?;
        }
        Ok(())
    }

    fn delete_extra_file(&self, template_id: TemplateId) {
        let _ = self.delete_profile(template_id);
        let _ = self.delete_processor_info(template_id);
        let _ = self.delete_sk(template_id);
        let _ = self.delete_binding_signature_key(template_id);
    }

    fn serialize_binding_signature_key(binding_signature_key: &CompanionDeviceSignPriKey, parcel: &mut Parcel) {
        parcel.write_i32(CURRENT_VERSION);
        parcel.write_u16(binding_signature_key.alg_id);
        parcel.write_bytes(&binding_signature_key.pri_key);
    }

    fn deserialize_binding_signature_key(parcel: &mut Parcel) -> Result<CompanionDeviceSignPriKey, ErrorCode> {
        let version = parcel.read_i32().map_err(|e| p!(e))?;
        if version > CURRENT_VERSION {
            log_e!("db_version is error, db_version:{}, current_version:{}", version, CURRENT_VERSION);
            return Err(ErrorCode::GeneralError);
        }

        let alg_id = parcel.read_u16().map_err(|e| p!(e))?;
        let mut pri_key = SecretVec::from(vec![0u8; binding_signature_crypto::pri_key_len(alg_id)?]);
        parcel.read_bytes(pri_key.as_mut_slice()).map_err(|e| p!(e))?;
        Ok(CompanionDeviceSignPriKey { alg_id, pri_key })
    }
}

impl CompanionDeviceDbManager for DefaultCompanionDeviceDbManager {
    fn add(
        &mut self,
        companion_device: &CompanionDevice,
        profile: &CompanionDeviceProfile,
        processor_info: &[ProcessorInfo],
        sk_info: &[CompanionDeviceSk],
        binding_signature_key: Option<&CompanionDeviceSignPriKey>,
    ) -> Result<(), ErrorCode> {
        log_i!("add start");
        if companion_device.device_key.device_id.is_empty() {
            log_e!("Invalid device ID");
            return Err(ErrorCode::BadParam);
        }

        if processor_info.len() > MAX_PROCESSOR_NUM || sk_info.len() > MAX_PROCESSOR_NUM {
            log_e!(
                "processor num exceeds limit, capability:{}, sk:{}",
                processor_info.len(),
                sk_info.len()
            );
            return Err(ErrorCode::BadParam);
        }

        if self.companion_devices.len() >= MAX_COMPANION_NUM {
            log_e!("device limit reached");
            return Err(ErrorCode::ExceedLimit);
        }

        if self.get_index_by_template_id(companion_device.template_id).is_some() {
            log_e!("template id already exists");
            return Err(ErrorCode::BadParam);
        }

        if let Err(err) =
            self.write_extra_file(companion_device.template_id, profile, processor_info, sk_info, binding_signature_key)
        {
            log_e!("write device extra file fail:{:?}", err);
            self.delete_extra_file(companion_device.template_id);
            return Err(err);
        }

        self.companion_devices.push(companion_device.clone());
        let result = self.write_db();
        if result.is_ok() {
            log_i!("Device added successfully, template_id: {}", companion_device.template_id);
            return result;
        }
        log_e!("write_db fail");
        self.delete_extra_file(companion_device.template_id);
        if let Some(index) = self.companion_devices.iter().position(|d| d.template_id == companion_device.template_id) {
            self.companion_devices.remove(index);
        }
        result
    }

    fn get(&self, template_id: TemplateId) -> Result<CompanionDevice, ErrorCode> {
        log_i!("get start");
        self.get_index_by_template_id(template_id)
            .map(|index| self.companion_devices[index].clone())
            .ok_or_else(|| {
                log_e!("No device matching filter found");
                ErrorCode::NotFound
            })
    }

    fn get_list(&self, filter: CompanionDeviceFilter) -> Vec<CompanionDevice> {
        log_i!("get_list start");
        self.companion_devices.iter().filter(|companion_device| filter(companion_device)).cloned().collect()
    }

    fn remove(&mut self, template_id: TemplateId) -> Result<CompanionDevice, ErrorCode> {
        log_i!("remove start");
        let companion_device = self
            .get_index_by_template_id(template_id)
            .map(|index| {
                let companion_device = self.companion_devices.remove(index);
                log_i!("Device removed successfully, template_id: {}", companion_device.template_id);
                companion_device
            })
            .ok_or_else(|| {
                log_e!("No device matching filter found for remove");
                ErrorCode::NotFound
            })?;
        if let Err(err) = self.write_db() {
            log_e!("write_db_with_fail_rollback fail:{:?}", err);
            self.companion_devices.push(companion_device);
            return Err(err);
        }
        self.delete_extra_file(companion_device.template_id);
        self.companion_tokens.retain(|token| token.template_id != companion_device.template_id);
        Ok(companion_device)
    }

    fn update(&mut self, companion_device: &CompanionDevice) -> Result<(), ErrorCode> {
        log_i!("update start");
        let index = self.get_index_by_template_id(companion_device.template_id).ok_or_else(|| {
            log_e!("No template id matching");
            ErrorCode::NotFound
        })?;

        let companion_device_old = self.companion_devices[index].clone();
        self.companion_devices[index] = companion_device.clone();
        if let Err(err) = self.write_db() {
            log_e!("write_db fail:{:?}", err);
            self.companion_devices[index] = companion_device_old;
            return Err(err);
        }
        Ok(())
    }

    fn generate_unique_template_id(&self) -> Result<TemplateId, ErrorCode> {
        log_i!("generate_unique_template_id start");
        Ok(TemplateId(self.generate_unique_id(move || self.companion_devices.as_slice(), |companion_device| companion_device.template_id.0)?))
    }

    fn set_token(
        &mut self,
        template_id: TemplateId,
        processor_type: ProcessorType,
        token: &CompanionDeviceToken,
    ) -> Result<(), ErrorCode> {
        log_i!("set_token start");
        if token.template_id != template_id || token.processor_type != processor_type {
            log_e!("token row key mismatch, template_id:{}, processor_type:{:?}", template_id, processor_type);
            return Err(ErrorCode::BadParam);
        }
        if self.get_index_by_template_id(template_id).is_none() {
            log_e!("template id not exists");
            return Err(ErrorCode::BadParam);
        }

        match self.get_token_index(template_id, processor_type) {
            Some(index) => {
                self.companion_tokens[index] = token.clone();
            },
            None => {
                if self.companion_tokens.len() >= MAX_TOKEN_NUM {
                    log_e!("token limit reached");
                    return Err(ErrorCode::ExceedLimit);
                }
                self.companion_tokens.push(token.clone());
                log_i!("Token added successfully for template_id: {}", template_id);
            },
        }

        Ok(())
    }

    fn get_token(&self, template_id: TemplateId, processor_type: ProcessorType) -> Result<CompanionDeviceToken, ErrorCode> {
        log_i!("get_token start");
        self.get_token_index(template_id, processor_type)
            .map(|index| self.companion_tokens[index].clone())
            .ok_or_else(|| {
                log_e!(
                    "Token not found for template_id: {}, processor_type: {:?}",
                    template_id,
                    processor_type
                );
                ErrorCode::NotFound
            })
    }

    fn remove_token(&mut self, template_id: TemplateId, processor_type: ProcessorType) -> Result<(), ErrorCode> {
        log_i!("remove_token start");
        match self.get_token_index(template_id, processor_type) {
            Some(index) => {
                self.companion_tokens.remove(index);
                log_i!(
                    "Token removed successfully for template_id: {}, processor_type: {:?}",
                    template_id,
                    processor_type
                );
                Ok(())
            },
            None => {
                log_e!(
                    "Token not found for remove, template_id: {}, processor_type: {:?}",
                    template_id,
                    processor_type
                );
                Err(ErrorCode::NotFound)
            },
        }
    }

    fn update_token(
        &mut self,
        template_id: TemplateId,
        processor_type: ProcessorType,
        token: &CompanionDeviceToken,
    ) -> Result<(), ErrorCode> {
        log_i!("update_token start");
        if token.template_id != template_id || token.processor_type != processor_type {
            log_e!("token row key mismatch, template_id:{}, processor_type:{:?}", template_id, processor_type);
            return Err(ErrorCode::BadParam);
        }
        if let Some(index) = self.get_token_index(template_id, processor_type) {
            self.companion_tokens[index] = token.clone();
            log_i!(
                "Token updated successfully for template_id: {}, processor_type: {:?}",
                template_id,
                processor_type
            );
            Ok(())
        } else {
            log_e!(
                "Token not found for update, template_id: {}, processor_type: {:?}",
                template_id,
                processor_type
            );
            Err(ErrorCode::NotFound)
        }
    }

    fn read_db(&mut self) -> Result<(), ErrorCode> {
        log_i!("read_db start");
        let db_data: Vec<u8> = StorageIoRegistry::get().read(COMPANION_DEVICE_DB).map_err(|e| p!(e))?;
        if db_data.is_empty() {
            log_i!("device db is empty");
            return Ok(());
        }

        let mut parcel = Parcel::from(db_data);
        if let Err(err) = self.deserialize_db(&mut parcel) {
            log_e!("deserialize_db fail:{:?}", err);
            self.companion_devices.clear();
            return Err(err);
        }
        Ok(())
    }

    fn read_profile(&self, template_id: TemplateId) -> Result<CompanionDeviceProfile, ErrorCode> {
        log_i!("read_profile start, template_id:{}", template_id);
        let filename = format!("{:x}_{}", template_id.0, COMPANION_DEVICE_PROFILE);
        let base_info_data: Vec<u8> = StorageIoRegistry::get().read(&filename).map_err(|e| p!(e))?;
        if base_info_data.is_empty() {
            log_i!("device base info is empty");
            return Err(ErrorCode::GeneralError);
        }

        let mut parcel = Parcel::from(base_info_data);
        Self::deserialize_profile(&mut parcel)
    }

    fn write_profile(&self, template_id: TemplateId, profile: &CompanionDeviceProfile) -> Result<(), ErrorCode> {
        log_i!("write_profile start, template_id:{}", template_id);
        let filename = format!("{:x}_{}", template_id.0, COMPANION_DEVICE_PROFILE);
        let mut parcel = Parcel::new();
        Self::serialize_profile(profile, &mut parcel);
        StorageIoRegistry::get().write(&filename, parcel.as_slice()).map_err(|e| p!(e))?;
        Ok(())
    }

    fn delete_profile(&self, template_id: TemplateId) -> Result<(), ErrorCode> {
        log_i!("delete_profile start, template_id:{}", template_id);
        let filename = format!("{:x}_{}", template_id.0, COMPANION_DEVICE_PROFILE);
        StorageIoRegistry::get().delete(&filename).map_err(|e| p!(e))?;
        Ok(())
    }

    fn read_processor_info(&self, template_id: TemplateId) -> Result<Vec<ProcessorInfo>, ErrorCode> {
        log_i!("read_processor_info start, template_id:{}", template_id);
        let filename = format!("{:x}_{}", template_id.0, COMPANION_DEVICE_PROCESSOR_INFO);
        let processor_info_data: Vec<u8> = StorageIoRegistry::get().read(&filename).map_err(|e| p!(e))?;
        if processor_info_data.is_empty() {
            log_i!("device capability info is empty");
            return Ok(Vec::new());
        }

        let mut parcel = Parcel::from(processor_info_data);
        Self::deserialize_processor_info(&mut parcel)
    }

    fn write_processor_info(
        &self,
        template_id: TemplateId,
        processor_info: &[ProcessorInfo],
    ) -> Result<(), ErrorCode> {
        log_i!("write_processor_info start, template_id:{}", template_id);
        let filename = format!("{:x}_{}", template_id.0, COMPANION_DEVICE_PROCESSOR_INFO);
        let mut parcel = Parcel::new();
        Self::serialize_processor_info(processor_info, &mut parcel);
        StorageIoRegistry::get().write(&filename, parcel.as_slice()).map_err(|e| p!(e))?;
        Ok(())
    }

    fn delete_processor_info(&self, template_id: TemplateId) -> Result<(), ErrorCode> {
        log_i!("delete_processor_info start, template_id:{}", template_id);
        let filename = format!("{:x}_{}", template_id.0, COMPANION_DEVICE_PROCESSOR_INFO);
        StorageIoRegistry::get().delete(&filename).map_err(|e| p!(e))?;
        Ok(())
    }

    fn read_sk(&self, template_id: TemplateId) -> Result<Vec<CompanionDeviceSk>, ErrorCode> {
        log_i!("read_sk start, template_id:{}", template_id);
        let filename = format!("{:x}_{}", template_id.0, COMPANION_DEVICE_SK);
        let sk_info_data: Vec<u8> = StorageIoRegistry::get().read(&filename).map_err(|e| p!(e))?;
        if sk_info_data.is_empty() {
            log_i!("device sk info is empty");
            return Err(ErrorCode::GeneralError);
        }

        let mut parcel = Parcel::from(sk_info_data);
        Self::deserialize_sk(&mut parcel)
    }

    fn write_sk(&self, template_id: TemplateId, sk_info: &[CompanionDeviceSk]) -> Result<(), ErrorCode> {
        log_i!("write_sk start, template_id:{}", template_id);
        let filename = format!("{:x}_{}", template_id.0, COMPANION_DEVICE_SK);
        let mut parcel = Parcel::new();
        Self::serialize_sk(sk_info, &mut parcel);
        StorageIoRegistry::get().write(&filename, parcel.as_slice()).map_err(|e| p!(e))?;
        Ok(())
    }

    fn delete_sk(&self, template_id: TemplateId) -> Result<(), ErrorCode> {
        log_i!("delete_sk start, template_id:{}", template_id);
        let filename = format!("{:x}_{}", template_id.0, COMPANION_DEVICE_SK);
        StorageIoRegistry::get().delete(&filename).map_err(|e| p!(e))?;
        Ok(())
    }

    fn read_binding_signature_key(&self, template_id: TemplateId) -> Result<CompanionDeviceSignPriKey, ErrorCode> {
        log_i!("read_binding_signature_key start, template_id:{}", template_id);
        let filename = format!("{:x}_{}", template_id.0, COMPANION_DEVICE_SIGN_PRI_KEY);
        let binding_signature_key_data: Vec<u8> = StorageIoRegistry::get().read(&filename).map_err(|e| p!(e))?;
        if binding_signature_key_data.is_empty() {
            log_i!("device binding signature key is empty");
            return Err(ErrorCode::GeneralError);
        }

        let mut parcel = Parcel::from(binding_signature_key_data);
        Self::deserialize_binding_signature_key(&mut parcel)
    }

    fn write_binding_signature_key(
        &self,
        template_id: TemplateId,
        binding_signature_key: &CompanionDeviceSignPriKey,
    ) -> Result<(), ErrorCode> {
        log_i!("write_binding_signature_key start, template_id:{}", template_id);
        let filename = format!("{:x}_{}", template_id.0, COMPANION_DEVICE_SIGN_PRI_KEY);
        let mut parcel = Parcel::new();
        Self::serialize_binding_signature_key(binding_signature_key, &mut parcel);
        StorageIoRegistry::get().write(&filename, parcel.as_slice()).map_err(|e| p!(e))?;
        Ok(())
    }

    fn delete_binding_signature_key(&self, template_id: TemplateId) -> Result<(), ErrorCode> {
        log_i!("delete_binding_signature_key start, template_id:{}", template_id);
        let filename = format!("{:x}_{}", template_id.0, COMPANION_DEVICE_SIGN_PRI_KEY);
        StorageIoRegistry::get().delete(&filename).map_err(|e| p!(e))?;
        Ok(())
    }
}

impl Default for DefaultCompanionDeviceDbManager {
    fn default() -> Self {
        Self::new()
    }
}
