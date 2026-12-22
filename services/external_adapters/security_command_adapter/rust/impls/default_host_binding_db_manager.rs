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

use crate::common::constants::{AuthTrustLevel, ErrorCode, SECURE_RANDOM_MAX_ATTEMPTS};
use crate::common::identifiers::BindingId;
use crate::common::secret::SecretBox32;
use crate::jobs::binding_signature_crypto;
use crate::traits::crypto_engine::CryptoEngineRegistry;
use crate::traits::db_manager::{
    DeviceKey, HostBinding, HostBindingSk, HostBindingSignaturePubKey, HostBindingToken, UserInfo, UserKey,
};
use crate::traits::host_binding_db_manager::{HostBindingDbManager, HostBindingFilter};
use crate::traits::log_trace::RustFileId;
use crate::traits::storage_io::StorageIoRegistry;
use crate::utils::parcel::Parcel;
use crate::{log_e, log_i, p, Vec};
#[cfg(not(any(test, feature = "test-utils")))]
use alloc::{format, vec};
use core::mem;
#[cfg(any(test, feature = "test-utils"))]
use std::format;
pub(crate) const FILE_ID: u16 = RustFileId::DefaultHostBindingDbManager as u16;
pub const CURRENT_VERSION: i32 = 0;
pub const HOST_BINDING_DB: &str = "host_binding_db";
pub const HOST_BINDING_SK: &str = "host_binding_sk";
pub const HOST_BINDING_TOKEN: &str = "host_binding_token";
pub const HOST_BINDING_SIGN_PUB_KEY: &str = "host_binding_sign_pub_key";

pub const MAX_HOST_BINDING_NUM: usize = 5;
pub const MAX_HOST_BINDING_NUM_PER_USER: usize = 1;

pub struct DefaultHostBindingDbManager {
    pub host_bindings: Vec<HostBinding>,
}

impl DefaultHostBindingDbManager {
    pub fn new() -> Self {
        DefaultHostBindingDbManager { host_bindings: Vec::with_capacity(MAX_HOST_BINDING_NUM) }
    }

    fn get_index_by_binding_id(&self, binding_id: BindingId) -> Option<usize> {
        self.host_bindings.iter().position(|info| info.binding_id == binding_id)
    }

    fn get_index_by_device_key(&self, user_key: UserKey, device_key: &DeviceKey) -> Option<usize> {
        self.host_bindings.iter().position(|info| device_key == &info.device_key && user_key == info.user_info.user_key)
    }

    fn generate_unique_id<'a, T, F, G>(&'a self, collection: F, id_extractor: G) -> Result<i32, ErrorCode>
    where
        T: 'a,
        F: Fn() -> &'a [T] + 'a,
        G: Fn(&T) -> i32 + 'a,
    {
        let mut attempts = 0;
        loop {
            let mut random_bytes = [0u8; mem::size_of::<i32>()];
            CryptoEngineRegistry::get().secure_random(&mut random_bytes).map_err(|_| {
                log_e!("secure_random fail");
                ErrorCode::GeneralError
            })?;

            let random = i32::from_le_bytes(random_bytes);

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
        parcel.write_u32(self.host_bindings.len() as u32);

        for host_binding in &self.host_bindings {
            parcel.write_string(&host_binding.device_key.device_id);
            parcel.write_i32(host_binding.device_key.device_id_type);
            parcel.write_i32(host_binding.device_key.user_id);
            parcel.write_i32(host_binding.device_key.sub_profile_id);
            parcel.write_i32(host_binding.binding_id.0 as i32);
            parcel.write_i32(host_binding.user_info.user_key.user_id);
            parcel.write_i32(host_binding.user_info.user_type);
            parcel.write_i32(host_binding.user_info.user_key.sub_profile_id);
            parcel.write_u64(host_binding.added_time);
            parcel.write_u64(host_binding.last_used_time);
            parcel.write_u16(host_binding.enrolled_protocol_id);
            parcel.write_u16(host_binding.secure_protocol_id);
        }
    }

    fn deserialize_db(&mut self, parcel: &mut Parcel) -> Result<(), ErrorCode> {
        let version = parcel.read_i32().map_err(|e| p!(e))?;
        if version > CURRENT_VERSION {
            log_e!("db_version is error, db_version:{}, current_version:{}", version, CURRENT_VERSION);
            return Err(ErrorCode::GeneralError);
        }

        self.host_bindings.clear();
        let count = parcel.read_u32().map_err(|e| p!(e))? as usize;
        if count > MAX_HOST_BINDING_NUM {
            log_e!("count is error, count:{}", count);
            return Err(ErrorCode::GeneralError);
        }

        for _ in 0..count {
            let device_id = parcel.read_string().map_err(|e| p!(e))?;
            let device_id_type = parcel.read_i32().map_err(|e| p!(e))?;
            let user_id = parcel.read_i32().map_err(|e| p!(e))?;
            let sub_profile_id = parcel.read_i32().map_err(|e| p!(e))?;
            let binding_id = BindingId::from(parcel.read_i32().map_err(|e| p!(e))?);
            let user_info_user_id = parcel.read_i32().map_err(|e| p!(e))?;
            let user_info_user_type = parcel.read_i32().map_err(|e| p!(e))?;
            let user_info_sub_profile_id = parcel.read_i32().map_err(|e| p!(e))?;
            let added_time = parcel.read_u64().map_err(|e| p!(e))?;
            let last_used_time = parcel.read_u64().map_err(|e| p!(e))?;
            let enrolled_protocol_id = parcel.read_u16().map_err(|e| p!(e))?;
            let secure_protocol_id = parcel.read_u16().map_err(|e| p!(e))?;

            let host_binding = HostBinding {
                device_key: DeviceKey { device_id, device_id_type, user_id, sub_profile_id },
                binding_id,
                user_info: UserInfo {
                    user_key: UserKey {
                        user_id: user_info_user_id,
                        sub_profile_id: user_info_sub_profile_id,
                    },
                    user_type: user_info_user_type,
                },
                added_time,
                last_used_time,
                enrolled_protocol_id,
                secure_protocol_id,
            };
            self.host_bindings.push(host_binding);
        }

        Ok(())
    }

    fn serialize_token(host_binding_token: &HostBindingToken, parcel: &mut Parcel) {
        parcel.write_i32(CURRENT_VERSION);
        parcel.write_bytes(&host_binding_token.token);
        parcel.write_i32(host_binding_token.atl as i32);
    }

    fn deserialize_token(parcel: &mut Parcel) -> Result<HostBindingToken, ErrorCode> {
        let version = parcel.read_i32().map_err(|e| p!(e))?;
        if version > CURRENT_VERSION {
            log_e!("db_version is error, db_version:{}, current_version:{}", version, CURRENT_VERSION);
            return Err(ErrorCode::GeneralError);
        }
        let mut token = SecretBox32::zeroed();
        parcel.read_bytes(token.as_mut_slice()).map_err(|e| p!(e))?;
        let atl_value = parcel.read_i32().map_err(|e| p!(e))?;
        let atl = AuthTrustLevel::try_from(atl_value).map_err(|e| p!(e))?;
        Ok(HostBindingToken { token, atl })
    }

    fn serialize_sk(sk_info: &HostBindingSk, parcel: &mut Parcel) {
        parcel.write_i32(CURRENT_VERSION);
        parcel.write_u16(sk_info.kdf_algorithm);
        parcel.write_u16(sk_info.aead_algorithm);
        parcel.write_u16(sk_info.mac_algorithm);
        parcel.write_bytes(&sk_info.sk);
    }

    fn serialize_binding_signature_key(binding_signature_key: &HostBindingSignaturePubKey, parcel: &mut Parcel) {
        parcel.write_i32(CURRENT_VERSION);
        parcel.write_u16(binding_signature_key.alg_id);
        parcel.write_bytes(&binding_signature_key.pub_key);
    }

    fn deserialize_binding_signature_key(parcel: &mut Parcel) -> Result<HostBindingSignaturePubKey, ErrorCode> {
        let version = parcel.read_i32().map_err(|e| p!(e))?;
        if version > CURRENT_VERSION {
            log_e!("db_version is error, db_version:{}, current_version:{}", version, CURRENT_VERSION);
            return Err(ErrorCode::GeneralError);
        }
        let alg_id = parcel.read_u16().map_err(|e| p!(e))?;
        let mut pub_key = vec![0u8; binding_signature_crypto::pub_key_len(alg_id)?];
        parcel.read_bytes(&mut pub_key).map_err(|e| p!(e))?;
        Ok(HostBindingSignaturePubKey { alg_id, pub_key })
    }

    fn deserialize_sk(parcel: &mut Parcel) -> Result<HostBindingSk, ErrorCode> {
        let version = parcel.read_i32().map_err(|e| p!(e))?;
        if version > CURRENT_VERSION {
            log_e!("db_version is error, db_version:{}, current_version:{}", version, CURRENT_VERSION);
            return Err(ErrorCode::GeneralError);
        }
        let kdf_algorithm = parcel.read_u16().map_err(|e| p!(e))?;
        let aead_algorithm = parcel.read_u16().map_err(|e| p!(e))?;
        let mac_algorithm = parcel.read_u16().map_err(|e| p!(e))?;
        let mut sk = SecretBox32::zeroed();
        parcel.read_bytes(sk.as_mut_slice()).map_err(|e| p!(e))?;
        Ok(HostBindingSk { kdf_algorithm, aead_algorithm, mac_algorithm, sk })
    }

    fn write_db(&self) -> Result<(), ErrorCode> {
        log_i!("write_db start");
        let mut parcel = Parcel::new();
        self.serialize_db(&mut parcel);
        StorageIoRegistry::get().write(HOST_BINDING_DB, parcel.as_slice()).map_err(|e| p!(e))?;
        Ok(())
    }

    fn get_num_by_user_id(&self, user_id: i32) -> usize {
        self.host_bindings.iter().filter(|host_binding| host_binding.user_info.user_key.user_id == user_id).count()
    }

    fn remove_oldest_unused_host_binding(&mut self, user_id: i32, sub_profile_id: i32) -> Result<Option<BindingId>, ErrorCode> {
        let same_scope_host_bindings: Vec<&HostBinding> = self
            .host_bindings
            .iter()
            .filter(|info| info.user_info.user_key.user_id == user_id && info.user_info.user_key.sub_profile_id == sub_profile_id)
            .collect();

        if !same_scope_host_bindings.is_empty() {
            if let Some(oldest_host_binding) = same_scope_host_bindings.iter().min_by_key(|info| info.last_used_time) {
                let replaced_binding_id = oldest_host_binding.binding_id;
                log_i!(
                    "replace oldest unused binding in same scope, binding_id:{}, user_id:{}, sub_profile_id:{}",
                    replaced_binding_id,
                    user_id,
                    sub_profile_id
                );
                self.remove(replaced_binding_id)?;
                return Ok(Some(replaced_binding_id));
            }
        }

        log_i!(
            "no devices in same scope, evict from other sub_profile_id under user_id:{}, sub_profile_id:{}",
            user_id,
            sub_profile_id
        );
        let other_scope_host_bindings: Vec<&HostBinding> = self
            .host_bindings
            .iter()
            .filter(|info| info.user_info.user_key.user_id == user_id && info.user_info.user_key.sub_profile_id != sub_profile_id)
            .collect();

        if let Some(oldest_host_binding) = other_scope_host_bindings.iter().min_by_key(|info| info.last_used_time) {
            let replaced_binding_id = oldest_host_binding.binding_id;
            self.remove(replaced_binding_id)?;
            return Ok(Some(replaced_binding_id));
        }

        Ok(None)
    }
}

impl HostBindingDbManager for DefaultHostBindingDbManager {
    fn add(
        &mut self,
        host_binding: &HostBinding,
        sk_info: &HostBindingSk,
    ) -> Result<Option<BindingId>, ErrorCode> {
        log_i!("add start");
        if host_binding.device_key.device_id.is_empty() {
            log_e!("invalid device id");
            return Err(ErrorCode::BadParam);
        }

        if self.get_index_by_device_key(host_binding.user_info.user_key, &host_binding.device_key).is_some() {
            log_e!("device key already exists");
            return Err(ErrorCode::BadParam);
        }

        if self.get_index_by_binding_id(host_binding.binding_id).is_some() {
            log_e!("binding id already exists");
            return Err(ErrorCode::BadParam);
        }

        let mut replaced_binding_id = None;
        let host_binding_num = self.get_num_by_user_id(host_binding.user_info.user_key.user_id);
        if host_binding_num >= MAX_HOST_BINDING_NUM_PER_USER {
            // A replaced binding is not restored if the new binding fails below.
            replaced_binding_id = self.remove_oldest_unused_host_binding(
                host_binding.user_info.user_key.user_id,
                host_binding.user_info.user_key.sub_profile_id,
            )?;
        }

        self.write_sk(host_binding.binding_id, sk_info)?;
        self.host_bindings.push(host_binding.clone());
        let result = self.write_db();
        if result.is_ok() {
            return Ok(replaced_binding_id);
        }
        log_e!("write_db fail");
        let _ = self.delete_sk(host_binding.binding_id);
        if let Some(index) = self.get_index_by_binding_id(host_binding.binding_id) {
            self.host_bindings.remove(index);
        }
        result.map(|_| replaced_binding_id)
    }

    fn get_by_binding_id(&self, binding_id: BindingId) -> Result<HostBinding, ErrorCode> {
        log_i!("get_by_binding_id start");
        self.get_index_by_binding_id(binding_id).map(|index| self.host_bindings[index].clone()).ok_or_else(|| {
            log_e!("No device matching filter found");
            ErrorCode::NotFound
        })
    }

    fn get_by_device_key(&self, user_key: UserKey, device_key: &DeviceKey) -> Result<HostBinding, ErrorCode> {
        log_i!("get_by_device_key start");
        self.get_index_by_device_key(user_key, device_key).map(|index| self.host_bindings[index].clone()).ok_or_else(
            || {
                log_e!("No device matching filter found");
                ErrorCode::NotFound
            },
        )
    }

    fn remove(&mut self, binding_id: BindingId) -> Result<HostBinding, ErrorCode> {
        log_i!("remove start");
        match self.get_index_by_binding_id(binding_id) {
            None => {
                log_e!("No device matching filter found for remove");
                Err(ErrorCode::NotFound)
            },
            Some(index) => {
                let host_binding = self.host_bindings.remove(index);
                if let Err(err) = self.write_db() {
                    log_e!("Failed to write device db after remove: {:?}", err);
                    self.host_bindings.push(host_binding);
                    return Err(err);
                }
                log_i!("Device removed successfully, binding_id: {}", host_binding.binding_id);
                let _ = self.delete_sk(host_binding.binding_id);
                let _ = self.delete_token(host_binding.binding_id);
                let _ = self.delete_binding_signature_key(host_binding.binding_id);
                Ok(host_binding)
            },
        }
    }

    fn update(&mut self, host_binding: &HostBinding) -> Result<(), ErrorCode> {
        log_i!("update start");
        let index1 = self.get_index_by_binding_id(host_binding.binding_id).ok_or_else(|| {
            log_e!("No binding id matching");
            ErrorCode::NotFound
        })?;
        let index2 =
            self.get_index_by_device_key(host_binding.user_info.user_key, &host_binding.device_key).ok_or_else(|| {
                log_e!("No device key matching");
                ErrorCode::NotFound
            })?;
        if index1 != index2 {
            log_e!("Binding id and device key do not match the same device");
            return Err(ErrorCode::BadParam);
        }
        let host_binding_old = self.host_bindings[index1].clone();
        self.host_bindings[index1] = host_binding.clone();
        let result = self.write_db();
        if result.is_err() {
            log_e!("write_db fail");
            self.host_bindings[index1] = host_binding_old;
        }
        result
    }

    fn generate_unique_binding_id(&self) -> Result<BindingId, ErrorCode> {
        log_i!("generate_unique_binding_id start");
        Ok(BindingId::from(self.generate_unique_id(move || self.host_bindings.as_slice(), |host_binding| host_binding.binding_id.0 as i32)?))
    }

    fn read_db(&mut self) -> Result<(), ErrorCode> {
        log_i!("read_db start");
        let db_bytes: Vec<u8> = StorageIoRegistry::get().read(HOST_BINDING_DB).map_err(|e| p!(e))?;
        if db_bytes.is_empty() {
            log_i!("db is empty");
            return Ok(());
        }

        let mut parcel = Parcel::from(db_bytes);
        if let Err(err) = self.deserialize_db(&mut parcel) {
            log_e!("deserialize_db fail:{:?}", err);
            self.host_bindings.clear();
            return Err(err);
        }

        let invalid_binding_ids: Vec<BindingId> = self
            .host_bindings
            .iter()
            .filter_map(|host_binding| {
                if let Err(err) = self.read_sk(host_binding.binding_id) {
                    log_e!(
                        "Device sk validation failed for binding_id:{}, removing device, error:{:?}",
                        host_binding.binding_id,
                        err
                    );
                    Some(host_binding.binding_id)
                } else {
                    None
                }
            })
            .collect();

        for &binding_id in invalid_binding_ids.iter().rev() {
            if let Err(err) = self.remove(binding_id) {
                log_e!("Failed to remove device with binding_id:{}, error:{:?}", binding_id, err);
            }
        }
        Ok(())
    }

    fn read_token(&self, binding_id: BindingId) -> Result<HostBindingToken, ErrorCode> {
        log_i!("read_token start, binding_id:{}", binding_id);
        let filename = format!("{:x}_{}", binding_id.0, HOST_BINDING_TOKEN);
        let token_info: Vec<u8> = StorageIoRegistry::get().read(&filename).map_err(|e| p!(e))?;
        if token_info.is_empty() {
            log_i!("token not found");
            return Err(ErrorCode::TokenNotFound);
        }
        let mut parcel = Parcel::from(token_info);
        Self::deserialize_token(&mut parcel)
    }

    fn write_token(&self, binding_id: BindingId, token: &HostBindingToken) -> Result<(), ErrorCode> {
        log_i!("write_token start, binding_id:{}", binding_id);
        let filename = format!("{:x}_{}", binding_id.0, HOST_BINDING_TOKEN);
        let mut parcel = Parcel::new();
        Self::serialize_token(token, &mut parcel);

        StorageIoRegistry::get().write(&filename, parcel.as_slice()).map_err(|e| p!(e))
    }

    fn delete_token(&self, binding_id: BindingId) -> Result<(), ErrorCode> {
        log_i!("delete_token start, binding_id:{}", binding_id);
        let filename = format!("{:x}_{}", binding_id.0, HOST_BINDING_TOKEN);
        StorageIoRegistry::get().delete(&filename).map_err(|e| p!(e))
    }

    fn is_token_valid(&self, binding_id: BindingId) -> Result<bool, ErrorCode> {
        log_i!("is_token_valid start, binding_id:{}", binding_id);
        let filename = format!("{:x}_{}", binding_id.0, HOST_BINDING_TOKEN);
        StorageIoRegistry::get().exists(&filename)
    }

    fn read_sk(&self, binding_id: BindingId) -> Result<HostBindingSk, ErrorCode> {
        log_i!("read_sk start, binding_id:{}", binding_id);
        let filename = format!("{:x}_{}", binding_id.0, HOST_BINDING_SK);
        let sk_info_data: Vec<u8> = StorageIoRegistry::get().read(&filename).map_err(|e| p!(e))?;
        if sk_info_data.is_empty() {
            log_i!("device sk info is empty");
            return Err(ErrorCode::GeneralError);
        }

        let mut parcel = Parcel::from(sk_info_data);
        Self::deserialize_sk(&mut parcel)
    }

    fn write_sk(&self, binding_id: BindingId, sk_info: &HostBindingSk) -> Result<(), ErrorCode> {
        log_i!("write_sk start, binding_id:{}", binding_id);
        let filename = format!("{:x}_{}", binding_id.0, HOST_BINDING_SK);
        let mut parcel = Parcel::new();
        Self::serialize_sk(sk_info, &mut parcel);
        StorageIoRegistry::get().write(&filename, parcel.as_slice()).map_err(|e| p!(e))
    }

    fn delete_sk(&self, binding_id: BindingId) -> Result<(), ErrorCode> {
        log_i!("delete_sk start, binding_id:{}", binding_id);
        let filename = format!("{:x}_{}", binding_id.0, HOST_BINDING_SK);
        StorageIoRegistry::get().delete(&filename).map_err(|e| p!(e))
    }

    fn read_binding_signature_key(&self, binding_id: BindingId) -> Result<HostBindingSignaturePubKey, ErrorCode> {
        log_i!("read_binding_signature_key start, binding_id:{}", binding_id);
        let filename = format!("{:x}_{}", binding_id.0, HOST_BINDING_SIGN_PUB_KEY);
        let binding_signature_key_data: Vec<u8> = StorageIoRegistry::get().read(&filename).map_err(|e| p!(e))?;
        if binding_signature_key_data.is_empty() {
            log_i!("binding signature key is empty");
            return Err(ErrorCode::GeneralError);
        }

        let mut parcel = Parcel::from(binding_signature_key_data);
        Self::deserialize_binding_signature_key(&mut parcel)
    }

    fn write_binding_signature_key(
        &self,
        binding_id: BindingId,
        binding_signature_key: &HostBindingSignaturePubKey,
    ) -> Result<(), ErrorCode> {
        log_i!("write_binding_signature_key start, binding_id:{}", binding_id);
        let filename = format!("{:x}_{}", binding_id.0, HOST_BINDING_SIGN_PUB_KEY);
        let mut parcel = Parcel::new();
        Self::serialize_binding_signature_key(binding_signature_key, &mut parcel);
        StorageIoRegistry::get().write(&filename, parcel.as_slice()).map_err(|e| p!(e))
    }

    fn delete_binding_signature_key(&self, binding_id: BindingId) -> Result<(), ErrorCode> {
        log_i!("delete_binding_signature_key start, binding_id:{}", binding_id);
        let filename = format!("{:x}_{}", binding_id.0, HOST_BINDING_SIGN_PUB_KEY);
        StorageIoRegistry::get().delete(&filename).map_err(|e| p!(e))
    }

    fn get_list(&self, filter: HostBindingFilter) -> Vec<HostBinding> {
        log_i!("get_list start");
        self.host_bindings.iter().filter(|host_binding| filter(host_binding)).cloned().collect()
    }

    fn remove_by_invalid_users(&mut self, valid_user_keys: &[UserKey]) -> Vec<BindingId> {
        log_i!("remove_by_invalid_users start, valid user count:{}", valid_user_keys.len());
        if valid_user_keys.is_empty() {
            log_i!("valid user id list empty, skip cleanup to protect existing bindings");
            return Vec::new();
        }
        let orphan_binding_ids: Vec<BindingId> = self
            .host_bindings
            .iter()
            .filter(|info| {
                !valid_user_keys.iter().any(|valid| {
                    valid.user_id == info.user_info.user_key.user_id
                        && valid.sub_profile_id == info.user_info.user_key.sub_profile_id
                })
            })
            .map(|info| info.binding_id)
            .collect();
        for &binding_id in orphan_binding_ids.iter().rev() {
            match self.remove(binding_id) {
                Ok(host_binding) => log_i!(
                    "removed orphan host binding, binding_id:{}, user_id:{}, sub_profile_id:{}",
                    host_binding.binding_id,
                    host_binding.user_info.user_key.user_id,
                    host_binding.user_info.user_key.sub_profile_id
                ),
                Err(err) => log_e!("failed to remove orphan binding:{}, error:{:?}", binding_id, err),
            }
        }
        orphan_binding_ids
    }
}

impl Default for DefaultHostBindingDbManager {
    fn default() -> Self {
        Self::new()
    }
}
