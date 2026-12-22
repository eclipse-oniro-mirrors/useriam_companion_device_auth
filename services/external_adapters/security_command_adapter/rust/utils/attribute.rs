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

use crate::common::constants::{ErrorCode, MAX_MSG_LEN};
use crate::common::secret::{SecretBox, SecretVec};
use crate::{log_e, log_i, p, Vec};
extern crate alloc;
use crate::traits::log_trace::RustFileId;
use crate::utils::parcel::Parcel;
use crate::String;
use alloc::{collections::BTreeMap, vec};
use core::fmt;
use core::mem;
pub(crate) const FILE_ID: u16 = RustFileId::Attribute as u16;
#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy, PartialOrd, Ord)]
#[repr(i32)]
pub enum AttributeKey {
    AttrRoot = 100000,
    AttrResultCode = 100001,
    AttrSignature = 100004,
    AttrTemplateId = 100006,
    AttrTemplateIdList = 100007,
    AttrRemainAttempts = 100009,
    AttrLockoutDuration = 100010,
    AttrScheduleId = 100014,
    AttrData = 100020,
    AttrPinSubType = 100021,
    AttrPropertyMode = 100023,
    AttrType = 100024,
    AttrCapabilityLevel = 100029,
    AttrTimeStamp = 100031,
    AttrUserId = 100041,
    AttrToken = 100042,
    AttrSubProfileId = 100043,
    AttrEsl = 100044,
    AttrPublicKey = 100065,
    AttrAuthTrustLevel = 100089,

    AttrMessage = 300001,
    AttrProtocolList = 300002,
    AttrKaAlgoList = 300003,
    AttrCapabilityList = 300004,
    AttrDeviceId = 300005,
    AttrSalt = 300006,
    AttrTag = 300007,
    AttrIv = 300008,
    AttrEncryptData = 300009,
    AttrTrackAbilityLevel = 300010,
    AttrHmac = 300011,
    AttrHostChallenge = 300016,
    AttrCompanionChallenge = 300017,
    AttrKdfAlgoList = 300019,
    AttrAeadAlgoList = 300020,
    AttrMacAlgoList = 300021,
    AttrKaAlgoSupportList = 300022,
    AttrKdfAlgoSupportList = 300023,
    AttrAeadAlgoSupportList = 300024,
    AttrMacAlgoSupportList = 300025,
    AttrBindingSignatureAlgoList = 300026,
    AttrBindingSignaturePublicKey = 300027,
    AttrBindingSignatureAlgoId = 300028,
}

impl TryFrom<i32> for AttributeKey {
    type Error = ErrorCode;
    fn try_from(value: i32) -> Result<Self, ErrorCode> {
        match value {
            100000 => Ok(AttributeKey::AttrRoot),
            100001 => Ok(AttributeKey::AttrResultCode),
            100004 => Ok(AttributeKey::AttrSignature),
            100006 => Ok(AttributeKey::AttrTemplateId),
            100007 => Ok(AttributeKey::AttrTemplateIdList),
            100009 => Ok(AttributeKey::AttrRemainAttempts),
            100010 => Ok(AttributeKey::AttrLockoutDuration),
            100014 => Ok(AttributeKey::AttrScheduleId),
            100020 => Ok(AttributeKey::AttrData),
            100021 => Ok(AttributeKey::AttrPinSubType),
            100023 => Ok(AttributeKey::AttrPropertyMode),
            100024 => Ok(AttributeKey::AttrType),
            100029 => Ok(AttributeKey::AttrCapabilityLevel),
            100031 => Ok(AttributeKey::AttrTimeStamp),
            100041 => Ok(AttributeKey::AttrUserId),
            100042 => Ok(AttributeKey::AttrToken),
            100043 => Ok(AttributeKey::AttrSubProfileId),
            100044 => Ok(AttributeKey::AttrEsl),
            100065 => Ok(AttributeKey::AttrPublicKey),
            100089 => Ok(AttributeKey::AttrAuthTrustLevel),
            300001 => Ok(AttributeKey::AttrMessage),
            300002 => Ok(AttributeKey::AttrProtocolList),
            300003 => Ok(AttributeKey::AttrKaAlgoList),
            300004 => Ok(AttributeKey::AttrCapabilityList),
            300005 => Ok(AttributeKey::AttrDeviceId),
            300006 => Ok(AttributeKey::AttrSalt),
            300007 => Ok(AttributeKey::AttrTag),
            300008 => Ok(AttributeKey::AttrIv),
            300009 => Ok(AttributeKey::AttrEncryptData),
            300010 => Ok(AttributeKey::AttrTrackAbilityLevel),
            300011 => Ok(AttributeKey::AttrHmac),
            300016 => Ok(AttributeKey::AttrHostChallenge),
            300017 => Ok(AttributeKey::AttrCompanionChallenge),
            300019 => Ok(AttributeKey::AttrKdfAlgoList),
            300020 => Ok(AttributeKey::AttrAeadAlgoList),
            300021 => Ok(AttributeKey::AttrMacAlgoList),
            300022 => Ok(AttributeKey::AttrKaAlgoSupportList),
            300023 => Ok(AttributeKey::AttrKdfAlgoSupportList),
            300024 => Ok(AttributeKey::AttrAeadAlgoSupportList),
            300025 => Ok(AttributeKey::AttrMacAlgoSupportList),
            300026 => Ok(AttributeKey::AttrBindingSignatureAlgoList),
            300027 => Ok(AttributeKey::AttrBindingSignaturePublicKey),
            300028 => Ok(AttributeKey::AttrBindingSignatureAlgoId),
            _ => Err(ErrorCode::GeneralError),
        }
    }
}

#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-utils"), derive(PartialEq, Eq))]
pub struct Attribute {
    map: BTreeMap<AttributeKey, SecretVec>,
}

impl fmt::Debug for Attribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.map.iter().map(|(key, value)| (key, value.len()))).finish()
    }
}

impl Default for Attribute {
    fn default() -> Self {
        Self::new()
    }
}

impl Attribute {
    pub fn new() -> Self {
        Attribute { map: BTreeMap::new() }
    }

    fn put(&mut self, key: AttributeKey, value: SecretVec) {
        self.map.insert(key, value);
    }

    pub fn has(&self, key: AttributeKey) -> bool {
        self.map.contains_key(&key)
    }

    pub fn try_from_bytes(msg: &[u8]) -> Result<Self, ErrorCode> {
        if msg.is_empty() {
            log_e!("msg is empty");
            return Err(ErrorCode::BadParam);
        }
        if msg.len() > MAX_MSG_LEN {
            log_e!("msg len {} exceeds limit {}", msg.len(), MAX_MSG_LEN);
            return Err(ErrorCode::GeneralError);
        }

        let mut attribute = Attribute::new();
        let mut parcel = Parcel::from(msg);

        while parcel.has_next() {
            let attr_key = parcel.read_i32_le().map_err(|e| p!(e))?;
            let length = parcel.read_u32_le().map_err(|e| p!(e))? as usize;
            if length > parcel.remaining() {
                log_e!("attr len {} exceeds remaining {}", length, parcel.remaining());
                return Err(ErrorCode::GeneralError);
            }

            match AttributeKey::try_from(attr_key) {
                Ok(key) => {
                    let mut data = SecretVec::from(vec![0u8; length]);
                    parcel.read_bytes(data.as_mut_slice()).map_err(|e| p!(e))?;
                    attribute.put(key, data);
                },
                Err(_) => {
                    log_i!(" attribute {} not defined, skip", attr_key);
                    parcel.skip(length).map_err(|e| p!(e))?;
                },
            }
        }

        Ok(attribute)
    }

    fn serialize_into(&self) -> Result<Parcel, ErrorCode> {
        let mut parcel = Parcel::with_capacity(self.encoded_len()?);
        self.write_to(&mut parcel);
        Ok(parcel)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, ErrorCode> {
        Ok(self.serialize_into()?.into_vec())
    }

    pub fn to_secret_bytes(&self) -> Result<SecretVec, ErrorCode> {
        Ok(self.serialize_into()?.into_secret_vec())
    }

    pub(crate) fn encoded_len(&self) -> Result<usize, ErrorCode> {
        self.map.values().try_fold(0usize, |len, value| {
            len.checked_add(mem::size_of::<i32>() + mem::size_of::<u32>() + value.len()).ok_or_else(|| {
                log_e!("encoded attribute length overflow");
                ErrorCode::GeneralError
            })
        })
    }

    pub(crate) fn write_to(&self, parcel: &mut Parcel) {
        for (&key, data) in &self.map {
            parcel.write_i32_le(key as i32);
            parcel.write_u32_le(data.len() as u32);
            parcel.write_bytes(data);
        }
    }

    fn read_fixed<const N: usize>(&self, key: AttributeKey) -> Result<[u8; N], ErrorCode> {
        let data = self.get_u8_slice(key).map_err(|e| p!(e))?;
        if data.len() != N {
            log_e!("Invalid data size for key {:?}, expected {} actual {}", key, N, data.len());
            return Err(ErrorCode::GeneralError);
        }
        let mut array = [0u8; N];
        array.copy_from_slice(data);
        Ok(array)
    }

    fn read_fixed_vec<const N: usize>(&self, key: AttributeKey) -> Result<Vec<[u8; N]>, ErrorCode> {
        let data = self.get_u8_slice(key).map_err(|e| p!(e))?;
        let chunks = data.chunks_exact(N);
        if !chunks.remainder().is_empty() {
            log_e!("u8 slice length {} is incorrect for key {:?}", data.len(), key);
            return Err(ErrorCode::GeneralError);
        }
        let mut arrays = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            let mut array = [0u8; N];
            array.copy_from_slice(chunk);
            arrays.push(array);
        }
        Ok(arrays)
    }

    pub fn get_u16(&self, key: AttributeKey) -> Result<u16, ErrorCode> {
        Ok(u16::from_le_bytes(self.read_fixed(key)?))
    }

    pub fn set_u16(&mut self, key: AttributeKey, value: u16) {
        self.put(key, SecretVec::from_slice(&value.to_le_bytes()));
    }

    pub fn get_u32(&self, key: AttributeKey) -> Result<u32, ErrorCode> {
        Ok(u32::from_le_bytes(self.read_fixed(key)?))
    }

    pub fn set_u32(&mut self, key: AttributeKey, value: u32) {
        self.put(key, SecretVec::from_slice(&value.to_le_bytes()));
    }

    pub fn get_i32(&self, key: AttributeKey) -> Result<i32, ErrorCode> {
        Ok(i32::from_le_bytes(self.read_fixed(key)?))
    }

    pub fn get_i32_or_legacy(&self, key: AttributeKey, legacy_value: i32) -> Result<i32, ErrorCode> {
        if !self.has(key) {
            log_i!("attribute {:?} absent, fallback to legacy value {}", key, legacy_value);
            return Ok(legacy_value);
        }
        self.get_i32(key)
    }

    pub fn get_u16_or_legacy(&self, key: AttributeKey, legacy_value: u16) -> Result<u16, ErrorCode> {
        if !self.has(key) {
            log_i!("attribute {:?} absent, fallback to legacy value {}", key, legacy_value);
            return Ok(legacy_value);
        }
        self.get_u16(key)
    }

    pub fn get_u16_vec_or_legacy(&self, key: AttributeKey, legacy_value: u16) -> Result<Vec<u16>, ErrorCode> {
        if !self.has(key) {
            log_i!("attribute {:?} absent, fallback to legacy value {}", key, legacy_value);
            return Ok(vec![legacy_value]);
        }
        self.get_u16_vec(key)
    }

    pub fn get_opt_u16(&self, key: AttributeKey) -> Result<Option<u16>, ErrorCode> {
        if !self.has(key) {
            return Ok(None);
        }
        Ok(Some(self.get_u16(key)?))
    }

    pub fn get_opt_u16_vec(&self, key: AttributeKey) -> Result<Option<Vec<u16>>, ErrorCode> {
        if !self.has(key) {
            return Ok(None);
        }
        Ok(Some(self.get_u16_vec(key)?))
    }

    pub fn set_i32(&mut self, key: AttributeKey, value: i32) {
        self.put(key, SecretVec::from_slice(&value.to_le_bytes()));
    }

    pub fn get_u64(&self, key: AttributeKey) -> Result<u64, ErrorCode> {
        Ok(u64::from_le_bytes(self.read_fixed(key)?))
    }

    pub fn set_u64(&mut self, key: AttributeKey, value: u64) {
        self.put(key, SecretVec::from_slice(&value.to_le_bytes()));
    }

    pub fn get_u8_slice(&self, key: AttributeKey) -> Result<&[u8], ErrorCode> {
        self.map.get(&key).map(|val| val.as_slice()).ok_or_else(|| {
            log_e!("Attribute is not set, key:{:?}", key);
            ErrorCode::GeneralError
        })
    }

    pub fn fill_u8_slice(&self, key: AttributeKey, buffer: &mut [u8]) -> Result<(), ErrorCode> {
        let value = self.map.get(&key).map(|val| val.as_slice()).ok_or_else(|| {
            log_e!("Attribute is not set, key:{:?}", key);
            ErrorCode::GeneralError
        })?;

        if value.len() != buffer.len() {
            log_e!("Attribute size is unexpected, expected {} actual {}", buffer.len(), value.len());
            return Err(ErrorCode::GeneralError);
        }

        buffer.copy_from_slice(value);
        Ok(())
    }

    pub fn get_u8_vec(&self, key: AttributeKey) -> Result<Vec<u8>, ErrorCode> {
        Ok(self.get_u8_slice(key)?.to_vec())
    }

    pub fn set_u8_slice(&mut self, key: AttributeKey, data: &[u8]) {
        self.put(key, SecretVec::from_slice(data));
    }

    pub fn get_secret<const N: usize>(&self, key: AttributeKey) -> Result<SecretBox<N>, ErrorCode> {
        SecretBox::<N>::from_slice(self.get_u8_slice(key)?)
    }

    pub fn get_secret_vec(&self, key: AttributeKey) -> Result<SecretVec, ErrorCode> {
        Ok(SecretVec::from_slice(self.get_u8_slice(key)?))
    }

    pub fn get_u64_vec(&self, key: AttributeKey) -> Result<Vec<u64>, ErrorCode> {
        Ok(self
            .read_fixed_vec::<{ mem::size_of::<u64>() }>(key)?
            .into_iter()
            .map(u64::from_le_bytes)
            .collect())
    }

    pub fn set_u64_vec(&mut self, key: AttributeKey, data: &[u64]) {
        let mut bytes = Vec::with_capacity(mem::size_of_val(data));
        for &value in data {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        self.put(key, SecretVec::from(bytes));
    }

    pub fn get_u16_vec(&self, key: AttributeKey) -> Result<Vec<u16>, ErrorCode> {
        Ok(self
            .read_fixed_vec::<{ mem::size_of::<u16>() }>(key)?
            .into_iter()
            .map(u16::from_le_bytes)
            .collect())
    }

    pub fn set_u16_vec(&mut self, key: AttributeKey, data: &[u16]) {
        let mut bytes = Vec::with_capacity(mem::size_of_val(data));
        for &value in data {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        self.put(key, SecretVec::from(bytes));
    }

    pub fn get_u8_vecs(&self, key: AttributeKey) -> Result<Vec<Vec<u8>>, ErrorCode> {
        let raw = self.get_u8_slice(key)?;
        if raw.len() > MAX_MSG_LEN {
            log_e!("u8_vecs raw len {} exceeds limit {}", raw.len(), MAX_MSG_LEN);
            return Err(ErrorCode::GeneralError);
        }
        let mut parcel = Parcel::from(raw);
        let mut u8_vecs = Vec::new();
        while parcel.has_next() {
            let length = parcel.read_u32_le().map_err(|e| p!(e))? as usize;
            if length > parcel.remaining() {
                log_e!("u8_vec element len {} exceeds remaining {}", length, parcel.remaining());
                return Err(ErrorCode::GeneralError);
            }
            let mut data = vec![0u8; length];
            parcel.read_bytes(&mut data).map_err(|e| p!(e))?;
            u8_vecs.push(data);
        }
        Ok(u8_vecs)
    }

    pub fn set_u8_slices(&mut self, key: AttributeKey, u8_slices: &[&[u8]]) {
        let mut parcel = Parcel::new();
        for &slice in u8_slices {
            parcel.write_u32_le(slice.len() as u32);
            parcel.write_bytes(slice);
        }
        self.put(key, parcel.into_secret_vec());
    }

    pub fn get_string(&self, key: AttributeKey) -> Result<String, ErrorCode> {
        let data = self.get_u8_slice(key).map_err(|e| p!(e))?;
        String::from_utf8(data.to_vec()).map_err(|e| {
            log_e!("Failed to convert bytes to string for key {:?}: {:?}", key, e);
            ErrorCode::GeneralError
        })
    }

    pub fn set_string(&mut self, key: AttributeKey, value: String) {
        self.put(key, SecretVec::from(value.into_bytes()));
    }
}
