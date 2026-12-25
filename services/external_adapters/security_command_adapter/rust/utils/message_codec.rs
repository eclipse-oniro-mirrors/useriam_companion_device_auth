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

use crate::common::constants::{ErrorCode, ProcessorType, ALL_PROCESSOR_TYPES};

use crate::traits::crypto_engine::CryptoEngineRegistry;
use crate::traits::misc_manager::MiscManagerRegistry;

use crate::traits::log_trace::RustFileId;
use crate::utils::{Attribute, AttributeKey};
use crate::Vec;
use crate::{log_e, p};
pub(crate) const FILE_ID: u16 = RustFileId::MessageCodec as u16;

impl From<ProcessorType> for AttributeKey {
    fn from(processor_type: ProcessorType) -> Self {
        match processor_type {
            ProcessorType::Default => AttributeKey::AttrMessage,
        }
    }
}

impl TryFrom<AttributeKey> for ProcessorType {
    type Error = ErrorCode;
    fn try_from(value: AttributeKey) -> core::result::Result<Self, ErrorCode> {
        match value {
            AttributeKey::AttrMessage => Ok(ProcessorType::default()),
            _ => {
                log_e!("attribute key: {:?}", value);
                Err(ErrorCode::BadParam)
            },
        }
    }
}

pub enum MessageSignParam {
    NoSign,
    Executor,
    Framework(Vec<u8>),
}

pub struct MessageCodec {
    sign_param: MessageSignParam,
}

impl MessageCodec {
    pub fn new(sign_param: MessageSignParam) -> Self {
        Self { sign_param }
    }

    pub fn serialize_attribute(&self, attr: &Attribute) -> Result<Vec<u8>, ErrorCode> {
        let data_attr_bytes = attr.to_bytes().map_err(|e| p!(e))?;
        let mut data_and_sign_attr = Attribute::new();
        data_and_sign_attr.set_u8_slice(AttributeKey::AttrData, &data_attr_bytes);

        match &self.sign_param {
            MessageSignParam::NoSign => {},
            MessageSignParam::Executor => {
                let signature_bytes =
                    MiscManagerRegistry::get().sign_with_local_pri_key(&data_attr_bytes).map_err(|e| p!(e))?;
                data_and_sign_attr.set_u8_slice(AttributeKey::AttrSignature, &signature_bytes);
            },
            MessageSignParam::Framework(_) => {
                log_e!("framework sign is not supported");
                return Err(ErrorCode::GeneralError);
            },
        }

        let data_and_sign_attr_bytes = data_and_sign_attr.to_bytes().map_err(|e| p!(e))?;
        let mut root_attr = Attribute::new();
        root_attr.set_u8_slice(AttributeKey::AttrRoot, &data_and_sign_attr_bytes);
        root_attr.to_bytes()
    }

    pub fn deserialize_attribute(&self, bytes: &[u8]) -> Result<Attribute, ErrorCode> {
        let root_attr = Attribute::try_from_bytes(bytes).map_err(|e| p!(e))?;
        let root_attr_bytes = root_attr.get_u8_slice(AttributeKey::AttrRoot).map_err(|e| p!(e))?;
        let data_and_sign_attr = Attribute::try_from_bytes(root_attr_bytes).map_err(|e| p!(e))?;

        let data_bytes = data_and_sign_attr.get_u8_slice(AttributeKey::AttrData).map_err(|e| p!(e))?;
        match &self.sign_param {
            MessageSignParam::NoSign => {},
            MessageSignParam::Executor => {
                let signature_bytes =
                    data_and_sign_attr.get_u8_slice(AttributeKey::AttrSignature).map_err(|e| p!(e))?;
                let pub_key = MiscManagerRegistry::get().get_local_pub_key().map_err(|e| p!(e))?;
                CryptoEngineRegistry::get().ed25519_verify(&pub_key, data_bytes, signature_bytes).map_err(|e| p!(e))?;
            },
            MessageSignParam::Framework(pub_key) => {
                let signature_bytes =
                    data_and_sign_attr.get_u8_slice(AttributeKey::AttrSignature).map_err(|e| p!(e))?;
                CryptoEngineRegistry::get().ed25519_verify(pub_key, data_bytes, signature_bytes).map_err(|e| p!(e))?;
            },
        }

        Attribute::try_from_bytes(data_bytes)
    }
}

pub fn decode_sec_message(message: &[u8], processor_type: ProcessorType) -> Result<Attribute, ErrorCode> {
    let message_type = AttributeKey::from(processor_type);
    let attribute = Attribute::try_from_bytes(message).map_err(|e| p!(e))?;
    let message_data = attribute.get_u8_slice(message_type).map_err(|e| p!(e))?;
    Attribute::try_from_bytes(message_data).map_err(|e| p!(e))
}

pub fn encode_sec_message(section: &Attribute, processor_type: ProcessorType) -> Result<Vec<u8>, ErrorCode> {
    let message_type = AttributeKey::from(processor_type);
    let mut final_attribute = Attribute::new();
    final_attribute.set_u8_slice(message_type, &section.to_bytes()?);
    final_attribute.to_bytes()
}

pub fn decode_sec_message_sections(message: &[u8]) -> Result<Vec<(ProcessorType, Vec<u8>)>, ErrorCode> {
    let attribute = Attribute::try_from_bytes(message).map_err(|e| p!(e))?;
    let mut sections = Vec::new();
    for processor_type in ALL_PROCESSOR_TYPES {
        let message_type = AttributeKey::from(*processor_type);
        if let Ok(section_bytes) = attribute.get_u8_slice(message_type) {
            sections.push((*processor_type, section_bytes.to_vec()));
        }
    }
    Ok(sections)
}
