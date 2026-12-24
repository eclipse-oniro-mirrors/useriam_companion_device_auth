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

use crate::common::constants::{
    AeadAlgoType, ErrorCode, KaAlgoType, KdfAlgoType, MacAlgoType, ProcessorType, AES_GCM_IV_SIZE,
    AES_GCM_TAG_SIZE, HKDF_SALT_SIZE, INVALID_SUB_PROFILE_ID,
};
use crate::common::algorithm::{CryptoAlgorithms, SelectedAlgorithms};
use crate::common::identifiers::TemplateId;
use crate::traits::db_manager::UserKey;
use crate::traits::log_trace::RustFileId;
use crate::traits::misc_manager::MiscManagerRegistry;
use crate::utils::message_codec::MessageCodec;
use crate::utils::message_codec::MessageSignParam;
use crate::utils::message_codec::{decode_sec_message, encode_sec_message};
use crate::utils::{Attribute, AttributeKey};
use crate::String;
use crate::{log_e, p, Box, Vec};
pub(crate) const FILE_ID: u16 = RustFileId::AddCompanionMessage as u16;

/// Framework message received from the UserIAM framework (enroll schedule)
#[derive(Debug, Clone, PartialEq)]
pub struct FwkEnrollRequest {
    pub schedule_id: u64,
    pub atl: i32,
}

impl FwkEnrollRequest {
    pub fn decode(fwk_message: &[u8]) -> Result<Box<Self>, ErrorCode> {
        let pub_key = MiscManagerRegistry::get().get_fwk_pub_key().map_err(|e| p!(e))?;
        let message_codec = MessageCodec::new(MessageSignParam::Framework(pub_key));
        let attribute = message_codec.deserialize_attribute(fwk_message).map_err(|e| p!(e))?;

        let schedule_id = attribute.get_u64(AttributeKey::AttrScheduleId).map_err(|e| p!(e))?;
        let atl = attribute.get_i32(AttributeKey::AttrAuthTrustLevel).map_err(|e| p!(e))?;
        Ok(Box::new(FwkEnrollRequest { schedule_id, atl }))
    }
}

/// Framework message returned to the UserIAM framework (enroll result)
#[derive(Debug, Clone, PartialEq)]
pub struct FwkEnrollReply {
    pub schedule_id: u64,
    pub template_id: TemplateId,
    pub result_code: i32,
    pub acl: u32,
    pub pin_sub_type: u64,
    pub remain_attempts: i32,
    pub lock_duration: i32,
}

impl FwkEnrollReply {
    pub fn encode(&self) -> Result<Vec<u8>, ErrorCode> {
        let mut attribute = Attribute::new();
        attribute.set_u64(AttributeKey::AttrScheduleId, self.schedule_id);
        attribute.set_i32(AttributeKey::AttrResultCode, self.result_code);
        attribute.set_u32(AttributeKey::AttrCapabilityLevel, self.acl);
        attribute.set_u64(AttributeKey::AttrTemplateId, self.template_id.0);
        attribute.set_u64(AttributeKey::AttrPinSubType, self.pin_sub_type);
        attribute.set_i32(AttributeKey::AttrRemainAttempts, self.remain_attempts);
        attribute.set_i32(AttributeKey::AttrLockoutDuration, self.lock_duration);

        let message_codec = MessageCodec::new(MessageSignParam::Executor);
        let fwk_message = message_codec.serialize_attribute(&attribute).map_err(|e| p!(e))?;
        Ok(fwk_message)
    }
}

/// INIT_KEY_NEGOTIATION (0x0301) InitKeyNegotiationRequest (secMessage)
#[derive(Debug, Clone, PartialEq)]
pub struct SecInitKeyNegotiationRequest {
    pub crypto_algorithms: CryptoAlgorithms,
    pub binding_signature_algorithm_list: Vec<u16>,
}

impl SecInitKeyNegotiationRequest {
    pub fn encode(&self, processor_type: ProcessorType) -> Result<Vec<u8>, ErrorCode> {
        let mut attribute = Attribute::new();
        attribute.set_u16_vec(AttributeKey::AttrKaAlgoList, &self.crypto_algorithms.ka_algorithms);
        attribute.set_u16_vec(AttributeKey::AttrKdfAlgoList, &self.crypto_algorithms.kdf_algorithms);
        attribute.set_u16_vec(AttributeKey::AttrAeadAlgoList, &self.crypto_algorithms.aead_algorithms);
        attribute.set_u16_vec(AttributeKey::AttrMacAlgoList, &self.crypto_algorithms.mac_algorithms);
        if !self.binding_signature_algorithm_list.is_empty() {
            attribute.set_u16_vec(AttributeKey::AttrBindingSignatureAlgoList, &self.binding_signature_algorithm_list);
        }

        encode_sec_message(&attribute, processor_type)
    }

    pub fn decode(message: &[u8], processor_type: ProcessorType) -> Result<Box<Self>, ErrorCode> {
        let message_attribute = decode_sec_message(message, processor_type)?;
        let ka_algorithm_list =
            message_attribute.get_u16_vec_or_legacy(AttributeKey::AttrKaAlgoList, KaAlgoType::X25519 as u16)?;
        let kdf_algorithm_list = message_attribute.get_u16_vec_or_legacy(
            AttributeKey::AttrKdfAlgoList,
            KdfAlgoType::HkdfSha256 as u16,
        )?;
        let aead_algorithm_list = message_attribute.get_u16_vec_or_legacy(
            AttributeKey::AttrAeadAlgoList,
            AeadAlgoType::Aes256Gcm as u16,
        )?;
        let mac_algorithm_list = message_attribute.get_u16_vec_or_legacy(
            AttributeKey::AttrMacAlgoList,
            MacAlgoType::HmacSha256 as u16,
        )?;
        let binding_signature_algorithm_list = message_attribute.get_opt_u16_vec(
            AttributeKey::AttrBindingSignatureAlgoList,
        )?
        .unwrap_or_default();
        Ok(Box::new(Self {
            crypto_algorithms: CryptoAlgorithms {
                ka_algorithms: ka_algorithm_list,
                kdf_algorithms: kdf_algorithm_list,
                aead_algorithms: aead_algorithm_list,
                mac_algorithms: mac_algorithm_list,
            },
            binding_signature_algorithm_list,
        }))
    }
}

/// INIT_KEY_NEGOTIATION (0x0301) InitKeyNegotiationReply (secMessage)
#[derive(Debug, Clone, PartialEq)]
pub struct SecInitKeyNegotiationReply {
    pub selected_algorithms: SelectedAlgorithms,
    pub challenge: u64,
    pub pub_key: Vec<u8>,
}

impl SecInitKeyNegotiationReply {
    pub fn to_section(&self) -> Result<Vec<u8>, ErrorCode> {
        let mut attribute = Attribute::new();
        attribute.set_u16(AttributeKey::AttrKaAlgoList, self.selected_algorithms.ka_algorithm);
        attribute.set_u16(AttributeKey::AttrKdfAlgoList, self.selected_algorithms.kdf_algorithm);
        attribute.set_u16(AttributeKey::AttrAeadAlgoList, self.selected_algorithms.aead_algorithm);
        attribute.set_u16(AttributeKey::AttrMacAlgoList, self.selected_algorithms.mac_algorithm);
        if let Some(algorithm) = self.selected_algorithms.binding_signature_algorithm {
            attribute.set_u16(AttributeKey::AttrBindingSignatureAlgoList, algorithm);
        }
        attribute.set_u64(AttributeKey::AttrCompanionChallenge, self.challenge);
        attribute.set_u8_slice(AttributeKey::AttrPublicKey, &self.pub_key);
        attribute.to_bytes()
    }

    pub fn from_section(section_bytes: &[u8]) -> Result<Box<Self>, ErrorCode> {
        let message_attribute = Attribute::try_from_bytes(section_bytes).map_err(|e| p!(e))?;
        let attribute = &message_attribute;
        let selected_algorithms = SelectedAlgorithms {
            ka_algorithm: attribute.get_u16_or_legacy(AttributeKey::AttrKaAlgoList, KaAlgoType::X25519 as u16)?,
            kdf_algorithm: attribute.get_u16_or_legacy(AttributeKey::AttrKdfAlgoList, KdfAlgoType::HkdfSha256 as u16)?,
            aead_algorithm: attribute.get_u16_or_legacy(AttributeKey::AttrAeadAlgoList, AeadAlgoType::Aes256Gcm as u16)?,
            mac_algorithm: attribute.get_u16_or_legacy(AttributeKey::AttrMacAlgoList, MacAlgoType::HmacSha256 as u16)?,
            binding_signature_algorithm: attribute.get_opt_u16(AttributeKey::AttrBindingSignatureAlgoList)?,
        };
        let challenge = message_attribute.get_u64(AttributeKey::AttrCompanionChallenge).map_err(|e| p!(e))?;
        let pub_key = message_attribute.get_u8_slice(AttributeKey::AttrPublicKey).map_err(|e| p!(e))?;
        Ok(Box::new(Self {
            selected_algorithms,
            challenge,
            pub_key: pub_key.to_vec(),
        }))
    }

    pub fn encode(&self, processor_type: ProcessorType) -> Result<Vec<u8>, ErrorCode> {
        encode_sec_message(&Attribute::try_from_bytes(&self.to_section()?)?, processor_type)
    }

    pub fn decode(message: &[u8], processor_type: ProcessorType) -> Result<Box<Self>, ErrorCode> {
        let message_attribute = decode_sec_message(message, processor_type)?;
        Self::from_section(&message_attribute.to_bytes()?)
    }
}

/// BEGIN_ADD_HOST_BINDING (0x0302) BeginAddHostBindingRequest (secMessage)
#[derive(Debug, Clone, PartialEq)]
pub struct SecBeginAddHostBindingRequest {
    pub pub_key: Vec<u8>,
    pub challenge: u64,
    pub salt: [u8; HKDF_SALT_SIZE],
    pub tag: [u8; AES_GCM_TAG_SIZE],
    pub iv: [u8; AES_GCM_IV_SIZE],
    pub encrypt_data: Vec<u8>,
}

impl SecBeginAddHostBindingRequest {
    pub fn encode(&self, processor_type: ProcessorType) -> Result<Vec<u8>, ErrorCode> {
        let mut attribute = Attribute::new();
        attribute.set_u8_slice(AttributeKey::AttrPublicKey, &self.pub_key);
        attribute.set_u64(AttributeKey::AttrHostChallenge, self.challenge);
        attribute.set_u8_slice(AttributeKey::AttrSalt, &self.salt);
        attribute.set_u8_slice(AttributeKey::AttrTag, &self.tag);
        attribute.set_u8_slice(AttributeKey::AttrIv, &self.iv);
        attribute.set_u8_slice(AttributeKey::AttrEncryptData, &self.encrypt_data);

        encode_sec_message(&attribute, processor_type)
    }

    pub fn decode(message: &[u8], processor_type: ProcessorType) -> Result<Box<Self>, ErrorCode> {
        let message_attribute = decode_sec_message(message, processor_type)?;
        let pub_key_slice = message_attribute.get_u8_slice(AttributeKey::AttrPublicKey).map_err(|e| p!(e))?;
        let challenge = message_attribute.get_u64(AttributeKey::AttrHostChallenge).map_err(|e| p!(e))?;
        let salt_slice = message_attribute.get_u8_slice(AttributeKey::AttrSalt).map_err(|e| p!(e))?;
        let tag_slice = message_attribute.get_u8_slice(AttributeKey::AttrTag).map_err(|e| p!(e))?;
        let iv_slice = message_attribute.get_u8_slice(AttributeKey::AttrIv).map_err(|e| p!(e))?;
        let encrypt_data_slice = message_attribute.get_u8_slice(AttributeKey::AttrEncryptData).map_err(|e| p!(e))?;

        Ok(Box::new(Self {
            pub_key: pub_key_slice.to_vec(),
            challenge,
            salt: salt_slice.try_into().map_err(|e| {
                log_e!("try_into fail: {:?}", e);
                ErrorCode::GeneralError
            })?,
            tag: tag_slice.try_into().map_err(|e| {
                log_e!("try_into fail: {:?}", e);
                ErrorCode::GeneralError
            })?,
            iv: iv_slice.try_into().map_err(|e| {
                log_e!("try_into fail: {:?}", e);
                ErrorCode::GeneralError
            })?,
            encrypt_data: encrypt_data_slice.to_vec(),
        }))
    }
}

/// BEGIN_ADD_HOST_BINDING (0x0302) BeginAddHostBindingReply (secMessage)
#[derive(Debug, Clone, PartialEq)]
pub struct SecBeginAddHostBindingReply {
    pub tag: [u8; AES_GCM_TAG_SIZE],
    pub iv: [u8; AES_GCM_IV_SIZE],
    pub encrypt_data: Vec<u8>,
}

impl SecBeginAddHostBindingReply {
    pub fn encode(&self, processor_type: ProcessorType) -> Result<Vec<u8>, ErrorCode> {
        let mut attribute = Attribute::new();
        attribute.set_u8_slice(AttributeKey::AttrTag, &self.tag);
        attribute.set_u8_slice(AttributeKey::AttrIv, &self.iv);
        attribute.set_u8_slice(AttributeKey::AttrEncryptData, &self.encrypt_data);

        encode_sec_message(&attribute, processor_type)
    }

    pub fn decode(message: &[u8], processor_type: ProcessorType) -> Result<Box<Self>, ErrorCode> {
        let message_attribute = decode_sec_message(message, processor_type)?;
        let tag_slice = message_attribute.get_u8_slice(AttributeKey::AttrTag).map_err(|e| p!(e))?;
        let iv_slice = message_attribute.get_u8_slice(AttributeKey::AttrIv).map_err(|e| p!(e))?;

        Ok(Box::new(Self {
            tag: tag_slice.try_into().map_err(|e| {
                log_e!("try_into fail: {:?}", e);
                ErrorCode::GeneralError
            })?,
            iv: iv_slice.try_into().map_err(|e| {
                log_e!("try_into fail: {:?}", e);
                ErrorCode::GeneralError
            })?,
            encrypt_data: message_attribute.get_u8_slice(AttributeKey::AttrEncryptData).map_err(|e| p!(e))?.to_vec(),
        }))
    }
}

/// BEGIN_ADD_HOST_BINDING (0x0302) BeginAddHostBindingReply (secMessage)
#[derive(Debug, Clone, PartialEq)]
pub struct SecBeginAddHostBindingReplyPlain {
    pub device_id: String,
    pub user_key: UserKey,
    pub esl: i32,
    pub track_ability_level: i32,
    pub challenge: u64,
    pub companion_reply_protocol_list: Vec<u16>,
    pub companion_capability_list: Vec<u16>,
    pub selected_algorithms: SelectedAlgorithms,
    pub companion_supported_algorithms: CryptoAlgorithms,
}

impl SecBeginAddHostBindingReplyPlain {
    pub fn encode(&self) -> Result<Vec<u8>, ErrorCode> {
        let mut attribute = Attribute::new();
        attribute.set_string(AttributeKey::AttrDeviceId, self.device_id.clone());
        attribute.set_i32(AttributeKey::AttrUserId, self.user_key.user_id);
        attribute.set_i32(AttributeKey::AttrSubProfileId, self.user_key.sub_profile_id);
        attribute.set_i32(AttributeKey::AttrEsl, self.esl);
        attribute.set_i32(AttributeKey::AttrTrackAbilityLevel, self.track_ability_level);
        attribute.set_u64(AttributeKey::AttrHostChallenge, self.challenge);
        attribute.set_u16_vec(AttributeKey::AttrProtocolList, &self.companion_reply_protocol_list);
        attribute.set_u16_vec(AttributeKey::AttrCapabilityList, &self.companion_capability_list);
        attribute.set_u16(AttributeKey::AttrKaAlgoList, self.selected_algorithms.ka_algorithm);
        attribute.set_u16(AttributeKey::AttrKdfAlgoList, self.selected_algorithms.kdf_algorithm);
        attribute.set_u16(AttributeKey::AttrAeadAlgoList, self.selected_algorithms.aead_algorithm);
        attribute.set_u16(AttributeKey::AttrMacAlgoList, self.selected_algorithms.mac_algorithm);
        if let Some(algorithm) = self.selected_algorithms.binding_signature_algorithm {
            attribute.set_u16(AttributeKey::AttrBindingSignatureAlgoId, algorithm);
        }
        attribute.set_u16_vec(
            AttributeKey::AttrKaAlgoSupportList,
            &self.companion_supported_algorithms.ka_algorithms,
        );
        attribute.set_u16_vec(
            AttributeKey::AttrKdfAlgoSupportList,
            &self.companion_supported_algorithms.kdf_algorithms,
        );
        attribute.set_u16_vec(
            AttributeKey::AttrAeadAlgoSupportList,
            &self.companion_supported_algorithms.aead_algorithms,
        );
        attribute.set_u16_vec(
            AttributeKey::AttrMacAlgoSupportList,
            &self.companion_supported_algorithms.mac_algorithms,
        );
        attribute.to_bytes()
    }

    pub fn decode(decrypt_data: &[u8]) -> Result<Box<Self>, ErrorCode> {
        let attribute = Attribute::try_from_bytes(decrypt_data).map_err(|e| p!(e))?;
        let device_id = attribute.get_string(AttributeKey::AttrDeviceId).map_err(|e| p!(e))?;
        let user_id = attribute.get_i32(AttributeKey::AttrUserId).map_err(|e| p!(e))?;
        let sub_profile_id = attribute.get_i32_or_legacy(AttributeKey::AttrSubProfileId, INVALID_SUB_PROFILE_ID)?;
        let esl = attribute.get_i32(AttributeKey::AttrEsl).map_err(|e| p!(e))?;
        let track_ability_level = attribute.get_i32(AttributeKey::AttrTrackAbilityLevel).map_err(|e| p!(e))?;
        let challenge = attribute.get_u64(AttributeKey::AttrHostChallenge).map_err(|e| p!(e))?;
        let companion_reply_protocol_list = attribute.get_u16_vec(AttributeKey::AttrProtocolList).map_err(|e| p!(e))?;
        let companion_capability_list =
            attribute.get_u16_vec(AttributeKey::AttrCapabilityList).map_err(|e| p!(e))?;
        let selected_algorithms = SelectedAlgorithms {
            ka_algorithm: attribute.get_u16_or_legacy(AttributeKey::AttrKaAlgoList, KaAlgoType::X25519 as u16)?,
            kdf_algorithm: attribute.get_u16_or_legacy(AttributeKey::AttrKdfAlgoList, KdfAlgoType::HkdfSha256 as u16)?,
            aead_algorithm: attribute.get_u16_or_legacy(AttributeKey::AttrAeadAlgoList, AeadAlgoType::Aes256Gcm as u16)?,
            mac_algorithm: attribute.get_u16_or_legacy(AttributeKey::AttrMacAlgoList, MacAlgoType::HmacSha256 as u16)?,
            binding_signature_algorithm: attribute.get_opt_u16(AttributeKey::AttrBindingSignatureAlgoId)?,
        };
        let companion_supported_algorithms = CryptoAlgorithms {
            ka_algorithms: attribute.get_u16_vec_or_legacy(
                AttributeKey::AttrKaAlgoSupportList,
                KaAlgoType::X25519 as u16,
            )?,
            kdf_algorithms: attribute.get_u16_vec_or_legacy(
                AttributeKey::AttrKdfAlgoSupportList,
                KdfAlgoType::HkdfSha256 as u16,
            )?,
            aead_algorithms: attribute.get_u16_vec_or_legacy(
                AttributeKey::AttrAeadAlgoSupportList,
                AeadAlgoType::Aes256Gcm as u16,
            )?,
            mac_algorithms: attribute.get_u16_vec_or_legacy(
                AttributeKey::AttrMacAlgoSupportList,
                MacAlgoType::HmacSha256 as u16,
            )?,
        };

        Ok(Box::new(Self {
            device_id,
            user_key: UserKey { user_id, sub_profile_id },
            esl,
            track_ability_level,
            challenge,
            companion_reply_protocol_list,
            companion_capability_list,
            selected_algorithms,
            companion_supported_algorithms,
        }))
    }
}
