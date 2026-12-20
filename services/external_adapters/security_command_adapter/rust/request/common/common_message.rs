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
    AuthTrustLevel, ErrorCode, ProcessorType, AES_GCM_IV_SIZE, AES_GCM_TAG_SIZE, HKDF_SALT_SIZE, TOKEN_KEY_LEN,
};
use crate::common::identifiers::TemplateId;
use crate::common::secret::SecretBox32;
use crate::jobs::message_crypto;
use crate::traits::db_manager::HostBindingToken;
use crate::traits::log_trace::RustFileId;
use crate::utils::message_codec::{decode_sec_message, encode_sec_message};
use crate::utils::message_codec::{MessageCodec, MessageSignParam};
use crate::utils::{Attribute, AttributeKey};
use crate::{log_e, p, Box, Vec};
pub(crate) const FILE_ID: u16 = RustFileId::CommonMessage as u16;

/// Generic encrypted envelope (salt + AEAD), shared by these wire messages:
/// - TOKEN_AUTH (0x0701) TokenAuthRequest
/// - START_DELEGATE_AUTH (0x0501) StartDelegateAuthRequest
/// - ISSUE_TOKEN (0x0602) IssueTokenRequest
#[derive(Debug, Clone, PartialEq)]
pub struct SecCommonRequest {
    pub salt: [u8; HKDF_SALT_SIZE],
    pub tag: [u8; AES_GCM_TAG_SIZE],
    pub iv: [u8; AES_GCM_IV_SIZE],
    pub encrypt_data: Vec<u8>,
}

impl SecCommonRequest {
    pub fn decode(message: &[u8], processor_type: ProcessorType) -> Result<Box<Self>, ErrorCode> {
        let message_attribute = decode_sec_message(message, processor_type)?;
        let salt_slice = message_attribute.get_u8_slice(AttributeKey::AttrSalt).map_err(|e| p!(e))?;
        let tag_slice = message_attribute.get_u8_slice(AttributeKey::AttrTag).map_err(|e| p!(e))?;
        let iv_slice = message_attribute.get_u8_slice(AttributeKey::AttrIv).map_err(|e| p!(e))?;
        let encrypt_data_slice = message_attribute.get_u8_slice(AttributeKey::AttrEncryptData).map_err(|e| p!(e))?;

        Ok(Box::new(Self {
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

    pub fn encode(&self, processor_type: ProcessorType) -> Result<Vec<u8>, ErrorCode> {
        let mut attribute = Attribute::new();
        attribute.set_u8_slice(AttributeKey::AttrSalt, &self.salt);
        attribute.set_u8_slice(AttributeKey::AttrTag, &self.tag);
        attribute.set_u8_slice(AttributeKey::AttrIv, &self.iv);
        attribute.set_u8_slice(AttributeKey::AttrEncryptData, &self.encrypt_data);

        encode_sec_message(&attribute, processor_type)
    }
}

/// Generic encrypted envelope (AEAD, no salt), shared by these wire messages:
/// - SYNC_DEVICE_STATUS (0x0101) SyncDeviceStatusReply
/// - SEND_DELEGATE_AUTH_RESULT (0x0502) SendDelegateAuthResultRequest
#[derive(Debug, Clone, PartialEq)]
pub struct SecCommonReply {
    pub tag: [u8; AES_GCM_TAG_SIZE],
    pub iv: [u8; AES_GCM_IV_SIZE],
    pub encrypt_data: Vec<u8>,
}

/// AEAD-opens an encrypted section payload into its plaintext attribute.
pub fn open_sec_payload(
    aead_algorithm: u16,
    encrypt_data: &[u8],
    tag: &[u8],
    iv: &[u8],
    session_key: &[u8],
) -> Result<Attribute, ErrorCode> {
    let decrypt_data =
        message_crypto::decrypt_sec_message(aead_algorithm, encrypt_data, session_key, tag, iv).map_err(|e| p!(e))?;
    Attribute::try_from_bytes(&decrypt_data).map_err(|e| p!(e))
}

/// AEAD-seals a plaintext payload into (encrypt_data, tag, iv).
pub fn seal_sec_payload(
    aead_algorithm: u16,
    payload: &[u8],
    session_key: &[u8],
) -> Result<(Vec<u8>, [u8; AES_GCM_TAG_SIZE], [u8; AES_GCM_IV_SIZE]), ErrorCode> {
    message_crypto::encrypt_sec_message(aead_algorithm, payload, session_key).map_err(|e| p!(e))
}

impl SecCommonReply {
    pub fn decode(message: &[u8], processor_type: ProcessorType) -> Result<Box<Self>, ErrorCode> {
        let message_attribute = decode_sec_message(message, processor_type)?;
        let tag_slice = message_attribute.get_u8_slice(AttributeKey::AttrTag).map_err(|e| p!(e))?;
        let iv_slice = message_attribute.get_u8_slice(AttributeKey::AttrIv).map_err(|e| p!(e))?;
        let encrypt_data_slice = message_attribute.get_u8_slice(AttributeKey::AttrEncryptData).map_err(|e| p!(e))?;
        Ok(Box::new(Self {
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

    pub fn encode(&self, processor_type: ProcessorType) -> Result<Vec<u8>, ErrorCode> {
        let mut attribute = Attribute::new();
        attribute.set_u8_slice(AttributeKey::AttrTag, &self.tag);
        attribute.set_u8_slice(AttributeKey::AttrIv, &self.iv);
        attribute.set_u8_slice(AttributeKey::AttrEncryptData, &self.encrypt_data);

        encode_sec_message(&attribute, processor_type)
    }
}

/// Framework message returned to the UserIAM framework (auth result)
#[derive(Debug, Clone, PartialEq)]
pub struct FwkAuthReply {
    pub schedule_id: u64,
    pub template_id: TemplateId,
    pub result_code: i32,
    pub acl: i32,
    pub pin_sub_type: u64,
    pub remain_attempts: i32,
    pub lock_duration: i32,
}

impl FwkAuthReply {
    pub fn encode(&self) -> Result<Vec<u8>, ErrorCode> {
        let mut attribute = Attribute::new();
        attribute.set_u64(AttributeKey::AttrScheduleId, self.schedule_id);
        attribute.set_i32(AttributeKey::AttrResultCode, self.result_code);
        attribute.set_i32(AttributeKey::AttrCapabilityLevel, self.acl);
        attribute.set_u64(AttributeKey::AttrTemplateId, self.template_id.0);
        attribute.set_u64(AttributeKey::AttrPinSubType, self.pin_sub_type);
        attribute.set_i32(AttributeKey::AttrRemainAttempts, self.remain_attempts);
        attribute.set_i32(AttributeKey::AttrLockoutDuration, self.lock_duration);

        let message_codec = MessageCodec::new(MessageSignParam::Executor);
        let fwk_message = message_codec.serialize_attribute(&attribute).map_err(|e| p!(e))?;
        Ok(fwk_message)
    }
}

/// Token plaintext shared by these wire messages:
/// - END_ADD_HOST_BINDING (0x0303) EndAddHostBindingRequest (secMessage)
/// - ISSUE_TOKEN (0x0602) IssueTokenRequest (secMessage)
/// - OBTAIN_TOKEN (0x0A02) ObtainTokenReply (secMessage)
#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-utils"), derive(PartialEq))]
pub struct SecTokenPayload {
    pub challenge: u64,
    pub atl: i32,
    pub token: SecretBox32,
}

impl SecTokenPayload {
    pub fn decrypt(
        sec_message: &[u8],
        processor_type: ProcessorType,
        session_key: &[u8],
        aead_algorithm: u16,
    ) -> Result<Self, ErrorCode> {
        let output = SecCommonRequest::decode(sec_message, processor_type)?;
        let decrypt_attribute =
            open_sec_payload(aead_algorithm, &output.encrypt_data, &output.tag, &output.iv, session_key)?;

        let challenge = decrypt_attribute.get_u64(AttributeKey::AttrCompanionChallenge).map_err(|e| p!(e))?;
        let token = decrypt_attribute.get_secret::<TOKEN_KEY_LEN>(AttributeKey::AttrToken).map_err(|e| p!(e))?;
        let atl = decrypt_attribute.get_i32(AttributeKey::AttrAuthTrustLevel).map_err(|e| p!(e))?;

        Ok(Self { challenge, atl, token })
    }

    pub fn into_host_binding_token(self, expected_challenge: u64) -> Result<HostBindingToken, ErrorCode> {
        if self.challenge != expected_challenge {
            log_e!("Challenge verification failed");
            return Err(ErrorCode::GeneralError);
        }

        let atl = AuthTrustLevel::try_from(self.atl).map_err(|_| {
            log_e!("Invalid ATL value: {}", self.atl);
            ErrorCode::GeneralError
        })?;

        Ok(HostBindingToken { token: self.token, atl })
    }

    pub fn encrypt(
        &self,
        salt: &[u8],
        processor_type: ProcessorType,
        session_key: &[u8],
        aead_algorithm: u16,
    ) -> Result<Vec<u8>, ErrorCode> {
        let mut encrypt_attribute = Attribute::new();
        encrypt_attribute.set_u64(AttributeKey::AttrCompanionChallenge, self.challenge);
        encrypt_attribute.set_u8_slice(AttributeKey::AttrToken, &self.token);
        encrypt_attribute.set_i32(AttributeKey::AttrAuthTrustLevel, self.atl);

        let (encrypt_data, tag, iv) =
            seal_sec_payload(aead_algorithm, encrypt_attribute.to_secret_bytes()?.as_slice(), session_key)?;

        let issue_token_request = Box::new(SecCommonRequest {
            salt: salt.try_into().map_err(|e| {
                log_e!("try_into fail: {:?}", e);
                ErrorCode::GeneralError
            })?,
            tag,
            iv,
            encrypt_data,
        });
        let output = issue_token_request.encode(processor_type)?;
        Ok(output)
    }
}
