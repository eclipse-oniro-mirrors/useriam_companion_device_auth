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

use crate::common::constants::{ErrorCode, ProcessorType, HKDF_SALT_SIZE};
use crate::traits::log_trace::RustFileId;
use crate::utils::message_codec::{decode_sec_message, encode_sec_message};
use crate::utils::{Attribute, AttributeKey};
use crate::{log_e, p, Box, Vec};
pub(crate) const FILE_ID: u16 = RustFileId::IssueTokenMessage as u16;

/// PRE_ISSUE_TOKEN (0x0601) PreIssueTokenRequest (secMessage)
#[derive(Debug, Clone, PartialEq)]
pub struct SecPreIssueTokenRequest {
    pub salt: [u8; HKDF_SALT_SIZE],
}

impl SecPreIssueTokenRequest {
    pub fn decode(message: &[u8], processor_type: ProcessorType) -> Result<Box<Self>, ErrorCode> {
        let message_attribute = decode_sec_message(message, processor_type)?;
        let salt_slice = message_attribute.get_u8_slice(AttributeKey::AttrSalt).map_err(|e| p!(e))?;
        Ok(Box::new(Self {
            salt: salt_slice.try_into().map_err(|e| {
                log_e!("try_into fail: {:?}", e);
                ErrorCode::GeneralError
            })?,
        }))
    }

    pub fn encode(&self, processor_type: ProcessorType) -> Result<Vec<u8>, ErrorCode> {
        let mut attribute = Attribute::new();
        attribute.set_u8_slice(AttributeKey::AttrSalt, &self.salt);

        encode_sec_message(&attribute, processor_type)
    }
}

/// PRE_ISSUE_TOKEN (0x0601) PreIssueTokenReply (secMessage)
#[derive(Debug, Clone, PartialEq)]
pub struct SecPreIssueTokenReply {
    pub challenge: u64,
}

impl SecPreIssueTokenReply {
    pub fn encode(&self, processor_type: ProcessorType) -> Result<Vec<u8>, ErrorCode> {
        let mut attribute = Attribute::new();
        attribute.set_u64(AttributeKey::AttrCompanionChallenge, self.challenge);

        encode_sec_message(&attribute, processor_type)
    }

    pub fn decode(message: &[u8], processor_type: ProcessorType) -> Result<Box<Self>, ErrorCode> {
        let message_attribute = decode_sec_message(message, processor_type)?;
        let challenge = message_attribute.get_u64(AttributeKey::AttrCompanionChallenge).map_err(|e| p!(e))?;

        Ok(Box::new(Self { challenge }))
    }
}

/// ISSUE_TOKEN (0x0602) IssueTokenReply (secMessage)
#[derive(Debug, Clone, PartialEq)]
pub struct SecIssueTokenReply {
    pub result: i32,
}

impl SecIssueTokenReply {
    pub fn decode(message: &[u8], processor_type: ProcessorType) -> Result<Box<Self>, ErrorCode> {
        let message_attribute = decode_sec_message(message, processor_type)?;
        let result = message_attribute.get_i32(AttributeKey::AttrResultCode).map_err(|e| p!(e))?;

        Ok(Box::new(Self { result }))
    }

    pub fn encode(&self, processor_type: ProcessorType) -> Result<Vec<u8>, ErrorCode> {
        let mut attribute = Attribute::new();
        attribute.set_i32(AttributeKey::AttrResultCode, 0);

        encode_sec_message(&attribute, processor_type)
    }
}
