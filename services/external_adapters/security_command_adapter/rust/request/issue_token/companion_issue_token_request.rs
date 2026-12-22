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

use crate::common::constants::{ErrorCode, ProcessorType, CHALLENGE_LEN, HKDF_SALT_SIZE, validate_secure_protocol_id};
use crate::common::identifiers::BindingId;
use crate::entry::companion_device_auth_ffi::CompanionPreIssueTokenInputFfi;
use crate::jobs::host_binding_db_helper;
use crate::request::common::token_helper;
use crate::request::issue_token::issue_token_message::{SecIssueTokenReply, SecPreIssueTokenReply, SecPreIssueTokenRequest};
use crate::traits::crypto_engine::CryptoEngineRegistry;
use crate::traits::host_binding_db_manager::HostBindingDbManagerRegistry;
use crate::traits::log_trace::RustFileId;
use crate::traits::request_manager::{Request, RequestParam};
use crate::{log_e, log_i, Box, Vec};
pub(crate) const FILE_ID: u16 = RustFileId::CompanionIssueToken as u16;
#[derive(Debug, Clone, PartialEq)]
pub struct PreIssueTokenParam {
    pub salt: [u8; HKDF_SALT_SIZE],
    pub companion_challenge: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CompanionIssueTokenRequest {
    pub request_id: i32,
    pub binding_id: BindingId,
    pub secure_protocol_id: u16,
    pub pre_issue_token_param: PreIssueTokenParam,
    pub session_key: Vec<u8>,
    pub aead_algorithm: u16,
}

impl CompanionIssueTokenRequest {
    pub fn new(input: &CompanionPreIssueTokenInputFfi) -> Result<Self, ErrorCode> {
        validate_secure_protocol_id(input.secure_protocol_id)?;
        let mut challenge = [0u8; CHALLENGE_LEN];
        CryptoEngineRegistry::get().secure_random(&mut challenge).map_err(|_| {
            log_e!("secure_random challenge fail");
            ErrorCode::GeneralError
        })?;

        Ok(CompanionIssueTokenRequest {
            request_id: input.request_id,
            binding_id: input.binding_id,
            secure_protocol_id: input.secure_protocol_id,
            pre_issue_token_param: PreIssueTokenParam {
                salt: [0u8; HKDF_SALT_SIZE],
                companion_challenge: u64::from_ne_bytes(challenge),
            },
            session_key: Vec::new(),
            aead_algorithm: 0,
        })
    }

    fn get_request_id(&self) -> i32 {
        self.request_id
    }

    fn decode_sec_pre_issue_token_request(&mut self, sec_message: &[u8]) -> Result<(), ErrorCode> {
        let processor_type = ProcessorType::from_secure_protocol_id(self.secure_protocol_id)?;
        let output = SecPreIssueTokenRequest::decode(sec_message, processor_type)?;
        self.pre_issue_token_param.salt = output.salt;
        Ok(())
    }

    fn encode_sec_pre_issue_token_reply(&mut self) -> Result<Vec<u8>, ErrorCode> {
        let session_key_param = host_binding_db_helper::get_session_key(self.binding_id, &self.pre_issue_token_param.salt)?;
        self.session_key = session_key_param.session_key;
        self.aead_algorithm = session_key_param.aead_algorithm;
        let sec_pre_issue_token_reply = Box::new(SecPreIssueTokenReply { challenge: self.pre_issue_token_param.companion_challenge });
        let output = sec_pre_issue_token_reply.encode(ProcessorType::from_secure_protocol_id(self.secure_protocol_id)?)?;
        Ok(output)
    }

    fn encode_sec_issue_token_reply(&mut self) -> Result<Vec<u8>, ErrorCode> {
        let issue_token_reply = Box::new(SecIssueTokenReply { result: ErrorCode::Success as i32 });
        let output = issue_token_reply.encode(ProcessorType::from_secure_protocol_id(self.secure_protocol_id)?)?;
        Ok(output)
    }
}

impl Request for CompanionIssueTokenRequest {
    fn get_request_id(&self) -> i32 {
        self.get_request_id()
    }

    fn begin(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::CompanionPreIssueToken(ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        self.secure_protocol_id = host_binding_db_helper::get_secure_protocol_id(self.binding_id)?;
        self.decode_sec_pre_issue_token_request(ffi_input.sec_message.as_slice()?)?;

        let sec_message = self.encode_sec_pre_issue_token_reply()?;
        ffi_output.sec_message.copy_from_vec(&sec_message)?;
        Ok(())
    }

    fn end(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::CompanionProcessIssueToken(ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        let processor_type = ProcessorType::from_secure_protocol_id(self.secure_protocol_id)?;
        let token_info = token_helper::decode_token(
            ffi_input.sec_message.as_slice()?,
            processor_type,
            &self.session_key,
            self.aead_algorithm,
            self.pre_issue_token_param.companion_challenge,
        )?;

        let sec_message = self.encode_sec_issue_token_reply()?;
        HostBindingDbManagerRegistry::get_mut().write_token(self.binding_id, &token_info)?;

        ffi_output.atl = token_info.atl as i32;
        ffi_output.sec_message.copy_from_vec(&sec_message)?;
        Ok(())
    }
}
