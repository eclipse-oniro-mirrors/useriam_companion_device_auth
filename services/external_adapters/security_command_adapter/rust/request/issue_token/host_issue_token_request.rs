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

use crate::common::constants::{AuthTrustLevel, Capability, ErrorCode, ProcessorType, HKDF_SALT_SIZE, validate_secure_protocol_id};
use crate::common::identifiers::TemplateId;
use crate::entry::companion_device_auth_ffi::HostPreIssueTokenInputFfi;
use crate::jobs::companion_device_db_helper;
use crate::request::common::fwk_unlock_message_validator::decode_and_validate_fwk_unlock_message;
use crate::request::common::token_helper;
use crate::request::common::token_helper::CompanionTokenInfo;
use crate::request::issue_token::issue_token_message::{SecIssueTokenReply, SecPreIssueTokenReply, SecPreIssueTokenRequest};
use crate::traits::companion_device_db_manager::CompanionDeviceDbManagerRegistry;
use crate::traits::crypto_engine::CryptoEngineRegistry;
use crate::traits::log_trace::RustFileId;
use crate::traits::request_manager::{Request, RequestParam};
use crate::{log_e, log_i, Box, Vec};
pub(crate) const FILE_ID: u16 = RustFileId::HostIssueToken as u16;
#[derive(Debug, Clone, PartialEq)]
pub struct IssueTokenParam {
    pub request_id: i32,
    pub template_id: TemplateId,
}

#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-utils"), derive(PartialEq))]
pub struct HostIssueTokenRequest {
    pub issue_token_param: IssueTokenParam,
    pub token_infos: Vec<CompanionTokenInfo>,
    pub salt: [u8; HKDF_SALT_SIZE],
    pub atl: AuthTrustLevel,
}

impl HostIssueTokenRequest {
    pub fn new(input: &HostPreIssueTokenInputFfi) -> Result<Self, ErrorCode> {
        let mut salt = [0u8; HKDF_SALT_SIZE];
        CryptoEngineRegistry::get().secure_random(&mut salt).map_err(|_| {
            log_e!("secure_random salt fail");
            ErrorCode::GeneralError
        })?;

        Ok(HostIssueTokenRequest {
            issue_token_param: IssueTokenParam { request_id: input.request_id, template_id: input.template_id },
            token_infos: Vec::new(),
            salt,
            atl: AuthTrustLevel::Atl0,
        })
    }

    fn get_request_id(&self) -> i32 {
        self.issue_token_param.request_id
    }

    fn decode_fwk_issue_token_request(&mut self, fwk_unlock_message: &[u8]) -> Result<(), ErrorCode> {
        let fwk_unlock_message_info =
            decode_and_validate_fwk_unlock_message(fwk_unlock_message, Some(self.issue_token_param.template_id.0))?;
        self.atl = fwk_unlock_message_info.atl;
        Ok(())
    }

    fn encode_sec_pre_issue_token_request(&mut self) -> Result<Vec<u8>, ErrorCode> {
        let pre_issue_token_request = Box::new(SecPreIssueTokenRequest { salt: self.salt });
        let mut output = Vec::new();
        let processor_infos = CompanionDeviceDbManagerRegistry::get_mut()
            .read_processor_info(self.issue_token_param.template_id)?;
        for processor_info in processor_infos {
            output.extend(pre_issue_token_request.encode(processor_info.processor_type)?);
        }
        Ok(output)
    }

    fn decode_sec_pre_issue_token_reply_message(
        &mut self,
        processor_type: ProcessorType,
        sec_message: &[u8],
    ) -> Result<(), ErrorCode> {
        let output = SecPreIssueTokenReply::decode(sec_message, processor_type)?;
        self.token_infos.push(token_helper::generate_token(processor_type, output.challenge, self.atl)?);
        Ok(())
    }

    fn decode_sec_pre_issue_token_reply(&mut self, sec_message: &[u8]) -> Result<(), ErrorCode> {
        let processor_infos = CompanionDeviceDbManagerRegistry::get_mut()
            .read_processor_info(self.issue_token_param.template_id)?;
        for processor_info in processor_infos {
            if let Err(e) = self.decode_sec_pre_issue_token_reply_message(processor_info.processor_type, sec_message) {
                log_e!(
                    "parse pre issue token reply message fail: processor_type: {:?}, result: {:?}",
                    processor_info.processor_type,
                    e
                );
                return Err(e);
            }
        }

        if self.token_infos.is_empty() {
            log_e!("no pre issue token parameters found");
            return Err(ErrorCode::GeneralError);
        }

        Ok(())
    }

    fn decode_issue_token_reply_message(
        &mut self,
        processor_type: ProcessorType,
        sec_message: &[u8],
    ) -> Result<(), ErrorCode> {
        let output = SecIssueTokenReply::decode(sec_message, processor_type)?;
        if output.result != ErrorCode::Success as i32 {
            log_e!("issue token returned error: {}", output.result);
            return Err(ErrorCode::GeneralError);
        }

        Ok(())
    }

    fn decode_issue_token_reply(&mut self, sec_message: &[u8]) -> Result<(), ErrorCode> {
        let processor_types: Vec<ProcessorType> = self.token_infos.iter().map(|param| param.processor_type).collect();
        for processor_type in processor_types {
            if let Err(e) = self.decode_issue_token_reply_message(processor_type, sec_message) {
                log_e!("parse issue token reply message fail: processor_type: {:?}, result: {:?}", processor_type, e);
                return Err(e);
            }
        }

        Ok(())
    }

    fn store_token(&self) -> Result<(), ErrorCode> {
        if self.token_infos.is_empty() {
            log_e!("token info is null");
            return Err(ErrorCode::GeneralError);
        }
        token_helper::add_companion_device_token(self.issue_token_param.template_id, &self.token_infos)?;
        Ok(())
    }
}

impl Request for HostIssueTokenRequest {
    fn get_request_id(&self) -> i32 {
        self.get_request_id()
    }

    fn prepare(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::HostPreIssueToken(ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        companion_device_db_helper::check_capability(self.issue_token_param.template_id, Capability::TokenAuth)?;

        self.decode_fwk_issue_token_request(ffi_input.fwk_unlock_message.as_slice()?)?;
        let sec_message = self.encode_sec_pre_issue_token_request()?;
        ffi_output.sec_message.copy_from_vec(&sec_message)?;
        Ok(())
    }

    fn begin(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::HostBeginIssueToken(ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        validate_secure_protocol_id(ffi_input.secure_protocol_id)?;
        self.decode_sec_pre_issue_token_reply(ffi_input.sec_message.as_slice()?)?;
        let sec_message =
            token_helper::encode_tokens(self.issue_token_param.template_id, &self.token_infos, &self.salt)?;
        ffi_output.sec_message.copy_from_vec(&sec_message)?;
        Ok(())
    }

    fn end(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::HostEndIssueToken(ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        validate_secure_protocol_id(ffi_input.secure_protocol_id)?;
        self.decode_issue_token_reply(ffi_input.sec_message.as_slice()?)?;
        self.store_token()?;
        ffi_output.atl = self.atl as i32;
        Ok(())
    }
}
