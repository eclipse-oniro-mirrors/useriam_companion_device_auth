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
    AuthCapabilityLevel, AuthTrustLevel, Capability, ErrorCode, ProcessorType, CHALLENGE_LEN,
    HKDF_SALT_SIZE, LOCAL_EXECUTOR_MAX_ACL, validate_secure_protocol_id,
};
use crate::common::identifiers::TemplateId;
use crate::entry::companion_device_auth_ffi::HostBeginTokenAuthInputFfi;
use crate::jobs::companion_device_db_helper;
use crate::jobs::message_crypto;
use crate::request::common::common_message::{FwkAuthReply, SecCommonRequest, seal_sec_payload};
use crate::request::token_auth::token_auth_message::{FwkTokenAuthRequest, SecTokenAuthReply};
use crate::traits::companion_device_db_manager::CompanionDeviceDbManagerRegistry;
use crate::traits::crypto_engine::CryptoEngineRegistry;
use crate::traits::log_trace::RustFileId;
use crate::traits::request_manager::{Request, RequestParam};
use crate::traits::time_keeper::TimeKeeperRegistry;
use crate::utils::{Attribute, AttributeKey};
use crate::{log_e, log_i, p, Box, Vec};
pub(crate) const FILE_ID: u16 = RustFileId::HostTokenAuth as u16;

#[derive(Debug, Clone, PartialEq)]
pub struct TokenAuthParam {
    pub request_id: i32,
    pub schedule_id: u64,
    pub template_id: TemplateId,
    pub secure_protocol_id: u16,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HostTokenAuthRequest {
    pub token_auth_param: TokenAuthParam,
    pub host_challenge: u64,
    pub atl: AuthTrustLevel,
    pub acl: AuthCapabilityLevel,
    pub mac_algorithm: u16,
    pub salt: [u8; HKDF_SALT_SIZE],
    pub processor_type: ProcessorType,
    pub is_device_selected: bool,
}

impl HostTokenAuthRequest {
    pub fn new(input: &HostBeginTokenAuthInputFfi) -> Result<Self, ErrorCode> {
        validate_secure_protocol_id(input.secure_protocol_id)?;

        let mut challenge = [0u8; CHALLENGE_LEN];
        CryptoEngineRegistry::get().secure_random(&mut challenge).map_err(|_| {
            log_e!("secure_random challenge fail");
            ErrorCode::GeneralError
        })?;

        let mut salt = [0u8; HKDF_SALT_SIZE];
        CryptoEngineRegistry::get().secure_random(&mut salt).map_err(|_| {
            log_e!("secure_random salt fail");
            ErrorCode::GeneralError
        })?;

        Ok(HostTokenAuthRequest {
            token_auth_param: TokenAuthParam {
                request_id: input.request_id,
                schedule_id: input.schedule_id,
                template_id: input.template_id,
                secure_protocol_id: input.secure_protocol_id,
            },
            host_challenge: u64::from_ne_bytes(challenge),
            atl: AuthTrustLevel::Atl0,
            acl: AuthCapabilityLevel::Acl0,
            mac_algorithm: 0,
            salt,
            processor_type: ProcessorType::default(),
            is_device_selected: input.is_device_selected,
        })
    }

    fn decode_fwk_token_auth_request(&mut self, fwk_message: &[u8]) -> Result<(), ErrorCode> {
        let output = FwkTokenAuthRequest::decode(fwk_message)?;
        if self.token_auth_param.schedule_id != output.schedule_id {
            log_e!("scheduleId check fail");
            return Err(ErrorCode::GeneralError);
        }

        if !output.template_ids.contains(&self.token_auth_param.template_id.0) {
            log_e!("template_id check fail");
            return Err(ErrorCode::GeneralError);
        }

        self.atl = AuthTrustLevel::try_from(output.atl).map_err(|_| {
            log_e!("Invalid ATL value: {}", output.atl);
            ErrorCode::GeneralError
        })?;
        Ok(())
    }

    fn encode_sec_token_auth_request(&mut self) -> Result<Vec<u8>, ErrorCode> {
        self.processor_type = ProcessorType::from_secure_protocol_id(self.token_auth_param.secure_protocol_id)?;
        self.acl = LOCAL_EXECUTOR_MAX_ACL;
        let token_info = CompanionDeviceDbManagerRegistry::get()
            .get_token(self.token_auth_param.template_id, self.processor_type)?;
        let current_time = TimeKeeperRegistry::get().get_rtc_time().map_err(|e| p!(e))?;
        if current_time > token_info.expire_time {
            log_e!("token is expired, current_time:{}, expire_time:{}", current_time, token_info.expire_time);
            return Err(ErrorCode::Timeout);
        }

        let session_key_param = companion_device_db_helper::get_session_key(
            self.token_auth_param.template_id,
            token_info.processor_type,
            &self.salt,
        )?;
        self.mac_algorithm = session_key_param.mac_algorithm;

        let mut encrypt_attribute = Attribute::new();
        encrypt_attribute.set_u64(AttributeKey::AttrHostChallenge, self.host_challenge);

        let (encrypt_data, tag, iv) = seal_sec_payload(
            session_key_param.aead_algorithm,
            encrypt_attribute.to_bytes()?.as_slice(),
            &session_key_param.session_key,
        )?;

        let auth_request = Box::new(SecCommonRequest { salt: self.salt, tag, iv, encrypt_data });
        auth_request.encode(self.processor_type)
    }

    fn decode_sec_token_auth_reply_message(
        &mut self,
        processor_type: ProcessorType,
        sec_message: &[u8],
    ) -> Result<(), ErrorCode> {
        let output = SecTokenAuthReply::decode(sec_message, processor_type)?;

        let token_info = CompanionDeviceDbManagerRegistry::get()
            .get_token(self.token_auth_param.template_id, processor_type)
            .map_err(|e| p!(e))?;
        let atl = token_info.atl as i32;
        let atl_bytes = atl.to_le_bytes();
        let challenge_bytes = self.host_challenge.to_le_bytes();
        let mut data = Vec::with_capacity(atl_bytes.len() + challenge_bytes.len());
        data.extend_from_slice(&atl_bytes);
        data.extend_from_slice(&challenge_bytes);

        let expected_hmac = message_crypto::compute_mac(self.mac_algorithm, &token_info.token, &data)
            .map_err(|e| p!(e))?;
        if output.hmac.len() != expected_hmac.len() {
            // Fail on purpose: a malformed reply length is not a token mismatch, so it must keep
            // ErrorCode::Fail instead of TokenVerifyFailed, whose downstream semantics revoke the
            // token via SetCompanionTokenAuthAtl(nullopt).
            log_e!("mac len not match, {}:{}", output.hmac.len(), expected_hmac.len());
            return Err(ErrorCode::Fail);
        }
        let mut result = 0u8;
        for (x, y) in output.hmac.iter().zip(expected_hmac.iter()) {
            result |= x ^ y;
        }

        if result != 0 {
            log_e!("hmac verification failed");
            return Err(ErrorCode::TokenVerifyFailed);
        }

        Ok(())
    }

    fn decode_sec_token_auth_reply(&mut self, sec_message: &[u8]) -> Result<(), ErrorCode> {
        if let Err(e) = self.decode_sec_token_auth_reply_message(self.processor_type, sec_message) {
            log_e!("parse token auth reply message fail: processor_type: {:?}, result: {:?}", self.processor_type, e);
            return Err(e);
        }

        Ok(())
    }

    fn encode_fwk_token_auth_reply(&mut self, result: ErrorCode) -> Result<Vec<u8>, ErrorCode> {
        let fwk_auth_reply = Box::new(FwkAuthReply {
            schedule_id: self.token_auth_param.schedule_id,
            template_id: self.token_auth_param.template_id,
            result_code: result as i32,
            acl: self.acl as i32,
            pin_sub_type: 0,
            remain_attempts: i32::MAX,
            lock_duration: 0,
        });
        let output = fwk_auth_reply.encode()?;
        Ok(output)
    }
}

impl Request for HostTokenAuthRequest {
    fn get_request_id(&self) -> i32 {
        self.token_auth_param.request_id
    }

    fn begin(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start, is_device_selected:{}", self.is_device_selected);
        let RequestParam::HostBeginTokenAuth(ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        companion_device_db_helper::check_capability(self.token_auth_param.template_id, Capability::TokenAuth)?;

        self.token_auth_param.secure_protocol_id =
            companion_device_db_helper::get_secure_protocol_id(self.token_auth_param.template_id)?;
        self.decode_fwk_token_auth_request(ffi_input.fwk_message.as_slice()?)?;
        let sec_message = self.encode_sec_token_auth_request()?;
        ffi_output.sec_message.copy_from_vec(&sec_message)?;
        Ok(())
    }

    fn end(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::HostEndTokenAuth(ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        let result = match self.decode_sec_token_auth_reply(ffi_input.sec_message.as_slice()?) {
            Ok(_) => ErrorCode::Success,
            Err(result) => {
                log_e!("decode secure token auth reply fail: {:?}", result);
                result
            },
        };
        let fwk_result_message = self.encode_fwk_token_auth_reply(result)?;
        ffi_output.fwk_result_message.copy_from_vec(&fwk_result_message)?;
        if result != ErrorCode::Success {
            return Err(result);
        }
        Ok(())
    }
}
