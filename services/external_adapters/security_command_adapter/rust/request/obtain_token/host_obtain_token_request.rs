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
    AuthTrustLevel, Capability, ErrorCode, ProcessorType, CHALLENGE_LEN, HKDF_SALT_SIZE, validate_secure_protocol_id,
};
use crate::common::identifiers::TemplateId;
use crate::entry::companion_device_auth_ffi::HostPreObtainTokenInputFfi;
use crate::jobs::companion_device_db_helper;
use crate::request::common::common_message::open_sec_payload;
use crate::request::common::token_helper;
use crate::request::common::token_helper::CompanionTokenInfo;
use crate::request::obtain_token::obtain_token_message::{SecObtainTokenRequest, SecPreObtainTokenReply};
use crate::traits::companion_device_db_manager::CompanionDeviceDbManagerRegistry;
use crate::traits::crypto_engine::CryptoEngineRegistry;
use crate::traits::log_trace::RustFileId;
use crate::traits::request_manager::{Request, RequestParam};
use crate::utils::AttributeKey;
use crate::{log_e, log_i, p, Box, Vec};
pub(crate) const FILE_ID: u16 = RustFileId::HostObtainToken as u16;

#[derive(Debug, Clone, PartialEq)]
pub struct ObtainTokenParam {
    pub request_id: i32,
    pub template_id: TemplateId,
}

#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-utils"), derive(PartialEq))]
pub struct HostObtainTokenRequest {
    pub obtain_token_param: ObtainTokenParam,
    pub token_infos: Vec<CompanionTokenInfo>,
    pub salt: [u8; HKDF_SALT_SIZE],
    pub host_challenge: u64,
    pub outer_atl: AuthTrustLevel,
}

impl HostObtainTokenRequest {
    pub fn new(input: &HostPreObtainTokenInputFfi) -> Result<Self, ErrorCode> {
        validate_secure_protocol_id(input.secure_protocol_id)?;

        let mut salt = [0u8; HKDF_SALT_SIZE];
        CryptoEngineRegistry::get().secure_random(&mut salt).map_err(|_| {
            log_e!("secure_random salt fail");
            ErrorCode::GeneralError
        })?;
        let mut challenge = [0u8; CHALLENGE_LEN];
        CryptoEngineRegistry::get().secure_random(&mut challenge).map_err(|_| {
            log_e!("secure_random challenge fail");
            ErrorCode::GeneralError
        })?;
        Ok(HostObtainTokenRequest {
            obtain_token_param: ObtainTokenParam { request_id: input.request_id, template_id: input.template_id },
            token_infos: Vec::new(),
            salt,
            host_challenge: u64::from_ne_bytes(challenge),
            outer_atl: AuthTrustLevel::Atl0,
        })
    }

    fn get_request_id(&self) -> i32 {
        self.obtain_token_param.request_id
    }

    fn encode_sec_pre_obtain_token_reply(&self) -> Result<Vec<u8>, ErrorCode> {
        let mut output = Vec::new();
        let obtain_token_request =
            Box::new(SecPreObtainTokenReply { salt: self.salt, challenge: self.host_challenge });
        let processor_infos =
            CompanionDeviceDbManagerRegistry::get_mut().read_processor_info(self.obtain_token_param.template_id)?;
        for processor_info in processor_infos {
            output.extend(obtain_token_request.encode(processor_info.processor_type)?);
        }

        if output.is_empty() {
            log_e!("proc obtain token fail");
            return Err(ErrorCode::GeneralError);
        }

        Ok(output)
    }

    fn decode_sec_obtain_token_request_message(
        &mut self,
        processor_type: ProcessorType,
        sec_message: &[u8],
    ) -> Result<(), ErrorCode> {
        let output = SecObtainTokenRequest::decode(sec_message, processor_type)?;
        let session_key_param = companion_device_db_helper::get_session_key(
            self.obtain_token_param.template_id,
            processor_type,
            &self.salt,
        )?;
        let decrypt_attribute = open_sec_payload(
            session_key_param.aead_algorithm,
            &output.encrypt_data,
            &output.tag,
            &output.iv,
            &session_key_param.session_key,
        )?;
        let challenge = decrypt_attribute.get_u64(AttributeKey::AttrHostChallenge).map_err(|e| p!(e))?;
        if challenge != self.host_challenge {
            log_e!("Challenge verification failed");
            return Err(ErrorCode::GeneralError);
        }
        let atl_value = decrypt_attribute.get_i32(AttributeKey::AttrAuthTrustLevel).map_err(|e| p!(e))?;
        let atl = AuthTrustLevel::try_from(atl_value).map_err(|_| {
            log_e!("Invalid ATL value: {}", atl_value);
            ErrorCode::GeneralError
        })?;

        let token_info = token_helper::generate_token(processor_type, output.challenge, atl)?;
        self.token_infos.push(token_info);
        Ok(())
    }

    fn decode_sec_obtain_token_request(&mut self, sec_message: &[u8]) -> Result<(), ErrorCode> {
        companion_device_db_helper::check_capability(self.obtain_token_param.template_id, Capability::ObtainToken)?;
        let processor_infos =
            CompanionDeviceDbManagerRegistry::get_mut().read_processor_info(self.obtain_token_param.template_id)?;
        for processor_info in processor_infos {
            if let Err(e) = self.decode_sec_obtain_token_request_message(processor_info.processor_type, sec_message) {
                log_e!(
                    "parse obtain token reply message fail: processor_type: {:?}, result: {:?}",
                    processor_info.processor_type,
                    e
                );
                return Err(e);
            }
        }

        Ok(())
    }

    fn check_atl(&self, outer_atl: AuthTrustLevel) -> Result<AuthTrustLevel, ErrorCode> {
        let first = self.token_infos.first().ok_or_else(|| {
            log_e!("no decrypted section to check inner atl");
            ErrorCode::GeneralError
        })?;
        if let Some(diff) = self.token_infos.iter().find(|info| info.atl != first.atl) {
            log_e!("inner atl differs across processor types: {:?} vs {:?}", first.atl, diff.atl);
            return Err(ErrorCode::GeneralError);
        }
        if first.atl != outer_atl {
            log_e!("outer atl {:?} differs from inner atl {:?}", outer_atl, first.atl);
            return Err(ErrorCode::GeneralError);
        }
        Ok(first.atl)
    }

    fn store_token(&self) -> Result<(), ErrorCode> {
        if self.token_infos.is_empty() {
            log_e!("token info is null");
            return Err(ErrorCode::GeneralError);
        }
        token_helper::add_companion_device_token(self.obtain_token_param.template_id, &self.token_infos)?;
        Ok(())
    }
}

impl Request for HostObtainTokenRequest {
    fn get_request_id(&self) -> i32 {
        self.get_request_id()
    }

    fn begin(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::HostPreObtainToken(_ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        companion_device_db_helper::check_capability(self.obtain_token_param.template_id, Capability::ObtainToken)?;

        let sec_message = self.encode_sec_pre_obtain_token_reply()?;
        ffi_output.sec_message.copy_from_vec(&sec_message)?;
        Ok(())
    }

    fn end(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::HostProcessObtainToken(ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        validate_secure_protocol_id(ffi_input.secure_protocol_id)?;
        self.outer_atl = AuthTrustLevel::try_from(ffi_input.atl)?;
        self.decode_sec_obtain_token_request(ffi_input.sec_message.as_slice()?)?;

        let inner_atl = self.check_atl(self.outer_atl)?;

        let sec_message = token_helper::encode_tokens(self.obtain_token_param.template_id, &self.token_infos, &self.salt)?;
        self.store_token()?;
        ffi_output.sec_message.copy_from_vec(&sec_message)?;
        ffi_output.atl = inner_atl as i32;
        Ok(())
    }
}
