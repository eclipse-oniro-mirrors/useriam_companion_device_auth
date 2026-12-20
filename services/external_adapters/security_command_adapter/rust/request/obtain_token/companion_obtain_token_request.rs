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
    AuthTrustLevel, ErrorCode, ProcessorType, CHALLENGE_LEN, HKDF_SALT_SIZE, validate_secure_protocol_id,
};
use crate::common::identifiers::BindingId;
use crate::entry::companion_device_auth_ffi::CompanionBeginObtainTokenInputFfi;
use crate::jobs::host_binding_db_helper;
use crate::request::common::common_message::seal_sec_payload;
use crate::request::common::token_helper;
use crate::request::common::fwk_unlock_message_validator::decode_and_validate_fwk_unlock_message;
use crate::request::obtain_token::obtain_token_message::{SecObtainTokenRequest, SecPreObtainTokenReply};
use crate::traits::crypto_engine::CryptoEngineRegistry;
use crate::traits::host_binding_db_manager::HostBindingDbManagerRegistry;
use crate::traits::log_trace::RustFileId;
use crate::traits::request_manager::{Request, RequestParam};
use crate::utils::{Attribute, AttributeKey};
use crate::{log_e, log_i, Box, Vec};
pub(crate) const FILE_ID: u16 = RustFileId::CompanionObtainToken as u16;
#[derive(Debug, Clone, PartialEq)]
pub struct ObtainTokenParam {
    pub salt: [u8; HKDF_SALT_SIZE],
    pub host_challenge: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CompanionObtainTokenRequest {
    pub request_id: i32,
    pub binding_id: BindingId,
    pub secure_protocol_id: u16,
    pub obtain_token_param: ObtainTokenParam,
    pub companion_challenge: u64,
    pub atl: AuthTrustLevel,
    pub session_key: Vec<u8>,
    pub aead_algorithm: u16,
}

impl CompanionObtainTokenRequest {
    pub fn new(input: &CompanionBeginObtainTokenInputFfi) -> Result<Self, ErrorCode> {
        validate_secure_protocol_id(input.secure_protocol_id)?;
        let mut challenge = [0u8; CHALLENGE_LEN];
        CryptoEngineRegistry::get().secure_random(&mut challenge).map_err(|_| {
            log_e!("secure_random challenge fail");
            ErrorCode::GeneralError
        })?;

        Ok(CompanionObtainTokenRequest {
            request_id: input.request_id,
            binding_id: input.binding_id,
            secure_protocol_id: input.secure_protocol_id,
            obtain_token_param: ObtainTokenParam { salt: [0u8; HKDF_SALT_SIZE], host_challenge: 0 },
            companion_challenge: u64::from_ne_bytes(challenge),
            atl: AuthTrustLevel::Atl0,
            session_key: Vec::new(),
            aead_algorithm: 0,
        })
    }

    fn get_request_id(&self) -> i32 {
        self.request_id
    }

    fn decode_fwk_obtain_token_request(&mut self, fwk_unlock_message: &[u8]) -> Result<(), ErrorCode> {
        let fwk_unlock_message_info = decode_and_validate_fwk_unlock_message(fwk_unlock_message, None)?;
        self.atl = fwk_unlock_message_info.atl;
        Ok(())
    }

    fn decode_sec_pre_obtain_token_reply(&mut self, sec_message: &[u8]) -> Result<(), ErrorCode> {
        let processor_type = ProcessorType::from_secure_protocol_id(self.secure_protocol_id)?;
        let output = SecPreObtainTokenReply::decode(sec_message, processor_type)?;
        self.obtain_token_param.salt = output.salt;
        self.obtain_token_param.host_challenge = output.challenge;
        Ok(())
    }

    fn encode_sec_obtain_token_request(&mut self) -> Result<Vec<u8>, ErrorCode> {
        let session_key_param = host_binding_db_helper::get_session_key(self.binding_id, &self.obtain_token_param.salt)?;
        self.session_key = session_key_param.session_key;
        self.aead_algorithm = session_key_param.aead_algorithm;

        let mut encrypt_attribute = Attribute::new();
        encrypt_attribute.set_u64(AttributeKey::AttrHostChallenge, self.obtain_token_param.host_challenge);
        encrypt_attribute.set_i32(AttributeKey::AttrAuthTrustLevel, self.atl as i32);

        let (encrypt_data, tag, iv) =
            seal_sec_payload(self.aead_algorithm, encrypt_attribute.to_bytes()?.as_slice(), &self.session_key)?;

        let obtain_token_request =
            Box::new(SecObtainTokenRequest { challenge: self.companion_challenge, tag, iv, encrypt_data });
        let output = obtain_token_request.encode(ProcessorType::from_secure_protocol_id(self.secure_protocol_id)?)?;
        Ok(output)
    }

}

impl Request for CompanionObtainTokenRequest {
    fn get_request_id(&self) -> i32 {
        self.get_request_id()
    }

    fn begin(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::CompanionBeginObtainToken(ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        self.secure_protocol_id = host_binding_db_helper::get_secure_protocol_id(self.binding_id)?;
        self.decode_fwk_obtain_token_request(ffi_input.fwk_unlock_message.as_slice()?)?;
        self.decode_sec_pre_obtain_token_reply(ffi_input.sec_message.as_slice()?)?;

        let sec_message = self.encode_sec_obtain_token_request()?;
        ffi_output.atl = self.atl as i32;
        ffi_output.sec_message.copy_from_vec(&sec_message)?;
        Ok(())
    }

    fn end(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::CompanionEndObtainToken(ffi_input, _ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        let processor_type = ProcessorType::from_secure_protocol_id(self.secure_protocol_id)?;
        let token_info = token_helper::decode_token(
            ffi_input.sec_message.as_slice()?,
            processor_type,
            &self.session_key,
            self.aead_algorithm,
            self.companion_challenge,
        )?;
        HostBindingDbManagerRegistry::get_mut().write_token(self.binding_id, &token_info)?;

        Ok(())
    }
}
