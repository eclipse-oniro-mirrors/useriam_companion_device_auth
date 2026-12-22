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
    AuthTrustLevel, Capability, ErrorCode, ProcessorType, CHALLENGE_LEN, HKDF_SALT_SIZE, LOCAL_EXECUTOR_MAX_ACL,
    validate_secure_protocol_id,
};
use crate::common::identifiers::TemplateId;
use crate::entry::companion_device_auth_ffi::HostBeginDelegateAuthInputFfi;
use crate::jobs::companion_device_db_helper;
use crate::request::delegate_auth::delegate_auth_message::FwkDelegateAuthRequest;
use crate::request::common::common_message::{
    FwkAuthReply, SecCommonReply, SecCommonRequest, open_sec_payload, seal_sec_payload,
};
use crate::traits::companion_device_db_manager::CompanionDeviceDbManagerRegistry;
use crate::traits::crypto_engine::CryptoEngineRegistry;
use crate::traits::log_trace::RustFileId;
use crate::traits::request_manager::{Request, RequestParam};
use crate::utils::{Attribute, AttributeKey};
use crate::{log_e, log_i, p, Box, Vec};
pub(crate) const FILE_ID: u16 = RustFileId::HostDelegateAuth as u16;
#[derive(Debug, Clone, PartialEq)]
pub struct DelegateAuthParam {
    pub request_id: i32,
    pub schedule_id: u64,
    pub template_id: TemplateId,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HostDelegateAuthRequest {
    pub delegate_auth_param: DelegateAuthParam,
    pub host_challenge: u64,
    pub atl: AuthTrustLevel,
    pub salt: [u8; HKDF_SALT_SIZE],
    pub auth_type: i32,
}

impl HostDelegateAuthRequest {
    pub fn new(input: &HostBeginDelegateAuthInputFfi) -> Result<Self, ErrorCode> {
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

        Ok(HostDelegateAuthRequest {
            delegate_auth_param: DelegateAuthParam {
                request_id: input.request_id,
                schedule_id: input.schedule_id,
                template_id: input.template_id,
            },
            host_challenge: u64::from_ne_bytes(challenge),
            atl: AuthTrustLevel::Atl2,
            salt,
            auth_type: 0,
        })
    }

    fn decode_fwk_delegate_auth_request(&mut self, fwk_message: &[u8]) -> Result<(), ErrorCode> {
        let output = FwkDelegateAuthRequest::decode(fwk_message)?;
        if self.delegate_auth_param.schedule_id != output.schedule_id {
            log_e!("scheduleId check fail");
            return Err(ErrorCode::GeneralError);
        }

        self.atl = AuthTrustLevel::try_from(output.atl).map_err(|_| {
            log_e!("Invalid ATL value: {}", output.atl);
            ErrorCode::GeneralError
        })?;

        Ok(())
    }

    fn encode_sec_delegate_auth_request(&mut self) -> Result<Vec<u8>, ErrorCode> {
        let mut output = Vec::new();
        let processor_infos =
            CompanionDeviceDbManagerRegistry::get_mut().read_processor_info(self.delegate_auth_param.template_id)?;
        for processor_info in &processor_infos {
            let session_key_param = companion_device_db_helper::get_session_key(
                self.delegate_auth_param.template_id,
                processor_info.processor_type,
                &self.salt,
            )?;

            let mut encrypt_attribute = Attribute::new();
            encrypt_attribute.set_u64(AttributeKey::AttrHostChallenge, self.host_challenge);
            encrypt_attribute.set_i32(AttributeKey::AttrAuthTrustLevel, self.atl as i32);

            let (encrypt_data, tag, iv) = seal_sec_payload(
                session_key_param.aead_algorithm,
                encrypt_attribute.to_bytes()?.as_slice(),
                &session_key_param.session_key,
            )?;

            let sec_auth_request = Box::new(SecCommonRequest { salt: self.salt, tag, iv, encrypt_data });
            output.extend(sec_auth_request.encode(processor_info.processor_type)?);
        }
        Ok(output)
    }

    fn decode_sec_delegate_auth_reply_message(
        &self,
        processor_type: ProcessorType,
        message_data: &[u8],
    ) -> Result<(i32, AuthTrustLevel), ErrorCode> {
        let output = SecCommonReply::decode(message_data, processor_type)?;
        let session_key_param =
            companion_device_db_helper::get_session_key(self.delegate_auth_param.template_id, processor_type, &self.salt)?;
        let decrypt_attribute = open_sec_payload(
            session_key_param.aead_algorithm,
            &output.encrypt_data,
            &output.tag,
            &output.iv,
            &session_key_param.session_key,
        )?;
        let auth_type = decrypt_attribute.get_i32(AttributeKey::AttrType).map_err(|e| p!(e))?;
        let atl_value = decrypt_attribute.get_i32(AttributeKey::AttrAuthTrustLevel).map_err(|e| p!(e))?;
        let challenge = decrypt_attribute.get_u64(AttributeKey::AttrHostChallenge).map_err(|e| p!(e))?;
        if challenge != self.host_challenge {
            log_e!("Challenge verification failed");
            return Err(ErrorCode::GeneralError);
        }

        let atl = AuthTrustLevel::try_from(atl_value).map_err(|_| {
            log_e!("Invalid ATL value: {}", atl_value);
            ErrorCode::GeneralError
        })?;

        Ok((auth_type, atl))
    }

    fn decode_sec_delegate_auth_reply(&mut self, sec_message: &[u8]) -> Result<(), ErrorCode> {
        let processor_infos =
            CompanionDeviceDbManagerRegistry::get_mut().read_processor_info(self.delegate_auth_param.template_id)?;
        let mut sections: Vec<(i32, AuthTrustLevel)> = Vec::new();
        for processor_info in &processor_infos {
            match self.decode_sec_delegate_auth_reply_message(processor_info.processor_type, sec_message) {
                Ok(section) => sections.push(section),
                Err(e) => {
                    log_e!(
                        "parse auth reply message fail: processor_type: {:?}, result: {:?}",
                        processor_info.processor_type,
                        e
                    );
                    return Err(e);
                },
            }
        }

        let (auth_type, atl) = check_strongest_delegate_reply(&sections, self.atl)?;
        self.auth_type = auth_type;
        self.atl = atl;
        Ok(())
    }

    fn encode_fwk_delegate_auth_reply(&mut self, result: ErrorCode) -> Result<Vec<u8>, ErrorCode> {
        let fwk_auth_reply = Box::new(FwkAuthReply {
            schedule_id: self.delegate_auth_param.schedule_id,
            template_id: self.delegate_auth_param.template_id,
            result_code: result as i32,
            acl: LOCAL_EXECUTOR_MAX_ACL as i32,
            pin_sub_type: 0,
            remain_attempts: 0,
            lock_duration: 0,
        });
        let output = fwk_auth_reply.encode()?;
        Ok(output)
    }
}

pub(crate) fn check_strongest_delegate_reply(
    sections: &[(i32, AuthTrustLevel)],
    requested_atl: AuthTrustLevel,
) -> Result<(i32, AuthTrustLevel), ErrorCode> {
    let strongest = sections.iter().max_by_key(|section| section.1).copied().ok_or_else(|| {
        log_e!("no delegate auth reply section to check");
        ErrorCode::GeneralError
    })?;
    if requested_atl > strongest.1 {
        log_e!("atl verification failed: {}, {}", requested_atl as i32, strongest.1 as i32);
        return Err(ErrorCode::GeneralError);
    }
    Ok(strongest)
}

impl Request for HostDelegateAuthRequest {
    fn get_request_id(&self) -> i32 {
        self.delegate_auth_param.request_id
    }

    fn begin(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::HostBeginDelegateAuth(ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        companion_device_db_helper::check_capability(
            self.delegate_auth_param.template_id,
            Capability::DelegateAuth,
        )?;

        self.decode_fwk_delegate_auth_request(ffi_input.fwk_message.as_slice()?)?;
        let sec_message = self.encode_sec_delegate_auth_request()?;
        ffi_output.sec_message.copy_from_vec(&sec_message)?;
        Ok(())
    }

    fn end(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::HostEndDelegateAuth(ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        validate_secure_protocol_id(ffi_input.secure_protocol_id)?;
        let result = match self.decode_sec_delegate_auth_reply(ffi_input.sec_message.as_slice()?) {
            Ok(_) => ErrorCode::Success,
            Err(result) => {
                log_e!("Decoding delegate auth reply failed: {:?}", result);
                result
            },
        };
        let fwk_result_message = self.encode_fwk_delegate_auth_reply(result)?;
        ffi_output.fwk_result_message.copy_from_vec(&fwk_result_message)?;
        ffi_output.auth_type = self.auth_type;
        ffi_output.atl = self.atl as i32;
        if result != ErrorCode::Success {
            return Err(result);
        }
        Ok(())
    }
}
