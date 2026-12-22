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

use crate::common::constants::{ErrorCode, ProcessorType, validate_secure_protocol_id};
use crate::common::identifiers::BindingId;
use crate::entry::companion_device_auth_ffi::CompanionProcessTokenAuthInputFfi;
use crate::jobs::host_binding_db_helper;
use crate::jobs::message_crypto;
use crate::request::common::common_message::{SecCommonRequest, open_sec_payload};
use crate::request::token_auth::token_auth_message::SecTokenAuthReply;
use crate::traits::host_binding_db_manager::HostBindingDbManagerRegistry;
use crate::traits::log_trace::RustFileId;
use crate::traits::request_manager::{Request, RequestParam};
use crate::utils::AttributeKey;
use crate::{log_e, log_i, p, Box, Vec};
pub(crate) const FILE_ID: u16 = RustFileId::CompanionTokenAuth as u16;
#[derive(Debug, Clone, PartialEq)]
pub struct CompanionTokenAuthRequest {
    pub binding_id: BindingId,
    pub secure_protocol_id: u16,
    pub host_challenge: u64,
    pub mac_algorithm: u16,
}

impl CompanionTokenAuthRequest {
    pub fn new(input: &CompanionProcessTokenAuthInputFfi) -> Result<Self, ErrorCode> {
        validate_secure_protocol_id(input.secure_protocol_id)?;
        Ok(CompanionTokenAuthRequest {
            binding_id: input.binding_id,
            secure_protocol_id: input.secure_protocol_id,
            host_challenge: 0,
            mac_algorithm: 0,
        })
    }

    fn decode_sec_token_auth_request_message(
        &mut self,
        processor_type: ProcessorType,
        sec_message: &[u8],
    ) -> Result<(), ErrorCode> {
        let output = SecCommonRequest::decode(sec_message, processor_type)?;

        let session_key_param = host_binding_db_helper::get_session_key(self.binding_id, &output.salt)?;
        let decrypt_attribute = open_sec_payload(
            session_key_param.aead_algorithm,
            &output.encrypt_data,
            &output.tag,
            &output.iv,
            &session_key_param.session_key,
        )?;
        let challenge = decrypt_attribute.get_u64(AttributeKey::AttrHostChallenge).map_err(|e| p!(e))?;

        self.host_challenge = challenge;
        self.mac_algorithm = session_key_param.mac_algorithm;
        Ok(())
    }

    fn decode_sec_token_auth_request(&mut self, sec_message: &[u8]) -> Result<(), ErrorCode> {
        if let Err(e) = self.decode_sec_token_auth_request_message(
            ProcessorType::from_secure_protocol_id(self.secure_protocol_id)?,
            sec_message,
        ) {
            log_e!("parse token auth fail: {:?}", e);
            return Err(e);
        }
        Ok(())
    }

    fn encode_sec_token_auth_reply(&mut self) -> Result<Vec<u8>, ErrorCode> {
        let token_info =
            HostBindingDbManagerRegistry::get_mut().read_token(self.binding_id).map_err(|e| p!(e))?;
        let atl = token_info.atl as i32;
        let atl_bytes = atl.to_le_bytes();
        let challenge_bytes = self.host_challenge.to_le_bytes();
        let mut data = Vec::with_capacity(atl_bytes.len() + challenge_bytes.len());
        data.extend_from_slice(&atl_bytes);
        data.extend_from_slice(&challenge_bytes);

        let hmac =
            message_crypto::compute_mac(self.mac_algorithm, &token_info.token, &data).map_err(|e| p!(e))?;

        let sec_auth_reply = Box::new(SecTokenAuthReply { hmac: hmac.to_vec() });
        let output = sec_auth_reply.encode(ProcessorType::from_secure_protocol_id(self.secure_protocol_id)?)?;
        Ok(output)
    }
}

impl Request for CompanionTokenAuthRequest {
    fn get_request_id(&self) -> i32 {
        0
    }

    fn begin(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::CompanionProcessTokenAuth(ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        self.secure_protocol_id = host_binding_db_helper::get_secure_protocol_id(self.binding_id)?;
        self.decode_sec_token_auth_request(ffi_input.sec_message.as_slice()?)?;
        let sec_message = self.encode_sec_token_auth_reply()?;
        host_binding_db_helper::update_last_used_time(self.binding_id)?;
        ffi_output.sec_message.copy_from_vec(&sec_message)?;
        Ok(())
    }

}
