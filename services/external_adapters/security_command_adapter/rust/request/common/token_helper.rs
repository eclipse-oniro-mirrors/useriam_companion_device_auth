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

use crate::common::constants::{AuthTrustLevel, ErrorCode, HKDF_SALT_SIZE, ProcessorType, TOKEN_VALID_PERIOD};
use crate::common::identifiers::TemplateId;
use crate::common::secret::SecretBox32;
use crate::jobs::companion_device_db_helper;
use crate::request::common::common_message::SecTokenPayload;
use crate::traits::companion_device_db_manager::CompanionDeviceDbManagerRegistry;
use crate::traits::crypto_engine::CryptoEngineRegistry;
use crate::traits::db_manager::{CompanionDeviceToken, HostBindingToken};
use crate::traits::log_trace::RustFileId;
use crate::traits::time_keeper::TimeKeeperRegistry;
use crate::{log_e, p, Vec};
pub(crate) const FILE_ID: u16 = RustFileId::TokenHelper as u16;
#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-utils"), derive(PartialEq))]
pub struct CompanionTokenInfo {
    pub processor_type: ProcessorType,
    pub challenge: u64,
    pub atl: AuthTrustLevel,
    pub token: SecretBox32,
}

pub fn generate_token(
    processor_type: ProcessorType,
    challenge: u64,
    atl: AuthTrustLevel,
) -> Result<CompanionTokenInfo, ErrorCode> {
    let mut token = SecretBox32::zeroed();
    CryptoEngineRegistry::get().secure_random(token.as_mut_slice()).map_err(|_| {
        log_e!("secure_random token fail");
        ErrorCode::GeneralError
    })?;

    let token_info = CompanionTokenInfo { processor_type, challenge, atl, token };

    Ok(token_info)
}

pub fn add_companion_device_token(template_id: TemplateId, token_infos: &Vec<CompanionTokenInfo>) -> Result<(), ErrorCode> {
    for token_info in token_infos {
        let issue_time = TimeKeeperRegistry::get().get_rtc_time().map_err(|e| p!(e))?;
        let companion_token = CompanionDeviceToken {
            template_id,
            processor_type: token_info.processor_type,
            token: token_info.token.clone(),
            atl: token_info.atl,
            expire_time: issue_time.checked_add(TOKEN_VALID_PERIOD).ok_or_else(|| {
                log_e!("expire_time overflow");
                ErrorCode::GeneralError
            })?,
            issue_time,
        };
        CompanionDeviceDbManagerRegistry::get_mut().set_token(companion_token.template_id, companion_token.processor_type, &companion_token)?;
    }

    Ok(())
}

pub fn encode_tokens(
    template_id: TemplateId,
    token_infos: &[CompanionTokenInfo],
    salt: &[u8; HKDF_SALT_SIZE],
) -> Result<Vec<u8>, ErrorCode> {
    let mut output = Vec::new();
    for token_info in token_infos {
        let session_key_param =
            companion_device_db_helper::get_session_key(template_id, token_info.processor_type, salt)?;
        let token_payload = SecTokenPayload {
            challenge: token_info.challenge,
            atl: token_info.atl as i32,
            token: token_info.token.clone(),
        };
        output.extend(token_payload.encrypt(
            salt,
            token_info.processor_type,
            &session_key_param.session_key,
            session_key_param.aead_algorithm,
        )?);
    }

    Ok(output)
}

pub fn decode_token(
    sec_message: &[u8],
    processor_type: ProcessorType,
    session_key: &[u8],
    aead_algorithm: u16,
    expected_challenge: u64,
) -> Result<HostBindingToken, ErrorCode> {
    let token_payload = SecTokenPayload::decrypt(sec_message, processor_type, session_key, aead_algorithm)?;
    token_payload.into_host_binding_token(expected_challenge)
}
