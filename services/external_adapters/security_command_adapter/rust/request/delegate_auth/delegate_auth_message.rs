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

use crate::common::constants::ErrorCode;
use crate::traits::log_trace::RustFileId;
use crate::traits::misc_manager::MiscManagerRegistry;
use crate::utils::message_codec::MessageCodec;
use crate::utils::message_codec::MessageSignParam;
use crate::utils::AttributeKey;
use crate::{log_e, p, Box};
pub(crate) const FILE_ID: u16 = RustFileId::DelegateAuthMessage as u16;

/// Framework message received from the UserIAM framework (auth schedule)
#[derive(Debug, Clone, PartialEq)]
pub struct FwkDelegateAuthRequest {
    pub schedule_id: u64,
    pub atl: i32,
}

impl FwkDelegateAuthRequest {
    pub fn decode(fwk_message: &[u8]) -> Result<Box<Self>, ErrorCode> {
        let pub_key = MiscManagerRegistry::get().get_fwk_pub_key().map_err(|e| p!(e))?;
        let message_codec = MessageCodec::new(MessageSignParam::Framework(pub_key));
        let attribute = message_codec.deserialize_attribute(fwk_message).map_err(|e| p!(e))?;

        let schedule_id = attribute.get_u64(AttributeKey::AttrScheduleId).map_err(|e| p!(e))?;

        let atl = attribute.get_i32(AttributeKey::AttrAuthTrustLevel).map_err(|e| p!(e))?;

        Ok(Box::new(FwkDelegateAuthRequest { schedule_id, atl }))
    }
}
