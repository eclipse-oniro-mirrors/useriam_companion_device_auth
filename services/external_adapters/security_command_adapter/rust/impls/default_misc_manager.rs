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
use crate::log_e;
use crate::traits::crypto_engine::{CryptoEngineRegistry, KeyPair};
use crate::traits::log_trace::RustFileId;
use crate::traits::misc_manager::MiscManager;
use crate::Vec;
pub(crate) const FILE_ID: u16 = RustFileId::DefaultMiscManager as u16;
pub struct DefaultMiscManager {
    key_pair: Option<KeyPair>,
    fwk_pub_key: Option<Vec<u8>>,
}

impl DefaultMiscManager {
    pub fn new() -> Self {
        DefaultMiscManager { key_pair: None, fwk_pub_key: None }
    }
}

impl MiscManager for DefaultMiscManager {
    fn set_local_key_pair(&mut self, key_pair: KeyPair) -> Result<(), ErrorCode> {
        self.key_pair = Some(key_pair);
        Ok(())
    }

    fn sign_with_local_pri_key(&self, data: &[u8]) -> Result<crate::Vec<u8>, ErrorCode> {
        match &self.key_pair {
            Some(key_pair) => CryptoEngineRegistry::get().ed25519_sign(&key_pair.pri_key, data).map_err(|e| {
                log_e!("sign with local key fail: {:?}", e);
                e
            }),
            None => {
                log_e!("key pair not set");
                Err(ErrorCode::GeneralError)
            },
        }
    }

    fn get_local_pub_key(&self) -> Result<crate::Vec<u8>, ErrorCode> {
        match &self.key_pair {
            Some(key_pair) => Ok(key_pair.pub_key.clone()),
            None => {
                log_e!("key pair not set");
                Err(ErrorCode::GeneralError)
            },
        }
    }

    fn set_fwk_pub_key(&mut self, pub_key: Vec<u8>) -> Result<(), ErrorCode> {
        if pub_key.is_empty() {
            log_e!("framework public key is empty");
            return Err(ErrorCode::GeneralError);
        }

        self.fwk_pub_key = Some(pub_key);
        Ok(())
    }

    fn get_fwk_pub_key(&self) -> Result<Vec<u8>, ErrorCode> {
        self.fwk_pub_key.clone().ok_or_else(|| {
            log_e!("framework public key not set");
            ErrorCode::GeneralError
        })
    }
}

impl Default for DefaultMiscManager {
    fn default() -> Self {
        Self::new()
    }
}
