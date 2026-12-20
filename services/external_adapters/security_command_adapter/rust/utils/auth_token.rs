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
    AuthSecurityLevel, AuthTrustLevel, AuthType, ErrorCode, AES_GCM_IV_SIZE, AES_GCM_TAG_SIZE,
    AUTH_TOKEN_CHALLENGE_LEN, SHA256_DIGEST_SIZE,
};
use crate::common::types::Udid;

pub const AES_GCM_TOKEN_AAD_BYTES: &[u8] = b"OH_authToken";
pub const AUTH_TOKEN_CIPHER_LEN: usize = core::mem::size_of::<TokenDataToEncrypt>();

// Intermediate structure for deserialization that uses integer types instead of enums.
// This prevents undefined behavior when reading from untrusted byte sources.
#[repr(C, packed)]
#[derive(Copy, Clone, PartialEq)]
pub struct TokenDataPlainRaw {
    pub challenge: [u8; AUTH_TOKEN_CHALLENGE_LEN],
    pub time: u64,
    pub auth_trust_level: i32, // AuthTrustLevel discriminant (underlying type: i32)
    pub auth_type: u32,        // AuthType discriminant (underlying type: u32)
    pub schedule_mode: i32,
    pub security_level: i32, // AuthSecurityLevel discriminant (underlying type: i32)
    pub token_type: i32,
}

#[repr(C, packed)]
#[derive(Copy, Clone, PartialEq)]
pub struct UserAuthTokenRaw {
    pub version: u32,
    pub token_data_plain: TokenDataPlainRaw,
    pub token_data_cipher: [u8; AUTH_TOKEN_CIPHER_LEN],
    pub tag: [u8; AES_GCM_TAG_SIZE],
    pub iv: [u8; AES_GCM_IV_SIZE],
    pub sign: [u8; SHA256_DIGEST_SIZE],
}

impl UserAuthTokenRaw {
    fn into_token(self) -> Result<UserAuthToken, ErrorCode> {
        Ok(UserAuthToken {
            version: self.version,
            token_data_plain: TokenDataPlain {
                challenge: self.token_data_plain.challenge,
                time: self.token_data_plain.time,
                auth_trust_level: AuthTrustLevel::try_from(self.token_data_plain.auth_trust_level)?,
                auth_type: AuthType::try_from(self.token_data_plain.auth_type)?,
                schedule_mode: self.token_data_plain.schedule_mode,
                security_level: AuthSecurityLevel::try_from(self.token_data_plain.security_level)?,
                token_type: self.token_data_plain.token_type,
            },
            token_data_cipher: self.token_data_cipher,
            tag: self.tag,
            iv: self.iv,
            sign: self.sign,
        })
    }
}

// Encrypted+signed auth token product
#[repr(C, packed)]
#[derive(Copy, Clone, PartialEq)]
pub struct UserAuthToken {
    pub version: u32,
    pub token_data_plain: TokenDataPlain,
    pub token_data_cipher: [u8; AUTH_TOKEN_CIPHER_LEN],
    pub tag: [u8; AES_GCM_TAG_SIZE],
    pub iv: [u8; AES_GCM_IV_SIZE],
    pub sign: [u8; SHA256_DIGEST_SIZE],
}

impl UserAuthToken {
    pub fn new(
        version: u32,
        token_data_plain: TokenDataPlain,
        token_data_cipher: [u8; AUTH_TOKEN_CIPHER_LEN],
        tag: [u8; AES_GCM_TAG_SIZE],
        iv: [u8; AES_GCM_IV_SIZE],
        sign: [u8; SHA256_DIGEST_SIZE],
    ) -> Self {
        Self { version, token_data_plain, token_data_cipher, tag, iv, sign }
    }

    pub fn serialize(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, core::mem::size_of::<Self>()) }
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self, ErrorCode> {
        if bytes.len() != core::mem::size_of::<Self>() {
            return Err(ErrorCode::GeneralError);
        }

        let raw = unsafe { core::ptr::read_unaligned(bytes.as_ptr() as *const UserAuthTokenRaw) };
        raw.into_token()
    }
}

// Plaintext in auth token
#[repr(C, packed)]
#[derive(Copy, Clone, PartialEq)]
pub struct TokenDataPlain {
    pub challenge: [u8; AUTH_TOKEN_CHALLENGE_LEN],
    pub time: u64,
    pub auth_trust_level: AuthTrustLevel,
    pub auth_type: AuthType,
    pub schedule_mode: i32,
    pub security_level: AuthSecurityLevel,
    pub token_type: i32,
}

// Ciphertext in auth token
#[repr(C, packed)]
#[derive(Copy, Clone, PartialEq)]
pub struct TokenDataToEncrypt {
    user_id: i32,
    secure_uid: u64,
    enrolled_id: u64,
    credential_id: u64,
    collector_udid: Udid,
    verifier_udid: Udid,
}

// Sanitized Debug output: never print challenge bytes, ciphertext, tag, iv, sign,
// or credential/UDID identifiers; follow the SecretVec "Debug prints length only" rule.
// Fields are copied to locals before use because these structs are #[repr(C, packed)]
// and rustc rejects references into packed fields (E0793).
impl core::fmt::Debug for TokenDataPlainRaw {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let challenge = self.challenge;
        let challenge_len = challenge.len();
        let time = self.time;
        let auth_trust_level = self.auth_trust_level;
        let auth_type = self.auth_type;
        let schedule_mode = self.schedule_mode;
        let security_level = self.security_level;
        let token_type = self.token_type;
        f.debug_struct("TokenDataPlainRaw")
            .field("challenge_len", &challenge_len)
            .field("time", &time)
            .field("auth_trust_level", &auth_trust_level)
            .field("auth_type", &auth_type)
            .field("schedule_mode", &schedule_mode)
            .field("security_level", &security_level)
            .field("token_type", &token_type)
            .finish()
    }
}

impl core::fmt::Debug for UserAuthTokenRaw {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let version = self.version;
        let token_data_plain = self.token_data_plain;
        let token_data_cipher = self.token_data_cipher;
        let token_data_cipher_len = token_data_cipher.len();
        let tag = self.tag;
        let tag_len = tag.len();
        let iv = self.iv;
        let iv_len = iv.len();
        let sign = self.sign;
        let sign_len = sign.len();
        f.debug_struct("UserAuthTokenRaw")
            .field("version", &version)
            .field("token_data_plain", &token_data_plain)
            .field("token_data_cipher_len", &token_data_cipher_len)
            .field("tag_len", &tag_len)
            .field("iv_len", &iv_len)
            .field("sign_len", &sign_len)
            .finish()
    }
}

impl core::fmt::Debug for UserAuthToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let version = self.version;
        let token_data_plain = self.token_data_plain;
        let token_data_cipher = self.token_data_cipher;
        let token_data_cipher_len = token_data_cipher.len();
        let tag = self.tag;
        let tag_len = tag.len();
        let iv = self.iv;
        let iv_len = iv.len();
        let sign = self.sign;
        let sign_len = sign.len();
        f.debug_struct("UserAuthToken")
            .field("version", &version)
            .field("token_data_plain", &token_data_plain)
            .field("token_data_cipher_len", &token_data_cipher_len)
            .field("tag_len", &tag_len)
            .field("iv_len", &iv_len)
            .field("sign_len", &sign_len)
            .finish()
    }
}

impl core::fmt::Debug for TokenDataPlain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let challenge = self.challenge;
        let challenge_len = challenge.len();
        let time = self.time;
        let auth_trust_level = self.auth_trust_level;
        let auth_type = self.auth_type;
        let schedule_mode = self.schedule_mode;
        let security_level = self.security_level;
        let token_type = self.token_type;
        f.debug_struct("TokenDataPlain")
            .field("challenge_len", &challenge_len)
            .field("time", &time)
            .field("auth_trust_level", &auth_trust_level)
            .field("auth_type", &auth_type)
            .field("schedule_mode", &schedule_mode)
            .field("security_level", &security_level)
            .field("token_type", &token_type)
            .finish()
    }
}

impl core::fmt::Debug for TokenDataToEncrypt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Every field is an identifier (user/credential/UDID); nothing is printable.
        f.debug_struct("TokenDataToEncrypt").finish_non_exhaustive()
    }
}
