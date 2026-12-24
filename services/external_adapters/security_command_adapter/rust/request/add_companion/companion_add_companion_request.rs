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

use crate::common::algorithm::{
    CryptoAlgorithms, SelectedAlgorithms, get_supported_algorithms, same_offer_algorithms,
    select_algorithms_by_priority,
};
use crate::common::constants::{
    ErrorCode, ExecutorSecurityLevel, ProcessorType, TrackAbilityLevel, CHALLENGE_LEN, HKDF_SALT_SIZE,
    INVALID_SUB_PROFILE_ID, PROTOCOL_ID_INVALID, PROTOCOL_VERSION_1, PROTOCOL_VERSION_2,
    intersect_lists_in_reference_order, validate_capability_list, validate_protocol_list,
};
use crate::common::identifiers::BindingId;
use crate::common::secret::SecretBox32;
use crate::entry::companion_device_auth_ffi::{
    CompanionInitKeyNegotiationInputFfi, DeviceKeyFfi, PersistedHostBindingStatusFfi, SelectedAlgorithmsFfi, UserKeyFfi,
};
use crate::jobs::binding_signature_crypto;
use crate::jobs::host_binding_db_helper;
use crate::jobs::message_crypto;
use crate::request::add_companion::add_companion_message::{
    SecBeginAddHostBindingReply, SecBeginAddHostBindingReplyPlain, SecBeginAddHostBindingRequest,
    SecInitKeyNegotiationReply, SecInitKeyNegotiationRequest,
};
use crate::traits::crypto_engine::{CryptoEngineRegistry, KeyPair};
use crate::traits::db_manager::{
    DeviceKey, HostBinding, HostBindingSk, HostBindingSignaturePubKey, UserInfo, UserKey,
};
use crate::request::common::token_helper;
use crate::traits::host_binding_db_manager::HostBindingDbManagerRegistry;
use crate::traits::log_trace::RustFileId;
use crate::traits::request_manager::{Request, RequestParam};
use crate::traits::time_keeper::TimeKeeperRegistry;
use crate::utils::{Attribute, AttributeKey};
use crate::{log_e, log_i, p, Box, Vec};
pub(crate) const FILE_ID: u16 = RustFileId::CompanionAddCompanion as u16;

#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-utils"), derive(PartialEq))]
pub struct KeyNegotiationParam {
    pub request_id: i32,
    pub companion_device_key: DeviceKey,
    pub host_device_key: DeviceKey,
    pub companion_challenge: u64,
    pub key_pair: Option<KeyPair>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BeginAddHostBindingParam {
    pub host_challenge: u64,
    pub salt: [u8; HKDF_SALT_SIZE],
}

#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-utils"), derive(PartialEq))]
pub struct CompanionAddCompanionRequest {
    pub secure_protocol_id: u16,
    pub companion_supported_protocol_id_list: Vec<u16>,
    pub companion_capability_list: Vec<u16>,
    pub selected_protocol_id: u16,
    pub key_negotiation_param: KeyNegotiationParam,
    pub begin_add_host_binding_param: BeginAddHostBindingParam,
    pub binding_signature_pub_key: Vec<u8>,
    pub binding_signature_algorithm: u16,
    pub host_binding_signature_algo_list: Vec<u16>,
    pub binding_id: BindingId,
    pub host_algorithms: CryptoAlgorithms,
    pub selected_algorithms: SelectedAlgorithms,
    pub session_key: Vec<u8>,
    /// The agreed SK. `None` until `decode_sec_begin_add_host_binding_request` has accepted the
    /// host's binding request, so an unfinished request holds no placeholder SK.
    pub sk: Option<SecretBox32>,
    pub host_protocol_id_list: Vec<u16>,
}

impl CompanionAddCompanionRequest {
    pub fn new(input: &CompanionInitKeyNegotiationInputFfi) -> Result<Self, ErrorCode> {
        let host_device_key = DeviceKey::try_from(&input.host_device_key)?;
        let companion_device_key = DeviceKey::try_from(&input.companion_device_key)?;

        let companion_supported_protocol_id_list: Vec<u16> = input.companion_supported_protocol_id_list.try_into().map_err(|e| {
            log_e!("companion_supported_protocol_id_list try_into fail: {:?}", e);
            ErrorCode::GeneralError
        })?;
        let companion_capability_list: Vec<u16> = input.companion_capability_list.try_into().map_err(|e| {
            log_e!("companion_capability_list try_into fail: {:?}", e);
            ErrorCode::GeneralError
        })?;

        validate_protocol_list(&companion_supported_protocol_id_list)?;
        validate_capability_list(&companion_capability_list)?;

        if input.selected_protocol_id == PROTOCOL_ID_INVALID || !companion_supported_protocol_id_list.contains(&input.selected_protocol_id) {
            log_e!(
                "selected protocol {} is invalid or not in the negotiated protocol list {:?}",
                input.selected_protocol_id,
                companion_supported_protocol_id_list
            );
            return Err(ErrorCode::GeneralError);
        }

        let mut challenge = [0u8; CHALLENGE_LEN];
        CryptoEngineRegistry::get().secure_random(&mut challenge).map_err(|_| {
            log_e!("secure_random challenge fail");
            ErrorCode::GeneralError
        })?;
        ProcessorType::from_secure_protocol_id(input.secure_protocol_id)?;
        Ok(Self {
            secure_protocol_id: input.secure_protocol_id,
            companion_supported_protocol_id_list,
            companion_capability_list,
            selected_protocol_id: input.selected_protocol_id,
            key_negotiation_param: KeyNegotiationParam {
                request_id: input.request_id,
                companion_device_key,
                host_device_key,
                companion_challenge: u64::from_ne_bytes(challenge),
                key_pair: None,
            },
            begin_add_host_binding_param: BeginAddHostBindingParam { host_challenge: 0, salt: [0u8; HKDF_SALT_SIZE] },
            binding_signature_pub_key: Vec::new(),
            binding_signature_algorithm: 0,
            host_binding_signature_algo_list: Vec::new(),
            binding_id: BindingId::default(),
            host_algorithms: CryptoAlgorithms::default(),
            selected_algorithms: SelectedAlgorithms {
                ka_algorithm: 0,
                kdf_algorithm: 0,
                aead_algorithm: 0,
                mac_algorithm: 0,
                binding_signature_algorithm: None,
            },
            session_key: Vec::new(),
            sk: None,
            host_protocol_id_list: Vec::new(),
        })
    }

    fn get_request_id(&self) -> i32 {
        self.key_negotiation_param.request_id
    }

    fn get_key_pair(&self) -> Result<&KeyPair, ErrorCode> {
        match &self.key_negotiation_param.key_pair {
            Some(key_pair) => Ok(key_pair),
            None => {
                log_e!("x25519 key pair not set");
                Err(ErrorCode::GeneralError)
            },
        }
    }

    fn decode_sec_init_key_negotiation_request(&mut self, sec_message: &[u8]) -> Result<(), ErrorCode> {
        let processor_type = ProcessorType::from_secure_protocol_id(self.secure_protocol_id)?;
        let output = SecInitKeyNegotiationRequest::decode(sec_message, processor_type)?;
        self.host_algorithms = output.crypto_algorithms;
        self.host_binding_signature_algo_list = output.binding_signature_algorithm_list.clone();
        Ok(())
    }

    fn encode_sec_init_key_negotiation_reply(&mut self) -> Result<Vec<u8>, ErrorCode> {
        let companion_supported_algorithms = get_supported_algorithms();
        let selected_algorithms = select_algorithms_by_priority(
            &companion_supported_algorithms,
            &self.host_algorithms,
            &self.host_binding_signature_algo_list,
        )?;
        let key_pair = message_crypto::generate_key_pair(selected_algorithms.ka_algorithm).map_err(|e| p!(e))?;
        let pub_key = key_pair.pub_key.clone();
        self.key_negotiation_param.key_pair = Some(key_pair);

        let init_key_negotiation_reply = Box::new(SecInitKeyNegotiationReply {
            selected_algorithms,
            challenge: self.key_negotiation_param.companion_challenge,
            pub_key,
        });
        let output =
            init_key_negotiation_reply.encode(ProcessorType::from_secure_protocol_id(self.secure_protocol_id)?)?;
        self.selected_algorithms = selected_algorithms;
        Ok(output)
    }

    pub(crate) fn init_host_binding(&mut self) -> Result<(Box<HostBinding>, Box<HostBindingSk>), ErrorCode> {
        let sk = self.sk.as_ref().ok_or_else(|| {
            log_e!("sk is absent, the binding request has not been accepted");
            ErrorCode::GeneralError
        })?;
        let binding_id = HostBindingDbManagerRegistry::get().generate_unique_binding_id().map_err(|e| p!(e))?;
        let host_binding = Box::new(HostBinding {
            binding_id,
            device_key: self.key_negotiation_param.host_device_key.clone(),
            user_info: UserInfo {
                user_key: UserKey {
                    user_id: self.key_negotiation_param.companion_device_key.user_id,
                    sub_profile_id: self.key_negotiation_param.companion_device_key.sub_profile_id,
                },
                user_type: 0,
            },
            added_time: TimeKeeperRegistry::get().get_rtc_time().map_err(|e| p!(e))?,
            last_used_time: 0,
            enrolled_protocol_id: self.selected_protocol_id,
        });

        let sk_info = Box::new(HostBindingSk {
            kdf_algorithm: self.selected_algorithms.kdf_algorithm,
            aead_algorithm: self.selected_algorithms.aead_algorithm,
            mac_algorithm: self.selected_algorithms.mac_algorithm,
            sk: sk.clone(),
        });

        Ok((host_binding, sk_info))
    }

    fn verify_encrypted_host_algorithms(&self, decrypt_attribute: &Attribute) -> Result<(), ErrorCode> {
        let echoed_algorithms = CryptoAlgorithms {
            ka_algorithms: decrypt_attribute.get_u16_vec(AttributeKey::AttrKaAlgoList).map_err(|e| p!(e))?,
            kdf_algorithms: decrypt_attribute.get_u16_vec(AttributeKey::AttrKdfAlgoList).map_err(|e| p!(e))?,
            aead_algorithms: decrypt_attribute.get_u16_vec(AttributeKey::AttrAeadAlgoList).map_err(|e| p!(e))?,
            mac_algorithms: decrypt_attribute.get_u16_vec(AttributeKey::AttrMacAlgoList).map_err(|e| p!(e))?,
        };
        same_offer_algorithms(&echoed_algorithms, &self.host_algorithms)
    }

    fn decode_sec_begin_add_host_binding_request(&mut self, sec_message: &[u8]) -> Result<(), ErrorCode> {
        let processor_type = ProcessorType::from_secure_protocol_id(self.secure_protocol_id)?;
        let output = SecBeginAddHostBindingRequest::decode(sec_message, processor_type)?;

        let key_pair = self.get_key_pair()?;
        let sk = message_crypto::key_agreement(self.selected_algorithms.ka_algorithm, key_pair, &output.pub_key)
            .map_err(|e| {
                log_e!("key agreement failed for processor_type: {:?}, result: {:?}", processor_type, e);
                ErrorCode::GeneralError
            })?;

        let session_key =
            message_crypto::derive_session_key(self.selected_algorithms.kdf_algorithm, &output.salt, &sk)
                .map_err(|e| p!(e))?;
        let decrypt_data = message_crypto::decrypt_sec_message(
            self.selected_algorithms.aead_algorithm,
            &output.encrypt_data,
            &session_key,
            &output.tag,
            &output.iv,
        )
        .map_err(|e| p!(e))?;
        let decrypt_attribute = Attribute::try_from_bytes(&decrypt_data).map_err(|e| p!(e))?;
        let device_id = decrypt_attribute.get_string(AttributeKey::AttrDeviceId).map_err(|e| p!(e))?;
        let user_id = decrypt_attribute.get_i32(AttributeKey::AttrUserId).map_err(|e| p!(e))?;
        let sub_profile_id = decrypt_attribute
            .get_i32_or_legacy(AttributeKey::AttrSubProfileId, INVALID_SUB_PROFILE_ID)
            .map_err(|e| p!(e))?;
        let challenge = decrypt_attribute.get_u64(AttributeKey::AttrCompanionChallenge).map_err(|e| p!(e))?;

        if self.key_negotiation_param.host_device_key.device_id != device_id {
            log_e!("device_id check fail");
            return Err(ErrorCode::GeneralError);
        }

        if self.key_negotiation_param.host_device_key.user_id != user_id {
            log_e!(
                "user_id check fail, expected: {}, got: {}",
                self.key_negotiation_param.host_device_key.user_id,
                user_id
            );
            return Err(ErrorCode::GeneralError);
        }

        if self.key_negotiation_param.host_device_key.sub_profile_id != sub_profile_id {
            log_e!(
                "sub_profile_id check fail, expected: {}, got: {}",
                self.key_negotiation_param.host_device_key.sub_profile_id,
                sub_profile_id
            );
            return Err(ErrorCode::GeneralError);
        }

        if self.key_negotiation_param.companion_challenge != challenge {
            log_e!("challenge check fail");
            return Err(ErrorCode::GeneralError);
        }

        self.host_protocol_id_list = decrypt_attribute
            .get_u16_vec(AttributeKey::AttrProtocolList)
            .unwrap_or(Vec::from([PROTOCOL_VERSION_1]));

        // The echo check has no fallback for hosts that predate the offer lists, so only a V2
        // session verifies it; on V1 the host's echo is left unchecked.
        if self.selected_protocol_id == PROTOCOL_VERSION_2 {
            self.verify_encrypted_host_algorithms(&decrypt_attribute)?;
        } else {
            log_i!(
                "skip encrypted algorithm echo check, protocol:{}",
                self.selected_protocol_id
            );
        }

        let expected_protocol_id = self.host_protocol_id_list
            .iter()
            .find(|protocol| self.companion_supported_protocol_id_list.contains(protocol))
            .copied();
        if expected_protocol_id != Some(self.selected_protocol_id) {
            log_e!(
                "recomputed protocol {:?} differs from selected protocol {}",
                expected_protocol_id,
                self.selected_protocol_id
            );
            return Err(ErrorCode::ProtocolNegotiationFailed);
        }

        let binding_signature_pub_key_attr = decrypt_attribute.get_u8_slice(AttributeKey::AttrBindingSignaturePublicKey);
        let binding_signature_algorithm = self.selected_algorithms.binding_signature_algorithm;
        if binding_signature_algorithm.is_some() != binding_signature_pub_key_attr.is_ok() {
            log_e!(
                "binding signature pub key presence {} inconsistent with negotiated algorithm {:?}",
                binding_signature_pub_key_attr.is_ok(),
                binding_signature_algorithm
            );
            return Err(ErrorCode::AlgorithmNegotiationFailed);
        }
        if let Some(algorithm) = binding_signature_algorithm {
            let binding_signature_pub_key = binding_signature_pub_key_attr.map_err(|e| p!(e))?;
            let alg_id = decrypt_attribute.get_u16(AttributeKey::AttrBindingSignatureAlgoId).map_err(|e| p!(e))?;
            if alg_id != algorithm {
                log_e!("binding signature algo {} differs from the 0x0301 selection {}", alg_id, algorithm);
                return Err(ErrorCode::AlgorithmNegotiationFailed);
            }
            binding_signature_crypto::check_pub_key(algorithm, binding_signature_pub_key)?;
            self.binding_signature_pub_key = binding_signature_pub_key.to_vec();
            self.binding_signature_algorithm = algorithm;
        }

        if (self.selected_protocol_id == PROTOCOL_VERSION_2) != !self.binding_signature_pub_key.is_empty() {
            log_e!(
                "protocol {} is inconsistent with binding signature state, alg:{}",
                self.selected_protocol_id,
                self.binding_signature_algorithm
            );
            return Err(ErrorCode::AlgorithmNegotiationFailed);
        }

        self.begin_add_host_binding_param.host_challenge = output.challenge;
        self.begin_add_host_binding_param.salt = output.salt;
        self.session_key = session_key;
        self.sk = Some(sk);
        Ok(())
    }

    fn encode_sec_begin_add_host_binding_reply(&mut self) -> Result<Vec<u8>, ErrorCode> {
        let processor_type = ProcessorType::from_secure_protocol_id(self.secure_protocol_id)?;
        // A legacy host accepts only a reply list equal to its own, so the reply announces the
        // companion set narrowed by the host's list (VERSION_1 alone when the host omits it).
        let reply_protocol_list =
            intersect_lists_in_reference_order(&self.companion_supported_protocol_id_list, &self.host_protocol_id_list);
        if reply_protocol_list.is_empty() {
            log_e!(
                "reply protocol list is empty, companion list {:?}, host protocol list {:?}",
                self.companion_supported_protocol_id_list,
                self.host_protocol_id_list
            );
            return Err(ErrorCode::ProtocolNegotiationFailed);
        }
        validate_protocol_list(&reply_protocol_list)?;

        let reply_info = Box::new(SecBeginAddHostBindingReplyPlain {
            device_id: self.key_negotiation_param.companion_device_key.device_id.clone(),
            user_key: UserKey {
                user_id: self.key_negotiation_param.companion_device_key.user_id,
                sub_profile_id: self.key_negotiation_param.companion_device_key.sub_profile_id,
            },
            esl: ExecutorSecurityLevel::Esl3 as i32,
            track_ability_level: TrackAbilityLevel::Tal4 as i32,
            challenge: self.begin_add_host_binding_param.host_challenge,
            companion_reply_protocol_list: reply_protocol_list,
            companion_capability_list: self.companion_capability_list.clone(),
            selected_algorithms: self.selected_algorithms,
            companion_supported_algorithms: get_supported_algorithms(),
        });
        let (encrypt_data, tag, iv) = message_crypto::encrypt_sec_message(
            self.selected_algorithms.aead_algorithm,
            &reply_info.encode()?,
            &self.session_key,
        )
        .map_err(|e| p!(e))?;

        let begin_add_host_binding_reply = Box::new(SecBeginAddHostBindingReply { tag, iv, encrypt_data });
        let output = begin_add_host_binding_reply.encode(processor_type)?;
        Ok(output)
    }

    fn store_host_binding(&mut self) -> Result<(HostBinding, Option<BindingId>), ErrorCode> {
        let (host_binding, sk_info) = self.init_host_binding()?;
        let binding_signature_key = if self.binding_signature_pub_key.is_empty() {
            None
        } else {
            Some(HostBindingSignaturePubKey {
                alg_id: self.binding_signature_algorithm,
                pub_key: self.binding_signature_pub_key.clone(),
            })
        };
        let replaced_binding_id =
            host_binding_db_helper::add(&host_binding, &sk_info, binding_signature_key.as_ref())?;
        log_i!(
            "store binding sk row done, binding_id:{}, ka_algorithm:{}",
            host_binding.binding_id,
            self.selected_algorithms.ka_algorithm
        );
        Ok((*host_binding, replaced_binding_id))
    }
}

impl Request for CompanionAddCompanionRequest {
    fn get_request_id(&self) -> i32 {
        self.get_request_id()
    }

    fn prepare(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::CompanionInitKeyNegotiation(ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        self.decode_sec_init_key_negotiation_request(ffi_input.sec_message.as_slice()?)?;
        let sec_message = self.encode_sec_init_key_negotiation_reply()?;
        ffi_output.sec_message.copy_from_vec(&sec_message)?;
        ffi_output.selected_algorithms = SelectedAlgorithmsFfi {
            ka_algorithm: self.selected_algorithms.ka_algorithm,
            kdf_algorithm: self.selected_algorithms.kdf_algorithm,
            aead_algorithm: self.selected_algorithms.aead_algorithm,
            mac_algorithm: self.selected_algorithms.mac_algorithm,
            binding_signature_algorithm: self.selected_algorithms.binding_signature_algorithm.unwrap_or(0),
        };
        Ok(())
    }

    fn begin(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::CompanionBeginAddHostBinding(ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        self.decode_sec_begin_add_host_binding_request(ffi_input.sec_message.as_slice()?)?;

        let sec_message = self.encode_sec_begin_add_host_binding_reply()?;
        let (host_binding, replaced_binding_id) = self.store_host_binding()?;
        self.binding_id = host_binding.binding_id;
        ffi_output.sec_message.copy_from_vec(&sec_message)?;
        ffi_output.replaced_binding_id = replaced_binding_id.unwrap_or_default();
        ffi_output.host_binding_status = PersistedHostBindingStatusFfi {
            binding_id: host_binding.binding_id,
            companion_user_key: UserKeyFfi {
                user_id: host_binding.user_info.user_key.user_id,
                sub_profile_id: host_binding.user_info.user_key.sub_profile_id,
            },
            host_device_key: DeviceKeyFfi::try_from(host_binding.device_key)?,
            is_token_valid: false,
            enrolled_protocol_id: host_binding.enrolled_protocol_id,
        };
        Ok(())
    }

    fn end(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::CompanionEndAddHostBinding(ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        if ffi_input.result != ErrorCode::Success as i32 {
            log_e!("result is not success");
            return Err(ErrorCode::GeneralError);
        }

        let processor_type = ProcessorType::from_secure_protocol_id(self.secure_protocol_id)?;
        let token_info = token_helper::decode_token(
            ffi_input.sec_message.as_slice()?,
            processor_type,
            &self.session_key,
            self.selected_algorithms.aead_algorithm,
            self.key_negotiation_param.companion_challenge,
        )?;
        HostBindingDbManagerRegistry::get_mut().write_token(self.binding_id, &token_info)?;
        host_binding_db_helper::update_last_used_time(self.binding_id)?;
        ffi_output.atl = token_info.atl as i32;
        ffi_output.esl = ExecutorSecurityLevel::Esl3 as i32;
        Ok(())
    }
}
