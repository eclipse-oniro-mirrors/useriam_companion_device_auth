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
    CryptoAlgorithms, SelectedAlgorithms, get_supported_algorithms, intersect_algorithms_in_reference_order,
    select_algorithms_by_priority, validate_selected_algorithms_supported,
};
use crate::common::constants::{AuthCapabilityLevel, AuthTrustLevel, ErrorCode, ExecutorSecurityLevel, intersect_lists_in_reference_order, max_atl_from_processor_infos, ProcessorInfo, ProcessorType, same_elements, TrackAbilityLevel, validate_capability_list, validate_protocol_id, validate_protocol_list, CHALLENGE_LEN, HKDF_SALT_SIZE, PROTOCOL_VERSION_2, SUPPORTED_BINDING_SIGNATURE_ALGORITHMS};
use crate::common::identifiers::TemplateId;
use crate::common::secret::SecretBox32;
use crate::entry::companion_device_auth_ffi::{
    HostEndAddCompanionOutputFfi, HostGetInitKeyNegotiationInputFfi, SelectedAlgorithmsArrayFfi,
    SelectedAlgorithmsFfi, MAX_PROCESSOR_NUM_PER_DEVICE_FFI,
};
use crate::jobs::{binding_signature_crypto, message_crypto};
use crate::request::add_companion::add_companion_message::{
    FwkEnrollReply, FwkEnrollRequest, SecBeginAddHostBindingReply, SecBeginAddHostBindingReplyPlain, SecBeginAddHostBindingRequest,
    SecInitKeyNegotiationReply, SecInitKeyNegotiationRequest,
};
use crate::request::common::token_helper;
use crate::utils::message_codec::decode_sec_message_sections;
use crate::traits::companion_device_db_manager::CompanionDeviceDbManagerRegistry;
use crate::traits::crypto_engine::{CryptoEngineRegistry, KeyPair};
use crate::traits::db_manager::{CompanionDevice, CompanionDeviceSignPriKey, CompanionDeviceSk, CompanionDeviceProfile, DeviceKey, UserInfo, UserKey};
use crate::traits::log_trace::RustFileId;
use crate::traits::request_manager::{Request, RequestParam};
use crate::traits::time_keeper::TimeKeeperRegistry;
use crate::utils::{Attribute, AttributeKey};
use crate::String;
use crate::{log_e, log_i, p, Box, Vec};
use token_helper::CompanionTokenInfo;
pub(crate) const FILE_ID: u16 = RustFileId::HostAddCompanion as u16;
#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-utils"), derive(PartialEq))]
pub struct KeyNegotiationParam {
    pub processor_type: ProcessorType,
    pub selected_algorithms: SelectedAlgorithms,
    pub companion_challenge: u64,
    pub key_pair: Option<KeyPair>,
    pub sk: SecretBox32,
}

fn build_selected_algorithms_array(
    key_negotiation_params: &[KeyNegotiationParam],
) -> Result<SelectedAlgorithmsArrayFfi, ErrorCode> {
    if key_negotiation_params.len() > MAX_PROCESSOR_NUM_PER_DEVICE_FFI {
        log_e!(
            "key negotiation params exceed max processor num per device: {}",
            key_negotiation_params.len()
        );
        return Err(ErrorCode::GeneralError);
    }
    let mut selected_algorithms_array = SelectedAlgorithmsArrayFfi::default();
    for (index, key_negotiation_param) in key_negotiation_params.iter().enumerate() {
        selected_algorithms_array.data[index] = SelectedAlgorithmsFfi {
            ka_algorithm: key_negotiation_param.selected_algorithms.ka_algorithm,
            kdf_algorithm: key_negotiation_param.selected_algorithms.kdf_algorithm,
            aead_algorithm: key_negotiation_param.selected_algorithms.aead_algorithm,
            mac_algorithm: key_negotiation_param.selected_algorithms.mac_algorithm,
            binding_signature_algorithm: key_negotiation_param
                .selected_algorithms
                .binding_signature_algorithm
                .unwrap_or(0),
        };
    }
    selected_algorithms_array.len = key_negotiation_params.len() as u32;
    Ok(selected_algorithms_array)
}

#[derive(Debug, Clone, PartialEq)]
pub struct AddCompanionParam {
    pub schedule_id: u64,
    pub host_device_key: DeviceKey,
    pub companion_device_key: DeviceKey,
}

#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-utils"), derive(PartialEq))]
pub struct HostAddCompanionRequest {
    pub request_id: i32,
    pub secure_protocol_id: u16,
    pub add_companion_param: AddCompanionParam,
    pub key_negotiation_param: Vec<KeyNegotiationParam>,
    pub processor_info: Vec<ProcessorInfo>,
    pub token_infos: Vec<CompanionTokenInfo>,
    pub binding_signature_key_pair: Option<KeyPair>,
    pub is_binding_signature_enabled: bool,
    pub host_binding_signature_algo_list: Vec<u16>,
    pub salt: [u8; HKDF_SALT_SIZE],
    pub host_challenge: u64,
    pub acl: AuthCapabilityLevel,
    pub token_auth_atl: AuthTrustLevel,
    pub selected_protocol_id: u16,
    pub host_protocol_id_list: Vec<u16>,
    pub host_capability_list: Vec<u16>,
    pub negotiated_capability_list: Option<Vec<u16>>,
    pub device_model_info: String,
    pub device_name: String,
    pub device_user_name: String,
    pub device_type: i32,
    pub selected_algorithms: SelectedAlgorithms,
    pub supported_business_ids: Vec<i32>,
    pub device_sub_profile_name: String,
    pub icon_file_name: String,
}

impl HostAddCompanionRequest {
    pub fn new(input: &HostGetInitKeyNegotiationInputFfi) -> Result<Self, ErrorCode> {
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

        validate_protocol_id(input.selected_protocol_id)?;
        let is_binding_signature_enabled = input.selected_protocol_id == PROTOCOL_VERSION_2;
        let host_binding_signature_algo_list =
            if is_binding_signature_enabled { SUPPORTED_BINDING_SIGNATURE_ALGORITHMS.to_vec() } else { Vec::new() };

        Ok(HostAddCompanionRequest {
            request_id: input.request_id,
            secure_protocol_id: input.secure_protocol_id,
            add_companion_param: AddCompanionParam {
                schedule_id: 0,
                host_device_key: DeviceKey::default(),
                companion_device_key: DeviceKey::default(),
            },
            key_negotiation_param: Vec::new(),
            processor_info: Vec::new(),
            token_infos: Vec::new(),
            binding_signature_key_pair: None,
            is_binding_signature_enabled,
            host_binding_signature_algo_list,
            host_challenge: u64::from_ne_bytes(challenge),
            salt,
            acl: AuthCapabilityLevel::Acl0,
            token_auth_atl: AuthTrustLevel::Atl0,
            selected_protocol_id: 0,
            host_protocol_id_list: Vec::new(),
            host_capability_list: Vec::new(),
            negotiated_capability_list: None,
            device_model_info: String::new(),
            device_name: String::new(),
            device_user_name: String::new(),
            device_type: 0,
            selected_algorithms: SelectedAlgorithms {
                ka_algorithm: 0,
                kdf_algorithm: 0,
                aead_algorithm: 0,
                mac_algorithm: 0,
                binding_signature_algorithm: None,
            },
            supported_business_ids: Vec::new(),
            device_sub_profile_name: String::new(),
            icon_file_name: String::new(),
        })
    }

    fn get_request_id(&self) -> i32 {
        self.request_id
    }

    fn get_key_negotiation_param(&self, processor_type: ProcessorType) -> Result<KeyNegotiationParam, ErrorCode> {
        for key_negotiation_param in &self.key_negotiation_param {
            if processor_type == key_negotiation_param.processor_type {
                return Ok(key_negotiation_param.clone());
            }
        }
        log_e!("get_key_negotiation_param fail");
        Err(ErrorCode::GeneralError)
    }

    fn encode_sec_init_key_negotiation_request(&mut self) -> Result<Vec<u8>, ErrorCode> {
        let host_supported_algorithms = get_supported_algorithms();
        let init_key_negotiation_request = Box::new(SecInitKeyNegotiationRequest {
            crypto_algorithms: host_supported_algorithms,
            binding_signature_algorithm_list: self.host_binding_signature_algo_list.clone(),
        });
        let processor_type = ProcessorType::from_secure_protocol_id(self.secure_protocol_id)?;
        Ok(init_key_negotiation_request.encode(processor_type)?)
    }

    fn decode_fwk_enroll_request(&mut self, fwk_message: &[u8]) -> Result<(), ErrorCode> {
        let output = FwkEnrollRequest::decode(fwk_message)?;
        if self.add_companion_param.schedule_id != output.schedule_id {
            log_e!("scheduleId check fail");
            return Err(ErrorCode::GeneralError);
        }

        self.token_auth_atl = AuthTrustLevel::try_from(output.atl).map_err(|_| {
            log_e!("Invalid ATL value: {}", output.atl);
            ErrorCode::GeneralError
        })?;
        Ok(())
    }

    fn decode_sec_init_key_negotiation_reply_message(
        &mut self,
        processor_type: ProcessorType,
        section_bytes: &[u8],
    ) -> Result<(), ErrorCode> {
        let output = SecInitKeyNegotiationReply::from_section(section_bytes)?;
        let host_supported_algorithms = get_supported_algorithms();
        validate_selected_algorithms_supported(&output.selected_algorithms, &host_supported_algorithms)?;
        let key_pair =
            message_crypto::generate_key_pair(output.selected_algorithms.ka_algorithm).map_err(|e| p!(e))?;
        let sk = message_crypto::key_agreement(output.selected_algorithms.ka_algorithm, &key_pair, &output.pub_key)
            .map_err(|e| {
                log_e!("key agreement failed for {:?}: {:?}", processor_type, e);
                ErrorCode::GeneralError
            })?;
        let key_negotiation_param = KeyNegotiationParam {
            processor_type,
            selected_algorithms: output.selected_algorithms,
            companion_challenge: output.challenge,
            key_pair: Some(key_pair),
            sk,
        };
        // Request-level summary of the per-section SK rows; first section wins.
        if self.key_negotiation_param.is_empty() {
            self.selected_algorithms = output.selected_algorithms;
        }
        self.key_negotiation_param.push(key_negotiation_param);
        Ok(())
    }

    fn adopt_binding_signature_algorithm(&mut self) -> Result<(), ErrorCode> {
        let selected = self.selected_algorithms.binding_signature_algorithm;
        if self.is_binding_signature_enabled != selected.is_some() {
            log_e!(
                "binding signature enabled {} inconsistent with companion selection {:?}",
                self.is_binding_signature_enabled,
                selected
            );
            return Err(ErrorCode::AlgorithmNegotiationFailed);
        }
        // enabled implies Some; a None selection means the feature is disabled on both ends
        let Some(selected) = selected else {
            return Ok(());
        };
        if !self.host_binding_signature_algo_list.contains(&selected) {
            log_e!(
                "companion binding signature selection {} is not offered locally {:?}",
                selected,
                self.host_binding_signature_algo_list
            );
            return Err(ErrorCode::AlgorithmNegotiationFailed);
        }
        if let Some(diverging) = self
            .key_negotiation_param
            .iter()
            .find(|param| param.selected_algorithms.binding_signature_algorithm != Some(selected))
        {
            log_e!(
                "binding signature selection {} differs across processor types: {:?}",
                selected,
                diverging.selected_algorithms.binding_signature_algorithm
            );
            return Err(ErrorCode::AlgorithmNegotiationFailed);
        }
        let key_pair = binding_signature_crypto::generate_key_pair(selected)?;
        self.binding_signature_key_pair = Some(key_pair);
        Ok(())
    }

    fn decode_sec_init_key_negotiation_reply(&mut self, sec_message: &[u8]) -> Result<(), ErrorCode> {
        ProcessorType::from_secure_protocol_id(self.secure_protocol_id)?;
        let sections = decode_sec_message_sections(sec_message)?;
        if sections.is_empty() {
            log_e!("no key negotiation reply section");
            return Err(ErrorCode::GeneralError);
        }
        for (processor_type, section_bytes) in &sections {
            if let Err(e) = self.decode_sec_init_key_negotiation_reply_message(*processor_type, section_bytes) {
                log_e!("parse key nego reply message fail: {:?}", e);
                return Err(e);
            }
        }

        self.adopt_binding_signature_algorithm()
    }

    fn encode_sec_begin_add_host_binding_request(&mut self) -> Result<Vec<u8>, ErrorCode> {
        let mut output = Vec::new();
        let host_supported_algorithms = get_supported_algorithms();
        for key_negotiation_param in &self.key_negotiation_param {
            let Some(key_pair) = key_negotiation_param.key_pair.as_ref() else {
                log_e!("x25519 key pair not set");
                return Err(ErrorCode::GeneralError);
            };
            let session_key = message_crypto::derive_session_key(
                key_negotiation_param.selected_algorithms.kdf_algorithm,
                &self.salt,
                &key_negotiation_param.sk,
            )
            .map_err(|e| p!(e))?;

            let mut encrypt_attribute = Attribute::new();
            encrypt_attribute
                .set_string(AttributeKey::AttrDeviceId, self.add_companion_param.host_device_key.device_id.clone());
            encrypt_attribute.set_i32(AttributeKey::AttrUserId, self.add_companion_param.host_device_key.user_id);
            encrypt_attribute
                .set_i32(AttributeKey::AttrSubProfileId, self.add_companion_param.host_device_key.sub_profile_id);
            encrypt_attribute.set_u64(AttributeKey::AttrCompanionChallenge, key_negotiation_param.companion_challenge);
            // Request-side offer echo reuses the plaintext request keys (same request-array
            // semantics as SecInitKeyNegotiationRequest); the confirmation is message-scoped.
            encrypt_attribute.set_u16_vec(AttributeKey::AttrKaAlgoList, &host_supported_algorithms.ka_algorithms);
            encrypt_attribute.set_u16_vec(AttributeKey::AttrKdfAlgoList, &host_supported_algorithms.kdf_algorithms);
            encrypt_attribute.set_u16_vec(AttributeKey::AttrAeadAlgoList, &host_supported_algorithms.aead_algorithms);
            encrypt_attribute.set_u16_vec(AttributeKey::AttrMacAlgoList, &host_supported_algorithms.mac_algorithms);
            encrypt_attribute.set_u16_vec(AttributeKey::AttrProtocolList, &self.host_protocol_id_list);
            if let Some(algorithm) = self.selected_algorithms.binding_signature_algorithm {
                let Some(binding_signature_key_pair) = self.binding_signature_key_pair.as_ref() else {
                    log_e!("binding signature algorithm selected while key pair is absent");
                    return Err(ErrorCode::GeneralError);
                };
                encrypt_attribute.set_u8_slice(AttributeKey::AttrBindingSignaturePublicKey, &binding_signature_key_pair.pub_key);
                encrypt_attribute.set_u16(AttributeKey::AttrBindingSignatureAlgoId, algorithm);
            }
            let (encrypt_data, tag, iv) = message_crypto::encrypt_sec_message(
                key_negotiation_param.selected_algorithms.aead_algorithm,
                encrypt_attribute.to_bytes()?.as_slice(),
                &session_key,
            )
            .map_err(|e| p!(e))?;

            let begin_add_host_binding_request = Box::new(SecBeginAddHostBindingRequest {
                pub_key: key_pair.pub_key.clone(),
                challenge: self.host_challenge,
                salt: self.salt,
                tag,
                iv,
                encrypt_data,
            });

            output.extend(begin_add_host_binding_request.encode(key_negotiation_param.processor_type)?);
        }

        Ok(output)
    }

    fn verify_selected_algorithms(
        &self,
        encrypted_selected_algorithms: &SelectedAlgorithms,
        section_selected_algorithms: &SelectedAlgorithms,
        companion_supported_algorithms: &CryptoAlgorithms,
    ) -> Result<(), ErrorCode> {
        if encrypted_selected_algorithms != section_selected_algorithms {
            log_e!(
                "encrypted selected algorithms {:?} differ from plaintext section selection {:?}",
                encrypted_selected_algorithms,
                section_selected_algorithms
            );
            return Err(ErrorCode::AlgorithmNegotiationFailed);
        }
        let host_supported_algorithms = get_supported_algorithms();
        let candidates =
            intersect_algorithms_in_reference_order(&host_supported_algorithms, companion_supported_algorithms);
        let expected = select_algorithms_by_priority(
            &host_supported_algorithms,
            &candidates,
            &self.host_binding_signature_algo_list,
        )?;
        if encrypted_selected_algorithms != &expected {
            log_e!(
                "encrypted selected algorithms {:?} differ from recomputed expectation {:?} over companion set {:?}",
                encrypted_selected_algorithms,
                expected,
                companion_supported_algorithms
            );
            return Err(ErrorCode::AlgorithmNegotiationFailed);
        }
        Ok(())
    }

    fn decode_sec_begin_add_host_binding_reply_message(
        &mut self,
        processor_type: ProcessorType,
        sec_message: &[u8],
    ) -> Result<(), ErrorCode> {
        let output = SecBeginAddHostBindingReply::decode(sec_message, processor_type)?;

        let key_negotiation_param = self.get_key_negotiation_param(processor_type).map_err(|e| p!(e))?;
        let session_key = message_crypto::derive_session_key(
            key_negotiation_param.selected_algorithms.kdf_algorithm,
            &self.salt,
            &key_negotiation_param.sk,
        )
        .map_err(|e| p!(e))?;
        let decrypt_data = message_crypto::decrypt_sec_message(
            key_negotiation_param.selected_algorithms.aead_algorithm,
            &output.encrypt_data,
            &session_key,
            &output.tag,
            &output.iv,
        )
        .map_err(|e| p!(e))?;
        let reply_info = SecBeginAddHostBindingReplyPlain::decode(&decrypt_data)?;

        if self.host_challenge != reply_info.challenge {
            log_e!("challenge check fail");
            return Err(ErrorCode::GeneralError);
        }

        if self.add_companion_param.companion_device_key.device_id != reply_info.device_id {
            log_e!("device_id check fail");
            return Err(ErrorCode::GeneralError);
        }

        if self.add_companion_param.companion_device_key.user_id != reply_info.user_key.user_id {
            log_e!(
                "user_id check fail, expected: {}, got: {}",
                self.add_companion_param.companion_device_key.user_id,
                reply_info.user_key.user_id
            );
            return Err(ErrorCode::GeneralError);
        }

        if self.add_companion_param.companion_device_key.sub_profile_id != reply_info.user_key.sub_profile_id {
            log_e!(
                "sub_profile_id check fail, expected: {}, got: {}",
                self.add_companion_param.companion_device_key.sub_profile_id,
                reply_info.user_key.sub_profile_id
            );
            return Err(ErrorCode::GeneralError);
        }

        let expected_protocol_id = self
            .host_protocol_id_list
            .iter()
            .find(|protocol| reply_info.companion_reply_protocol_list.contains(protocol))
            .copied();
        if expected_protocol_id != Some(self.selected_protocol_id) {
            log_e!(
                "recomputed protocol {:?} differs from selected protocol {} (companion list: {:?})",
                expected_protocol_id,
                self.selected_protocol_id,
                reply_info.companion_reply_protocol_list
            );
            return Err(ErrorCode::ProtocolNegotiationFailed);
        }

        self.verify_selected_algorithms(
            &reply_info.selected_algorithms,
            &key_negotiation_param.selected_algorithms,
            &reply_info.companion_supported_algorithms,
        )?;

        let negotiated =
            intersect_lists_in_reference_order(&self.host_capability_list, &reply_info.companion_capability_list);
        if !same_elements(&negotiated, &reply_info.companion_capability_list) {
            log_i!(
                "announced capabilities {:?} exceed host offer {:?}, selecting the intersection {:?}",
                reply_info.companion_capability_list,
                self.host_capability_list,
                negotiated
            );
        }
        if let Some(previous) = &self.negotiated_capability_list {
            if previous != &negotiated {
                log_e!(
                    "capability result differs across processor types: {:?} vs {:?}",
                    previous,
                    negotiated
                );
                return Err(ErrorCode::CapabilityNegotiationFailed);
            }
        }
        self.negotiated_capability_list = Some(negotiated);

        let esl = ExecutorSecurityLevel::try_from(reply_info.esl).map_err(|e| p!(e))?;
        let processor_info = ProcessorInfo {
            processor_type,
            esl,
            track_ability_level: TrackAbilityLevel::try_from(reply_info.track_ability_level).map_err(|e| p!(e))?,
        };
        self.processor_info.push(processor_info);
        self.token_infos.push(token_helper::generate_token(
            processor_type,
            key_negotiation_param.companion_challenge,
            self.token_auth_atl,
        )?);

        let acl = processor_type.acl();
        if self.acl < acl {
            self.acl = acl;
        }
        Ok(())
    }

    fn decode_sec_begin_add_host_binding_reply(&mut self, sec_message: &[u8]) -> Result<(), ErrorCode> {
        if self.key_negotiation_param.is_empty() {
            log_e!("no key negotiation param, end without begin");
            return Err(ErrorCode::GeneralError);
        }
        let processor_types: Vec<ProcessorType> =
            self.key_negotiation_param.iter().map(|param| param.processor_type).collect();
        for processor_type in processor_types {
            if let Err(e) = self.decode_sec_begin_add_host_binding_reply_message(processor_type, sec_message) {
                log_e!("parse binding reply message fail: processor_type: {:?}, result: {:?}", processor_type, e);
                return Err(e);
            }
        }

        Ok(())
    }

    fn encode_fwk_enroll_reply(&mut self, result: i32, template_id: TemplateId) -> Result<Vec<u8>, ErrorCode> {
        let fwk_enroll_reply = Box::new(FwkEnrollReply {
            schedule_id: self.add_companion_param.schedule_id,
            template_id,
            result_code: result,
            acl: self.acl as u32,
            pin_sub_type: 0,
            remain_attempts: 0,
            lock_duration: 0,
        });
        let output = fwk_enroll_reply.encode()?;
        Ok(output)
    }

    fn init_companion_device(
        &mut self,
    ) -> Result<
        (
            Box<CompanionDevice>,
            Box<CompanionDeviceProfile>,
            Vec<ProcessorInfo>,
            Vec<CompanionDeviceSk>,
        ),
        ErrorCode,
    > {
        let template_id = CompanionDeviceDbManagerRegistry::get().generate_unique_template_id().map_err(|e| p!(e))?;
        let companion_device = Box::new(CompanionDevice {
            template_id,
            device_key: self.add_companion_param.companion_device_key.clone(),
            user_info: UserInfo {
                user_key: UserKey {
                    user_id: self.add_companion_param.host_device_key.user_id,
                    sub_profile_id: self.add_companion_param.host_device_key.sub_profile_id,
                },
                user_type: 0,
            },
            added_time: TimeKeeperRegistry::get().get_rtc_time().map_err(|e| p!(e))?,
            is_valid: true,
            enrolled_capability_list: self.negotiated_capability_list.clone().unwrap_or_default(),
            enrolled_protocol_id: self.selected_protocol_id,
        });

        let profile = Box::new(CompanionDeviceProfile {
            device_model_info: self.device_model_info.clone(),
            device_name: self.device_name.clone(),
            device_user_name: self.device_user_name.clone(),
            enabled_business_ids: Vec::new(),
            device_type: self.device_type,
            supported_business_ids: self.supported_business_ids.clone(),
            device_sub_profile_name: self.device_sub_profile_name.clone(),
            icon_file_name: self.icon_file_name.clone(),
        });

        let mut processor_infos: Vec<ProcessorInfo> = Vec::new();
        for processor_info in &self.processor_info {
            let processor_info = ProcessorInfo {
                processor_type: processor_info.processor_type,
                esl: processor_info.esl,
                track_ability_level: processor_info.track_ability_level,
            };
            processor_infos.push(processor_info);
        }

        let mut sk_infos: Vec<CompanionDeviceSk> = Vec::new();
        for key_negotiation_param in &self.key_negotiation_param {
            let sk_info = CompanionDeviceSk {
                processor_type: key_negotiation_param.processor_type,
                kdf_algorithm: key_negotiation_param.selected_algorithms.kdf_algorithm,
                aead_algorithm: key_negotiation_param.selected_algorithms.aead_algorithm,
                mac_algorithm: key_negotiation_param.selected_algorithms.mac_algorithm,
                sk: key_negotiation_param.sk.clone(),
            };
            sk_infos.push(sk_info);
        }

        Ok((companion_device, profile, processor_infos, sk_infos))
    }

    fn build_binding_signature_key(&self) -> Result<Option<CompanionDeviceSignPriKey>, ErrorCode> {
        let Some(binding_signature_key_pair) = self.binding_signature_key_pair.as_ref() else {
            return Ok(None);
        };
        let Some(algorithm) = self.selected_algorithms.binding_signature_algorithm else {
            log_e!("binding signature algorithm is absent while the key pair exists");
            return Err(ErrorCode::GeneralError);
        };
        let expected_len = binding_signature_crypto::pri_key_len(algorithm)?;
        if binding_signature_key_pair.pri_key.len() != expected_len {
            log_e!(
                "binding signature private key length invalid, pri:{} expected:{}",
                binding_signature_key_pair.pri_key.len(),
                expected_len
            );
            return Err(ErrorCode::GeneralError);
        }
        Ok(Some(CompanionDeviceSignPriKey { alg_id: algorithm, pri_key: binding_signature_key_pair.pri_key.clone() }))
    }

    fn store_companion_device(&mut self) -> Result<CompanionDevice, ErrorCode> {
        let (companion_device, profile, processor_infos, sk_infos) = self.init_companion_device()?;
        let binding_signature_key = self.build_binding_signature_key()?;
        CompanionDeviceDbManagerRegistry::get_mut().add(
            &companion_device,
            &profile,
            &processor_infos,
            &sk_infos,
            binding_signature_key.as_ref(),
        )?;
        log_i!(
            "store device sk rows done, template_id:{}, sk_rows:{}, algorithms:{:?}",
            companion_device.template_id,
            sk_infos.len(),
            self.key_negotiation_param
                .iter()
                .map(|param| param.selected_algorithms.ka_algorithm)
                .collect::<Vec<u16>>()
        );
        Ok(*companion_device)
    }

    fn complete_end(
        &mut self,
        companion_device: &CompanionDevice,
        ffi_output: &mut HostEndAddCompanionOutputFfi,
    ) -> Result<(), ErrorCode> {
        token_helper::add_companion_device_token(companion_device.template_id, &self.token_infos)?;

        let fwk_result_message = self.encode_fwk_enroll_reply(0, companion_device.template_id)?;
        let sec_message = token_helper::encode_tokens(companion_device.template_id, &self.token_infos, &self.salt)?;
        ffi_output.fwk_result_message.copy_from_vec(&fwk_result_message)?;
        ffi_output.sec_message.copy_from_vec(&sec_message)?;
        ffi_output.template_id = companion_device.template_id;
        ffi_output.token_auth_atl = self.token_auth_atl as i32;
        ffi_output.max_atl = max_atl_from_processor_infos(&self.processor_info) as i32;
        let esl = self.processor_info.iter().map(|processor_info| processor_info.esl).max().unwrap_or(ExecutorSecurityLevel::Esl0);
        ffi_output.esl = esl as i32;
        ffi_output.added_time = companion_device.added_time;
        let (capability_data, capability_len) = crate::commands::ffi_convert::try_array_from_vec(
            self.negotiated_capability_list.clone().unwrap_or_default(),
        )?;
        ffi_output.enrolled_capability_list.data = capability_data;
        ffi_output.enrolled_capability_list.len = capability_len;
        Ok(())
    }
}

impl Request for HostAddCompanionRequest {
    fn get_request_id(&self) -> i32 {
        self.get_request_id()
    }

    fn prepare(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::HostGetInitKeyNegotiation(_ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        let sec_message = self.encode_sec_init_key_negotiation_request()?;
        ffi_output.sec_message.copy_from_vec(&sec_message)?;
        Ok(())
    }

    fn begin(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::HostBeginAddCompanion(ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        let host_device_key = DeviceKey::try_from(&ffi_input.host_device_key)?;
        let companion_device_key = DeviceKey::try_from(&ffi_input.companion_device_key)?;
        self.add_companion_param.host_device_key = host_device_key;
        self.add_companion_param.companion_device_key = companion_device_key;
        self.add_companion_param.schedule_id = ffi_input.schedule_id;
        self.host_capability_list = Vec::<u16>::try_from(ffi_input.host_capability_list).map_err(|e| {
            log_e!("Failed to convert host_capability_list: {:?}", e);
            ErrorCode::GeneralError
        })?;
        validate_capability_list(&self.host_capability_list)?;
        self.host_protocol_id_list = Vec::<u16>::try_from(ffi_input.host_protocol_id_list).map_err(|e| {
            log_e!("Failed to convert host_protocol_id_list: {:?}", e);
            ErrorCode::GeneralError
        })?;
        if self.host_protocol_id_list.is_empty() {
            log_e!("host protocol list is empty");
            return Err(ErrorCode::GeneralError);
        }
        validate_protocol_list(&self.host_protocol_id_list)?;

        self.decode_fwk_enroll_request(ffi_input.fwk_message.as_slice()?)?;
        self.decode_sec_init_key_negotiation_reply(ffi_input.sec_message.as_slice()?)?;

        let sec_message = self.encode_sec_begin_add_host_binding_request()?;
        ffi_output.sec_message.copy_from_vec(&sec_message)?;
        ffi_output.selected_algorithms = build_selected_algorithms_array(&self.key_negotiation_param)?;
        Ok(())
    }

    fn end(&mut self, param: RequestParam) -> Result<(), ErrorCode> {
        log_i!("start");
        let RequestParam::HostEndAddCompanion(ffi_input, ffi_output) = param else {
            log_e!("param type is error");
            return Err(ErrorCode::BadParam);
        };

        validate_protocol_id(ffi_input.companion_status.enrolled_protocol_id)?;
        self.selected_protocol_id = ffi_input.companion_status.enrolled_protocol_id;

        self.supported_business_ids = Vec::<i32>::try_from(ffi_input.supported_business_ids).map_err(|e| {
            log_e!("Failed to convert supported_business_ids: {:?}", e);
            ErrorCode::GeneralError
        })?;

        self.device_model_info = ffi_input.companion_status.device_model_info.try_to_string()?;
        self.device_name = ffi_input.companion_status.device_name.to_string_or_empty()?;
        self.device_user_name = ffi_input.companion_status.device_user_name.to_string_or_empty()?;
        self.device_type = ffi_input.companion_status.device_type;
        self.device_sub_profile_name = ffi_input.companion_status.device_sub_profile_name.to_string_or_empty()?;
        self.icon_file_name = ffi_input.companion_status.icon_file_name.try_to_string()?;

        self.decode_sec_begin_add_host_binding_reply(ffi_input.sec_message.as_slice()?)?;
        if (self.selected_protocol_id == PROTOCOL_VERSION_2)
            != self.selected_algorithms.binding_signature_algorithm.is_some()
        {
            log_e!(
                "protocol {} is inconsistent with binding signature algorithm {:?}",
                self.selected_protocol_id,
                self.selected_algorithms.binding_signature_algorithm
            );
            return Err(ErrorCode::AlgorithmNegotiationFailed);
        }
        let companion_device = self.store_companion_device()?;
        if let Err(err) = self.complete_end(&companion_device, ffi_output) {
            log_e!("complete_end fail, rollback device {}, err:{:?}", companion_device.template_id, err);
            if let Err(remove_err) =
                CompanionDeviceDbManagerRegistry::get_mut().remove(companion_device.template_id)
            {
                log_e!("rollback fail, template_id:{}, err:{:?}", companion_device.template_id, remove_err);
            }
            return Err(err);
        }
        Ok(())
    }
}
