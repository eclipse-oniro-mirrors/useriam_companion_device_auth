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

use crate::common::constants::{ErrorCode, ProcessorInfo, ProcessorType};
use crate::common::identifiers::TemplateId;
use crate::traits::db_manager::{CompanionDevice, CompanionDeviceSignPriKey, CompanionDeviceSk, CompanionDeviceProfile, CompanionDeviceToken};
use crate::traits::log_trace::RustFileId;
use crate::{log_e, singleton_registry, Box, Vec};
pub(crate) const FILE_ID: u16 = RustFileId::CompanionDeviceDbManager as u16;

pub type CompanionDeviceFilter = Box<dyn Fn(&CompanionDevice) -> bool>;

pub trait CompanionDeviceDbManager {
    fn add(
        &mut self,
        companion_device: &CompanionDevice,
        profile: &CompanionDeviceProfile,
        processor_info: &[ProcessorInfo],
        sk_info: &[CompanionDeviceSk],
        binding_signature_key: Option<&CompanionDeviceSignPriKey>,
    ) -> Result<(), ErrorCode>;
    fn get(&self, template_id: TemplateId) -> Result<CompanionDevice, ErrorCode>;
    fn get_list(&self, filter: CompanionDeviceFilter) -> Vec<CompanionDevice>;
    fn remove(&mut self, template_id: TemplateId) -> Result<CompanionDevice, ErrorCode>;
    fn update(&mut self, _companion_device: &CompanionDevice) -> Result<(), ErrorCode>;

    fn generate_unique_template_id(&self) -> Result<TemplateId, ErrorCode>;

    fn set_token(
        &mut self,
        template_id: TemplateId,
        processor_type: ProcessorType,
        token: &CompanionDeviceToken,
    ) -> Result<(), ErrorCode>;
    fn get_token(&self, template_id: TemplateId, processor_type: ProcessorType) -> Result<CompanionDeviceToken, ErrorCode>;
    fn remove_token(&mut self, template_id: TemplateId, processor_type: ProcessorType) -> Result<(), ErrorCode>;
    fn update_token(
        &mut self,
        template_id: TemplateId,
        processor_type: ProcessorType,
        token: &CompanionDeviceToken,
    ) -> Result<(), ErrorCode>;

    fn read_db(&mut self) -> Result<(), ErrorCode>;

    fn read_profile(&self, template_id: TemplateId) -> Result<CompanionDeviceProfile, ErrorCode>;
    fn write_profile(&self, template_id: TemplateId, profile: &CompanionDeviceProfile) -> Result<(), ErrorCode>;
    fn delete_profile(&self, template_id: TemplateId) -> Result<(), ErrorCode>;
    fn read_processor_info(&self, template_id: TemplateId) -> Result<Vec<ProcessorInfo>, ErrorCode>;
    fn write_processor_info(
        &self,
        template_id: TemplateId,
        processor_info: &[ProcessorInfo],
    ) -> Result<(), ErrorCode>;
    fn delete_processor_info(&self, template_id: TemplateId) -> Result<(), ErrorCode>;
    fn read_sk(&self, template_id: TemplateId) -> Result<Vec<CompanionDeviceSk>, ErrorCode>;
    fn write_sk(&self, template_id: TemplateId, sk_info: &[CompanionDeviceSk]) -> Result<(), ErrorCode>;
    fn delete_sk(&self, template_id: TemplateId) -> Result<(), ErrorCode>;
    fn read_binding_signature_key(&self, template_id: TemplateId) -> Result<CompanionDeviceSignPriKey, ErrorCode>;
    fn write_binding_signature_key(
        &self,
        template_id: TemplateId,
        binding_signature_key: &CompanionDeviceSignPriKey,
    ) -> Result<(), ErrorCode>;
    fn delete_binding_signature_key(&self, template_id: TemplateId) -> Result<(), ErrorCode>;
}

pub struct DummyCompanionDeviceDbManager;

impl CompanionDeviceDbManager for DummyCompanionDeviceDbManager {
    fn add(
        &mut self,
        _companion_device: &CompanionDevice,
        _profile: &CompanionDeviceProfile,
        _processor_info: &[ProcessorInfo],
        _sk_info: &[CompanionDeviceSk],
        _binding_signature_key: Option<&CompanionDeviceSignPriKey>,
    ) -> Result<(), ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn get(&self, _template_id: TemplateId) -> Result<CompanionDevice, ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn get_list(&self, _filter: CompanionDeviceFilter) -> Vec<CompanionDevice> {
        log_e!("not implemented");
        Vec::new()
    }
    fn remove(&mut self, _template_id: TemplateId) -> Result<CompanionDevice, ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn update(&mut self, _companion_device: &CompanionDevice) -> Result<(), ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn generate_unique_template_id(&self) -> Result<TemplateId, ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn set_token(
        &mut self,
        _template_id: TemplateId,
        _processor_type: ProcessorType,
        _token: &CompanionDeviceToken,
    ) -> Result<(), ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn get_token(&self, _template_id: TemplateId, _processor_type: ProcessorType) -> Result<CompanionDeviceToken, ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn remove_token(&mut self, _template_id: TemplateId, _processor_type: ProcessorType) -> Result<(), ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn update_token(
        &mut self,
        _template_id: TemplateId,
        _processor_type: ProcessorType,
        _token: &CompanionDeviceToken,
    ) -> Result<(), ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn read_db(&mut self) -> Result<(), ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }

    fn read_profile(&self, _template_id: TemplateId) -> Result<CompanionDeviceProfile, ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn write_profile(&self, _template_id: TemplateId, _profile: &CompanionDeviceProfile) -> Result<(), ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn delete_profile(&self, _template_id: TemplateId) -> Result<(), ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }

    fn read_processor_info(&self, _template_id: TemplateId) -> Result<Vec<ProcessorInfo>, ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn write_processor_info(
        &self,
        _template_id: TemplateId,
        _processor_info: &[ProcessorInfo],
    ) -> Result<(), ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn delete_processor_info(&self, _template_id: TemplateId) -> Result<(), ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }

    fn read_sk(&self, _template_id: TemplateId) -> Result<Vec<CompanionDeviceSk>, ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn write_sk(&self, _template_id: TemplateId, _sk_info: &[CompanionDeviceSk]) -> Result<(), ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn delete_sk(&self, _template_id: TemplateId) -> Result<(), ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }

    fn read_binding_signature_key(&self, _template_id: TemplateId) -> Result<CompanionDeviceSignPriKey, ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn write_binding_signature_key(
        &self,
        _template_id: TemplateId,
        _binding_signature_key: &CompanionDeviceSignPriKey,
    ) -> Result<(), ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn delete_binding_signature_key(&self, _template_id: TemplateId) -> Result<(), ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
}

singleton_registry!(CompanionDeviceDbManagerRegistry, CompanionDeviceDbManager, DummyCompanionDeviceDbManager);

#[cfg(any(test, feature = "test-utils"))]
pub use crate::test_utils::mock::MockCompanionDeviceDbManager;
