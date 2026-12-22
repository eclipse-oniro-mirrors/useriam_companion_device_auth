/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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
use crate::entry::companion_device_auth_ffi::{
    CompanionBeginAddHostBindingInputFfi, CompanionBeginAddHostBindingOutputFfi, CompanionBeginDelegateAuthInputFfi,
    CompanionBeginDelegateAuthOutputFfi, CompanionBeginObtainTokenInputFfi, CompanionBeginObtainTokenOutputFfi,
    CompanionEndAddHostBindingInputFfi, CompanionEndAddHostBindingOutputFfi, CompanionEndDelegateAuthInputFfi,
    CompanionEndDelegateAuthOutputFfi, CompanionEndObtainTokenInputFfi, CompanionEndObtainTokenOutputFfi,
    CompanionInitKeyNegotiationInputFfi, CompanionInitKeyNegotiationOutputFfi, CompanionPreIssueTokenInputFfi,
    CompanionPreIssueTokenOutputFfi, CompanionProcessCheckInputFfi, CompanionProcessCheckOutputFfi,
    CompanionProcessIssueTokenInputFfi, CompanionProcessIssueTokenOutputFfi, CompanionProcessTokenAuthInputFfi,
    CompanionProcessTokenAuthOutputFfi, HostBeginAddCompanionInputFfi, HostBeginAddCompanionOutputFfi,
    HostBeginCompanionCheckInputFfi, HostBeginCompanionCheckOutputFfi, HostBeginDelegateAuthInputFfi,
    HostBeginDelegateAuthOutputFfi, HostBeginIssueTokenInputFfi, HostBeginIssueTokenOutputFfi,
    HostBeginTokenAuthInputFfi, HostBeginTokenAuthOutputFfi, HostEndAddCompanionInputFfi, HostEndAddCompanionOutputFfi,
    HostEndCompanionCheckInputFfi, HostEndCompanionCheckOutputFfi, HostEndDelegateAuthInputFfi,
    HostEndDelegateAuthOutputFfi, HostEndIssueTokenInputFfi, HostEndIssueTokenOutputFfi, HostEndTokenAuthInputFfi,
    HostEndTokenAuthOutputFfi, HostGetInitKeyNegotiationInputFfi, HostGetInitKeyNegotiationOutputFfi,
    HostPreIssueTokenInputFfi, HostPreIssueTokenOutputFfi, HostProcessObtainTokenInputFfi,
    HostProcessObtainTokenOutputFfi, HostPreObtainTokenInputFfi, HostPreObtainTokenOutputFfi,
};
use crate::traits::log_trace::RustFileId;
use crate::{log_e, singleton_registry, Box};
pub(crate) const FILE_ID: u16 = RustFileId::RequestManager as u16;

pub enum RequestParam<'a> {
    CompanionProcessCheck(&'a CompanionProcessCheckInputFfi, &'a mut CompanionProcessCheckOutputFfi),
    CompanionInitKeyNegotiation(
        &'a CompanionInitKeyNegotiationInputFfi,
        &'a mut CompanionInitKeyNegotiationOutputFfi,
    ),
    CompanionBeginAddHostBinding(
        &'a CompanionBeginAddHostBindingInputFfi,
        &'a mut CompanionBeginAddHostBindingOutputFfi,
    ),
    CompanionEndAddHostBinding(
        &'a CompanionEndAddHostBindingInputFfi,
        &'a mut CompanionEndAddHostBindingOutputFfi,
    ),
    CompanionProcessTokenAuth(
        &'a CompanionProcessTokenAuthInputFfi,
        &'a mut CompanionProcessTokenAuthOutputFfi,
    ),
    CompanionBeginDelegateAuth(
        &'a CompanionBeginDelegateAuthInputFfi,
        &'a mut CompanionBeginDelegateAuthOutputFfi,
    ),
    CompanionEndDelegateAuth(&'a CompanionEndDelegateAuthInputFfi, &'a mut CompanionEndDelegateAuthOutputFfi),
    CompanionPreIssueToken(&'a CompanionPreIssueTokenInputFfi, &'a mut CompanionPreIssueTokenOutputFfi),
    CompanionProcessIssueToken(
        &'a CompanionProcessIssueTokenInputFfi,
        &'a mut CompanionProcessIssueTokenOutputFfi,
    ),
    CompanionBeginObtainToken(&'a CompanionBeginObtainTokenInputFfi, &'a mut CompanionBeginObtainTokenOutputFfi),
    CompanionEndObtainToken(&'a CompanionEndObtainTokenInputFfi, &'a mut CompanionEndObtainTokenOutputFfi),
    HostBeginCompanionCheck(&'a HostBeginCompanionCheckInputFfi, &'a mut HostBeginCompanionCheckOutputFfi),
    HostEndCompanionCheck(&'a HostEndCompanionCheckInputFfi, &'a mut HostEndCompanionCheckOutputFfi),
    HostGetInitKeyNegotiation(
        &'a HostGetInitKeyNegotiationInputFfi,
        &'a mut HostGetInitKeyNegotiationOutputFfi,
    ),
    HostBeginAddCompanion(&'a HostBeginAddCompanionInputFfi, &'a mut HostBeginAddCompanionOutputFfi),
    HostEndAddCompanion(&'a HostEndAddCompanionInputFfi, &'a mut HostEndAddCompanionOutputFfi),
    HostBeginTokenAuth(&'a HostBeginTokenAuthInputFfi, &'a mut HostBeginTokenAuthOutputFfi),
    HostEndTokenAuth(&'a HostEndTokenAuthInputFfi, &'a mut HostEndTokenAuthOutputFfi),
    HostBeginDelegateAuth(&'a HostBeginDelegateAuthInputFfi, &'a mut HostBeginDelegateAuthOutputFfi),
    HostEndDelegateAuth(&'a HostEndDelegateAuthInputFfi, &'a mut HostEndDelegateAuthOutputFfi),
    HostPreIssueToken(&'a HostPreIssueTokenInputFfi, &'a mut HostPreIssueTokenOutputFfi),
    HostBeginIssueToken(&'a HostBeginIssueTokenInputFfi, &'a mut HostBeginIssueTokenOutputFfi),
    HostEndIssueToken(&'a HostEndIssueTokenInputFfi, &'a mut HostEndIssueTokenOutputFfi),
    HostPreObtainToken(&'a HostPreObtainTokenInputFfi, &'a mut HostPreObtainTokenOutputFfi),
    HostProcessObtainToken(&'a HostProcessObtainTokenInputFfi, &'a mut HostProcessObtainTokenOutputFfi),
}

pub trait Request {
    fn get_request_id(&self) -> i32;

    fn prepare(&mut self, _param: RequestParam) -> Result<(), ErrorCode> {
        log_e!("prepare not implemented");
        Err(ErrorCode::GeneralError)
    }

    fn begin(&mut self, _param: RequestParam) -> Result<(), ErrorCode> {
        log_e!("begin not implemented");
        Err(ErrorCode::GeneralError)
    }

    fn end(&mut self, _param: RequestParam) -> Result<(), ErrorCode> {
        log_e!("end not implemented");
        Err(ErrorCode::GeneralError)
    }
}

pub type DynRequest = dyn Request;

pub trait RequestManager {
    fn add_request(&mut self, request: Box<DynRequest>) -> Result<(), ErrorCode>;
    fn remove_request(&mut self, request_id: i32) -> Result<Box<DynRequest>, ErrorCode>;
    fn get_request(&mut self, request_id: i32) -> Result<&mut DynRequest, ErrorCode>;
}

pub struct DummyRequestManager;

impl RequestManager for DummyRequestManager {
    fn add_request(&mut self, _request: Box<DynRequest>) -> Result<(), ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn remove_request(&mut self, _request_id: i32) -> Result<Box<DynRequest>, ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
    fn get_request(&mut self, _request_id: i32) -> Result<&mut DynRequest, ErrorCode> {
        log_e!("not implemented");
        Err(ErrorCode::GeneralError)
    }
}

singleton_registry!(RequestManagerRegistry, RequestManager, DummyRequestManager);

#[cfg(any(test, feature = "test-utils"))]
pub use crate::test_utils::mock::MockRequestManager;
