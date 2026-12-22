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

use crate::commands::handlers::{
    cancel_request, companion_begin_add_host_binding, companion_begin_delegate_auth, companion_begin_obtain_token,
    companion_end_add_host_binding,
    companion_end_delegate_auth, companion_end_obtain_token, companion_generate_binding_signature_challenge,
    companion_get_persisted_status, companion_init_key_negotiation, companion_pre_issue_token, companion_process_check,
    companion_process_issue_token, companion_process_token_auth, companion_purge_binding_signature_challenge,
    companion_remove_host_binding, companion_revoke_token,
    get_executor_info, host_begin_add_companion, host_begin_companion_check,
    host_begin_delegate_auth, host_begin_issue_token, host_begin_token_auth,
    host_check_template_enrolled, host_end_add_companion, host_end_companion_check,
    host_end_delegate_auth, host_end_issue_token, host_end_token_auth, host_get_binding_signature,
    host_get_init_key_negotiation, host_get_persisted_status, on_register_finish, host_pre_issue_token,
    host_process_obtain_token,
    host_pre_obtain_token, host_refresh_token, host_remove_companion, host_revoke_token,
    host_set_companion_invalid, host_update_companion_enabled_business_ids, host_update_companion_status, init,
    sync_user_keys,
};
use crate::common::constants::ErrorCode;
use crate::ensure_or_return_val;
use crate::entry::companion_device_auth_ffi::CommandId::{
    CancelRequest, CompanionBeginAddHostBinding, CompanionBeginDelegateAuth, CompanionBeginObtainToken,
    CompanionEndAddHostBinding, CompanionEndDelegateAuth, CompanionEndObtainToken,
    CompanionGenerateBindingSignatureChallenge, CompanionGetPersistedStatus, CompanionInitKeyNegotiation,
    CompanionPreIssueToken, CompanionProcessCheck, CompanionProcessIssueToken, CompanionProcessTokenAuth,
    CompanionPurgeBindingSignatureChallenge, CompanionRemoveHostBinding, CompanionRevokeToken, GetExecutorInfo,
    HostBeginAddCompanion, HostBeginCompanionCheck, HostBeginDelegateAuth, HostBeginIssueToken, HostBeginTokenAuth,
    HostCheckTemplateEnrolled, HostEndAddCompanion, HostEndCompanionCheck, HostEndDelegateAuth, HostEndIssueToken,
    HostEndTokenAuth, HostGetBindingSignature, HostGetInitKeyNegotiation, HostGetPersistedStatus, HostPreIssueToken,
    HostProcessObtainToken, HostPreObtainToken, HostRefreshToken, OnRegisterFinish, HostRemoveCompanion,
    HostRevokeToken, HostSetCompanionInvalid, HostUpdateCompanionEnabledBusinessIds, HostUpdateCompanionStatus, Init,
    SyncUserKeys,
};
use crate::entry::companion_device_auth_ffi::{CommandId, CommonInputFfi, CommonOutputFfi};
use crate::traits::companion_device_db_manager::CompanionDeviceDbManagerRegistry;
use crate::traits::crypto_engine::CryptoEngineRegistry;
use crate::traits::event_manager::EventManagerRegistry;
use crate::traits::host_binding_db_manager::HostBindingDbManagerRegistry;
use crate::traits::log_trace;
use crate::traits::log_trace::RustFileId;
use crate::traits::logger::LoggerRegistry;
use crate::traits::misc_manager::MiscManagerRegistry;
use crate::traits::request_manager::RequestManagerRegistry;
use crate::traits::storage_io::StorageIoRegistry;
use crate::traits::time_keeper::TimeKeeperRegistry;
use crate::Box;
use crate::{log_e, log_i};
use core::convert::TryFrom;
use core::mem::size_of;
pub(crate) const FILE_ID: u16 = RustFileId::Entry as u16;

fn invoke_cmd_handle<T, R, F>(input: &[u8], output: &mut [u8], f: F) -> Result<(), ErrorCode>
where
    T: Default,
    R: Default,
    F: FnOnce(&T, &mut R) -> Result<(), ErrorCode>,
{
    if input.len() != size_of::<T>() {
        log_e!("input len does not match {}:{}", input.len(), size_of::<T>());
        return Err(ErrorCode::BadParam);
    }
    if output.len() != size_of::<R>() {
        log_e!("output len does not match {}:{}", output.len(), size_of::<R>());
        return Err(ErrorCode::BadParam);
    }

    let mut input_val = Box::<T>::default();
    let mut output_val = Box::<R>::default();

    unsafe {
        *input_val = input.as_ptr().cast::<T>().read_unaligned();
    }

    f(&input_val, &mut output_val)?;

    unsafe {
        output.as_mut_ptr().cast::<R>().write_unaligned(*output_val);
    }

    Ok(())
}

fn handle_rust_command_inner(command_id: i32, input: &[u8], output: &mut [u8]) -> Result<(), ErrorCode> {
    let command = CommandId::try_from(command_id)?;
    match command {
        CommandId::Init => invoke_cmd_handle(input, output, init),
        CommandId::GetExecutorInfo => invoke_cmd_handle(input, output, get_executor_info),
        CommandId::SyncUserKeys => invoke_cmd_handle(input, output, sync_user_keys),
        CommandId::OnRegisterFinish => invoke_cmd_handle(input, output, on_register_finish),
        CommandId::HostGetPersistedStatus => invoke_cmd_handle(input, output, host_get_persisted_status),
        CommandId::HostBeginCompanionCheck => invoke_cmd_handle(input, output, host_begin_companion_check),
        CommandId::HostEndCompanionCheck => invoke_cmd_handle(input, output, host_end_companion_check),
        CommandId::HostGetInitKeyNegotiation => invoke_cmd_handle(input, output, host_get_init_key_negotiation),
        CommandId::HostBeginAddCompanion => invoke_cmd_handle(input, output, host_begin_add_companion),
        CommandId::HostEndAddCompanion => invoke_cmd_handle(input, output, host_end_add_companion),
        CommandId::HostRemoveCompanion => invoke_cmd_handle(input, output, host_remove_companion),
        CommandId::HostPreIssueToken => invoke_cmd_handle(input, output, host_pre_issue_token),
        CommandId::HostBeginIssueToken => invoke_cmd_handle(input, output, host_begin_issue_token),
        CommandId::HostEndIssueToken => invoke_cmd_handle(input, output, host_end_issue_token),
        CommandId::HostBeginTokenAuth => invoke_cmd_handle(input, output, host_begin_token_auth),
        CommandId::HostEndTokenAuth => invoke_cmd_handle(input, output, host_end_token_auth),
        CommandId::HostRevokeToken => invoke_cmd_handle(input, output, host_revoke_token),
        CommandId::HostUpdateCompanionStatus => invoke_cmd_handle(input, output, host_update_companion_status),
        CommandId::HostUpdateCompanionEnabledBusinessIds => {
            invoke_cmd_handle(input, output, host_update_companion_enabled_business_ids)
        },
        CommandId::HostSetCompanionInvalid => invoke_cmd_handle(input, output, host_set_companion_invalid),
        CommandId::HostBeginDelegateAuth => invoke_cmd_handle(input, output, host_begin_delegate_auth),
        CommandId::HostEndDelegateAuth => invoke_cmd_handle(input, output, host_end_delegate_auth),
        CommandId::HostPreObtainToken => invoke_cmd_handle(input, output, host_pre_obtain_token),
        CommandId::HostProcessObtainToken => invoke_cmd_handle(input, output, host_process_obtain_token),
        CommandId::HostCheckTemplateEnrolled => invoke_cmd_handle(input, output, host_check_template_enrolled),
        CommandId::HostRefreshToken => invoke_cmd_handle(input, output, host_refresh_token),
        CommandId::HostGetBindingSignature => invoke_cmd_handle(input, output, host_get_binding_signature),
        CommandId::CompanionGetPersistedStatus => invoke_cmd_handle(input, output, companion_get_persisted_status),
        CommandId::CompanionProcessCheck => invoke_cmd_handle(input, output, companion_process_check),
        CommandId::CompanionInitKeyNegotiation => invoke_cmd_handle(input, output, companion_init_key_negotiation),
        CommandId::CompanionBeginAddHostBinding => invoke_cmd_handle(input, output, companion_begin_add_host_binding),
        CommandId::CompanionEndAddHostBinding => invoke_cmd_handle(input, output, companion_end_add_host_binding),
        CommandId::CompanionRemoveHostBinding => invoke_cmd_handle(input, output, companion_remove_host_binding),
        CommandId::CompanionPreIssueToken => invoke_cmd_handle(input, output, companion_pre_issue_token),
        CommandId::CompanionProcessIssueToken => invoke_cmd_handle(input, output, companion_process_issue_token),
        CommandId::CompanionProcessTokenAuth => invoke_cmd_handle(input, output, companion_process_token_auth),
        CommandId::CompanionRevokeToken => invoke_cmd_handle(input, output, companion_revoke_token),
        CommandId::CompanionBeginDelegateAuth => invoke_cmd_handle(input, output, companion_begin_delegate_auth),
        CommandId::CompanionEndDelegateAuth => invoke_cmd_handle(input, output, companion_end_delegate_auth),
        CommandId::CompanionBeginObtainToken => invoke_cmd_handle(input, output, companion_begin_obtain_token),
        CommandId::CompanionEndObtainToken => invoke_cmd_handle(input, output, companion_end_obtain_token),
        CommandId::CancelRequest => invoke_cmd_handle(input, output, cancel_request),
        CommandId::CompanionGenerateBindingSignatureChallenge => {
            invoke_cmd_handle(input, output, companion_generate_binding_signature_challenge)
        },
        CommandId::CompanionPurgeBindingSignatureChallenge => {
            invoke_cmd_handle(input, output, companion_purge_binding_signature_challenge)
        },
    }
}

pub fn handle_rust_command(
    command_id: i32,
    input: &[u8],
    output: &mut [u8],
    common_input: &[u8],
    common_output: &mut [u8],
) -> Result<(), ErrorCode> {
    ensure_or_return_val!(common_output.len() == size_of::<CommonOutputFfi>(), ErrorCode::BadParam);

    // Parse CommonInputFfi to determine if tracing should be enabled
    let (trace_enabled, invoke_id) = if common_input.len() == size_of::<CommonInputFfi>() {
        let ffi = unsafe { common_input.as_ptr().cast::<CommonInputFfi>().read_unaligned() };
        (ffi.trace_enabled != 0, ffi.invoke_id)
    } else {
        (false, 0u16)
    };

    if trace_enabled {
        log_trace::enable();
    }

    let result: ErrorCode = match handle_rust_command_inner(command_id, input, output) {
        Ok(()) => {
            log_i!("handle command id {:?} success, invokeId {:04X}", command_id, invoke_id);
            ErrorCode::Success
        },
        Err(e) => {
            log_e!("handle command id {:?} error:{:?}, invokeId {:04X}", command_id, e, invoke_id);
            e
        },
    };
    let mut log_trace_ffi = crate::entry::companion_device_auth_ffi::LogTraceArrayFfi::default();
    if trace_enabled {
        let mut entries = [log_trace::LogTraceEntry::default(); log_trace::MAX_ENTRIES];
        let count = log_trace::snapshot(&mut entries) as usize;
        for (dst, src) in log_trace_ffi.data.iter_mut().zip(entries.iter()).take(count) {
            *dst = crate::entry::companion_device_auth_ffi::LogTraceEntryFfi {
                code: src.code,
                file_id: src.file_id,
                line_num: src.line_num,
            };
        }
        log_trace_ffi.len = count as u32;
    }
    log_trace::disable();

    let common_output_ffi = CommonOutputFfi { result: result as i32, log_trace: log_trace_ffi, ..Default::default() };

    unsafe {
        core::ptr::write_unaligned(common_output.as_mut_ptr() as *mut CommonOutputFfi, common_output_ffi);
    }

    Ok(())
}

pub fn handle_rust_env_init() -> Result<(), ErrorCode> {
    LoggerRegistry::set(Box::new(crate::impls::hilog_logger::HilogLogger::new()));
    StorageIoRegistry::set(Box::new(crate::impls::default_storage_io::DefaultStorageIo::new()));
    TimeKeeperRegistry::set(Box::new(crate::impls::default_time_keeper::DefaultTimeKeeper::new()));
    CryptoEngineRegistry::set(Box::new(crate::impls::openssl_crypto_engine::OpenSSLCryptoEngine::new()));

    EventManagerRegistry::set(Box::new(crate::impls::default_event_manager::DefaultEventManager::new()));
    MiscManagerRegistry::set(Box::new(crate::impls::default_misc_manager::DefaultMiscManager::new()));

    HostBindingDbManagerRegistry::set(Box::new(
        crate::impls::default_host_binding_db_manager::DefaultHostBindingDbManager::new(),
    ));

    RequestManagerRegistry::set(Box::new(crate::impls::default_request_manager::DefaultRequestManager::new()));

    CompanionDeviceDbManagerRegistry::set(Box::new(
        crate::impls::default_companion_device_db_manager::DefaultCompanionDeviceDbManager::new(),
    ));

    crate::log_i!("init_rust_env: all trait implementations registered successfully");
    Ok(())
}

pub fn handle_rust_env_uninit() -> Result<(), ErrorCode> {
    crate::log_i!("uninit_rust_env begin");

    LoggerRegistry::reset();
    StorageIoRegistry::reset();
    TimeKeeperRegistry::reset();
    CryptoEngineRegistry::reset();
    EventManagerRegistry::reset();
    MiscManagerRegistry::reset();
    HostBindingDbManagerRegistry::reset();
    RequestManagerRegistry::reset();
    CompanionDeviceDbManagerRegistry::reset();

    Ok(())
}
