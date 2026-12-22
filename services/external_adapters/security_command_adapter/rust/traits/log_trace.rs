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

//! Log trace buffer for capturing log_e! calls during command execution.
//! Single-threaded assumption: no synchronization needed.
//!
//! Each Rust file that uses log macros defines `const FILE_ID: u16 = RustFileId::XXX as u16;`
//! The macros reference FILE_ID at the call site via macro_rules! name resolution.

/// Per-file IDs for Rust security_command_adapter.
/// Range: 0x0200-0x02FF.
#[repr(u16)]
pub enum RustFileId {
    // entry/
    Entry = 0x0200,
    Ffi = 0x0201,
    // commands/
    FfiConvert = 0x0210,
    Handlers = 0x0211,
    // common/
    Constants = 0x0220,
    Types = 0x0221,
    Algorithm = 0x0222,
    Secret = 0x0223,
    // impls/
    DefaultCompanionDeviceDbManager = 0x0230,
    DefaultHostBindingDbManager = 0x0231,
    DefaultMiscManager = 0x0232,
    DefaultEventManager = 0x0233,
    DefaultRequestManager = 0x0234,
    OpensslCryptoEngine = 0x0235,
    DefaultStorageIo = 0x0236,
    // jobs/
    CompanionDeviceDbHelper = 0x0240,
    HostBindingDbHelper = 0x0241,
    MessageCrypto = 0x0242,
    FwkUnlockMessageValidator = 0x0243,
    BindingSignatureCrypto = 0x0244,
    BindingChallengePool = 0x0245,
    // request/add_companion/
    CompanionAddCompanion = 0x0250,
    HostAddCompanion = 0x0251,
    AddCompanionMessage = 0x0252,
    // request/issue_token/
    CompanionIssueToken = 0x0260,
    HostIssueToken = 0x0261,
    IssueTokenMessage = 0x0262,
    // request/token_auth/
    CompanionTokenAuth = 0x0270,
    HostTokenAuth = 0x0271,
    TokenAuthMessage = 0x0272,
    // request/obtain_token/
    CompanionObtainToken = 0x0280,
    HostObtainToken = 0x0281,
    ObtainTokenMessage = 0x0282,
    // request/delegate_auth/
    CompanionDelegateAuth = 0x0290,
    HostDelegateAuth = 0x0291,
    DelegateAuthMessage = 0x0292,
    // request/sync_device_status/
    CompanionSyncDeviceStatus = 0x02A0,
    HostSyncDeviceStatus = 0x02A1,
    // request/common/
    CommonMessage = 0x02B0,
    TokenHelper = 0x02B1,
    // traits/
    CompanionDeviceDbManager = 0x02C0,
    HostBindingDbManager = 0x02C1,
    CryptoEngine = 0x02C2,
    EventManager = 0x02C3,
    MiscManager = 0x02C4,
    RequestManager = 0x02C5,
    StorageIo = 0x02C6,
    TimeKeeper = 0x02C7,
    DbManager = 0x02C9,
    // utils/
    Attribute = 0x02D0,
    MessageCodec = 0x02D1,
    Parcel = 0x02D2,
}

/// Map a file_id back to its short filename for log output.
pub fn file_id_to_name(file_id: u16) -> &'static str {
    match file_id {
        // entry/ — Entry, Ffi
        0x0200 => "companion_device_auth_entry.rs",
        0x0201 => "companion_device_auth_ffi.rs",
        // commands/ — FfiConvert, Handlers
        0x0210 => "ffi_convert.rs",
        0x0211 => "handlers.rs",
        // common/ — Constants, Types, Algorithm
        0x0220 => "constants.rs",
        0x0221 => "types.rs",
        0x0222 => "algorithm.rs",
        0x0223 => "secret.rs",
        // impls/ — Default*DbManager .. DefaultStorageIo
        0x0230 => "default_companion_device_db_manager.rs",
        0x0231 => "default_host_binding_db_manager.rs",
        0x0232 => "default_misc_manager.rs",
        0x0233 => "default_event_manager.rs",
        0x0234 => "default_request_manager.rs",
        0x0235 => "openssl_crypto_engine.rs",
        0x0236 => "default_storage_io.rs",
        // jobs/ — *DbHelper, MessageCrypto
        0x0240 => "companion_device_db_helper.rs",
        0x0241 => "host_binding_db_helper.rs",
        0x0242 => "message_crypto.rs",
        0x0243 => "fwk_unlock_message_validator.rs",
        0x0244 => "binding_signature_crypto.rs",
        0x0245 => "binding_challenge_pool.rs",
        // request/add_companion/ — CompanionAddCompanion, HostAddCompanion, AddCompanionMessage
        0x0250 => "companion_add_companion_request.rs",
        0x0251 => "host_add_companion_request.rs",
        0x0252 => "add_companion_message.rs",
        // request/issue_token/
        0x0260 => "companion_issue_token_request.rs",
        0x0261 => "host_issue_token_request.rs",
        0x0262 => "issue_token_message.rs",
        // request/token_auth/
        0x0270 => "companion_token_auth_request.rs",
        0x0271 => "host_token_auth_request.rs",
        0x0272 => "token_auth_message.rs",
        // request/obtain_token/
        0x0280 => "companion_obtain_token_request.rs",
        0x0281 => "host_obtain_token_request.rs",
        0x0282 => "obtain_token_message.rs",
        // request/delegate_auth/
        0x0290 => "companion_delegate_auth_request.rs",
        0x0291 => "host_delegate_auth_request.rs",
        0x0292 => "delegate_auth_message.rs",
        // request/sync_device_status/
        0x02A0 => "companion_sync_device_status_request.rs",
        0x02A1 => "host_sync_device_status_request.rs",
        // request/common/
        0x02B0 => "common_message.rs",
        0x02B1 => "token_helper.rs",
        // traits/
        0x02C0 => "companion_device_db_manager.rs",
        0x02C1 => "host_binding_db_manager.rs",
        0x02C2 => "crypto_engine.rs",
        0x02C3 => "event_manager.rs",
        0x02C4 => "misc_manager.rs",
        0x02C5 => "request_manager.rs",
        0x02C6 => "storage_io.rs",
        0x02C7 => "time_keeper.rs",
        0x02C9 => "db_manager.rs",
        // utils/
        0x02D0 => "attribute.rs",
        0x02D1 => "message_codec.rs",
        0x02D2 => "parcel.rs",
        _ => "unknown",
    }
}

/// Trace buffer capacity. `MAX_LOG_TRACE_NUM_FFI` in companion_device_auth_ffi.rs
/// aliases this constant so the FFI array and the buffer share one source of truth.
pub(crate) const MAX_ENTRIES: usize = 100;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct LogTraceEntry {
    pub code: i32,
    pub file_id: u16,
    pub line_num: u16,
}

impl Default for LogTraceEntry {
    fn default() -> Self {
        Self { code: 0, file_id: 0, line_num: 0 }
    }
}

struct LogTraceState {
    enabled: bool,
    entries: [LogTraceEntry; MAX_ENTRIES],
    record_count: u32,
    write_index: u32,
}

const INIT_ENTRY: LogTraceEntry = LogTraceEntry { code: 0, file_id: 0, line_num: 0 };

static mut STATE: LogTraceState =
    LogTraceState { enabled: false, entries: [INIT_ENTRY; MAX_ENTRIES], record_count: 0, write_index: 0 };

/// Enable trace recording and clear previous entries.
pub fn enable() {
    unsafe {
        STATE.enabled = true;
        STATE.record_count = 0;
        STATE.write_index = 0;
    }
}

/// Disable trace recording and clear the buffer.
pub fn disable() {
    unsafe {
        STATE.enabled = false;
        STATE.record_count = 0;
        STATE.write_index = 0;
    }
}

/// Record a trace entry. Called from Logger::log implementations for ERROR level.
pub fn record(file_id: u16, line_num: u32) {
    unsafe {
        if !STATE.enabled {
            return;
        }
        let idx = STATE.write_index as usize;
        STATE.entries[idx] = LogTraceEntry { code: 0, file_id, line_num: line_num as u16 };
        STATE.write_index = (STATE.write_index + 1) % MAX_ENTRIES as u32;
        if STATE.record_count < MAX_ENTRIES as u32 {
            STATE.record_count += 1;
        }
    }
}

/// Copy recorded entries into `entries` in trace order. Returns the number of
/// entries copied. The FFI conversion lives on the entry side.
pub(crate) fn snapshot(entries: &mut [LogTraceEntry]) -> u32 {
    let (count, write_index) = unsafe { (STATE.record_count, STATE.write_index) };
    if entries.len() < MAX_ENTRIES || count as usize > entries.len() {
        return 0;
    }
    for i in 0..count as usize {
        let src_idx = if count < MAX_ENTRIES as u32 { i } else { (write_index as usize + i) % MAX_ENTRIES };
        let src = unsafe { STATE.entries[src_idx] };
        entries[i] = LogTraceEntry {
            code: src.code,
            file_id: src.file_id,
            line_num: src.line_num,
        };
    }
    count
}
