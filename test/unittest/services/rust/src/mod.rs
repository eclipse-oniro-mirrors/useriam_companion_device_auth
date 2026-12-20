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

pub mod test_utils;

// Commands
mod handlers_test;
mod ffi_convert_test;

// common
mod algorithm_test;
mod constants_test;
mod identifiers_test;
mod secret_test;
mod types_test;

// entry
mod companion_device_auth_entry_test;
mod companion_device_auth_ffi_test;

// impls
mod default_companion_device_db_manager_test;
mod default_event_manager_test;
mod default_host_binding_db_manager_test;
mod default_misc_manager_test;
mod default_request_manager_test;
mod default_time_keeper_test;
mod openssl_crypto_engine_test;

// jobs
mod binding_challenge_pool_test;
mod binding_signature_crypto_test;
mod companion_device_db_helper_test;
mod host_binding_db_helper_test;
mod message_crypto_test;

// Request
// add_companion
mod add_companion_message_test;
mod companion_add_companion_request_test;
mod host_add_companion_request_test;

// common
mod common_message_test;

// delegate_auth
mod companion_delegate_auth_request_test;
mod delegate_auth_message_test;
mod host_delegate_auth_request_test;

// issue_token
mod companion_issue_token_request_test;
mod host_issue_token_request_test;
mod issue_token_message_test;

// obtain_token
mod companion_obtain_token_request_test;
mod host_obtain_token_request_test;
mod obtain_token_message_test;

// sync_device_status
mod companion_sync_device_status_request_test;
mod host_sync_device_status_request_test;

// token_auth
mod companion_token_auth_request_test;
mod host_token_auth_request_test;
mod token_auth_message_test;

// traits
mod companion_device_db_manager_test;
mod crypto_engine_test;
mod event_manager_test;
mod host_binding_db_manager_test;
mod misc_manager_test;
mod request_manager_test;
#[cfg(test)]
mod storage_io_test;
#[cfg(test)]
mod time_keeper_test;

// utils
#[cfg(test)]
mod attribute_test;
#[cfg(test)]
mod auth_token_test;
#[cfg(test)]
mod message_codec_test;
#[cfg(test)]
mod parcel_test;
