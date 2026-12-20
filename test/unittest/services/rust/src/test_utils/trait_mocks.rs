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

#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils {
    use crate::traits::{
        companion_device_db_manager::{CompanionDeviceDbManagerRegistry, MockCompanionDeviceDbManager},
        crypto_engine::{CryptoEngineRegistry, MockCryptoEngine},
        event_manager::{EventManagerRegistry, MockEventManager},
        host_binding_db_manager::{HostBindingDbManagerRegistry, MockHostBindingDbManager},
        log_trace::file_id_to_name,
        logger::{LogLevel, Logger, LoggerRegistry},
        misc_manager::{MiscManagerRegistry, MockMiscManager},
        request_manager::{MockRequestManager, RequestManagerRegistry},
        storage_io::{MockStorageIo, StorageIoRegistry},
        time_keeper::{MockTimeKeeper, TimeKeeperRegistry},
    };
    use crate::{Box, Vec};
    use std::sync::Mutex;

    // Global test serialization mutex to ensure single-threaded test execution
    // Direct initialization avoids OnceLock overhead and potential blocking
    static GLOBAL_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn get_global_test_lock() -> &'static Mutex<()> {
        &GLOBAL_TEST_LOCK
    }

    // Test Logger implementation
    pub struct TestLogger;

    impl TestLogger {
        pub fn new() -> Self {
            TestLogger
        }
    }

    impl Logger for TestLogger {
        fn log(&self, level: LogLevel, file_id: u16, line_num: u32, args: core::fmt::Arguments<'_>) {
            const MAX_LOG_LINE_LEN: usize = 256;
            let file_name = if file_id == crate::test_utils::TEST_FILE_ID {
                "test"
            } else {
                file_id_to_name(file_id)
            };
            let prefix = format!("[LOG] [{:?}] [{}:{}] ", level, file_name, line_num);
            let message = format!("{}", args);
            let max_message_len = MAX_LOG_LINE_LEN - prefix.len();
            message
                .chars()
                .collect::<Vec<char>>()
                .chunks(max_message_len)
                .map(|chunk| chunk.iter().collect::<String>())
                .for_each(|line_message| {
                    println!("{}{}", prefix, line_message);
                });
        }
    }

    pub struct UtRegistryGuard {
        _lock_guard: Option<std::sync::MutexGuard<'static, ()>>,
    }

    impl UtRegistryGuard {
        pub fn new() -> Self {
            // Handle poisoned mutex: if a previous thread panicked while holding the lock,
            // we can still recover by using into_inner()
            let _lock_guard = Some(get_global_test_lock().lock().unwrap_or_else(|poisoned| poisoned.into_inner()));

            let mock_logger = TestLogger::new();
            LoggerRegistry::set(Box::new(mock_logger));

            let mock_misc_manager = MockMiscManager::new();
            MiscManagerRegistry::set(Box::new(mock_misc_manager));
            let mock_storage_io = MockStorageIo::new();
            StorageIoRegistry::set(Box::new(mock_storage_io));
            let mock_time_keeper = MockTimeKeeper::new();
            TimeKeeperRegistry::set(Box::new(mock_time_keeper));
            let mock_crypto_engine = MockCryptoEngine::new();
            CryptoEngineRegistry::set(Box::new(mock_crypto_engine));
            let mock_event_manager = MockEventManager::new();
            EventManagerRegistry::set(Box::new(mock_event_manager));
            let mock_companion_device_db_manager = MockCompanionDeviceDbManager::new();
            CompanionDeviceDbManagerRegistry::set(Box::new(mock_companion_device_db_manager));
            let mock_host_binding_db_manager = MockHostBindingDbManager::new();
            HostBindingDbManagerRegistry::set(Box::new(mock_host_binding_db_manager));
            let mock_request_manager = MockRequestManager::new();
            RequestManagerRegistry::set(Box::new(mock_request_manager));
            crate::jobs::binding_challenge_pool::reset();
            Self { _lock_guard }
        }
    }

    impl Drop for UtRegistryGuard {
        fn drop(&mut self) {
            // Reset all registries to default implementation
            LoggerRegistry::reset();
            MiscManagerRegistry::reset();
            CryptoEngineRegistry::reset();
            StorageIoRegistry::reset();
            TimeKeeperRegistry::reset();
            EventManagerRegistry::reset();
            CompanionDeviceDbManagerRegistry::reset();
            HostBindingDbManagerRegistry::reset();
            RequestManagerRegistry::reset();
        }
    }
}

#[macro_export]
macro_rules! ut_registry_guard {
    () => {
        $crate::test_utils::trait_mocks::test_utils::UtRegistryGuard::new()
    };
}
