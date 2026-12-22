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
use crate::{log_e, log_i};
use crate::traits::log_trace::RustFileId;
use crate::traits::storage_io::StorageIo;
use crate::{String, Vec};

pub(crate) const FILE_ID: u16 = RustFileId::DefaultStorageIo as u16;

#[cfg(not(any(test, feature = "test-utils")))]
use alloc::format;
#[cfg(any(test, feature = "test-utils"))]
use std::format;

fn masked_file_name(name: &str) -> String {
    const MAX_LEN: usize = 8;
    if name.len() <= MAX_LEN {
        String::from(name)
    } else {
        format!("****{}", &name[name.len() - MAX_LEN..])
    }
}

#[allow(unused_extern_crates)]
extern crate std;
use std::fs::{self, OpenOptions};
use std::io;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const DEFAULT_FILE_HEAD: &str = "/data/service/el1/public/companiondeviceauth/";
const FILE_TMP_SUFFIX: &str = ".tmp";
const FILE_MODE_OWNER_READ_WRITE: u32 = 0o600;

pub(crate) fn write_file_atomically(final_path: &str, data: &[u8]) -> io::Result<()> {
    let tmp_path = format!("{}{}", final_path, FILE_TMP_SUFFIX);
    let result = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(FILE_MODE_OWNER_READ_WRITE)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .and_then(|mut tmp_file| {
            tmp_file.write_all(data)?;
            tmp_file.sync_all()?;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(FILE_MODE_OWNER_READ_WRITE))?;
            fs::rename(&tmp_path, final_path)
        });
    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

pub struct DefaultStorageIo;

impl DefaultStorageIo {
    pub fn new() -> Self {
        Self
    }
}

impl StorageIo for DefaultStorageIo {
    fn exists(&self, file_name: &str) -> Result<bool, ErrorCode> {
        let final_path = format!("{}{}", DEFAULT_FILE_HEAD, file_name);
        return Ok(Path::new(&final_path).exists());
    }

    fn read(&self, file_name: &str) -> Result<crate::Vec<u8>, ErrorCode> {
        match self.exists(file_name) {
            Ok(exists) => {
                if !exists {
                    log_i!("file does not exist: {}", masked_file_name(file_name));
                    return Ok(Vec::new());
                }
            },
            Err(e) => {
                log_e!("failed to check file existence: {:?}", e);
                return Err(e);
            },
        }

        let final_path = format!("{}{}", DEFAULT_FILE_HEAD, file_name);
        let context = fs::read(final_path).map_err(|e| {
            log_e!("failed to read file: {}, result: {:?}", masked_file_name(file_name), e);
            ErrorCode::GeneralError
        })?;
        Ok(context)
    }

    fn write(&self, file_name: &str, data: &[u8]) -> Result<(), ErrorCode> {
        let final_path = format!("{}{}", DEFAULT_FILE_HEAD, file_name);
        write_file_atomically(&final_path, data).map_err(|e| {
            log_e!("failed to write file: {}, result: {:?}", masked_file_name(file_name), e);
            ErrorCode::GeneralError
        })
    }

    fn delete(&self, file_name: &str) -> Result<(), ErrorCode> {
        if !self.exists(file_name)? {
            log_i!("file does not exist: {}", masked_file_name(file_name));
            return Ok(());
        }
        let final_path = format!("{}{}", DEFAULT_FILE_HEAD, file_name);
        fs::remove_file(final_path).map_err(|e| {
            log_e!("failed to delete file: {}, result: {:?}", masked_file_name(file_name), e);
            ErrorCode::GeneralError
        })?;
        Ok(())
    }
}

impl Default for DefaultStorageIo {
    fn default() -> Self {
        Self::new()
    }
}
