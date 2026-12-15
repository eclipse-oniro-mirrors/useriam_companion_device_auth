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

//! Template and binding identifier types.
//!
//! Both are `#[repr(transparent)]` over u64, so they can be used directly as
//! fields of `#[repr(C)]` FFI structs. `Display` and `Debug` render only the
//! low 16 bits as `0xXXXXxxxx`, matching C++ `GetMaskedString(uint16_t)`; this
//! is the only place where an ID is truncated for logging. Use `.0` or
//! `u64::from(id)` for parcel, attribute, wire and file name values.

use core::fmt;

macro_rules! define_masked_id_type {
    ($name:ident) => {
        #[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        #[repr(transparent)]
        pub struct $name(pub u64);

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "0xXXXX{:04X}", self.0 as u16)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }

        impl From<u64> for $name {
            fn from(v: u64) -> Self {
                $name(v)
            }
        }

        impl From<i32> for $name {
            fn from(v: i32) -> Self {
                $name(v as u64)
            }
        }

        impl From<$name> for u64 {
            fn from(v: $name) -> u64 {
                v.0
            }
        }
    };
}

define_masked_id_type!(TemplateId);
define_masked_id_type!(BindingId);
