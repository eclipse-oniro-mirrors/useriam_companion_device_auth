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
//! Both are `#[repr(transparent)]` with the carrier width matching the C++
//! domain type and the FFI field width, so they can be used directly as fields
//! of `#[repr(C)]` FFI structs: `TemplateId(u64)` for `uint64_t templateId`,
//! `BindingId(u32)` for `int32_t bindingId` (4-byte reinterpret, lossless).
//! `Display` and `Debug` render only the low 16 bits as `0xXXXXxxxx`, matching
//! C++ `GetMaskedString(uint16_t)`; this is the only place where an ID is
//! truncated for logging. Use `.0` or `<carrier>::from(id)` for parcel,
//! attribute, wire and file name values.

use core::fmt;

macro_rules! define_masked_id_type {
    ($name:ident, $width:ty) => {
        #[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        #[repr(transparent)]
        pub struct $name(pub $width);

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

        impl From<$width> for $name {
            fn from(v: $width) -> Self {
                $name(v)
            }
        }

        impl From<i32> for $name {
            fn from(v: i32) -> Self {
                $name(v as $width)
            }
        }

        impl From<$name> for $width {
            fn from(v: $name) -> $width {
                v.0
            }
        }
    };
}

define_masked_id_type!(TemplateId, u64);
define_masked_id_type!(BindingId, u32);
