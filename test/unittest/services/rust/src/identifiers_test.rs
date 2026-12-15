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

use crate::common::identifiers::{BindingId, TemplateId};
use std::collections::BTreeMap;

#[test]
fn masked_display_low_sixteen_bits_uppercase_hex() {
    assert_eq!(format!("{}", TemplateId(0x12)), "0xXXXX0012");
    assert_eq!(format!("{}", TemplateId(0xABCD)), "0xXXXXABCD");
    assert_eq!(format!("{}", BindingId(0x5678)), "0xXXXX5678");
}

#[test]
fn masked_display_and_debug_truncate_high_bits_with_prefix_marker() {
    assert_eq!(format!("{}", TemplateId(0x1_0002_00AB)), "0xXXXX00AB");
    assert_eq!(format!("{:?}", TemplateId(0x1_0002_00AB)), "0xXXXX00AB");
    assert_eq!(format!("{}", TemplateId(u64::MAX)), "0xXXXXFFFF");
    assert_eq!(format!("{:?}", BindingId(u64::MAX)), "0xXXXXFFFF");
}

#[test]
fn id_type_conversions_round_trip() {
    let raw: u64 = 0x1234;
    let id = TemplateId::from(raw);
    assert_eq!(u64::from(id), raw);
    assert_eq!(id, TemplateId(raw));
    assert_eq!(BindingId::from(-1i32).0, u64::MAX);
}

#[test]
fn id_types_are_usable_as_map_keys_and_comparable() {
    let mut m = BTreeMap::new();
    m.insert(TemplateId(1), "a");
    m.insert(TemplateId(0x1_0000_0002), "b");
    assert_eq!(m.get(&TemplateId(1)), Some(&"a"));
    assert!(m.contains_key(&TemplateId(0x1_0000_0002)));
    assert_ne!(TemplateId(1), TemplateId(0x1_0000_0001));
}
