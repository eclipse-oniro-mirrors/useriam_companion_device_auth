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

use crate::test_utils::TEST_FILE_ID as FILE_ID;

use crate::common::constants::{ErrorCode, INVALID_SUB_PROFILE_ID, TOKEN_KEY_LEN};
use crate::common::secret::{probe, SecretBox};
use crate::log_i;
use crate::ut_registry_guard;
use crate::utils::parcel::Parcel;
use crate::common::constants::MAX_MSG_LEN;
use crate::utils::{Attribute, AttributeKey};

const ROOT_VALUE: u64 = 0x1122334455667788;
const TOKEN_FILL: u8 = 0x5A;

#[test]
fn attribute_key_test() {
    let _guard = ut_registry_guard!();
    log_i!("attribute_key_test start");

    assert_eq!(AttributeKey::try_from(100000).unwrap(), AttributeKey::AttrRoot);
    assert_eq!(AttributeKey::try_from(100001).unwrap(), AttributeKey::AttrResultCode);
    assert_eq!(AttributeKey::try_from(100004).unwrap(), AttributeKey::AttrSignature);
    assert_eq!(AttributeKey::try_from(100006).unwrap(), AttributeKey::AttrTemplateId);
    assert_eq!(AttributeKey::try_from(100007).unwrap(), AttributeKey::AttrTemplateIdList);
    assert_eq!(AttributeKey::try_from(100009).unwrap(), AttributeKey::AttrRemainAttempts);
    assert_eq!(AttributeKey::try_from(100010).unwrap(), AttributeKey::AttrLockoutDuration);
    assert_eq!(AttributeKey::try_from(100014).unwrap(), AttributeKey::AttrScheduleId);
    assert_eq!(AttributeKey::try_from(100020).unwrap(), AttributeKey::AttrData);
    assert_eq!(AttributeKey::try_from(100021).unwrap(), AttributeKey::AttrPinSubType);
    assert_eq!(AttributeKey::try_from(100023).unwrap(), AttributeKey::AttrPropertyMode);
    assert_eq!(AttributeKey::try_from(100024).unwrap(), AttributeKey::AttrType);
    assert_eq!(AttributeKey::try_from(100029).unwrap(), AttributeKey::AttrCapabilityLevel);
    assert_eq!(AttributeKey::try_from(100041).unwrap(), AttributeKey::AttrUserId);
    assert_eq!(AttributeKey::try_from(100042).unwrap(), AttributeKey::AttrToken);
    assert_eq!(AttributeKey::try_from(100044).unwrap(), AttributeKey::AttrEsl);
    assert_eq!(AttributeKey::try_from(100065).unwrap(), AttributeKey::AttrPublicKey);
    assert_eq!(AttributeKey::try_from(100089).unwrap(), AttributeKey::AttrAuthTrustLevel);
    assert_eq!(AttributeKey::try_from(300001).unwrap(), AttributeKey::AttrMessage);
    assert_eq!(AttributeKey::try_from(300002).unwrap(), AttributeKey::AttrProtocolList);
    assert_eq!(AttributeKey::try_from(300003).unwrap(), AttributeKey::AttrKaAlgoList);
    assert_eq!(AttributeKey::try_from(300004).unwrap(), AttributeKey::AttrCapabilityList);
    assert_eq!(AttributeKey::try_from(300005).unwrap(), AttributeKey::AttrDeviceId);
    assert_eq!(AttributeKey::try_from(300006).unwrap(), AttributeKey::AttrSalt);
    assert_eq!(AttributeKey::try_from(300007).unwrap(), AttributeKey::AttrTag);
    assert_eq!(AttributeKey::try_from(300008).unwrap(), AttributeKey::AttrIv);
    assert_eq!(AttributeKey::try_from(300009).unwrap(), AttributeKey::AttrEncryptData);
    assert_eq!(AttributeKey::try_from(300010).unwrap(), AttributeKey::AttrTrackAbilityLevel);
    assert_eq!(AttributeKey::try_from(300011).unwrap(), AttributeKey::AttrHmac);
    assert_eq!(AttributeKey::try_from(300016).unwrap(), AttributeKey::AttrHostChallenge);
    assert_eq!(AttributeKey::try_from(300017).unwrap(), AttributeKey::AttrCompanionChallenge);
    assert_eq!(AttributeKey::try_from(300026).unwrap(), AttributeKey::AttrBindingSignatureAlgoList);
    assert_eq!(AttributeKey::try_from(100066), Err(ErrorCode::GeneralError));
    assert_eq!(AttributeKey::try_from(0), Err(ErrorCode::GeneralError));
}

#[test]
fn try_from_bytes_fail_test() {
    let _guard = ut_registry_guard!();
    log_i!("try_from_bytes_fail_test start");

    assert_eq!(Attribute::try_from_bytes(&[]), Err(ErrorCode::BadParam));
    let mut parcel = Parcel::new();
    assert_eq!(Attribute::try_from_bytes(parcel.as_slice()), Err(ErrorCode::BadParam));
    parcel.write_i32_le(0);
    assert_eq!(Attribute::try_from_bytes(parcel.as_slice()), Err(ErrorCode::ReadParcelError));
    parcel.write_u32_le(4);
    assert_eq!(Attribute::try_from_bytes(parcel.as_slice()), Err(ErrorCode::GeneralError));
    parcel.write_bytes(&[1, 2, 3, 4]);
    assert!(Attribute::try_from_bytes(parcel.as_slice()).is_ok());
}

#[test]
fn try_from_bytes_success_test() {
    let _guard = ut_registry_guard!();
    log_i!("try_from_bytes_success_test start");

    let mut parcel = Parcel::new();
    parcel.write_i32_le(AttributeKey::AttrRoot as i32);
    parcel.write_u32_le(4);
    parcel.write_bytes(&[1, 2, 3, 4]);
    assert!(Attribute::try_from_bytes(parcel.as_slice()).is_ok());
}

#[test]
fn try_from_bytes_skips_unknown_key_test() {
    let _guard = ut_registry_guard!();
    const UNKNOWN_KEY: i32 = 999999;

    let mut parcel = Parcel::new();
    parcel.write_i32_le(AttributeKey::AttrRoot as i32);
    parcel.write_u32_le(8);
    parcel.write_bytes(&ROOT_VALUE.to_le_bytes());
    // Unknown key between two known fields: skipped without disturbing either.
    parcel.write_i32_le(UNKNOWN_KEY);
    parcel.write_u32_le(TOKEN_KEY_LEN as u32);
    parcel.write_bytes(&[TOKEN_FILL; TOKEN_KEY_LEN]);
    parcel.write_i32_le(AttributeKey::AttrSalt as i32);
    parcel.write_u32_le(8);
    parcel.write_bytes(&[0x33u8; 8]);

    let attribute = Attribute::try_from_bytes(parcel.as_slice()).unwrap();
    assert_eq!(attribute.get_u64(AttributeKey::AttrRoot).unwrap(), ROOT_VALUE);
    let salt = attribute.get_u8_slice(AttributeKey::AttrSalt).unwrap();
    assert_eq!(salt.len(), 8);
    assert!(salt.iter().all(|&byte| byte == 0x33));
}

#[test]
fn to_bytes_test() {
    let _guard = ut_registry_guard!();
    log_i!("to_bytes_test start");

    let mut attribute = Attribute::new();
    attribute.set_u32(AttributeKey::AttrResultCode, 0);
    assert!(attribute.to_bytes().is_ok());
}

#[test]
fn to_secret_bytes_matches_to_bytes_test() {
    let _guard = ut_registry_guard!();
    let mut attribute = Attribute::new();
    attribute.set_u64(AttributeKey::AttrRoot, ROOT_VALUE);
    attribute.set_u8_slice(AttributeKey::AttrSalt, &[TOKEN_FILL; TOKEN_KEY_LEN]);

    let plain = attribute.to_bytes().unwrap();
    let secret = attribute.to_secret_bytes().unwrap();
    assert_eq!(secret.len(), plain.len());
    assert!(secret.as_slice() == plain.as_slice());
    assert_eq!(Attribute::try_from_bytes(secret.as_slice()).unwrap(), attribute);
}

// Exceed the default Parcel capacity: without pre-reservation, growing the buffer
// would copy the token into a new allocation and leave it in the old one.
#[test]
fn to_secret_bytes_presizes_buffer_test() {
    let _guard = ut_registry_guard!();
    // Cross the default capacity to force growth if the buffer was not pre-sized.
    let default_capacity = Parcel::new().capacity();
    let token_len = default_capacity + 100;
    let encoded_len = (8 + 8) + (8 + token_len) + (8 + 4);

    let mut attribute = Attribute::new();
    attribute.set_u64(AttributeKey::AttrCompanionChallenge, ROOT_VALUE);
    attribute.set_u8_slice(AttributeKey::AttrToken, &vec![TOKEN_FILL; token_len]);
    attribute.set_i32(AttributeKey::AttrAuthTrustLevel, 2);

    let secret = attribute.to_secret_bytes().unwrap();
    assert_eq!(secret.len(), encoded_len);
    assert!(secret.capacity() < 2 * default_capacity, "buffer was grown: capacity {}", secret.capacity());
    let decoded = Attribute::try_from_bytes(secret.as_slice()).unwrap();
    assert!(decoded.get_u8_slice(AttributeKey::AttrToken).unwrap().iter().all(|&byte| byte == TOKEN_FILL));
}

#[test]
fn to_bytes_presizes_buffer_test() {
    let _guard = ut_registry_guard!();
    let default_capacity = Parcel::new().capacity();
    let blob_len = default_capacity + 100;

    let mut attribute = Attribute::new();
    attribute.set_u64(AttributeKey::AttrRoot, ROOT_VALUE);
    attribute.set_u8_slice(AttributeKey::AttrData, &vec![0x33u8; blob_len]);

    let plain = attribute.to_bytes().unwrap();
    assert_eq!(plain.len(), (8 + 8) + (8 + blob_len));
    assert!(plain.capacity() < 2 * default_capacity, "buffer was grown: capacity {}", plain.capacity());
}

// The test-only probe observes the wipes done on drop without reading freed memory.
#[test]
fn drop_clears_value_buffers_test() {
    let _guard = ut_registry_guard!();
    let mut attribute = Attribute::new();
    attribute.set_u64(AttributeKey::AttrRoot, ROOT_VALUE);
    attribute.set_u8_slice(AttributeKey::AttrToken, &[TOKEN_FILL; TOKEN_KEY_LEN]);

    probe::take();
    drop(attribute);
    assert_eq!(probe::take(), 2);
}

#[test]
fn replacing_secret_value_wipes_old_buffer_test() {
    let _guard = ut_registry_guard!();
    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrToken, &[TOKEN_FILL; TOKEN_KEY_LEN]);
    let replacement = SecretBox::new([0x11; TOKEN_KEY_LEN]);

    probe::take();
    attribute.set_u8_slice(AttributeKey::AttrToken, &replacement);
    assert_eq!(probe::take(), 1);
    assert!(attribute.get_u8_slice(AttributeKey::AttrToken).unwrap().iter().all(|&byte| byte == 0x11));
}

#[test]
fn get_secret_vec_returns_variable_length_copy_test() {
    let _guard = ut_registry_guard!();
    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrToken, &vec![TOKEN_FILL; 37]);

    let secret = attribute.get_secret_vec(AttributeKey::AttrToken).unwrap();
    let expected = vec![TOKEN_FILL; 37];
    assert!(secret.as_slice() == expected.as_slice());

    assert!(attribute.get_secret_vec(AttributeKey::AttrSalt).is_err());
}

#[test]
fn drop_clears_decoded_value_buffers_test() {
    let _guard = ut_registry_guard!();
    let mut source = Attribute::new();
    source.set_u64(AttributeKey::AttrRoot, ROOT_VALUE);
    source.set_u8_slice(AttributeKey::AttrToken, &[TOKEN_FILL; TOKEN_KEY_LEN]);
    let encoded = source.to_secret_bytes().unwrap();

    let decoded = Attribute::try_from_bytes(encoded.as_slice()).unwrap();
    assert!(decoded.get_u8_slice(AttributeKey::AttrToken).unwrap().iter().all(|&byte| byte == TOKEN_FILL));

    probe::take();
    drop(decoded);
    assert_eq!(probe::take(), 2);
}

#[test]
fn to_secret_bytes_output_wipes_on_drop_test() {
    let _guard = ut_registry_guard!();
    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrToken, &[TOKEN_FILL; TOKEN_KEY_LEN]);

    let encoded = attribute.to_secret_bytes().unwrap();
    assert!(encoded.as_slice().windows(TOKEN_KEY_LEN).any(|window| window.iter().all(|&byte| byte == TOKEN_FILL)));

    probe::take();
    drop(encoded);
    assert_eq!(probe::take(), 1);
}

#[test]
fn debug_reports_sizes_not_bytes_test() {
    let _guard = ut_registry_guard!();
    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrToken, &[TOKEN_FILL; TOKEN_KEY_LEN]);

    let rendered = format!("{:?}", attribute);
    assert_eq!(rendered, format!("{{AttrToken: {}}}", TOKEN_KEY_LEN));
}

#[test]
fn secret_accessors_test() {
    let _guard = ut_registry_guard!();
    let secret = SecretBox::new([TOKEN_FILL; TOKEN_KEY_LEN]);
    let mut attribute = Attribute::new();
    assert!(attribute.get_secret::<TOKEN_KEY_LEN>(AttributeKey::AttrToken) == Err(ErrorCode::GeneralError));

    attribute.set_u8_slice(AttributeKey::AttrToken, &secret);
    assert!(attribute.get_secret::<TOKEN_KEY_LEN>(AttributeKey::AttrToken).unwrap() == secret);

    // A wrong length is an error, never a truncated or padded key.
    attribute.set_u8_slice(AttributeKey::AttrToken, &[TOKEN_FILL; TOKEN_KEY_LEN - 1]);
    assert!(attribute.get_secret::<TOKEN_KEY_LEN>(AttributeKey::AttrToken) == Err(ErrorCode::GeneralError));
}

#[test]
fn u16_test() {
    let _guard = ut_registry_guard!();
    log_i!("u16_test start");

    let mut attribute = Attribute::new();
    assert_eq!(attribute.get_u16(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));
    attribute.set_u32(AttributeKey::AttrResultCode, 0);
    assert_eq!(attribute.get_u16(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));
    attribute.set_u16(AttributeKey::AttrResultCode, 0);
    assert!(attribute.get_u16(AttributeKey::AttrResultCode).is_ok());
}

#[test]
fn u32_test() {
    let _guard = ut_registry_guard!();
    log_i!("u32_test start");

    let mut attribute = Attribute::new();
    assert_eq!(attribute.get_u32(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));
    attribute.set_u16(AttributeKey::AttrResultCode, 0);
    assert_eq!(attribute.get_u32(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));
    attribute.set_u32(AttributeKey::AttrResultCode, 0);
    assert!(attribute.get_u32(AttributeKey::AttrResultCode).is_ok());
}

#[test]
fn i32_test() {
    let _guard = ut_registry_guard!();
    log_i!("i32_test start");

    let mut attribute = Attribute::new();
    assert_eq!(attribute.get_i32(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));
    attribute.set_u16(AttributeKey::AttrResultCode, 0);
    assert_eq!(attribute.get_i32(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));
    attribute.set_i32(AttributeKey::AttrResultCode, 0);
    assert!(attribute.get_i32(AttributeKey::AttrResultCode).is_ok());
}

#[test]
fn i32_or_legacy_test() {
    let _guard = ut_registry_guard!();
    log_i!("i32_or_legacy_test start");

    let key = AttributeKey::AttrResultCode;
    let legacy = INVALID_SUB_PROFILE_ID;

    let mut attribute = Attribute::new();
    // Absent: the legacy value.
    assert_eq!(attribute.get_i32_or_legacy(key, legacy), Ok(legacy));
    attribute.set_i32(key, 1);
    assert_eq!(attribute.get_i32_or_legacy(key, legacy), Ok(1));
    // Carried but malformed: an error, never the legacy value.
    attribute.set_u16(key, 0);
    assert_eq!(attribute.get_i32_or_legacy(key, legacy), Err(ErrorCode::GeneralError));
}

#[test]
fn u64_test() {
    let _guard = ut_registry_guard!();
    log_i!("u64_test start");

    let mut attribute = Attribute::new();
    assert_eq!(attribute.get_u64(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));
    attribute.set_u16(AttributeKey::AttrResultCode, 0);
    assert_eq!(attribute.get_u64(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));
    attribute.set_u64(AttributeKey::AttrResultCode, 0);
    assert!(attribute.get_u64(AttributeKey::AttrResultCode).is_ok());
}

#[test]
fn u8_slice_test() {
    let _guard = ut_registry_guard!();
    log_i!("u8_slice_test start");

    let mut attribute: Attribute = Attribute::new();
    assert_eq!(attribute.get_u8_slice(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));
    assert_eq!(attribute.get_u8_vec(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));

    assert_eq!(attribute.fill_u8_slice(AttributeKey::AttrResultCode, &mut [0u8; 0]), Err(ErrorCode::GeneralError));
    attribute.set_u8_slice(AttributeKey::AttrResultCode, &[0u8; 1]);
    assert_eq!(attribute.fill_u8_slice(AttributeKey::AttrResultCode, &mut [0u8; 0]), Err(ErrorCode::GeneralError));
    assert!(attribute.fill_u8_slice(AttributeKey::AttrResultCode, &mut [0u8; 1]).is_ok());

    assert!(attribute.get_u8_slice(AttributeKey::AttrResultCode).is_ok());
    assert!(attribute.get_u8_vec(AttributeKey::AttrResultCode).is_ok());
}

#[test]
fn u8_slices_test() {
    let _guard = ut_registry_guard!();
    log_i!("u8_slices_test start");

    let mut attribute: Attribute = Attribute::new();
    assert_eq!(attribute.get_u8_vecs(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));

    attribute.set_u8_slice(AttributeKey::AttrResultCode, &[0u8; 1]);
    assert_eq!(attribute.get_u8_vecs(AttributeKey::AttrResultCode), Err(ErrorCode::ReadParcelError));
    attribute.set_u8_slice(AttributeKey::AttrResultCode, &[0u8; 4]);
    assert!(attribute.get_u8_vecs(AttributeKey::AttrResultCode).is_ok());

    attribute.set_u8_slices(AttributeKey::AttrResultCode, &[&[0u8]]);
    assert!(attribute.get_u8_vecs(AttributeKey::AttrResultCode).is_ok());
}

#[test]
fn get_u8_vecs_raw_data_too_long_test() {
    let _guard = ut_registry_guard!();
    log_i!("get_u8_vecs_raw_data_too_long_test start");

    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrResultCode, &vec![0u8; MAX_MSG_LEN + 1]);
    assert_eq!(attribute.get_u8_vecs(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));
}

#[test]
fn get_u8_vecs_element_too_long_test() {
    let _guard = ut_registry_guard!();
    log_i!("get_u8_vecs_element_too_long_test start");

    let mut parcel = Parcel::new();
    parcel.write_u32_le((MAX_MSG_LEN + 1) as u32);
    let mut attribute = Attribute::new();
    attribute.set_u8_slice(AttributeKey::AttrResultCode, parcel.as_slice());
    assert_eq!(attribute.get_u8_vecs(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));
}

#[test]
fn u64_slice_test() {
    let _guard = ut_registry_guard!();
    log_i!("u64_slice_test start");

    let mut attribute: Attribute = Attribute::new();
    assert_eq!(attribute.get_u64_vec(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));

    attribute.set_u8_slice(AttributeKey::AttrResultCode, &[0u8; 1]);
    assert_eq!(attribute.get_u64_vec(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));

    attribute.set_u64_vec(AttributeKey::AttrResultCode, &[0u64; 1]);
    assert!(attribute.get_u64_vec(AttributeKey::AttrResultCode).is_ok());
}

#[test]
fn u16_slice_test() {
    let _guard = ut_registry_guard!();
    log_i!("u16_slice_test start");

    let mut attribute: Attribute = Attribute::new();
    assert_eq!(attribute.get_u16_vec(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));

    attribute.set_u8_slice(AttributeKey::AttrResultCode, &[0u8; 1]);
    assert_eq!(attribute.get_u16_vec(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));

    attribute.set_u16_vec(AttributeKey::AttrResultCode, &[0u16; 1]);
    assert!(attribute.get_u16_vec(AttributeKey::AttrResultCode).is_ok());
}

#[test]
fn try_from_bytes_msg_too_long_test() {
    let _guard = ut_registry_guard!();
    log_i!("try_from_bytes_msg_too_long_test start");

    let data = vec![0u8; MAX_MSG_LEN + 1];
    assert_eq!(Attribute::try_from_bytes(&data), Err(ErrorCode::GeneralError));
}

#[test]
fn try_from_bytes_attr_data_too_long_test() {
    let _guard = ut_registry_guard!();
    log_i!("try_from_bytes_attr_data_too_long_test start");

    let mut parcel = Parcel::new();
    parcel.write_i32_le(AttributeKey::AttrRoot as i32);
    parcel.write_u32_le((MAX_MSG_LEN + 1) as u32);
    assert_eq!(Attribute::try_from_bytes(parcel.as_slice()), Err(ErrorCode::GeneralError));
}

#[test]
fn string_test() {
    let _guard = ut_registry_guard!();
    log_i!("string_test start");

    let mut attribute: Attribute = Attribute::new();
    assert_eq!(attribute.get_string(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));

    let sparkle_heart = [0u8, 159u8, 146u8, 150u8];
    attribute.set_u8_slice(AttributeKey::AttrResultCode, &sparkle_heart);
    assert_eq!(attribute.get_string(AttributeKey::AttrResultCode), Err(ErrorCode::GeneralError));

    attribute.set_string(AttributeKey::AttrResultCode, String::from("Hello"));
    assert!(attribute.get_string(AttributeKey::AttrResultCode).is_ok());
}
