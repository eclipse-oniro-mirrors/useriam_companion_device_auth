/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include <cstdint>
#include <string>
#include <vector>

#include "securec.h"
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "mock_guard.h"

#include "companion_device_auth_ffi_util.h"
#include "security_agent.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {
// Test message size constants
constexpr size_t SIZE_1025 = 1025;
constexpr size_t SIZE_280 = 280;
} // namespace

constexpr int32_t INT32_42 = 42;
constexpr int32_t INT32_123 = 123;
constexpr int32_t INT32_200 = 200;
constexpr int32_t INT32_222 = 222;
constexpr int32_t INT32_333 = 333;
constexpr int32_t INT32_256 = 256;
constexpr int32_t INT32_321 = 321;
constexpr int32_t INT32_444 = 444;
constexpr int32_t INT32_456 = 456;
constexpr int32_t INT32_555 = 555;
constexpr int32_t INT32_999 = 999;
constexpr int32_t INT32_666 = 666;
constexpr int32_t INT32_2222 = 2222;
constexpr int32_t INT32_3333 = 3333;
constexpr int32_t INT32_4444 = 4444;
constexpr int32_t INT32_5555 = 5555;
constexpr int32_t INT32_6666 = 6666;
constexpr int32_t INT32_7777 = 7777;
constexpr int32_t INT32_8888 = 8888;
constexpr int32_t INT32_9999 = 9999;
constexpr int32_t INT32_99999 = 99999;
constexpr int32_t INT32_20000 = 20000;
constexpr int32_t INT32_21000 = 21000;
constexpr int32_t INT32_22000 = 22000;
constexpr int32_t INT32_23000 = 23000;
constexpr int32_t INT32_24000 = 24000;
constexpr int32_t INT32_25000 = 25000;
constexpr int32_t INT32_26000 = 26000;
constexpr int32_t INT32_27000 = 27000;
constexpr int32_t INT32_28000 = 28000;
constexpr int32_t INT32_54321 = 54321;

constexpr uint8_t UINT8_0X00 = 0x00;
constexpr uint8_t UINT8_0X11 = 0x11;
constexpr uint8_t UINT8_0X12 = 0x12;
constexpr uint8_t UINT8_0X22 = 0x22;
constexpr uint8_t UINT8_0X33 = 0x33;
constexpr uint8_t UINT8_0X34 = 0x34;
constexpr uint8_t UINT8_0X44 = 0x44;
constexpr uint8_t UINT8_0X55 = 0x55;
constexpr uint8_t UINT8_0X56 = 0x56;
constexpr uint8_t UINT8_0X66 = 0x66;
constexpr uint8_t UINT8_0X77 = 0x77;
constexpr uint8_t UINT8_0X78 = 0x78;
constexpr uint8_t UINT8_0X88 = 0x88;
constexpr uint8_t UINT8_0X99 = 0x99;
constexpr uint8_t UINT8_0X9A = 0x9A;
constexpr uint8_t UINT8_0XAA = 0xAA;
constexpr uint8_t UINT8_0XBB = 0xBB;
constexpr uint8_t UINT8_0XBC = 0xBC;
constexpr uint8_t UINT8_0XCC = 0xCC;
constexpr uint8_t UINT8_0XDD = 0xDD;
constexpr uint8_t UINT8_0XDE = 0xDE;
constexpr uint8_t UINT8_0XEE = 0xEE;
constexpr uint8_t UINT8_0XFF = 0xFF;
constexpr uint8_t UINT8_0XF0 = 0xF0;
using namespace testing;
using namespace testing::ext;

class FfiUtilTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
};

void FfiUtilTest::SetUpTestCase()
{
}

void FfiUtilTest::TearDownTestCase()
{
}

// ============================================================================
// Test DecodeDeviceKey - Length Validation
// ============================================================================

HWTEST_F(FfiUtilTest, DecodeDeviceKeyValid, TestSize.Level1)
{
    MockGuard guard;
    DeviceKeyFfi ffi;
    ffi.deviceIdType = 1;
    ffi.userId = 100;

    const char *testId = "test_device_id";
    ffi.deviceId.len = strlen(testId);
    ASSERT_EQ(memcpy_s(ffi.deviceId.data, sizeof(ffi.deviceId.data), testId, ffi.deviceId.len), EOK);

    DeviceKey key;
    EXPECT_TRUE(DecodeDeviceKey(ffi, key));
    EXPECT_EQ(key.deviceUserId, 100U);
    EXPECT_EQ(key.deviceSubProfileId, ffi.subProfileId);
    EXPECT_EQ(key.deviceId, testId);
}

// ============================================================================
// Test EncodeDeviceKey - Length Validation
// ============================================================================

HWTEST_F(FfiUtilTest, EncodeDeviceKeyValidAndIdTooLong, TestSize.Level1)
{
    MockGuard guard;
    // Valid case
    {
        DeviceKey key;
        key.idType = DeviceIdType::UNIFIED_DEVICE_ID;
        key.deviceUserId = INT32_42;
        key.deviceId = "test_device_123";

        DeviceKeyFfi ffi = {};

        EncodeDeviceKey(key, ffi);
        EXPECT_EQ(ffi.userId, 42U);
    }

    // Invalid case: ID too long
    {
        DeviceKey key;
        key.idType = DeviceIdType::UNIFIED_DEVICE_ID;
        key.deviceUserId = 1;
        key.deviceId = std::string(MAX_DATA_LEN_256 + 1, 'A');

        DeviceKeyFfi ffi = {};

        EncodeDeviceKey(key, ffi);
    }
}

// ============================================================================
// Test DecodePersistedCompanionStatus - Length Validation
// ============================================================================

HWTEST_F(FfiUtilTest, DecodePersistedCompanionStatusLenValidationTrue, TestSize.Level1)
{
    MockGuard guard;
    // Valid case
    {
        PersistedCompanionStatusFfi ffi = {};

        ffi.templateId = INT32_123;
        ffi.hostUserKey.userId = INT32_456;
        ffi.enabledBusinessIds.len = 2;
        ffi.enabledBusinessIds.data[0] = 1;
        ffi.enabledBusinessIds.data[1] = 2;
        ffi.supportedBusinessIds.len = 1;
        ffi.supportedBusinessIds.data[0] = 3;
        ffi.companionDeviceKey.deviceId.len = 0;

        PersistedCompanionStatus status;
        EXPECT_TRUE(DecodePersistedCompanionStatus(ffi, status));
        EXPECT_EQ(status.enabledBusinessIds.size(), 2U);
        EXPECT_EQ(status.supportedBusinessIds.size(), 1U);
    }
}

// §10.2 scheme A: the persisted capability list round-trips through the FFI boundary so
// the C++ gate and the security layer read the same authenticated value.
HWTEST_F(FfiUtilTest, PersistedCompanionStatusCapabilityListRoundTrip, TestSize.Level1)
{
    MockGuard guard;
    PersistedCompanionStatus status;
    status.templateId = INT32_123;
    status.enrolledCapabilityList = { Capability::DELEGATE_AUTH, Capability::TOKEN_AUTH, Capability::OBTAIN_TOKEN };

    PersistedCompanionStatusFfi ffi = {};
    EXPECT_TRUE(EncodePersistedCompanionStatus(status, ffi));
    EXPECT_EQ(ffi.enrolledCapabilityList.len, 3U);
    EXPECT_EQ(ffi.enrolledCapabilityList.data[0], static_cast<uint16_t>(Capability::DELEGATE_AUTH));
    EXPECT_EQ(ffi.enrolledCapabilityList.data[1], static_cast<uint16_t>(Capability::TOKEN_AUTH));
    EXPECT_EQ(ffi.enrolledCapabilityList.data[2], static_cast<uint16_t>(Capability::OBTAIN_TOKEN));

    PersistedCompanionStatus decoded;
    EXPECT_TRUE(DecodePersistedCompanionStatus(ffi, decoded));
    EXPECT_EQ(decoded.enrolledCapabilityList, status.enrolledCapabilityList);

    // Empty capability list must survive the round trip unchanged (no fail-open).
    PersistedCompanionStatus empty;
    empty.enrolledCapabilityList = {};
    PersistedCompanionStatusFfi emptyFfi = {};
    EXPECT_TRUE(EncodePersistedCompanionStatus(empty, emptyFfi));
    PersistedCompanionStatus decodedEmpty;
    EXPECT_TRUE(DecodePersistedCompanionStatus(emptyFfi, decodedEmpty));
    EXPECT_TRUE(decodedEmpty.enrolledCapabilityList.empty());
}

// The persisted max auth trust level round-trips through the FFI boundary; a legacy row
// (0) and an invalid value both stay unset (ATL0).
HWTEST_F(FfiUtilTest, PersistedCompanionStatusMaxAuthTrustLevelRoundTrip, TestSize.Level1)
{
    MockGuard guard;
    PersistedCompanionStatus status;
    status.maxAuthTrustLevel = ATL3;

    PersistedCompanionStatusFfi ffi = {};
    EXPECT_TRUE(EncodePersistedCompanionStatus(status, ffi));
    EXPECT_EQ(ffi.maxAuthTrustLevel, ATL3);

    PersistedCompanionStatus decoded;
    EXPECT_TRUE(DecodePersistedCompanionStatus(ffi, decoded));
    EXPECT_EQ(decoded.maxAuthTrustLevel, ATL3);

    // Legacy row: 0 is the unset marker (ATL0) and decodes as unset.
    PersistedCompanionStatusFfi legacyFfi = {};
    legacyFfi.maxAuthTrustLevel = 0;
    PersistedCompanionStatus decodedLegacy;
    EXPECT_TRUE(DecodePersistedCompanionStatus(legacyFfi, decodedLegacy));
    EXPECT_EQ(decodedLegacy.maxAuthTrustLevel, ATL0);

    // Invalid value also decodes as unset (ATL0).
    PersistedCompanionStatusFfi invalidFfi = {};
    invalidFfi.maxAuthTrustLevel = 12345;
    PersistedCompanionStatus decodedInvalid;
    EXPECT_TRUE(DecodePersistedCompanionStatus(invalidFfi, decodedInvalid));
    EXPECT_EQ(decodedInvalid.maxAuthTrustLevel, ATL0);
}

HWTEST_F(FfiUtilTest, DecodePersistedCompanionStatusLenValidationFalse, TestSize.Level1)
{
    MockGuard guard;
    // Invalid: Business IDs len exceeds max
    {
        PersistedCompanionStatusFfi ffi = {};

        ffi.templateId = 1;
        ffi.hostUserKey.userId = 1;
        ffi.enabledBusinessIds.len = sizeof(ffi.enabledBusinessIds.data) / sizeof(ffi.enabledBusinessIds.data[0]) + 1;
        ffi.supportedBusinessIds.len =
            sizeof(ffi.supportedBusinessIds.data) / sizeof(ffi.supportedBusinessIds.data[0]) + 1;
        ffi.companionDeviceKey.deviceId.len = 0;

        PersistedCompanionStatus status;
        EXPECT_FALSE(DecodePersistedCompanionStatus(ffi, status));
    }

    // Invalid: Device model len exceeds max
    {
        PersistedCompanionStatusFfi ffi = {};

        ffi.templateId = 1;
        ffi.hostUserKey.userId = 1;
        ffi.enabledBusinessIds.len = 0;
        ffi.companionDeviceKey.deviceId.len = 0;
        ffi.deviceModelInfo.len = MAX_DATA_LEN_1024 + 1;

        PersistedCompanionStatus status;
        EXPECT_FALSE(DecodePersistedCompanionStatus(ffi, status));
    }

    // Invalid: Device user name len exceeds max
    {
        PersistedCompanionStatusFfi ffi = {};

        ffi.templateId = 1;
        ffi.hostUserKey.userId = 1;
        ffi.enabledBusinessIds.len = 0;
        ffi.companionDeviceKey.deviceId.len = 0;
        ffi.deviceModelInfo.len = 0;
        ffi.deviceUserName.len = MAX_DATA_LEN_1024 + 1;

        PersistedCompanionStatus status;
        EXPECT_FALSE(DecodePersistedCompanionStatus(ffi, status));
    }

    // Invalid: Device name len exceeds max
    {
        PersistedCompanionStatusFfi ffi = {};

        ffi.templateId = 1;
        ffi.hostUserKey.userId = 1;
        ffi.enabledBusinessIds.len = 0;
        ffi.companionDeviceKey.deviceId.len = 0;
        ffi.deviceModelInfo.len = 0;
        ffi.deviceUserName.len = 0;
        ffi.deviceName.len = MAX_DATA_LEN_1024 + 1;

        PersistedCompanionStatus status;
        EXPECT_FALSE(DecodePersistedCompanionStatus(ffi, status));
    }
}

// ============================================================================
// Test EncodePersistedCompanionStatus - Length Validation
// ============================================================================

HWTEST_F(FfiUtilTest, EncodePersistedCompanionStatusLenValidation, TestSize.Level1)
{
    MockGuard guard;
    // Valid case
    {
        PersistedCompanionStatus status;
        status.templateId = INT32_999;
        status.hostUserKey.userId = INT32_321;
        status.isValid = true;
        status.enabledBusinessIds = { static_cast<BusinessId>(1), static_cast<BusinessId>(3),
            static_cast<BusinessId>(5) };
        status.supportedBusinessIds = { static_cast<BusinessId>(2), static_cast<BusinessId>(4) };
        status.deviceModelInfo = "Model X";

        PersistedCompanionStatusFfi ffi = {};

        EncodePersistedCompanionStatus(status, ffi);
        EXPECT_EQ(ffi.enabledBusinessIds.len, 3U);
        EXPECT_EQ(ffi.supportedBusinessIds.len, 2U);
    }

    // Invalid: Too many business IDs
    {
        PersistedCompanionStatus status;
        status.templateId = 1;
        status.hostUserKey.userId = 1;

        for (int i = 0; i < 100; ++i) {
            status.enabledBusinessIds.push_back(static_cast<BusinessId>(i));
        }

        PersistedCompanionStatusFfi ffi = {};

        EncodePersistedCompanionStatus(status, ffi);
    }

    // Invalid: Device info too long
    {
        PersistedCompanionStatus status;
        status.templateId = 1;
        status.hostUserKey.userId = 1;
        status.deviceModelInfo = std::string(MAX_DATA_LEN_1024 + 1, 'A');

        PersistedCompanionStatusFfi ffi = {};

        EncodePersistedCompanionStatus(status, ffi);
    }
}

// ============================================================================
// Test DecodePersistedHostBindingStatus - Length Validation
// ============================================================================

HWTEST_F(FfiUtilTest, DecodePersistedHostBindingStatusValid, TestSize.Level1)
{
    MockGuard guard;
    PersistedHostBindingStatusFfi ffi = {};

    ffi.bindingId = INT32_555;
    ffi.companionUserKey.userId = 888;
    ffi.isTokenValid = 1;
    ffi.companionUserKey.subProfileId = INT32_42;
    ffi.hostDeviceKey.deviceIdType = 1;
    ffi.hostDeviceKey.userId = 111;
    ffi.hostDeviceKey.deviceId.len = 0;

    PersistedHostBindingStatus status;
    EXPECT_TRUE(DecodePersistedHostBindingStatus(ffi, status));
    EXPECT_EQ(status.bindingId, 555U);
    EXPECT_EQ(status.companionUserKey.subProfileId, INT32_42);
}

// ============================================================================
// Test DecodeGetExecutorInfoOutput - Length Validation
// ============================================================================

HWTEST_F(FfiUtilTest, DecodeGetExecutorInfoOutputLenValidation, TestSize.Level1)
{
    MockGuard guard;
    // Valid case
    {
        GetExecutorInfoOutputFfi ffi = {};

        ffi.esl = 5;
        ffi.maxTemplateAcl = 100;
        ffi.fwkPublicKey.len = MAX_DATA_LEN_1024;
        for (uint32_t i = 0; i < ffi.fwkPublicKey.len; ++i) {
            ffi.fwkPublicKey.data[i] = static_cast<uint8_t>(i % INT32_256);
        }

        SecureExecutorInfo info;
        EXPECT_TRUE(DecodeGetExecutorInfoOutput(ffi, info));
        EXPECT_EQ(info.fwkPublicKey.size(), MAX_DATA_LEN_1024);
    }

    // Invalid: Public key len exceeds max
    {
        GetExecutorInfoOutputFfi ffi = {};

        ffi.esl = 5;
        ffi.maxTemplateAcl = 100;
        ffi.fwkPublicKey.len = MAX_DATA_LEN_1024 + 1;

        SecureExecutorInfo info;
        EXPECT_FALSE(DecodeGetExecutorInfoOutput(ffi, info));
    }
}

// ============================================================================
// Test DecodeEvent and DecodeEventArray - Length Validation
// ============================================================================

HWTEST_F(FfiUtilTest, DecodeEventLenValidation, TestSize.Level1)
{
    MockGuard guard;
    // Valid case
    {
        EventFfi ffi = {};

        ffi.time = 123456789;
        ffi.lineNumber = INT32_42;
        const char *fileName = "test.cpp";
        ffi.fileName.len = strlen(fileName);
        ASSERT_EQ(memcpy_s(ffi.fileName.data, sizeof(ffi.fileName.data), fileName, ffi.fileName.len), EOK);
        ffi.eventInfo.len = 0;

        Event event;
        EXPECT_TRUE(DecodeEvent(ffi, event));
        EXPECT_EQ(event.fileName, fileName);
    }

    // Invalid: File name len exceeds max (DataArray64)
    {
        EventFfi ffi = {};

        ffi.fileName.len = MAX_DATA_LEN_64 + 1;
        ffi.eventInfo.len = 0;

        Event event;
        EXPECT_FALSE(DecodeEvent(ffi, event));
    }

    // Invalid: Event info len exceeds max (DataArray256)
    {
        EventFfi ffi = {};

        ffi.fileName.len = 0;
        ffi.eventInfo.len = MAX_DATA_LEN_256 + 1;

        Event event;
        EXPECT_FALSE(DecodeEvent(ffi, event));
    }
}

HWTEST_F(FfiUtilTest, DecodeEventArrayLenValidation, TestSize.Level1)
{
    MockGuard guard;
    // Valid case: at max size
    {
        EventArrayFfi ffi = {};
        ffi.len = MAX_EVENT_NUM_FFI;

        for (uint32_t i = 0; i < ffi.len; ++i) {
            ffi.data[i].time = i;
            ffi.data[i].fileName.len = 0;
            ffi.data[i].eventInfo.len = 0;
        }

        std::vector<Event> events;
        EXPECT_TRUE(DecodeEventArray(ffi, events));
        EXPECT_EQ(events.size(), MAX_EVENT_NUM_FFI);
    }

    // Invalid: Event count exceeds max
    {
        EventArrayFfi ffi = {};
        ffi.len = MAX_EVENT_NUM_FFI + 1;

        std::vector<Event> events;
        EXPECT_FALSE(DecodeEventArray(ffi, events));
    }

    // Invalid: Inner event has invalid field
    {
        EventArrayFfi ffi = {};
        ffi.len = 2;

        ffi.data[0].time = 1;
        ffi.data[0].fileName.len = 0;
        ffi.data[0].eventInfo.len = 0;

        ffi.data[1].time = 2;
        ffi.data[1].fileName.len = MAX_DATA_LEN_64 + 1;
        ffi.data[1].eventInfo.len = 0;

        std::vector<Event> events;
        EXPECT_FALSE(DecodeEventArray(ffi, events));
    }
}

// ============================================================================
// Test DecodeCommonOutput
// ============================================================================

HWTEST_F(FfiUtilTest, DecodeCommonOutputValid, TestSize.Level1)
{
    MockGuard guard;
    CommonOutputFfi ffi = {};

    ffi.result = 0;
    ffi.hasFatalError = 0;
    ffi.events.len = 0;

    CommonOutput output;
    EXPECT_TRUE(DecodeCommonOutput(ffi, output));
    EXPECT_EQ(output.result, 0);
    EXPECT_FALSE(output.hasFatalError);
}

// ============================================================================
// Test DecodePersistedCompanionStatusList - Length Validation
// ============================================================================

HWTEST_F(FfiUtilTest, DecodePersistedCompanionStatusListLenValidation, TestSize.Level1)
{
    MockGuard guard;
    // Invalid: Array len exceeds max
    {
        CompanionStatusArrayFfi ffi = {};

        ffi.len = sizeof(ffi.data) / sizeof(ffi.data[0]) + 1;

        std::vector<PersistedCompanionStatus> list;
        EXPECT_FALSE(DecodePersistedCompanionStatusList(ffi, list));
    }
}

// ============================================================================
// Test DecodePersistedHostBindingStatusList - Length Validation
// ============================================================================

HWTEST_F(FfiUtilTest, DecodePersistedHostBindingStatusListLenValidation, TestSize.Level1)
{
    MockGuard guard;
    // Invalid: Array len exceeds max
    {
        HostBindingStatusArrayFfi ffi = {};

        ffi.len = sizeof(ffi.data) / sizeof(ffi.data[0]) + 1;

        std::vector<PersistedHostBindingStatus> list;
        EXPECT_FALSE(DecodePersistedHostBindingStatusList(ffi, list));
    }
}

// ============================================================================
// Test EncodeCompanionProcessCheckInput - Salt Size Validation
// ============================================================================

HWTEST_F(FfiUtilTest, EncodeCompanionProcessCheckInputSaltSizeValidation, TestSize.Level1)
{
    MockGuard guard;
    // Valid: Empty salt is allowed
    {
        CompanionProcessCheckInput input;
        input.bindingId = 1;
        input.secureProtocolId = SecureProtocolId::DEFAULT;
        input.challenge = INT32_123;
        input.salt.clear();
        CompanionProcessCheckInputFfi ffi = {};

        EncodeCompanionProcessCheckInput(input, ffi);
    }

    // Invalid: Salt too large
    {
        CompanionProcessCheckInput input;
        input.bindingId = 1;
        input.secureProtocolId = SecureProtocolId::DEFAULT;
        input.challenge = INT32_123;
        input.salt.resize(SALT_LEN_FFI + 1, UINT8_0XAA);

        CompanionProcessCheckInputFfi ffi = {};

        EncodeCompanionProcessCheckInput(input, ffi);
    }

    // Valid: Salt size correct
    {
        CompanionProcessCheckInput input;
        input.bindingId = 1;
        input.secureProtocolId = SecureProtocolId::DEFAULT;
        input.challenge = INT32_123;
        input.salt.resize(SALT_LEN_FFI, UINT8_0XCC);
        input.companionCapabilityList = { 1, 2, 3 };

        CompanionProcessCheckInputFfi ffi = {};

        EncodeCompanionProcessCheckInput(input, ffi);
        EXPECT_EQ(ffi.bindingId, 1U);
        EXPECT_EQ(ffi.companionCapabilityList.len, 3U);
    }
}

// ============================================================================
// Test EncodeCompanionEndDelegateAuthInput - Auth Token Size Validation
// ============================================================================

HWTEST_F(FfiUtilTest, EncodeCompanionEndDelegateAuthInputAuthTokenSizeValidation, TestSize.Level1)
{
    MockGuard guard;
    // Valid: Empty token is allowed
    {
        CompanionEndDelegateAuthInput input;
        input.requestId = 1;
        input.resultCode = static_cast<ResultCode>(0);
        input.authToken.clear();
        CompanionEndDelegateAuthInputFfi ffi = {};

        EncodeCompanionEndDelegateAuthInput(input, ffi);
    }

    // Invalid: Token too large
    {
        CompanionEndDelegateAuthInput input;
        input.requestId = 1;
        input.resultCode = static_cast<ResultCode>(0);
        input.authToken.resize(SIZE_1025, UINT8_0XBB);

        CompanionEndDelegateAuthInputFfi ffi = {};

        EncodeCompanionEndDelegateAuthInput(input, ffi);
    }

    // Valid: Token size correct
    {
        CompanionEndDelegateAuthInput input;
        input.requestId = 1;
        input.resultCode = static_cast<ResultCode>(0);
        input.authToken.resize(SIZE_280, UINT8_0XDD);

        CompanionEndDelegateAuthInputFfi ffi = {};

        EncodeCompanionEndDelegateAuthInput(input, ffi);
        EXPECT_EQ(ffi.requestId, 1U);
    }
}

// ============================================================================
// Test Round-trip: Encode then Decode
// ============================================================================

HWTEST_F(FfiUtilTest, RoundTripDeviceKey, TestSize.Level1)
{
    MockGuard guard;
    DeviceKey originalKey;
    originalKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    originalKey.deviceUserId = 999;
    originalKey.deviceId = "original_device_id_12345";
    originalKey.deviceSubProfileId = INT32_42;

    DeviceKeyFfi ffi = {};
    EncodeDeviceKey(originalKey, ffi);
    EXPECT_EQ(ffi.subProfileId, INT32_42);

    DeviceKey decodedKey;
    EXPECT_TRUE(DecodeDeviceKey(ffi, decodedKey));

    EXPECT_EQ(decodedKey.idType, originalKey.idType);
    EXPECT_EQ(decodedKey.deviceUserId, originalKey.deviceUserId);
    EXPECT_EQ(decodedKey.deviceId, originalKey.deviceId);
    EXPECT_EQ(decodedKey.deviceSubProfileId, originalKey.deviceSubProfileId);
}

HWTEST_F(FfiUtilTest, RoundTripCompanionStatus, TestSize.Level1)
{
    MockGuard guard;
    PersistedCompanionStatus originalStatus;
    originalStatus.templateId = INT32_555;
    originalStatus.hostUserKey.userId = 10;
    originalStatus.addedTime = 1000;
    originalStatus.isValid = true;
    originalStatus.enabledBusinessIds = { static_cast<BusinessId>(1), static_cast<BusinessId>(2) };
    originalStatus.supportedBusinessIds = { static_cast<BusinessId>(3), static_cast<BusinessId>(4),
        static_cast<BusinessId>(5) };
    originalStatus.deviceModelInfo = "Test Device";
    originalStatus.deviceSubProfileName = "test_sub_profile";

    DeviceKey key;
    key.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    key.deviceUserId = 50;
    key.deviceId = "AA:BB:CC:DD:EE:FF";
    key.deviceSubProfileId = INT32_123;
    originalStatus.companionDeviceKey = key;

    PersistedCompanionStatusFfi ffi = {};
    EncodePersistedCompanionStatus(originalStatus, ffi);
    EXPECT_EQ(std::string(reinterpret_cast<const char *>(ffi.deviceSubProfileName.data), ffi.deviceSubProfileName.len),
        originalStatus.deviceSubProfileName);

    PersistedCompanionStatus decodedStatus;
    EXPECT_TRUE(DecodePersistedCompanionStatus(ffi, decodedStatus));

    EXPECT_EQ(decodedStatus.templateId, originalStatus.templateId);
    EXPECT_EQ(decodedStatus.hostUserKey.userId, originalStatus.hostUserKey.userId);
    EXPECT_EQ(decodedStatus.isValid, originalStatus.isValid);
    EXPECT_EQ(decodedStatus.enabledBusinessIds.size(), originalStatus.enabledBusinessIds.size());
    EXPECT_EQ(decodedStatus.supportedBusinessIds.size(), originalStatus.supportedBusinessIds.size());
    EXPECT_EQ(decodedStatus.deviceSubProfileName, originalStatus.deviceSubProfileName);
    EXPECT_EQ(decodedStatus.companionDeviceKey.deviceSubProfileId, key.deviceSubProfileId);
}

HWTEST_F(FfiUtilTest, EncodeOnRegisterFinishInput_001, TestSize.Level0)
{
    MockGuard guard;
    OnRegisterFinishInput input;
    input.templateIdList = { 1, 2, 3 };
    input.fwkPublicKey = { UINT8_0XAA, UINT8_0XBB, UINT8_0XCC };
    input.fwkMessage = { UINT8_0X11, UINT8_0X22, UINT8_0X33 };

    OnRegisterFinishInputFfi ffi = {};
    EncodeOnRegisterFinishInput(input, ffi);
    EXPECT_EQ(ffi.templateIds.len, 3U);
}

HWTEST_F(FfiUtilTest, EncodeOnRegisterFinishInput_002, TestSize.Level0)
{
    MockGuard guard;
    OnRegisterFinishInput input;
    for (int i = 0; i < 100; ++i) {
        input.templateIdList.push_back(i);
    }

    OnRegisterFinishInputFfi ffi = {};
    ASSERT_NO_THROW(EncodeOnRegisterFinishInput(input, ffi));
}

HWTEST_F(FfiUtilTest, EncodeHostEndCompanionCheckInput_001, TestSize.Level0)
{
    MockGuard guard;
    HostEndCompanionCheckInput input;
    input.requestId = INT32_123;
    input.templateId = INT32_456;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.secMessage = { UINT8_0XAA, UINT8_0XBB };

    HostEndCompanionCheckInputFfi ffi = {};
    EncodeHostEndCompanionCheckInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 123U);
    EXPECT_EQ(ffi.templateId, 456U);
    EXPECT_EQ(ffi.secureProtocolId, static_cast<uint16_t>(SecureProtocolId::DEFAULT));
    EXPECT_EQ(ffi.secMessage.len, 2U);
}

HWTEST_F(FfiUtilTest, DecodeHostEndCompanionCheckOutput_001, TestSize.Level0)
{
    MockGuard guard;
    HostEndCompanionCheckOutputFfi ffi = {};
    ffi.companionCapabilityList.len = 2;
    ffi.companionCapabilityList.data[0] = static_cast<uint16_t>(Capability::DELEGATE_AUTH);
    ffi.companionCapabilityList.data[1] = static_cast<uint16_t>(Capability::TOKEN_AUTH);

    HostEndCompanionCheckOutput output;
    EXPECT_TRUE(DecodeHostEndCompanionCheckOutput(ffi, output));
    EXPECT_EQ(output.companionCapabilityList.size(), 2U);
    EXPECT_EQ(output.companionCapabilityList[0], static_cast<uint16_t>(Capability::DELEGATE_AUTH));
    EXPECT_EQ(output.companionCapabilityList[1], static_cast<uint16_t>(Capability::TOKEN_AUTH));

    // Converged-empty is a legal authenticated result and must decode as an empty list.
    HostEndCompanionCheckOutputFfi emptyFfi = {};
    HostEndCompanionCheckOutput emptyOutput;
    EXPECT_TRUE(DecodeHostEndCompanionCheckOutput(emptyFfi, emptyOutput));
    EXPECT_TRUE(emptyOutput.companionCapabilityList.empty());
}

HWTEST_F(FfiUtilTest, EncodeHostGetInitKeyNegotiationInput_001, TestSize.Level0)
{
    MockGuard guard;
    HostGetInitKeyNegotiationInput input;
    input.requestId = 111;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.selectedProtocolId = ProtocolId::VERSION_2;

    HostGetInitKeyNegotiationInputFfi ffi = {};
    EncodeHostGetInitKeyNegotiationInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 111U);
    EXPECT_EQ(ffi.selectedProtocolId, 2U);
}

HWTEST_F(FfiUtilTest, DecodeHostGetInitKeyNegotiationOutput_001, TestSize.Level0)
{
    MockGuard guard;
    HostGetInitKeyNegotiationOutputFfi ffi = {};
    ffi.secMessage.len = 3;
    ffi.secMessage.data[0] = UINT8_0XAA;
    ffi.secMessage.data[1] = UINT8_0XBB;
    ffi.secMessage.data[2] = UINT8_0XCC;

    HostGetInitKeyNegotiationOutput output;
    EXPECT_TRUE(DecodeHostGetInitKeyNegotiationOutput(ffi, output));
    EXPECT_EQ(output.secMessage.size(), 3U);
}

HWTEST_F(FfiUtilTest, EncodeHostBeginAddCompanionInput_001, TestSize.Level0)
{
    MockGuard guard;
    HostBeginAddCompanionInput input;
    input.requestId = INT32_222;
    input.scheduleId = INT32_333;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.hostDeviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    input.hostDeviceKey.deviceUserId = 100;
    input.hostDeviceKey.deviceId = "host-device";
    input.companionDeviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    input.companionDeviceKey.deviceUserId = INT32_200;
    input.companionDeviceKey.deviceId = "companion-device";
    input.fwkMessage = { UINT8_0X11, UINT8_0X22 };
    input.secMessage = { UINT8_0X33, UINT8_0X44 };

    HostBeginAddCompanionInputFfi ffi = {};
    EncodeHostBeginAddCompanionInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 222U);
    EXPECT_EQ(ffi.scheduleId, 333U);
}

HWTEST_F(FfiUtilTest, DecodeHostBeginAddCompanionOutput_001, TestSize.Level0)
{
    MockGuard guard;
    HostBeginAddCompanionOutputFfi ffi = {};
    ffi.secMessage.len = 2;
    ffi.secMessage.data[0] = UINT8_0XDD;
    ffi.secMessage.data[1] = UINT8_0XEE;
    ffi.selectedAlgorithms.len = 1;
    ffi.selectedAlgorithms.data[0].kaAlgorithm = 1;
    ffi.selectedAlgorithms.data[0].kdfAlgorithm = 2;
    ffi.selectedAlgorithms.data[0].aeadAlgorithm = 3;
    ffi.selectedAlgorithms.data[0].macAlgorithm = 4;

    HostBeginAddCompanionOutput output;
    EXPECT_TRUE(DecodeHostBeginAddCompanionOutput(ffi, output));
    EXPECT_EQ(output.secMessage.size(), 2U);
    ASSERT_EQ(output.selectedAlgorithmsList.size(), 1U);
    EXPECT_EQ(output.selectedAlgorithmsList[0].kaAlgorithm, 1U);
    EXPECT_EQ(output.selectedAlgorithmsList[0].kdfAlgorithm, 2U);
    EXPECT_EQ(output.selectedAlgorithmsList[0].aeadAlgorithm, 3U);
    EXPECT_EQ(output.selectedAlgorithmsList[0].macAlgorithm, 4U);
}

HWTEST_F(FfiUtilTest, DecodeHostBeginAddCompanionOutput_002, TestSize.Level0)
{
    MockGuard guard;
    HostBeginAddCompanionOutputFfi ffi = {};
    ffi.selectedAlgorithms.len = MAX_PROCESSOR_NUM_PER_DEVICE_FFI + 1;

    HostBeginAddCompanionOutput output;
    EXPECT_FALSE(DecodeHostBeginAddCompanionOutput(ffi, output));
}

HWTEST_F(FfiUtilTest, EncodeHostEndAddCompanionInput_001, TestSize.Level0)
{
    MockGuard guard;
    HostEndAddCompanionInput input;
    input.requestId = INT32_444;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.companionStatus.enrolledProtocolId = ProtocolId::VERSION_1;
    input.companionStatus.templateId = INT32_555;
    input.companionStatus.hostUserKey.userId = INT32_666;
    input.supportedBusinessIds = { static_cast<BusinessId>(1), static_cast<BusinessId>(2) };
    input.secMessage = { UINT8_0X55, UINT8_0X66 };

    HostEndAddCompanionInputFfi ffi = {};
    EncodeHostEndAddCompanionInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 444U);
    EXPECT_EQ(ffi.companionStatus.enrolledProtocolId, 1U);
    EXPECT_EQ(ffi.supportedBusinessIds.len, 2U);
}

HWTEST_F(FfiUtilTest, DecodeHostEndAddCompanionOutput_001, TestSize.Level0)
{
    MockGuard guard;
    HostEndAddCompanionOutputFfi ffi = {};
    ffi.templateId = 777;
    ffi.tokenAuthAtl = ATL1;
    ffi.maxAtl = ATL4;
    ffi.fwkResultMessage.len = 2;
    ffi.fwkResultMessage.data[0] = UINT8_0X77;
    ffi.fwkResultMessage.data[1] = UINT8_0X88;
    ffi.enrolledCapabilityList.len = 2;
    ffi.enrolledCapabilityList.data[0] = 1;
    ffi.enrolledCapabilityList.data[1] = 2;

    HostEndAddCompanionOutput output;
    EXPECT_TRUE(DecodeHostEndAddCompanionOutput(ffi, output));
    EXPECT_EQ(output.templateId, 777U);
    EXPECT_EQ(output.tokenAuthAtl, ATL1);
    EXPECT_EQ(output.maxAtl, ATL4);
    EXPECT_EQ(output.fwkResultMessage.size(), 2U);
    EXPECT_EQ(output.enrolledCapabilityList, (std::vector<uint16_t> { 1, 2 }));
}

HWTEST_F(FfiUtilTest, EncodeHostPreIssueTokenInput_001, TestSize.Level0)
{
    MockGuard guard;
    HostPreIssueTokenInput input;
    input.requestId = 888;
    input.templateId = 999;
    input.fwkUnlockMessage = { UINT8_0X99, UINT8_0XAA };

    HostPreIssueTokenInputFfi ffi = {};
    EncodeHostPreIssueTokenInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 888U);
    EXPECT_EQ(ffi.templateId, 999U);
}

HWTEST_F(FfiUtilTest, DecodeHostPreIssueTokenOutput_001, TestSize.Level0)
{
    MockGuard guard;
    HostPreIssueTokenOutputFfi ffi = {};
    ffi.secMessage.len = 3;
    ffi.secMessage.data[0] = UINT8_0XBB;
    ffi.secMessage.data[1] = UINT8_0XCC;
    ffi.secMessage.data[2] = UINT8_0XDD;

    HostPreIssueTokenOutput output;
    EXPECT_TRUE(DecodeHostPreIssueTokenOutput(ffi, output));
    EXPECT_EQ(output.secMessage.size(), 3U);
}

HWTEST_F(FfiUtilTest, EncodeHostBeginIssueTokenInput_001, TestSize.Level0)
{
    MockGuard guard;
    HostBeginIssueTokenInput input;
    input.requestId = 1000;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.secMessage = { UINT8_0XEE, UINT8_0XFF };

    HostBeginIssueTokenInputFfi ffi = {};
    EncodeHostBeginIssueTokenInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 1000U);
}

HWTEST_F(FfiUtilTest, DecodeHostBeginIssueTokenOutput_001, TestSize.Level0)
{
    MockGuard guard;
    HostBeginIssueTokenOutputFfi ffi = {};
    ffi.secMessage.len = 4;
    for (uint32_t i = 0; i < 4; ++i) {
        ffi.secMessage.data[i] = static_cast<uint8_t>(i);
    }

    HostBeginIssueTokenOutput output;
    EXPECT_TRUE(DecodeHostBeginIssueTokenOutput(ffi, output));
    EXPECT_EQ(output.secMessage.size(), 4U);
}

HWTEST_F(FfiUtilTest, EncodeHostEndIssueTokenInput_001, TestSize.Level0)
{
    MockGuard guard;
    HostEndIssueTokenInput input;
    input.requestId = 1111;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.secMessage = { UINT8_0X12, UINT8_0X34 };

    HostEndIssueTokenInputFfi ffi = {};
    EncodeHostEndIssueTokenInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 1111U);
}

HWTEST_F(FfiUtilTest, DecodeHostEndIssueTokenOutput_001, TestSize.Level0)
{
    MockGuard guard;
    HostEndIssueTokenOutputFfi ffi = {};
    ffi.atl = 12345;

    Atl atl;
    EXPECT_TRUE(DecodeHostEndIssueTokenOutput(ffi, atl));
    EXPECT_EQ(atl, 12345);
}

HWTEST_F(FfiUtilTest, EncodeHostBeginTokenAuthInput_001, TestSize.Level0)
{
    MockGuard guard;
    HostBeginTokenAuthInput input;
    input.requestId = INT32_2222;
    input.scheduleId = INT32_3333;
    input.templateId = INT32_4444;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.fwkMessage = { UINT8_0X56, UINT8_0X78 };
    input.isDeviceSelected = true;

    HostBeginTokenAuthInputFfi ffi = {};
    EncodeHostBeginTokenAuthInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 2222U);
    EXPECT_EQ(ffi.scheduleId, 3333U);
    EXPECT_EQ(ffi.templateId, 4444U);
    EXPECT_EQ(ffi.secureProtocolId, static_cast<uint16_t>(SecureProtocolId::DEFAULT));
    EXPECT_TRUE(ffi.isDeviceSelected);
}

HWTEST_F(FfiUtilTest, DecodeHostBeginTokenAuthOutput_001, TestSize.Level0)
{
    MockGuard guard;
    HostBeginTokenAuthOutputFfi ffi = {};
    ffi.secMessage.len = 2;
    ffi.secMessage.data[0] = UINT8_0X9A;
    ffi.secMessage.data[1] = UINT8_0XBC;

    HostBeginTokenAuthOutput output;
    EXPECT_TRUE(DecodeHostBeginTokenAuthOutput(ffi, output));
    EXPECT_EQ(output.secMessage.size(), 2U);
}

HWTEST_F(FfiUtilTest, EncodeHostEndTokenAuthInput_001, TestSize.Level0)
{
    MockGuard guard;
    HostEndTokenAuthInput input;
    input.requestId = INT32_5555;
    input.templateId = INT32_6666;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.secMessage = { UINT8_0XDE, UINT8_0XF0 };

    HostEndTokenAuthInputFfi ffi = {};
    EncodeHostEndTokenAuthInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 5555U);
    EXPECT_EQ(ffi.templateId, 6666U);
}

HWTEST_F(FfiUtilTest, DecodeHostEndTokenAuthOutput_001, TestSize.Level0)
{
    MockGuard guard;
    HostEndTokenAuthOutputFfi ffi = {};
    ffi.fwkResultMessage.len = 3;
    ffi.fwkResultMessage.data[0] = UINT8_0X12;
    ffi.fwkResultMessage.data[1] = UINT8_0X34;
    ffi.fwkResultMessage.data[2] = UINT8_0X56;

    HostEndTokenAuthOutput output;
    EXPECT_TRUE(DecodeHostEndTokenAuthOutput(ffi, output));
    EXPECT_EQ(output.fwkResultMessage.size(), 3U);
}

HWTEST_F(FfiUtilTest, EncodeHostUpdateCompanionStatusInput_001, TestSize.Level0)
{
    MockGuard guard;
    HostUpdateCompanionStatusInput input;
    input.templateId = INT32_7777;
    input.companionDeviceModelInfo = "TestModel";
    input.companionDeviceName = "TestDevice";
    input.companionDeviceUserName = "TestUser";
    input.supportedBusinessIds = { static_cast<BusinessId>(1), static_cast<BusinessId>(2), static_cast<BusinessId>(3) };
    input.companionDeviceSubProfileName = "test_sub_profile";

    HostUpdateCompanionStatusInputFfi ffi = {};
    EncodeHostUpdateCompanionStatusInput(input, ffi);
    EXPECT_EQ(ffi.templateId, 7777U);
    EXPECT_EQ(ffi.supportedBusinessIds.len, 3U);
    EXPECT_EQ(std::string(reinterpret_cast<const char *>(ffi.deviceSubProfileName.data), ffi.deviceSubProfileName.len),
        input.companionDeviceSubProfileName);
}

HWTEST_F(FfiUtilTest, EncodeHostUpdateCompanionStatusInput_002, TestSize.Level0)
{
    MockGuard guard;
    HostUpdateCompanionStatusInput input;
    input.templateId = 1;
    input.companionDeviceName = std::string(MAX_DATA_LEN_1024 + 1, 'A');

    HostUpdateCompanionStatusInputFfi ffi = {};
    ASSERT_NO_THROW(EncodeHostUpdateCompanionStatusInput(input, ffi));
}

HWTEST_F(FfiUtilTest, EncodeHostUpdateCompanionEnabledBusinessIdsInput_001, TestSize.Level0)
{
    MockGuard guard;
    HostUpdateCompanionEnabledBusinessIdsInput input;
    input.templateId = INT32_8888;
    input.enabledBusinessIds = { static_cast<BusinessId>(1), static_cast<BusinessId>(2), static_cast<BusinessId>(3),
        static_cast<BusinessId>(4) };

    HostUpdateCompanionEnabledBusinessIdsInputFfi ffi = {};
    EncodeHostUpdateCompanionEnabledBusinessIdsInput(input, ffi);
    EXPECT_EQ(ffi.templateId, 8888U);
    EXPECT_EQ(ffi.enabledBusinessIds.len, 4U);
}

HWTEST_F(FfiUtilTest, EncodeHostBeginDelegateAuthInput_001, TestSize.Level0)
{
    MockGuard guard;
    HostBeginDelegateAuthInput input;
    input.requestId = INT32_9999;
    input.scheduleId = 10000;
    input.templateId = 11000;
    input.fwkMessage = { UINT8_0X78, UINT8_0X9A };

    HostBeginDelegateAuthInputFfi ffi = {};
    EncodeHostBeginDelegateAuthInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 9999U);
    EXPECT_EQ(ffi.scheduleId, 10000U);
    EXPECT_EQ(ffi.templateId, 11000U);
}

HWTEST_F(FfiUtilTest, DecodeHostBeginDelegateAuthOutput_001, TestSize.Level0)
{
    MockGuard guard;
    HostBeginDelegateAuthOutputFfi ffi = {};
    ffi.secMessage.len = 2;
    ffi.secMessage.data[0] = UINT8_0XBC;
    ffi.secMessage.data[1] = UINT8_0XDE;

    HostBeginDelegateAuthOutput output;
    EXPECT_TRUE(DecodeHostBeginDelegateAuthOutput(ffi, output));
    EXPECT_EQ(output.secMessage.size(), 2U);
}

HWTEST_F(FfiUtilTest, EncodeHostEndDelegateAuthInput_001, TestSize.Level0)
{
    MockGuard guard;
    HostEndDelegateAuthInput input;
    input.requestId = 12000;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.secMessage = { UINT8_0XF0, UINT8_0X12 };

    HostEndDelegateAuthInputFfi ffi = {};
    EncodeHostEndDelegateAuthInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 12000U);
}

HWTEST_F(FfiUtilTest, DecodeHostEndDelegateAuthOutput_001, TestSize.Level0)
{
    MockGuard guard;
    HostEndDelegateAuthOutputFfi ffi = {};
    ffi.authType = 2;
    ffi.atl = INT32_54321;
    ffi.fwkResultMessage.len = 3;
    ffi.fwkResultMessage.data[0] = UINT8_0X34;
    ffi.fwkResultMessage.data[1] = UINT8_0X56;
    ffi.fwkResultMessage.data[2] = UINT8_0X78;

    HostEndDelegateAuthOutput output;
    EXPECT_TRUE(DecodeHostEndDelegateAuthOutput(ffi, output));
    EXPECT_EQ(output.atl, INT32_54321);
    EXPECT_EQ(output.fwkResultMessage.size(), 3U);
}

HWTEST_F(FfiUtilTest, EncodeHostPreObtainTokenInput_001, TestSize.Level0)
{
    MockGuard guard;
    HostPreObtainTokenInput input;
    input.requestId = 13000;
    input.templateId = 14000;
    input.secureProtocolId = SecureProtocolId::DEFAULT;

    HostPreObtainTokenInputFfi ffi = {};
    EncodeHostPreObtainTokenInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 13000U);
    EXPECT_EQ(ffi.templateId, 14000U);
}

HWTEST_F(FfiUtilTest, DecodeHostPreObtainTokenOutput_001, TestSize.Level0)
{
    MockGuard guard;
    HostPreObtainTokenOutputFfi ffi = {};
    ffi.secMessage.len = 4;
    ffi.secMessage.data[0] = UINT8_0X9A;
    ffi.secMessage.data[1] = UINT8_0XBC;
    ffi.secMessage.data[2] = UINT8_0XDE;
    ffi.secMessage.data[3] = UINT8_0XF0;

    std::vector<uint8_t> reply;
    EXPECT_TRUE(DecodeHostPreObtainTokenOutput(ffi, reply));
    EXPECT_EQ(reply.size(), 4U);
}

HWTEST_F(FfiUtilTest, EncodeHostProcessObtainTokenInput_001, TestSize.Level0)
{
    MockGuard guard;
    HostProcessObtainTokenInput input;
    input.requestId = 15000;
    input.templateId = 16000;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.secMessage = { UINT8_0X12, UINT8_0X34, UINT8_0X56 };
    input.atl = INT32_999;

    HostProcessObtainTokenInputFfi ffi = {};
    EncodeHostProcessObtainTokenInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 15000U);
    EXPECT_EQ(ffi.templateId, 16000U);
    EXPECT_EQ(ffi.atl, INT32_999);
}

HWTEST_F(FfiUtilTest, DecodeHostProcessObtainTokenOutput_001, TestSize.Level0)
{
    MockGuard guard;
    HostProcessObtainTokenOutputFfi ffi = {};
    ffi.atl = INT32_99999;
    ffi.secMessage.len = 2;
    ffi.secMessage.data[0] = UINT8_0X78;
    ffi.secMessage.data[1] = UINT8_0X9A;

    std::vector<uint8_t> reply;
    Atl atl;
    EXPECT_TRUE(DecodeHostProcessObtainTokenOutput(ffi, reply, atl));
    EXPECT_EQ(atl, INT32_99999);
    EXPECT_EQ(reply.size(), 2U);
}

HWTEST_F(FfiUtilTest, DecodeCompanionProcessCheckOutput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionProcessCheckOutputFfi ffi = {};
    ffi.secMessage.len = 3;
    ffi.secMessage.data[0] = UINT8_0XAA;
    ffi.secMessage.data[1] = UINT8_0XBB;
    ffi.secMessage.data[2] = UINT8_0XCC;

    CompanionProcessCheckOutput output;
    EXPECT_TRUE(DecodeCompanionProcessCheckOutput(ffi, output));
    EXPECT_EQ(output.secMessage.size(), 3U);
}

HWTEST_F(FfiUtilTest, EncodeCompanionInitKeyNegotiationInput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionInitKeyNegotiationInput input;
    input.requestId = 17000;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.companionSupportedProtocolIdList = { 1 };
    input.companionCapabilityList = { 1, 2, 3 };
    input.hostDeviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    input.hostDeviceKey.deviceUserId = 100;
    input.hostDeviceKey.deviceId = "host";
    input.companionDeviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    input.companionDeviceKey.deviceUserId = INT32_200;
    input.companionDeviceKey.deviceId = "companion";
    input.secMessage = { UINT8_0XDD, UINT8_0XEE };

    CompanionInitKeyNegotiationInputFfi ffi = {};
    EncodeCompanionInitKeyNegotiationInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 17000U);
    EXPECT_EQ(ffi.companionSupportedProtocolIdList.len, 1U);
    EXPECT_EQ(ffi.companionCapabilityList.len, 3U);
}

HWTEST_F(FfiUtilTest, DecodeCompanionInitKeyNegotiationOutput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionInitKeyNegotiationOutputFfi ffi = {};
    ffi.secMessage.len = 2;
    ffi.secMessage.data[0] = UINT8_0XFF;
    ffi.secMessage.data[1] = UINT8_0X00;
    ffi.selectedAlgorithms.kaAlgorithm = 1;
    ffi.selectedAlgorithms.kdfAlgorithm = 2;
    ffi.selectedAlgorithms.aeadAlgorithm = 3;
    ffi.selectedAlgorithms.macAlgorithm = 4;

    CompanionInitKeyNegotiationOutput output;
    EXPECT_TRUE(DecodeCompanionInitKeyNegotiationOutput(ffi, output));
    EXPECT_EQ(output.secMessage.size(), 2U);
    EXPECT_EQ(output.selectedAlgorithms.kaAlgorithm, 1U);
    EXPECT_EQ(output.selectedAlgorithms.kdfAlgorithm, 2U);
    EXPECT_EQ(output.selectedAlgorithms.aeadAlgorithm, 3U);
    EXPECT_EQ(output.selectedAlgorithms.macAlgorithm, 4U);
}

HWTEST_F(FfiUtilTest, EncodeCompanionBeginAddHostBindingInput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionBeginAddHostBindingInput input;
    input.requestId = 18000;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.secMessage = { UINT8_0X11, UINT8_0X22 };

    CompanionBeginAddHostBindingInputFfi ffi = {};
    EncodeCompanionBeginAddHostBindingInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 18000U);
}

HWTEST_F(FfiUtilTest, DecodeCompanionBeginAddHostBindingOutput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionBeginAddHostBindingOutputFfi ffi = {};
    ffi.replacedBindingId = INT32_123;
    ffi.hostBindingStatus.bindingId = INT32_123;
    ffi.hostBindingStatus.companionUserKey.userId = INT32_456;
    ffi.hostBindingStatus.isTokenValid = 1;
    ffi.hostBindingStatus.hostDeviceKey.deviceIdType = 1;
    ffi.hostBindingStatus.hostDeviceKey.userId = INT32_999;
    ffi.hostBindingStatus.hostDeviceKey.deviceId.len = 0;
    ffi.hostBindingStatus.companionUserKey.subProfileId = -1;
    ffi.secMessage.len = 2;
    ffi.secMessage.data[0] = UINT8_0X33;
    ffi.secMessage.data[1] = UINT8_0X44;

    CompanionBeginAddHostBindingOutput output;
    EXPECT_TRUE(DecodeCompanionBeginAddHostBindingOutput(ffi, output));
    EXPECT_EQ(output.secMessage.size(), 2U);
    EXPECT_TRUE(output.replacedBindingId.has_value());
    EXPECT_EQ(output.replacedBindingId.value(), 123U);
}

HWTEST_F(FfiUtilTest, DecodeCompanionBeginAddHostBindingOutput_002, TestSize.Level0)
{
    MockGuard guard;
    CompanionBeginAddHostBindingOutputFfi ffi = {};
    ffi.replacedBindingId = 0;
    ffi.hostBindingStatus.bindingId = INT32_555;
    ffi.hostBindingStatus.companionUserKey.userId = INT32_666;
    ffi.hostBindingStatus.isTokenValid = 0;
    ffi.hostBindingStatus.hostDeviceKey.deviceIdType = 1;
    ffi.hostBindingStatus.hostDeviceKey.userId = 777;
    ffi.hostBindingStatus.hostDeviceKey.deviceId.len = 0;
    ffi.hostBindingStatus.companionUserKey.subProfileId = -1;
    ffi.secMessage.len = 0;

    CompanionBeginAddHostBindingOutput output;
    EXPECT_TRUE(DecodeCompanionBeginAddHostBindingOutput(ffi, output));
    EXPECT_FALSE(output.replacedBindingId.has_value());
}

HWTEST_F(FfiUtilTest, EncodeCompanionEndAddHostBindingInput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionEndAddHostBindingInput input;
    input.requestId = 19000;
    input.resultCode = ResultCode::SUCCESS;

    CompanionEndAddHostBindingInputFfi ffi = {};
    EncodeCompanionEndAddHostBindingInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 19000U);
}

HWTEST_F(FfiUtilTest, DecodeCompanionEndAddHostBindingOutput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionEndAddHostBindingOutputFfi ffi = {};
    ffi.atl = 0;
    ffi.esl = 0;

    CompanionEndAddHostBindingOutput output;
    EXPECT_TRUE(DecodeCompanionEndAddHostBindingOutput(ffi, output));
}

HWTEST_F(FfiUtilTest, EncodeCompanionPreIssueTokenInput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionPreIssueTokenInput input;
    input.requestId = INT32_20000;
    input.bindingId = INT32_21000;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.secMessage = { UINT8_0X55, UINT8_0X66 };
    input.bindingSignatureProof.challenge = { UINT8_0X11, UINT8_0X12 };
    input.bindingSignatureProof.signature = { UINT8_0X22 };

    CompanionPreIssueTokenInputFfi ffi = {};
    EXPECT_TRUE(EncodeCompanionPreIssueTokenInput(input, ffi));
    EXPECT_EQ(ffi.requestId, 20000U);
    EXPECT_EQ(ffi.bindingId, 21000U);
    EXPECT_EQ(ffi.bindingSignatureProof.challenge.len, 2U);
    EXPECT_EQ(ffi.bindingSignatureProof.challenge.data[0], UINT8_0X11);
    EXPECT_EQ(ffi.bindingSignatureProof.signature.len, 1U);
    EXPECT_EQ(ffi.bindingSignatureProof.signature.data[0], UINT8_0X22);
}

HWTEST_F(FfiUtilTest, DecodeCompanionPreIssueTokenOutput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionPreIssueTokenOutputFfi ffi = {};
    ffi.secMessage.len = 3;
    ffi.secMessage.data[0] = UINT8_0X77;
    ffi.secMessage.data[1] = UINT8_0X88;
    ffi.secMessage.data[2] = UINT8_0X99;

    CompanionPreIssueTokenOutput output;
    EXPECT_TRUE(DecodeCompanionPreIssueTokenOutput(ffi, output));
    EXPECT_EQ(output.secMessage.size(), 3U);
}

HWTEST_F(FfiUtilTest, EncodeCompanionProcessIssueTokenInput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionProcessIssueTokenInput input;
    input.requestId = INT32_22000;
    input.bindingId = INT32_26000;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.secMessage = { UINT8_0XAA, UINT8_0XBB };

    CompanionProcessIssueTokenInputFfi ffi = {};
    EncodeCompanionProcessIssueTokenInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 22000U);
    EXPECT_EQ(ffi.bindingId, 26000U);
}

HWTEST_F(FfiUtilTest, DecodeCompanionProcessIssueTokenOutput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionProcessIssueTokenOutputFfi ffi = {};
    ffi.atl = 0;
    ffi.secMessage.len = 2;
    ffi.secMessage.data[0] = UINT8_0XCC;
    ffi.secMessage.data[1] = UINT8_0XDD;

    CompanionProcessIssueTokenOutput output;
    EXPECT_TRUE(DecodeCompanionProcessIssueTokenOutput(ffi, output));
    EXPECT_EQ(output.secMessage.size(), 2U);
}

HWTEST_F(FfiUtilTest, EncodeCompanionProcessTokenAuthInput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionProcessTokenAuthInput input;
    input.bindingId = INT32_23000;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.secMessage = { UINT8_0XEE, UINT8_0XFF };

    CompanionProcessTokenAuthInputFfi ffi = {};
    EncodeCompanionProcessTokenAuthInput(input, ffi);
    EXPECT_EQ(ffi.bindingId, 23000U);
}

HWTEST_F(FfiUtilTest, DecodeCompanionProcessTokenAuthOutput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionProcessTokenAuthOutputFfi ffi = {};
    ffi.secMessage.len = 4;
    for (uint32_t i = 0; i < 4; ++i) {
        ffi.secMessage.data[i] = static_cast<uint8_t>(i + 10);
    }

    CompanionProcessTokenAuthOutput output;
    EXPECT_TRUE(DecodeCompanionProcessTokenAuthOutput(ffi, output));
    EXPECT_EQ(output.secMessage.size(), 4U);
}

HWTEST_F(FfiUtilTest, EncodeCompanionBeginDelegateAuthInput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionBeginDelegateAuthInput input;
    input.requestId = INT32_24000;
    input.bindingId = INT32_25000;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.secMessage = { UINT8_0X00, UINT8_0X11 };

    CompanionBeginDelegateAuthInputFfi ffi = {};
    EncodeCompanionBeginDelegateAuthInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 24000U);
    EXPECT_EQ(ffi.bindingId, 25000U);
}

HWTEST_F(FfiUtilTest, DecodeCompanionBeginDelegateAuthOutput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionBeginDelegateAuthOutputFfi ffi = {};
    ffi.challenge = 88888;
    ffi.atl = 77777;

    CompanionBeginDelegateAuthOutput output;
    EXPECT_TRUE(DecodeCompanionBeginDelegateAuthOutput(ffi, output));
    EXPECT_EQ(output.challenge, 88888U);
    EXPECT_EQ(output.atl, 77777);
}

HWTEST_F(FfiUtilTest, DecodeCompanionEndDelegateAuthOutput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionEndDelegateAuthOutputFfi ffi = {};
    ffi.authType = 1;
    ffi.atl = 0;
    ffi.secMessage.len = 3;
    ffi.secMessage.data[0] = UINT8_0X22;
    ffi.secMessage.data[1] = UINT8_0X33;
    ffi.secMessage.data[2] = UINT8_0X44;

    CompanionEndDelegateAuthOutput output;
    EXPECT_TRUE(DecodeCompanionEndDelegateAuthOutput(ffi, output));
    EXPECT_EQ(output.secMessage.size(), 3U);
}

HWTEST_F(FfiUtilTest, EncodeCompanionBeginObtainTokenInput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionBeginObtainTokenInput input;
    input.requestId = INT32_26000;
    input.bindingId = INT32_27000;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.fwkUnlockMessage = { UINT8_0X55, UINT8_0X66 };
    input.secMessage = { UINT8_0X77, UINT8_0X88 };

    CompanionBeginObtainTokenInputFfi ffi = {};
    EncodeCompanionBeginObtainTokenInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 26000U);
    EXPECT_EQ(ffi.bindingId, 27000U);
}

HWTEST_F(FfiUtilTest, DecodeCompanionBeginObtainTokenOutput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionBeginObtainTokenOutputFfi ffi = {};
    ffi.atl = 0;
    ffi.secMessage.len = 5;
    for (uint32_t i = 0; i < 5; ++i) {
        ffi.secMessage.data[i] = static_cast<uint8_t>(i * 2);
    }

    std::vector<uint8_t> reply;
    int32_t atl;
    EXPECT_TRUE(DecodeCompanionBeginObtainTokenOutput(ffi, reply, atl));
    EXPECT_EQ(reply.size(), 5U);
}

HWTEST_F(FfiUtilTest, EncodeCompanionEndObtainTokenInput_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionEndObtainTokenInput input;
    input.requestId = INT32_28000;
    input.secureProtocolId = SecureProtocolId::DEFAULT;
    input.secMessage = { UINT8_0X99, UINT8_0XAA, UINT8_0XBB };

    CompanionEndObtainTokenInputFfi ffi = {};
    EncodeCompanionEndObtainTokenInput(input, ffi);
    EXPECT_EQ(ffi.requestId, 28000U);
}

HWTEST_F(FfiUtilTest, DecodePersistedCompanionStatusList_001, TestSize.Level0)
{
    MockGuard guard;
    CompanionStatusArrayFfi ffi = {};
    ffi.len = 2;

    ffi.data[0].templateId = 111;
    ffi.data[0].hostUserKey.userId = INT32_222;
    ffi.data[0].enabledBusinessIds.len = 0;
    ffi.data[0].companionDeviceKey.deviceId.len = 0;
    ffi.data[0].deviceModelInfo.len = 0;
    ffi.data[0].deviceUserName.len = 0;
    ffi.data[0].deviceName.len = 0;

    ffi.data[1].templateId = INT32_333;
    ffi.data[1].hostUserKey.userId = INT32_444;
    ffi.data[1].enabledBusinessIds.len = 0;
    ffi.data[1].companionDeviceKey.deviceId.len = 0;
    ffi.data[1].deviceModelInfo.len = 0;
    ffi.data[1].deviceUserName.len = 0;
    ffi.data[1].deviceName.len = 0;

    std::vector<PersistedCompanionStatus> list;
    EXPECT_TRUE(DecodePersistedCompanionStatusList(ffi, list));
    EXPECT_EQ(list.size(), 2U);
    EXPECT_EQ(list[0].templateId, 111U);
    EXPECT_EQ(list[1].templateId, 333U);
}

HWTEST_F(FfiUtilTest, DecodePersistedHostBindingStatusList_001, TestSize.Level0)
{
    MockGuard guard;
    HostBindingStatusArrayFfi ffi = {};
    ffi.len = 2;

    ffi.data[0].bindingId = INT32_555;
    ffi.data[0].companionUserKey.userId = INT32_666;
    ffi.data[0].isTokenValid = 1;
    ffi.data[0].hostDeviceKey.deviceIdType = 1;
    ffi.data[0].hostDeviceKey.userId = 777;
    ffi.data[0].hostDeviceKey.deviceId.len = 0;
    ffi.data[0].companionUserKey.subProfileId = -1;

    ffi.data[1].bindingId = 888;
    ffi.data[1].companionUserKey.userId = 999;
    ffi.data[1].isTokenValid = 0;
    ffi.data[1].hostDeviceKey.deviceIdType = 1;
    ffi.data[1].hostDeviceKey.userId = 1000;
    ffi.data[1].hostDeviceKey.deviceId.len = 0;
    ffi.data[1].companionUserKey.subProfileId = -1;

    std::vector<PersistedHostBindingStatus> list;
    EXPECT_TRUE(DecodePersistedHostBindingStatusList(ffi, list));
    EXPECT_EQ(list.size(), 2U);
    EXPECT_EQ(list[0].bindingId, 555U);
    EXPECT_EQ(list[1].bindingId, 888U);
}

HWTEST_F(FfiUtilTest, PersistedCompanionStatusRoundtripKeepsEnrolledParameters, TestSize.Level1)
{
    MockGuard guard;
    PersistedCompanionStatus status;
    status.templateId = INT32_123;
    status.enrolledProtocolId = ProtocolId::VERSION_1;

    PersistedCompanionStatusFfi ffi = {};
    ASSERT_TRUE(EncodePersistedCompanionStatus(status, ffi));
    EXPECT_EQ(ffi.enrolledProtocolId, static_cast<uint16_t>(ProtocolId::VERSION_1));

    PersistedCompanionStatus decoded;
    ASSERT_TRUE(DecodePersistedCompanionStatus(ffi, decoded));
    EXPECT_EQ(decoded.enrolledProtocolId, ProtocolId::VERSION_1);
}

HWTEST_F(FfiUtilTest, DecodePersistedHostBindingStatusKeepsEnrolledParameters, TestSize.Level1)
{
    MockGuard guard;
    PersistedHostBindingStatusFfi ffi = {};
    ffi.bindingId = INT32_123;
    ffi.isTokenValid = true;
    ffi.enrolledProtocolId = static_cast<uint16_t>(ProtocolId::VERSION_1);

    PersistedHostBindingStatus status;
    ASSERT_TRUE(DecodePersistedHostBindingStatus(ffi, status));
    EXPECT_EQ(status.enrolledProtocolId, ProtocolId::VERSION_1);
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
