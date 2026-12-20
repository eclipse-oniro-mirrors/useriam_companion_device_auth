/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <gtest/gtest.h>

#include "subscription_util.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {

constexpr int32_t TEST_ATL2 = 20000;
constexpr int32_t TEST_ATL3 = 30000;

CompanionStatus MakeStatus(uint64_t lastCheckTime)
{
    CompanionStatus status;
    status.companionDeviceStatus.lastSyncTimeMs = lastCheckTime;
    return status;
}

} // namespace

class SubscriptionUtilTest : public Test {};

// isConfirmed is true at the boundary: the device synced exactly when manage mode began.
HWTEST_F(SubscriptionUtilTest, ConvertToIpcTemplateStatus_ConfirmedAtBoundary, TestSize.Level0)
{
    auto status = MakeStatus(100);
    std::optional<SteadyTimeMs> subscribeTimeMs = 100;
    auto ipcStatus = ConvertToIpcTemplateStatus(status, subscribeTimeMs);
    EXPECT_TRUE(ipcStatus.isConfirmed);
}

// isConfirmed is true when the device synced after manage mode began.
HWTEST_F(SubscriptionUtilTest, ConvertToIpcTemplateStatus_ConfirmedAfterSubscribe, TestSize.Level0)
{
    auto status = MakeStatus(200);
    std::optional<SteadyTimeMs> subscribeTimeMs = 100;
    auto ipcStatus = ConvertToIpcTemplateStatus(status, subscribeTimeMs);
    EXPECT_TRUE(ipcStatus.isConfirmed);
}

// isConfirmed is false when the last sync predates manage mode (stale status).
HWTEST_F(SubscriptionUtilTest, ConvertToIpcTemplateStatus_NotConfirmedBeforeSubscribe, TestSize.Level0)
{
    auto status = MakeStatus(50);
    std::optional<SteadyTimeMs> subscribeTimeMs = 100;
    auto ipcStatus = ConvertToIpcTemplateStatus(status, subscribeTimeMs);
    EXPECT_FALSE(ipcStatus.isConfirmed);
}

// isConfirmed is false outside manage mode, regardless of sync time.
HWTEST_F(SubscriptionUtilTest, ConvertToIpcTemplateStatus_NotConfirmedWithoutManageSubscribe, TestSize.Level0)
{
    auto status = MakeStatus(200);
    std::optional<SteadyTimeMs> subscribeTimeMs = std::nullopt;
    auto ipcStatus = ConvertToIpcTemplateStatus(status, subscribeTimeMs);
    EXPECT_FALSE(ipcStatus.isConfirmed);
}

// tokenAuthAtl is carried to the IPC status when a token is currently issued and auth maintain is active.
HWTEST_F(SubscriptionUtilTest, ConvertToIpcTemplateStatus_AtlPresent, TestSize.Level0)
{
    auto status = MakeStatus(100);
    status.companionDeviceStatus.isAuthMaintainActive = true;
    status.tokenAuthAtl = TEST_ATL2;
    auto ipcStatus = ConvertToIpcTemplateStatus(status, std::nullopt);
    EXPECT_TRUE(ipcStatus.hasAuthTrustLevel);
    EXPECT_EQ(ipcStatus.authTrustLevel, TEST_ATL2);
}

// The gate keys on field presence, not the boolean: while the token is still held during the
// auth-maintain-inactive grace window, the ATL remains reported until the token is revoked.
HWTEST_F(SubscriptionUtilTest, ConvertToIpcTemplateStatus_AtlHeldWhileMaintainInactive, TestSize.Level0)
{
    auto status = MakeStatus(100);
    status.companionDeviceStatus.isAuthMaintainActive = false;
    status.tokenAuthAtl = TEST_ATL2;
    auto ipcStatus = ConvertToIpcTemplateStatus(status, std::nullopt);
    EXPECT_TRUE(ipcStatus.hasAuthTrustLevel);
    EXPECT_EQ(ipcStatus.authTrustLevel, TEST_ATL2);
}

// An unknown auth-maintain state (field absent) suppresses the ATL even though one is issued.
HWTEST_F(SubscriptionUtilTest, ConvertToIpcTemplateStatus_AtlSuppressedWhenMaintainUnknown, TestSize.Level0)
{
    auto status = MakeStatus(100);
    status.tokenAuthAtl = TEST_ATL2;
    auto ipcStatus = ConvertToIpcTemplateStatus(status, std::nullopt);
    EXPECT_TRUE(ipcStatus.hasAuthTrustLevel);
    EXPECT_EQ(ipcStatus.authTrustLevel, TEST_ATL2);
}

// tokenAuthAtl absence is carried as hasAuthTrustLevel=false.
HWTEST_F(SubscriptionUtilTest, ConvertToIpcTemplateStatus_AtlAbsent, TestSize.Level0)
{
    auto status = MakeStatus(100);
    auto ipcStatus = ConvertToIpcTemplateStatus(status, std::nullopt);
    EXPECT_FALSE(ipcStatus.hasAuthTrustLevel);
}

// A difference only in authTrustLevel makes two otherwise-identical statuses unequal,
// so an ATL-only change still triggers an OnTemplateStatusChange push.
HWTEST_F(SubscriptionUtilTest, IpcTemplateStatusEqual_AtlDifference, TestSize.Level0)
{
    auto status = MakeStatus(100);
    auto lhs = ConvertToIpcTemplateStatus(status, std::nullopt);
    auto rhs = ConvertToIpcTemplateStatus(status, std::nullopt);
    EXPECT_TRUE(IpcTemplateStatusEqual(lhs, rhs));

    rhs.hasAuthTrustLevel = true;
    rhs.authTrustLevel = TEST_ATL3;
    EXPECT_FALSE(IpcTemplateStatusEqual(lhs, rhs));
}

// ConvertToIpcDeviceStatus propagates deviceSubProfileId and deviceSubProfileName to the IPC struct.
HWTEST_F(SubscriptionUtilTest, ConvertToIpcDeviceStatus_PropagatesSubProfileFields, TestSize.Level0)
{
    DeviceStatus status;
    status.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    status.deviceKey.deviceUserId = 100;
    status.deviceKey.deviceId = "test_device_id";
    status.deviceKey.deviceSubProfileId = 42;
    status.deviceSubProfileName = "test_sub_profile";

    auto ipcStatus = ConvertToIpcDeviceStatus(status);
    EXPECT_EQ(ipcStatus.deviceKey.deviceSubProfileId, status.deviceKey.deviceSubProfileId);
    EXPECT_EQ(ipcStatus.deviceSubProfileName, status.deviceSubProfileName);
}

// IpcDeviceStatusEqual returns true when all fields including sub profile fields match.
HWTEST_F(SubscriptionUtilTest, IpcDeviceStatusEqual_EqualWhenSubProfileFieldsMatch, TestSize.Level0)
{
    DeviceStatus status;
    status.deviceKey.deviceSubProfileId = 42;
    status.deviceSubProfileName = "test_sub_profile";

    auto lhs = ConvertToIpcDeviceStatus(status);
    auto rhs = ConvertToIpcDeviceStatus(status);
    EXPECT_TRUE(IpcDeviceStatusEqual(lhs, rhs));
}

// IpcDeviceStatusEqual returns false when deviceSubProfileId differs.
HWTEST_F(SubscriptionUtilTest, IpcDeviceStatusEqual_NotEqualWhenSubProfileIdDiffers, TestSize.Level0)
{
    DeviceStatus status;
    status.deviceKey.deviceSubProfileId = 42;
    status.deviceSubProfileName = "test_sub_profile";

    auto lhs = ConvertToIpcDeviceStatus(status);
    auto rhs = ConvertToIpcDeviceStatus(status);
    rhs.deviceKey.deviceSubProfileId = 99;
    EXPECT_FALSE(IpcDeviceStatusEqual(lhs, rhs));
}

// IpcDeviceStatusEqual returns false when deviceSubProfileName differs.
HWTEST_F(SubscriptionUtilTest, IpcDeviceStatusEqual_NotEqualWhenSubProfileNameDiffers, TestSize.Level0)
{
    DeviceStatus status;
    status.deviceKey.deviceSubProfileId = 42;
    status.deviceSubProfileName = "test_sub_profile";

    auto lhs = ConvertToIpcDeviceStatus(status);
    auto rhs = ConvertToIpcDeviceStatus(status);
    rhs.deviceSubProfileName = "different_sub_profile";
    EXPECT_FALSE(IpcDeviceStatusEqual(lhs, rhs));
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
