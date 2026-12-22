/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include <optional>
#include <vector>

#include <gtest/gtest.h>

#include "ipc_client_conversion.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::UserIam::CompanionDeviceAuth;

namespace {
constexpr int32_t INT32_11 = 11;
constexpr int32_t INT32_22 = 22;
constexpr int32_t INT32_33 = 33;
constexpr int32_t INT32_44 = 44;
constexpr int32_t INT32_ATL = 30000;
constexpr int32_t INT32_MAX_ATL = 20000;
constexpr uint64_t UINT64_ID = 1234567890;
constexpr int64_t INT64_TIME = 9876543210;
constexpr bool BOOL_YES = true;
} // namespace

class IpcClientConversionTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();

    void SetUp() override;
    void TearDown() override;
};

void IpcClientConversionTest::SetUpTestCase()
{
}

void IpcClientConversionTest::TearDownTestCase()
{
}

void IpcClientConversionTest::SetUp()
{
}

void IpcClientConversionTest::TearDown()
{
}

/**
 * @brief Test ToClientDeviceKey copies every field.
 */
HWTEST_F(IpcClientConversionTest, ToClientDeviceKey_AllFields, TestSize.Level0)
{
    IpcDeviceKey ipcKey;
    ipcKey.deviceIdType = INT32_11;
    ipcKey.deviceId = "device-id";
    ipcKey.deviceUserId = INT32_22;
    ipcKey.deviceSubProfileId = INT32_33;

    ClientDeviceKey clientKey = ToClientDeviceKey(ipcKey);
    EXPECT_EQ(clientKey.deviceIdType, INT32_11);
    EXPECT_EQ(clientKey.deviceId, "device-id");
    EXPECT_EQ(clientKey.deviceUserId, INT32_22);
    EXPECT_EQ(clientKey.deviceSubProfileId, INT32_33);
}

/**
 * @brief Test ToClientDeviceStatus copies every field including the nested device key.
 */
HWTEST_F(IpcClientConversionTest, ToClientDeviceStatus_AllFields, TestSize.Level0)
{
    IpcDeviceStatus ipcStatus;
    ipcStatus.deviceKey.deviceIdType = INT32_11;
    ipcStatus.deviceKey.deviceId = "device-id";
    ipcStatus.deviceKey.deviceUserId = INT32_22;
    ipcStatus.deviceKey.deviceSubProfileId = INT32_33;
    ipcStatus.deviceUserName = "user";
    ipcStatus.deviceModelInfo = "model";
    ipcStatus.deviceName = "name";
    ipcStatus.isOnline = BOOL_YES;
    ipcStatus.supportedBusinessIds = { INT32_11, INT32_22 };
    ipcStatus.deviceSubProfileName = "sub-profile";
    ipcStatus.maxAuthTrustLevel = INT32_MAX_ATL;

    ClientDeviceStatus clientStatus = ToClientDeviceStatus(ipcStatus);
    EXPECT_EQ(clientStatus.deviceKey.deviceIdType, INT32_11);
    EXPECT_EQ(clientStatus.deviceKey.deviceId, "device-id");
    EXPECT_EQ(clientStatus.deviceKey.deviceUserId, INT32_22);
    EXPECT_EQ(clientStatus.deviceKey.deviceSubProfileId, INT32_33);
    EXPECT_EQ(clientStatus.deviceUserName, "user");
    EXPECT_EQ(clientStatus.deviceModelInfo, "model");
    EXPECT_EQ(clientStatus.deviceName, "name");
    EXPECT_EQ(clientStatus.isOnline, BOOL_YES);
    ASSERT_EQ(clientStatus.supportedBusinessIds.size(), 2u);
    EXPECT_EQ(clientStatus.supportedBusinessIds[0], INT32_11);
    EXPECT_EQ(clientStatus.supportedBusinessIds[1], INT32_22);
    EXPECT_EQ(clientStatus.deviceSubProfileName, "sub-profile");
    EXPECT_EQ(clientStatus.maxAuthTrustLevel, INT32_MAX_ATL);
}

/**
 * @brief Test ToClientTemplateStatus copies every field, with authTrustLevel present.
 */
HWTEST_F(IpcClientConversionTest, ToClientTemplateStatus_AtlPresent, TestSize.Level0)
{
    IpcTemplateStatus ipcStatus;
    ipcStatus.templateId = UINT64_ID;
    ipcStatus.isConfirmed = BOOL_YES;
    ipcStatus.isValid = BOOL_YES;
    ipcStatus.localUserId = INT32_22;
    ipcStatus.addedTime = INT64_TIME;
    ipcStatus.enabledBusinessIds = { INT32_11, INT32_44 };
    ipcStatus.deviceStatus.deviceKey.deviceIdType = INT32_11;
    ipcStatus.deviceStatus.deviceKey.deviceId = "device-id";
    ipcStatus.deviceStatus.deviceKey.deviceUserId = INT32_22;
    ipcStatus.deviceStatus.deviceKey.deviceSubProfileId = INT32_33;
    ipcStatus.deviceStatus.deviceUserName = "user";
    ipcStatus.deviceStatus.deviceModelInfo = "model";
    ipcStatus.deviceStatus.deviceName = "name";
    ipcStatus.deviceStatus.isOnline = BOOL_YES;
    ipcStatus.deviceStatus.supportedBusinessIds = { INT32_11 };
    ipcStatus.deviceStatus.deviceSubProfileName = "sub-profile";
    ipcStatus.deviceStatus.maxAuthTrustLevel = INT32_MAX_ATL;
    ipcStatus.hasAuthTrustLevel = BOOL_YES;
    ipcStatus.authTrustLevel = INT32_ATL;

    ClientTemplateStatus clientStatus = ToClientTemplateStatus(ipcStatus);
    EXPECT_EQ(clientStatus.templateId, UINT64_ID);
    EXPECT_EQ(clientStatus.isConfirmed, BOOL_YES);
    EXPECT_EQ(clientStatus.isValid, BOOL_YES);
    EXPECT_EQ(clientStatus.localUserId, INT32_22);
    EXPECT_EQ(clientStatus.addedTime, INT64_TIME);
    ASSERT_EQ(clientStatus.enabledBusinessIds.size(), 2u);
    EXPECT_EQ(clientStatus.enabledBusinessIds[0], INT32_11);
    EXPECT_EQ(clientStatus.enabledBusinessIds[1], INT32_44);
    EXPECT_EQ(clientStatus.deviceStatus.deviceKey.deviceIdType, INT32_11);
    EXPECT_EQ(clientStatus.deviceStatus.deviceKey.deviceId, "device-id");
    EXPECT_EQ(clientStatus.deviceStatus.deviceKey.deviceUserId, INT32_22);
    EXPECT_EQ(clientStatus.deviceStatus.deviceKey.deviceSubProfileId, INT32_33);
    EXPECT_EQ(clientStatus.deviceStatus.deviceUserName, "user");
    EXPECT_EQ(clientStatus.deviceStatus.deviceModelInfo, "model");
    EXPECT_EQ(clientStatus.deviceStatus.deviceName, "name");
    EXPECT_EQ(clientStatus.deviceStatus.isOnline, BOOL_YES);
    ASSERT_EQ(clientStatus.deviceStatus.supportedBusinessIds.size(), 1u);
    EXPECT_EQ(clientStatus.deviceStatus.supportedBusinessIds[0], INT32_11);
    EXPECT_EQ(clientStatus.deviceStatus.deviceSubProfileName, "sub-profile");
    EXPECT_EQ(clientStatus.deviceStatus.maxAuthTrustLevel, INT32_MAX_ATL);
    ASSERT_TRUE(clientStatus.authTrustLevel.has_value());
    EXPECT_EQ(clientStatus.authTrustLevel.value(), INT32_ATL);
}

/**
 * @brief Test ToClientTemplateStatus leaves authTrustLevel empty when the flag is absent.
 */
HWTEST_F(IpcClientConversionTest, ToClientTemplateStatus_AtlAbsent, TestSize.Level0)
{
    IpcTemplateStatus ipcStatus;
    ipcStatus.templateId = UINT64_ID;
    ipcStatus.hasAuthTrustLevel = false;
    ipcStatus.authTrustLevel = INT32_ATL;

    ClientTemplateStatus clientStatus = ToClientTemplateStatus(ipcStatus);
    EXPECT_FALSE(clientStatus.authTrustLevel.has_value());
}

/**
 * @brief Test ToIpcDeviceKey copies every field back.
 */
HWTEST_F(IpcClientConversionTest, ToIpcDeviceKey_AllFields, TestSize.Level0)
{
    ClientDeviceKey clientKey;
    clientKey.deviceIdType = INT32_11;
    clientKey.deviceId = "device-id";
    clientKey.deviceUserId = INT32_22;
    clientKey.deviceSubProfileId = INT32_33;

    IpcDeviceKey ipcKey = ToIpcDeviceKey(clientKey);
    EXPECT_EQ(ipcKey.deviceIdType, INT32_11);
    EXPECT_EQ(ipcKey.deviceId, "device-id");
    EXPECT_EQ(ipcKey.deviceUserId, INT32_22);
    EXPECT_EQ(ipcKey.deviceSubProfileId, INT32_33);
}
