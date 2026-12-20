/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "mock_guard.h"

#include "companion_revoke_token_request.h"
#include "host_binding.h"
#include "mock_request.h"
#include "relative_timer.h"
#include "service_common.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {

constexpr int32_t INT32_100 = 100;
constexpr int32_t INT32_200 = 200;
constexpr uint32_t UINT32_12345 = 12345;

std::unique_ptr<Subscription> MakeSubscription()
{
    return std::make_unique<Subscription>([]() {});
}

PersistedHostBindingStatus MakePersistedStatus(BindingId bindingId, UserId companionUserId, const std::string &deviceId,
    UserId deviceUserId)
{
    PersistedHostBindingStatus status;
    status.bindingId = bindingId;
    status.companionUserKey.userId = companionUserId;
    status.hostDeviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    status.hostDeviceKey.deviceId = deviceId;
    status.hostDeviceKey.deviceUserId = deviceUserId;
    status.isTokenValid = false;
    status.companionUserKey.subProfileId = INVALID_SUB_PROFILE_ID;
    return status;
}

DeviceStatus MakeDeviceStatus(const DeviceKey &deviceKey, bool isOnline = true)
{
    DeviceStatus status;
    status.deviceKey = deviceKey;
    status.isOnline = isOnline;
    status.isAuthMaintainActive = true;
    status.deviceName = "TestDevice";
    status.deviceUserName = "TestUser";
    status.deviceModelInfo = "TestModel";
    status.selectedProtocolId = ProtocolId::VERSION_1;
    return status;
}

class HostBindingTest : public Test {
public:
    // No SetUp/TearDown needed - MockGuard handles everything
};

HWTEST_F(HostBindingTest, Create_001, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);

    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _)).WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillOnce(Return(ByMove(MakeSubscription())));

    auto hostBinding = HostBinding::Create(persistedStatus);

    EXPECT_NE(nullptr, hostBinding);
    EXPECT_EQ(UINT32_12345, hostBinding->GetBindingId());
    EXPECT_EQ(INT32_100, hostBinding->GetCompanionUserKey().userId);
    EXPECT_EQ("test_device_id", hostBinding->GetHostDeviceKey().deviceId);
}

HWTEST_F(HostBindingTest, Create_002, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);

    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _)).WillOnce(Return(nullptr));

    auto hostBinding = HostBinding::Create(persistedStatus);

    EXPECT_EQ(nullptr, hostBinding);
}

HWTEST_F(HostBindingTest, Create_003, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);

    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _)).WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillOnce(Return(nullptr));

    auto hostBinding = HostBinding::Create(persistedStatus);

    EXPECT_EQ(nullptr, hostBinding);
}

HWTEST_F(HostBindingTest, HandleDeviceStatusChanged_001, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    DeviceKey deviceKey = persistedStatus.hostDeviceKey;
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    auto deviceStatus = MakeDeviceStatus(deviceKey, true);
    std::vector<DeviceStatus> statusList { deviceStatus };
    ON_CALL(crossDeviceMgr, IsPhysicalOnline(_)).WillByDefault(Return(true));
    hostBinding->HandleDeviceStatusChanged(statusList);

    EXPECT_TRUE(hostBinding->isHostPhysicalOnline_);
    EXPECT_EQ("TestDevice", hostBinding->GetStatus().hostDeviceStatus.deviceName);
}

HWTEST_F(HostBindingTest, HandleDeviceStatusChanged_002, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    DeviceKey deviceKey = persistedStatus.hostDeviceKey;
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    hostBinding->isHostPhysicalOnline_ = true;

    ON_CALL(crossDeviceMgr, IsPhysicalOnline(_)).WillByDefault(Return(false));
    std::vector<DeviceStatus> emptyStatusList;
    hostBinding->HandleDeviceStatusChanged(emptyStatusList);

    EXPECT_FALSE(hostBinding->isHostPhysicalOnline_);
}

// The host device is subscribed without sync, so it is absent from the synced-only reported list
// even while it is reachable: the binding must stay online and keep its token.
HWTEST_F(HostBindingTest, HandleDeviceStatusChanged_003, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    hostBinding->status_.isTokenValid = true;

    ON_CALL(crossDeviceMgr, IsPhysicalOnline(_)).WillByDefault(Return(true));
    std::vector<DeviceStatus> emptyStatusList;
    hostBinding->HandleDeviceStatusChanged(emptyStatusList);

    EXPECT_TRUE(hostBinding->isHostPhysicalOnline_);
    EXPECT_TRUE(hostBinding->GetStatus().isTokenValid);
}

HWTEST_F(HostBindingTest, HandleHostDeviceStatusUpdate_001, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    DeviceKey deviceKey = persistedStatus.hostDeviceKey;
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    auto deviceStatus = MakeDeviceStatus(deviceKey, true);
    hostBinding->HandleHostDeviceStatusUpdate(deviceStatus);

    // The report is stored verbatim, isOnline included (it mirrors the sync state); the binding's
    // own online decision lives in isHostPhysicalOnline_ and is not taken over.
    auto status = hostBinding->GetStatus();
    EXPECT_TRUE(status.hostDeviceStatus.isOnline);
    EXPECT_EQ("TestDevice", status.hostDeviceStatus.deviceName);
    EXPECT_FALSE(hostBinding->isHostPhysicalOnline_);
}

HWTEST_F(HostBindingTest, HandleHostDeviceOffline_001, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    hostBinding->isHostPhysicalOnline_ = true;
    hostBinding->status_.isTokenValid = true;

    hostBinding->HandleHostDeviceOffline();

    EXPECT_FALSE(hostBinding->isHostPhysicalOnline_);
    EXPECT_FALSE(hostBinding->GetStatus().isTokenValid);
}

HWTEST_F(HostBindingTest, HandleHostDeviceOffline_002, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    hostBinding->isHostPhysicalOnline_ = false;

    hostBinding->HandleHostDeviceOffline();

    EXPECT_FALSE(hostBinding->isHostPhysicalOnline_);
}

HWTEST_F(HostBindingTest, HandleAuthMaintainActiveChanged_001, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    hostBinding->HandleAuthMaintainActiveChanged(true);

    EXPECT_TRUE(hostBinding->GetStatus().localAuthMaintainActive);
}

HWTEST_F(HostBindingTest, HandleAuthMaintainActiveChanged_002, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    LocalDeviceProfile profile;
    profile.hostBindingRevokeTokenOnInactive = true;
    ON_CALL(crossDeviceMgr, GetLocalDeviceProfile()).WillByDefault(Return(profile));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    hostBinding->status_.localAuthMaintainActive = true;
    hostBinding->status_.isTokenValid = true;
    hostBinding->status_.hostDeviceStatus.atlRevokeDelayMs = 0;

    hostBinding->HandleAuthMaintainActiveChanged(false);

    EXPECT_FALSE(hostBinding->GetStatus().localAuthMaintainActive);
    EXPECT_FALSE(hostBinding->GetStatus().isTokenValid);
}

HWTEST_F(HostBindingTest, HandleAuthMaintainActiveChanged_003, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    hostBinding->status_.localAuthMaintainActive = true;

    hostBinding->HandleAuthMaintainActiveChanged(true);

    EXPECT_TRUE(hostBinding->GetStatus().localAuthMaintainActive);
}

HWTEST_F(HostBindingTest, SetTokenValid_001, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    hostBinding->SetTokenValid(true, "unknown");

    EXPECT_TRUE(hostBinding->GetStatus().isTokenValid);
}

HWTEST_F(HostBindingTest, SetTokenValid_002, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    EXPECT_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillOnce(Return(nullptr));

    hostBinding->status_.isTokenValid = true;
    hostBinding->SetTokenValid(false, "unknown");

    EXPECT_FALSE(hostBinding->GetStatus().isTokenValid);
}

HWTEST_F(HostBindingTest, SetTokenValid_003, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    EXPECT_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillOnce(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    EXPECT_CALL(requestMgr, Start(_)).WillOnce(Return(false));

    hostBinding->status_.isTokenValid = true;
    hostBinding->SetTokenValid(false, "unknown");

    EXPECT_FALSE(hostBinding->GetStatus().isTokenValid);
}

HWTEST_F(HostBindingTest, SetTokenValid_004, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    EXPECT_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillOnce(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    EXPECT_CALL(requestMgr, Start(_)).WillOnce(Return(true));

    hostBinding->status_.isTokenValid = true;
    hostBinding->SetTokenValid(false, "unknown");

    EXPECT_FALSE(hostBinding->GetStatus().isTokenValid);
}

HWTEST_F(HostBindingTest, SetTokenValid_005, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    hostBinding->SetTokenValid(true, "unknown");

    RelativeTimer::GetInstance().ExecuteAll();

    EXPECT_TRUE(hostBinding->GetStatus().isTokenValid);
}

HWTEST_F(HostBindingTest, SetTokenValid_006, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    // Two genuine invalidations (re-enable between them) each fire the full revoke+request sequence;
    // a redundant SetTokenValid(false) with unchanged state fires nothing.
    EXPECT_CALL(guard.GetSecurityAgent(), CompanionRevokeToken(_)).Times(2).WillRepeatedly(Return(ResultCode::SUCCESS));
    EXPECT_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .Times(2)
        .WillRepeatedly(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    EXPECT_CALL(requestMgr, Start(_)).Times(2).WillRepeatedly(Return(true));

    hostBinding->status_.isTokenValid = true;
    hostBinding->SetTokenValid(false, "unknown");
    hostBinding->SetTokenValid(true, "unknown");
    hostBinding->SetTokenValid(false, "host binding destroyed");

    EXPECT_FALSE(hostBinding->GetStatus().isTokenValid);
}

HWTEST_F(HostBindingTest, SetTokenValid_007, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    auto resyncRequest = std::make_shared<MockIRequest>();
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(resyncRequest));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    // A failed local revoke must not suppress the REVOKE_TOKEN notification: the host is still told to
    // release its binding-side state, and a later invalidation retries the revoke.
    EXPECT_CALL(guard.GetSecurityAgent(), CompanionRevokeToken(_))
        .Times(2)
        .WillRepeatedly(Return(ResultCode::GENERAL_ERROR));
    EXPECT_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .Times(2)
        .WillRepeatedly(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    EXPECT_CALL(requestMgr, Start(_)).Times(2).WillRepeatedly(Return(true));

    hostBinding->status_.isTokenValid = true;
    hostBinding->SetTokenValid(false, "unknown");

    // The re-enable + second invalidation goes through the full revoke+notify sequence again.
    hostBinding->SetTokenValid(true, "unknown");
    hostBinding->SetTokenValid(false, "auth maintain inactive");

    EXPECT_FALSE(hostBinding->GetStatus().isTokenValid);
}

HWTEST_F(HostBindingTest, Destructor_001, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(nullptr));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    hostBinding->status_.isTokenValid = true;

    hostBinding.reset();
}

// HostBinding propagates companionSubProfileId from persisted status
HWTEST_F(HostBindingTest, Create_PropagatesCompanionSubProfileId, TestSize.Level0)
{
    MockGuard guard;

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(true));

    auto &companionMgr = guard.GetCompanionManager();
    CompanionStatus mockCompanionStatus = {};
    mockCompanionStatus.templateId = UINT32_12345;
    mockCompanionStatus.hostUserKey.userId = INT32_100;
    mockCompanionStatus.companionDeviceStatus.deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceId = "test_device_id";
    mockCompanionStatus.companionDeviceStatus.deviceKey.deviceUserId = INT32_200;
    mockCompanionStatus.companionDeviceStatus.deviceName = "test_device";
    mockCompanionStatus.companionDeviceStatus.deviceUserName = "test_user";
    mockCompanionStatus.isValid = true;
    mockCompanionStatus.tokenAuthAtl = std::nullopt;
    ON_CALL(companionMgr, GetCompanionStatus(_, _)).WillByDefault(Return(mockCompanionStatus));
    ON_CALL(companionMgr, SetCompanionTokenAuthAtl(_, _, _)).WillByDefault(Return(true));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _)).WillByDefault(Return(nullptr));
    ON_CALL(requestFactory, CreateCompanionRequestResyncRequest(_, _)).WillByDefault(Return(nullptr));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));

    auto persistedStatus = MakePersistedStatus(UINT32_12345, INT32_100, "test_device_id", INT32_200);
    persistedStatus.companionUserKey.subProfileId = 42;

    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    EXPECT_EQ(hostBinding->GetCompanionUserKey().subProfileId, 42);
}

} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
