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

#include "mock_cross_device_comm_manager.h"
#include "mock_idm_adapter.h"
#include "mock_security_agent.h"
#include "mock_time_keeper.h"

#include "adapter_manager.h"
#include "companion.h"
#include "companion_manager_impl.h"
#include "relative_timer.h"
#include "service_common.h"
#include "singleton_manager.h"
#include "task_runner_manager.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {

// Test constants
constexpr TemplateId TEMPLATE_ID_12345 = 12345;
constexpr UserId USER_ID_100 = 100;
constexpr UserId USER_ID_200 = 200;
constexpr UserId USER_ID_300 = 300;
constexpr BusinessId BUSINESS_ID_1 = static_cast<BusinessId>(1);
constexpr BusinessId BUSINESS_ID_2 = static_cast<BusinessId>(2);
constexpr uint32_t TEST_ATL_REVOKE_DELAY_MS = 30000;
constexpr BusinessId BUSINESS_ID_3 = static_cast<BusinessId>(3);
constexpr BusinessId BUSINESS_ID_4 = static_cast<BusinessId>(4);
constexpr BusinessId BUSINESS_ID_5 = static_cast<BusinessId>(5);
constexpr Atl TEST_ATL_INVALID = 12345;

std::unique_ptr<Subscription> MakeSubscription()
{
    return std::make_unique<Subscription>([]() {});
}

PersistedCompanionStatus MakePersistedStatus(TemplateId templateId, UserId hostUserId, const std::string &deviceId,
    UserId deviceUserId)
{
    PersistedCompanionStatus status;
    status.templateId = templateId;
    status.hostUserKey.userId = hostUserId;
    status.companionDeviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    status.companionDeviceKey.deviceId = deviceId;
    status.companionDeviceKey.deviceUserId = deviceUserId;
    status.isValid = true;
    status.enabledBusinessIds = { BUSINESS_ID_1, BUSINESS_ID_2 };
    status.supportedBusinessIds = { BUSINESS_ID_1, BUSINESS_ID_2 };
    status.addedTime = 0;
    status.deviceModelInfo = "TestModel";
    status.deviceUserName = "TestUser";
    status.deviceName = "TestDevice";
    return status;
}

DeviceStatus MakeDeviceStatus(const DeviceKey &deviceKey, bool isOnline = true, bool isAuthMaintainActive = true,
    std::optional<uint32_t> atlRevokeDelayMs = std::nullopt, std::vector<BusinessId> supportedBusinessIds = {})
{
    DeviceStatus status;
    status.deviceKey = deviceKey;
    status.isOnline = isOnline;
    status.isAuthMaintainActive = isAuthMaintainActive;
    status.atlRevokeDelayMs = atlRevokeDelayMs;
    status.deviceName = "TestDevice";
    status.deviceUserName = "TestUser";
    status.deviceModelInfo = "TestModel";
    status.selectedProtocolId = ProtocolId::VERSION_1;
    status.supportedBusinessIds = supportedBusinessIds;
    return status;
}

class CompanionTest : public Test {
public:
    void SetUp() override
    {
        SingletonManager::GetInstance().Reset();

        auto crossDeviceCommMgr =
            std::shared_ptr<ICrossDeviceCommManager>(&mockCrossDeviceCommManager_, [](ICrossDeviceCommManager *) {});
        SingletonManager::GetInstance().SetCrossDeviceCommManager(crossDeviceCommMgr);

        auto securityAgent = std::shared_ptr<ISecurityAgent>(&mockSecurityAgent_, [](ISecurityAgent *) {});
        SingletonManager::GetInstance().SetSecurityAgent(securityAgent);

        auto timeKeeper = std::make_shared<MockTimeKeeper>();
        AdapterManager::GetInstance().SetTimeKeeper(timeKeeper);

        auto idmAdapter = std::shared_ptr<IIdmAdapter>(&mockIdmAdapter_, [](IIdmAdapter *) {});
        AdapterManager::GetInstance().SetIdmAdapter(idmAdapter);

        mockCompanionManager_ = std::make_shared<MockCompanionManagerImpl>();

        ON_CALL(mockCrossDeviceCommManager_, SubscribeDeviceStatus(_, _, _))
            .WillByDefault(Return(ByMove(MakeSubscription())));
        ON_CALL(mockCrossDeviceCommManager_, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
        ON_CALL(mockSecurityAgent_, HostRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
        ON_CALL(mockSecurityAgent_, HostUpdateCompanionStatus(_)).WillByDefault(Return(ResultCode::SUCCESS));
        ON_CALL(*mockCompanionManager_, NotifyCompanionStatusChange()).WillByDefault(Return());
        ON_CALL(mockIdmAdapter_, GetUserTemplates(_)).WillByDefault(Return(std::vector<uint64_t> {}));
        ON_CALL(mockIdmAdapter_, RefreshAndGetUserTemplates(_, _))
            .WillByDefault(DoAll(SetArgReferee<1>(std::vector<uint64_t> {}), Return(true)));
    }

    void TearDown() override
    {
        TaskRunnerManager::GetInstance().ExecuteAll();
        RelativeTimer::GetInstance().ExecuteAll();
        SingletonManager::GetInstance().Reset();
        AdapterManager::GetInstance().Reset();
    }

    class MockCompanionManagerImpl : public CompanionManagerImpl {
    public:
        MOCK_METHOD(void, NotifyCompanionStatusChange, (), (override));
        MOCK_METHOD(ResultCode, RemoveCompanion,
            (TemplateId templateId, bool removeHostBinding, ConnectionMode connectionMode), (override));
    };

protected:
    NiceMock<MockCrossDeviceCommManager> mockCrossDeviceCommManager_;
    NiceMock<MockSecurityAgent> mockSecurityAgent_;
    NiceMock<MockIdmAdapter> mockIdmAdapter_;
    std::shared_ptr<MockCompanionManagerImpl> mockCompanionManager_;
};

HWTEST_F(CompanionTest, Create_001, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);

    EXPECT_CALL(mockCrossDeviceCommManager_, SubscribeDeviceStatus(_, _, _))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(mockCrossDeviceCommManager_, GetAllDeviceStatus(_)).WillOnce(Return(std::vector<DeviceStatus> {}));

    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);

    EXPECT_NE(nullptr, companion);
    EXPECT_EQ(TEMPLATE_ID_12345, companion->GetTemplateId());
    EXPECT_EQ(USER_ID_100, companion->GetHostUserKey().userId);
    EXPECT_EQ("test_device_id", companion->GetCompanionDeviceKey().deviceId);
}

HWTEST_F(CompanionTest, Create_002, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;

    auto deviceStatus = MakeDeviceStatus(deviceKey, true, true, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    EXPECT_CALL(mockCrossDeviceCommManager_, GetAllDeviceStatus(_))
        .WillOnce(Return(std::vector<DeviceStatus> { deviceStatus }));
    EXPECT_CALL(mockCrossDeviceCommManager_, SubscribeDeviceStatus(_, _, _))
        .WillOnce(Return(ByMove(MakeSubscription())));

    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);

    ASSERT_NE(nullptr, companion);
    auto status = companion->GetStatus();
    EXPECT_TRUE(status.companionDeviceStatus.isOnline);
    EXPECT_TRUE(status.companionDeviceStatus.isAuthMaintainActive.value_or(true));
}

HWTEST_F(CompanionTest, Create_003, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);

    EXPECT_CALL(mockCrossDeviceCommManager_, SubscribeDeviceStatus(_, _, _)).WillOnce(Return(nullptr));

    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);

    EXPECT_EQ(nullptr, companion);
}

HWTEST_F(CompanionTest, Create_PhysicalEntryOfOtherUser_NotAdopted, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey otherUserDeviceKey = persistedStatus.companionDeviceKey;
    otherUserDeviceKey.deviceUserId = USER_ID_300;

    auto deviceStatus =
        MakeDeviceStatus(otherUserDeviceKey, true, true, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    deviceStatus.deviceName = "OtherUserName";
    deviceStatus.deviceUserName = "OtherUser";
    EXPECT_CALL(mockCrossDeviceCommManager_, GetAllDeviceStatus(_))
        .WillOnce(Return(std::vector<DeviceStatus> { deviceStatus }));
    EXPECT_CALL(mockCrossDeviceCommManager_, SubscribeDeviceStatus(_, _, _))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(mockSecurityAgent_, HostUpdateCompanionStatus(_)).Times(0);
    EXPECT_CALL(*mockCompanionManager_, NotifyCompanionStatusChange()).Times(0);

    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    auto status = companion->GetStatus();
    EXPECT_EQ(USER_ID_200, companion->GetCompanionDeviceKey().deviceUserId);
    EXPECT_EQ(USER_ID_200, status.companionDeviceStatus.deviceKey.deviceUserId);
    EXPECT_FALSE(status.companionDeviceStatus.isOnline);
    EXPECT_EQ("TestDevice", status.companionDeviceStatus.deviceName);
    EXPECT_EQ("TestUser", status.companionDeviceStatus.deviceUserName);
}

HWTEST_F(CompanionTest, HandleDeviceStatusChanged_001, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    EXPECT_CALL(*mockCompanionManager_, NotifyCompanionStatusChange()).WillOnce(Return());

    auto deviceStatus = MakeDeviceStatus(deviceKey, true, true, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    std::vector<DeviceStatus> statusList { deviceStatus };
    companion->HandleDeviceStatusChanged(statusList);

    auto status = companion->GetStatus();
    EXPECT_TRUE(status.companionDeviceStatus.isOnline);
    EXPECT_TRUE(status.companionDeviceStatus.isAuthMaintainActive.value_or(true));
}

HWTEST_F(CompanionTest, HandleDeviceStatusChanged_002, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    std::vector<DeviceStatus> emptyStatusList;
    companion->HandleDeviceStatusChanged(emptyStatusList);

    auto status = companion->GetStatus();
    EXPECT_FALSE(status.companionDeviceStatus.isOnline);
}

HWTEST_F(CompanionTest, HandleDeviceStatusUpdate_001, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    EXPECT_CALL(*mockCompanionManager_, NotifyCompanionStatusChange()).WillOnce(Return());

    auto deviceStatus = MakeDeviceStatus(deviceKey, true, false, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    companion->HandleDeviceStatusUpdate(deviceStatus);

    auto status = companion->GetStatus();
    EXPECT_TRUE(status.companionDeviceStatus.isOnline);
    EXPECT_FALSE(status.companionDeviceStatus.isAuthMaintainActive.value_or(true));
    EXPECT_FALSE(status.tokenAuthAtl.has_value());
}

HWTEST_F(CompanionTest, HandleDeviceStatusUpdate_002, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    auto deviceStatus = MakeDeviceStatus(deviceKey, true, false, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    companion->status_.companionDeviceStatus = deviceStatus;
    companion->HandleDeviceStatusUpdate(deviceStatus);
}

HWTEST_F(CompanionTest, HandleDeviceStatusUpdate_003, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    // Business fields are unchanged, but a fresher sync time still counts as a status change.
    auto deviceStatus = MakeDeviceStatus(deviceKey, true, false);
    companion->status_.companionDeviceStatus = deviceStatus;
    EXPECT_EQ(companion->GetStatus().companionDeviceStatus.lastSyncTimeMs, 0u);

    deviceStatus.lastSyncTimeMs = 100;
    EXPECT_CALL(*mockCompanionManager_, NotifyCompanionStatusChange()).WillOnce(Return());
    companion->HandleDeviceStatusUpdate(deviceStatus);

    // The adopted sync time is what lets isConfirmed go true downstream.
    EXPECT_EQ(companion->GetStatus().companionDeviceStatus.lastSyncTimeMs, 100u);
}

HWTEST_F(CompanionTest, HandleDeviceStatusUpdate_KeepsEnrolledCapabilities, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    persistedStatus.enrolledCapabilityList = { Capability::TOKEN_AUTH };
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    auto deviceStatus = MakeDeviceStatus(persistedStatus.companionDeviceKey);
    deviceStatus.capabilities = { Capability::OBTAIN_TOKEN };
    EXPECT_CALL(mockSecurityAgent_, HostGetPersistedCompanionStatus(_, _)).Times(0);
    EXPECT_CALL(*mockCompanionManager_, NotifyCompanionStatusChange()).WillOnce(Return());

    companion->HandleDeviceStatusUpdate(deviceStatus);

    EXPECT_EQ(companion->GetStatus().companionDeviceStatus.capabilities,
        std::vector<Capability> { Capability::TOKEN_AUTH });
}

// The enrolled max auth trust level is frozen at binding; sync-reported tiers never
// move it (ATL0 included), while ordinary fields keep updating.
HWTEST_F(CompanionTest, HandleDeviceStatusUpdate_KeepsEnrolledMaxAuthTrustLevel, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    persistedStatus.maxAuthTrustLevel = ATL3;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);
    EXPECT_EQ(companion->GetStatus().companionDeviceStatus.maxAuthTrustLevel, ATL3);

    // Notify calls are deferred to TearDown's ExecuteAll (NotifySubscribers posts to the
    // resident runner), so every expectation is matched after all declarations. gmock
    // routes same-method calls to the newest matching expectation even when saturated,
    // so the WillOnce expectations must retire on saturation and the never-call
    // expectation must be declared first (it only takes a spurious third call).
    EXPECT_CALL(*mockCompanionManager_, NotifyCompanionStatusChange()).Times(0);

    // A sync-reported tier change is ignored: with maxAuthTrustLevel the only delta,
    // the update is a no-op and notifies nobody. isOnline stays false because the
    // persisted companion has not been synced yet.
    auto reportedStatus = MakeDeviceStatus(persistedStatus.companionDeviceKey, false);
    reportedStatus.supportedBusinessIds = persistedStatus.supportedBusinessIds;
    reportedStatus.isAuthMaintainActive = std::nullopt;
    reportedStatus.maxAuthTrustLevel = ATL2;
    companion->HandleDeviceStatusUpdate(reportedStatus);
    EXPECT_EQ(companion->GetStatus().companionDeviceStatus.maxAuthTrustLevel, ATL3);

    // Repeating the ignored report stays a no-op.
    companion->HandleDeviceStatusUpdate(reportedStatus);
    EXPECT_EQ(companion->GetStatus().companionDeviceStatus.maxAuthTrustLevel, ATL3);

    // Ordinary fields still update; the enrolled tier survives the refresh.
    reportedStatus.deviceName = "RenamedDevice";
    EXPECT_CALL(*mockCompanionManager_, NotifyCompanionStatusChange()).WillOnce(Return()).RetiresOnSaturation();
    companion->HandleDeviceStatusUpdate(reportedStatus);
    EXPECT_EQ(companion->GetStatus().companionDeviceStatus.deviceName, "RenamedDevice");
    EXPECT_EQ(companion->GetStatus().companionDeviceStatus.maxAuthTrustLevel, ATL3);
}

HWTEST_F(CompanionTest, HandleDeviceStatusUpdate_MismatchedDeviceKey_Ignored, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    DeviceKey otherUserDeviceKey = persistedStatus.companionDeviceKey;
    otherUserDeviceKey.deviceUserId = USER_ID_300;
    auto deviceStatus =
        MakeDeviceStatus(otherUserDeviceKey, true, true, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    deviceStatus.deviceName = "OtherUserName";
    deviceStatus.deviceUserName = "OtherUser";

    EXPECT_CALL(mockSecurityAgent_, HostUpdateCompanionStatus(_)).Times(0);
    EXPECT_CALL(*mockCompanionManager_, NotifyCompanionStatusChange()).Times(0);

    companion->HandleDeviceStatusUpdate(deviceStatus);

    auto status = companion->GetStatus();
    EXPECT_EQ(USER_ID_200, status.companionDeviceStatus.deviceKey.deviceUserId);
    EXPECT_FALSE(status.companionDeviceStatus.isOnline);
    EXPECT_EQ("TestDevice", status.companionDeviceStatus.deviceName);
    EXPECT_EQ("TestUser", status.companionDeviceStatus.deviceUserName);
}

HWTEST_F(CompanionTest, HandleDeviceOffline_001, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    EXPECT_CALL(*mockCompanionManager_, NotifyCompanionStatusChange()).WillOnce(Return());

    companion->status_.companionDeviceStatus.isOnline = true;
    companion->HandleDeviceOffline();

    EXPECT_FALSE(companion->GetStatus().companionDeviceStatus.isOnline);
}

HWTEST_F(CompanionTest, SetEnabledBusinessIds_001, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    std::vector<BusinessId> newBusinessIds = { BUSINESS_ID_3, BUSINESS_ID_4, BUSINESS_ID_5 };

    EXPECT_CALL(*mockCompanionManager_, NotifyCompanionStatusChange()).WillOnce(Return());

    companion->SetEnabledBusinessIds(newBusinessIds);

    // Compare the vectors by checking size and elements
    const auto &statusBusinessIds = companion->GetStatus().enabledBusinessIds;
    EXPECT_EQ(newBusinessIds.size(), statusBusinessIds.size());
    for (size_t i = 0; i < newBusinessIds.size() && i < statusBusinessIds.size(); ++i) {
        EXPECT_EQ(newBusinessIds[i], statusBusinessIds[i]);
    }
}

HWTEST_F(CompanionTest, SetEnabledBusinessIds_002, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    std::vector<BusinessId> sameBusinessIds = { BUSINESS_ID_1, BUSINESS_ID_2 };
    companion->SetEnabledBusinessIds(sameBusinessIds);
}

HWTEST_F(CompanionTest, SetCompanionValid_001, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    EXPECT_CALL(*mockCompanionManager_, NotifyCompanionStatusChange()).WillOnce(Return());

    companion->SetCompanionValid(false);

    EXPECT_FALSE(companion->GetStatus().isValid);
}

HWTEST_F(CompanionTest, SetCompanionValid_002, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);

    ASSERT_NE(nullptr, companion);

    companion->SetCompanionValid(true);
    EXPECT_TRUE(companion->GetStatus().isValid);
}

HWTEST_F(CompanionTest, SetCompanionTokenAuthAtl_001, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    companion->SetCompanionTokenAuthAtl(ATL3);

    auto status = companion->GetStatus();
    ASSERT_TRUE(status.tokenAuthAtl.has_value());
    EXPECT_EQ(ATL3, status.tokenAuthAtl.value());
}

HWTEST_F(CompanionTest, SetCompanionTokenAuthAtl_002, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    // The disable path revokes once; the destructor fallback revokes again — the security-agent
    // revoke is idempotent, so the duplicate is accepted.
    EXPECT_CALL(mockSecurityAgent_, HostRevokeToken(_)).Times(2).WillRepeatedly(Return(ResultCode::SUCCESS));

    companion->status_.tokenAuthAtl = ATL1;
    companion->SetCompanionTokenAuthAtl(std::nullopt);

    EXPECT_FALSE(companion->GetStatus().tokenAuthAtl.has_value());
}

HWTEST_F(CompanionTest, SetCompanionTokenAuthAtl_003, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    companion->SetCompanionTokenAuthAtl(ATL3);

    RelativeTimer::GetInstance().ExecuteAll();

    EXPECT_FALSE(companion->GetStatus().tokenAuthAtl.has_value());
}

HWTEST_F(CompanionTest, SetCompanionTokenAuthAtl_004, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    companion->SetCompanionTokenAuthAtl(TEST_ATL_INVALID);

    EXPECT_FALSE(companion->GetStatus().tokenAuthAtl.has_value());
}

HWTEST_F(CompanionTest, SetCompanionTokenAuthAtl_005, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    companion->SetCompanionTokenAuthAtl(ATL3);
    ASSERT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());

    // An invalid atl replaces a valid token with "no token" and revokes the old one.
    EXPECT_CALL(mockSecurityAgent_, HostRevokeToken(_)).WillRepeatedly(Return(ResultCode::SUCCESS));
    companion->SetCompanionTokenAuthAtl(TEST_ATL_INVALID);

    EXPECT_FALSE(companion->GetStatus().tokenAuthAtl.has_value());
    testing::Mock::VerifyAndClearExpectations(&mockSecurityAgent_);
}

// --- HandleCompanionStatusChange tests ---

HWTEST_F(CompanionTest, HandleCompanionStatusChange_NoChange_NoUpdateCalled, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    // DeviceStatus has same deviceModelInfo/deviceName/deviceUserName/supportedBusinessIds as persisted status
    auto deviceStatus = MakeDeviceStatus(deviceKey, true, true, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    EXPECT_CALL(mockSecurityAgent_, HostUpdateCompanionStatus(_)).Times(0);
    EXPECT_CALL(*mockCompanionManager_, NotifyCompanionStatusChange()).WillOnce(Return());

    companion->HandleDeviceStatusUpdate(deviceStatus);

    auto status = companion->GetStatus();
    EXPECT_EQ("TestDevice", status.companionDeviceStatus.deviceName);
    EXPECT_EQ("TestUser", status.companionDeviceStatus.deviceUserName);
    EXPECT_EQ("TestModel", status.companionDeviceStatus.deviceModelInfo);
}

HWTEST_F(CompanionTest, HandleCompanionStatusChange_DeviceNameChanged_UpdateCalled, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    auto deviceStatus = MakeDeviceStatus(deviceKey, true, true, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    deviceStatus.deviceName = "NewDeviceName";
    EXPECT_CALL(mockSecurityAgent_, HostUpdateCompanionStatus(_)).WillOnce(Return(ResultCode::SUCCESS));
    EXPECT_CALL(*mockCompanionManager_, NotifyCompanionStatusChange()).WillOnce(Return());

    companion->HandleDeviceStatusUpdate(deviceStatus);

    auto status = companion->GetStatus();
    EXPECT_EQ("NewDeviceName", status.companionDeviceStatus.deviceName);
}

HWTEST_F(CompanionTest, HandleCompanionStatusChange_ModelInfoChanged_UpdateCalled, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    auto deviceStatus = MakeDeviceStatus(deviceKey, true, true, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    deviceStatus.deviceModelInfo = "NewModelInfo";
    EXPECT_CALL(mockSecurityAgent_, HostUpdateCompanionStatus(_)).WillOnce(Return(ResultCode::SUCCESS));
    EXPECT_CALL(*mockCompanionManager_, NotifyCompanionStatusChange()).WillOnce(Return());

    companion->HandleDeviceStatusUpdate(deviceStatus);

    auto status = companion->GetStatus();
    EXPECT_EQ("NewModelInfo", status.companionDeviceStatus.deviceModelInfo);
}

HWTEST_F(CompanionTest, HandleCompanionStatusChange_UpdateFailed_StatusStillUpdated, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    auto deviceStatus = MakeDeviceStatus(deviceKey, true, true, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    deviceStatus.deviceName = "NewDeviceName";
    EXPECT_CALL(mockSecurityAgent_, HostUpdateCompanionStatus(_)).WillOnce(Return(ResultCode::GENERAL_ERROR));
    EXPECT_CALL(*mockCompanionManager_, NotifyCompanionStatusChange()).WillOnce(Return());

    companion->HandleDeviceStatusUpdate(deviceStatus);

    // Memory state updated even though persist failed
    auto status = companion->GetStatus();
    EXPECT_EQ("NewDeviceName", status.companionDeviceStatus.deviceName);
}

HWTEST_F(CompanionTest, NotifySubscribersManagerNull, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    std::weak_ptr<CompanionManagerImpl> nullWeakPtr;
    auto companion = std::make_shared<Companion>(persistedStatus, false, nullWeakPtr);

    EXPECT_NO_THROW(companion->NotifySubscribers());
}

HWTEST_F(CompanionTest, IsAddedToIdm_001, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, true, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    EXPECT_TRUE(companion->IsAddedToIdm());
}

HWTEST_F(CompanionTest, IsAddedToIdm_002, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    EXPECT_FALSE(companion->IsAddedToIdm());
}

HWTEST_F(CompanionTest, MarkAsAddedToIdm_001, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    EXPECT_FALSE(companion->IsAddedToIdm());

    companion->SetAddedToIdm(true);

    EXPECT_TRUE(companion->IsAddedToIdm());
}

HWTEST_F(CompanionTest, MarkAsAddedToIdm_002, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, true, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    EXPECT_TRUE(companion->IsAddedToIdm());

    companion->SetAddedToIdm(true);

    EXPECT_TRUE(companion->IsAddedToIdm());
}

HWTEST_F(CompanionTest, HandleTemplateAddToIdmTimeout_001, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, true, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    EXPECT_TRUE(companion->IsAddedToIdm());

    EXPECT_CALL(*mockCompanionManager_, RemoveCompanion(_, _, _)).Times(0);

    companion->HandleTemplateAddToIdmTimeout();
}

HWTEST_F(CompanionTest, HandleTemplateAddToIdmTimeout_002, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    EXPECT_FALSE(companion->IsAddedToIdm());

    EXPECT_CALL(*mockCompanionManager_, RemoveCompanion(TEMPLATE_ID_12345, true, ConnectionMode::BACKGROUND))
        .WillOnce(Return(ResultCode::SUCCESS));

    companion->HandleTemplateAddToIdmTimeout();
}

HWTEST_F(CompanionTest, HandleTemplateAddToIdmTimeout_003, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    EXPECT_FALSE(companion->IsAddedToIdm());

    std::weak_ptr<CompanionManagerImpl> nullWeakPtr;
    auto companionWithNullManager = std::make_shared<Companion>(persistedStatus, false, nullWeakPtr);

    EXPECT_CALL(*mockCompanionManager_, RemoveCompanion(_, _, _)).Times(0);

    companionWithNullManager->HandleTemplateAddToIdmTimeout();
}

HWTEST_F(CompanionTest, HandleTemplateAddToIdmTimeout_004, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    EXPECT_FALSE(companion->IsAddedToIdm());

    EXPECT_CALL(mockIdmAdapter_, RefreshAndGetUserTemplates(USER_ID_100, _)).WillOnce(Return(false));
    EXPECT_CALL(*mockCompanionManager_, RemoveCompanion(_, _, _)).Times(0);

    companion->HandleTemplateAddToIdmTimeout();

    EXPECT_FALSE(companion->IsAddedToIdm());

    companion->SetAddedToIdm(true);
}

HWTEST_F(CompanionTest, HandleTemplateAddToIdmTimeout_005, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    EXPECT_FALSE(companion->IsAddedToIdm());

    EXPECT_CALL(mockIdmAdapter_, RefreshAndGetUserTemplates(USER_ID_100, _))
        .WillOnce(DoAll(SetArgReferee<1>(std::vector<uint64_t> { TEMPLATE_ID_12345 }), Return(true)));
    EXPECT_CALL(*mockCompanionManager_, RemoveCompanion(_, _, _)).Times(0);

    companion->HandleTemplateAddToIdmTimeout();

    EXPECT_TRUE(companion->IsAddedToIdm());
}

// --- HandleAuthMaintainActiveChanged tests ---

HWTEST_F(CompanionTest, AuthMaintainInactive_AtlRevokeDelayNullopt_NoRevoke, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    companion->SetCompanionTokenAuthAtl(ATL3);
    ASSERT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());

    // First set authMaintain active (no delay configured yet)
    auto activeStatus = MakeDeviceStatus(deviceKey, true, true, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    companion->HandleDeviceStatusUpdate(activeStatus);
    ASSERT_TRUE(companion->GetStatus().companionDeviceStatus.isAuthMaintainActive.value_or(true));

    // atlRevokeDelayMs = nullopt, authMaintain goes inactive → no revoke
    auto inactiveStatus = MakeDeviceStatus(deviceKey, true, false, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    companion->HandleDeviceStatusUpdate(inactiveStatus);

    EXPECT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());
}

HWTEST_F(CompanionTest, AuthMaintainInactive_AtlRevokeDelayZero_ImmediateRevoke, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    companion->SetCompanionTokenAuthAtl(ATL3);
    ASSERT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());

    // First set authMaintain active with delay=0
    auto activeStatus = MakeDeviceStatus(deviceKey, true, true, 0, { BUSINESS_ID_1, BUSINESS_ID_2 });
    companion->HandleDeviceStatusUpdate(activeStatus);
    ASSERT_TRUE(companion->GetStatus().companionDeviceStatus.isAuthMaintainActive.value_or(true));

    // atlRevokeDelayMs = 0 → immediate revoke
    EXPECT_CALL(mockSecurityAgent_, HostRevokeToken(_)).WillRepeatedly(Return(ResultCode::SUCCESS));
    auto inactiveStatus = MakeDeviceStatus(deviceKey, true, false, 0, { BUSINESS_ID_1, BUSINESS_ID_2 });
    companion->HandleDeviceStatusUpdate(inactiveStatus);

    EXPECT_FALSE(companion->GetStatus().tokenAuthAtl.has_value());
}

HWTEST_F(CompanionTest, AuthMaintainInactive_AtlRevokeDelayNonZero_TimerFiresAndRevokes, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    companion->SetCompanionTokenAuthAtl(ATL3);
    ASSERT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());

    // First set authMaintain active with delay=TEST_ATL_REVOKE_DELAY_MS
    auto activeStatus =
        MakeDeviceStatus(deviceKey, true, true, TEST_ATL_REVOKE_DELAY_MS, { BUSINESS_ID_1, BUSINESS_ID_2 });
    companion->HandleDeviceStatusUpdate(activeStatus);
    ASSERT_TRUE(companion->GetStatus().companionDeviceStatus.isAuthMaintainActive.value_or(true));

    // atlRevokeDelayMs = TEST_ATL_REVOKE_DELAY_MS → timer scheduled
    auto inactiveStatus =
        MakeDeviceStatus(deviceKey, true, false, TEST_ATL_REVOKE_DELAY_MS, { BUSINESS_ID_1, BUSINESS_ID_2 });
    companion->HandleDeviceStatusUpdate(inactiveStatus);

    // ATL still present before timer fires
    EXPECT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());

    // Timer fires → ATL revoked
    EXPECT_CALL(mockSecurityAgent_, HostRevokeToken(_)).WillRepeatedly(Return(ResultCode::SUCCESS));
    RelativeTimer::GetInstance().ExecuteAll();

    EXPECT_FALSE(companion->GetStatus().tokenAuthAtl.has_value());
}

HWTEST_F(CompanionTest, AuthMaintainInactive_TimerCancelledOnRecovery, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    companion->SetCompanionTokenAuthAtl(ATL3);
    ASSERT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());

    // First set authMaintain active
    auto activeStatus =
        MakeDeviceStatus(deviceKey, true, true, TEST_ATL_REVOKE_DELAY_MS, { BUSINESS_ID_1, BUSINESS_ID_2 });
    companion->HandleDeviceStatusUpdate(activeStatus);
    ASSERT_TRUE(companion->GetStatus().companionDeviceStatus.isAuthMaintainActive.value_or(true));

    // authMaintain goes inactive → timer scheduled
    auto inactiveStatus =
        MakeDeviceStatus(deviceKey, true, false, TEST_ATL_REVOKE_DELAY_MS, { BUSINESS_ID_1, BUSINESS_ID_2 });
    companion->HandleDeviceStatusUpdate(inactiveStatus);
    EXPECT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());

    // authMaintain recovers before timer fires → timer cancelled, ATL preserved
    companion->HandleDeviceStatusUpdate(activeStatus);
    EXPECT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());
    // authMaintainInactiveTimer_ was cancelled, so only tokenTimeoutSubscription_ remains
    // (we do not call ExecuteAll here because the token timeout timer would also fire)
}

HWTEST_F(CompanionTest, AuthMaintainInactive_NoAtl_NoRevoke, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    // First set authMaintain active with delay
    auto activeStatus =
        MakeDeviceStatus(deviceKey, true, true, TEST_ATL_REVOKE_DELAY_MS, { BUSINESS_ID_1, BUSINESS_ID_2 });
    companion->HandleDeviceStatusUpdate(activeStatus);
    ASSERT_TRUE(companion->GetStatus().companionDeviceStatus.isAuthMaintainActive.value_or(true));

    // No ATL set, authMaintain goes inactive with delay → nothing happens
    auto inactiveStatus =
        MakeDeviceStatus(deviceKey, true, false, TEST_ATL_REVOKE_DELAY_MS, { BUSINESS_ID_1, BUSINESS_ID_2 });
    companion->HandleDeviceStatusUpdate(inactiveStatus);

    EXPECT_FALSE(companion->GetStatus().tokenAuthAtl.has_value());
    RelativeTimer::GetInstance().ExecuteAll();
    EXPECT_FALSE(companion->GetStatus().tokenAuthAtl.has_value());
}

HWTEST_F(CompanionTest, AuthMaintainInactive_DeviceOffline_CancelsTimer, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    companion->SetCompanionTokenAuthAtl(ATL3);
    ASSERT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());

    // Set online + authMaintain active with delay
    auto activeStatus =
        MakeDeviceStatus(deviceKey, true, true, TEST_ATL_REVOKE_DELAY_MS, { BUSINESS_ID_1, BUSINESS_ID_2 });
    companion->status_.companionDeviceStatus = activeStatus;

    // authMaintain goes inactive → timer scheduled
    auto inactiveStatus =
        MakeDeviceStatus(deviceKey, true, false, TEST_ATL_REVOKE_DELAY_MS, { BUSINESS_ID_1, BUSINESS_ID_2 });
    companion->HandleDeviceStatusUpdate(inactiveStatus);

    // Device offline → timer cancelled, ATL revoked
    EXPECT_CALL(mockSecurityAgent_, HostRevokeToken(_)).WillRepeatedly(Return(ResultCode::SUCCESS));
    companion->HandleDeviceOffline();

    EXPECT_FALSE(companion->GetStatus().tokenAuthAtl.has_value());
}

HWTEST_F(CompanionTest, HandleDeviceOffline_WithAtl_RevokesToken, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    companion->SetCompanionTokenAuthAtl(ATL3);
    ASSERT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());

    companion->status_.companionDeviceStatus.isOnline = true;

    EXPECT_CALL(mockSecurityAgent_, HostRevokeToken(_)).WillRepeatedly(Return(ResultCode::SUCCESS));

    companion->HandleDeviceOffline();

    EXPECT_FALSE(companion->GetStatus().companionDeviceStatus.isOnline);
    EXPECT_FALSE(companion->GetStatus().tokenAuthAtl.has_value());
}

// --- SetCompanionTokenAuthAtl with forAddCompanion coverage ---

HWTEST_F(CompanionTest, SetCompanionTokenAuthAtl_ForAddCompanionWorn_NoNotWornTimer, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;

    // Device is online and worn at creation time
    auto deviceStatus = MakeDeviceStatus(deviceKey, true, true, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    EXPECT_CALL(mockCrossDeviceCommManager_, GetAllDeviceStatus(_))
        .WillOnce(Return(std::vector<DeviceStatus> { deviceStatus }));
    EXPECT_CALL(mockCrossDeviceCommManager_, SubscribeDeviceStatus(_, _, _))
        .WillOnce(Return(ByMove(MakeSubscription())));

    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);
    EXPECT_TRUE(companion->GetStatus().companionDeviceStatus.isAuthMaintainActive.value_or(true));

    // Set ATL with forAddCompanion=true: not-worn timer should NOT be started because device IS worn
    companion->SetCompanionTokenAuthAtl(ATL3, true);

    auto status = companion->GetStatus();
    ASSERT_TRUE(status.tokenAuthAtl.has_value());
    EXPECT_EQ(ATL3, status.tokenAuthAtl.value());
}

HWTEST_F(CompanionTest, SetCompanionTokenAuthAtl_NotForAddCompanion_NoNotWornTimer, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);

    // Device status defaults to offline/not-worn, but not-worn timer
    // should NOT be started because forAddCompanion is false
    auto companion = Companion::Create(persistedStatus, true, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    companion->SetCompanionTokenAuthAtl(ATL3);

    auto status = companion->GetStatus();
    ASSERT_TRUE(status.tokenAuthAtl.has_value());
    EXPECT_EQ(ATL3, status.tokenAuthAtl.value());
}

// Core positive scenario: forAddCompanion=true + device not worn -> timer starts
HWTEST_F(CompanionTest, SetCompanionTokenAuthAtl_ForAddCompanionNotWorn_StartsNotWornTimer, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;

    // Device is online but NOT worn at creation time
    auto deviceStatus = MakeDeviceStatus(deviceKey, true, false, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    EXPECT_CALL(mockCrossDeviceCommManager_, GetAllDeviceStatus(_))
        .WillOnce(Return(std::vector<DeviceStatus> { deviceStatus }));
    EXPECT_CALL(mockCrossDeviceCommManager_, SubscribeDeviceStatus(_, _, _))
        .WillOnce(Return(ByMove(MakeSubscription())));

    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);
    EXPECT_FALSE(companion->GetStatus().companionDeviceStatus.isAuthMaintainActive.value_or(true));

    // Set ATL with forAddCompanion=true + device not worn -> not-worn timer SHOULD be started
    companion->SetCompanionTokenAuthAtl(ATL3, true);

    auto status = companion->GetStatus();
    ASSERT_TRUE(status.tokenAuthAtl.has_value());
    EXPECT_EQ(ATL3, status.tokenAuthAtl.value());

    // ATL still present before timer fires
    EXPECT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());
}

// Timer fires -> token revoked + HostRevokeToken called
HWTEST_F(CompanionTest, SetCompanionTokenAuthAtl_ForAddCompanionNotWorn_TimerFiresAndRevokesToken, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;

    // Device is online but NOT worn
    auto deviceStatus = MakeDeviceStatus(deviceKey, true, false, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    EXPECT_CALL(mockCrossDeviceCommManager_, GetAllDeviceStatus(_))
        .WillOnce(Return(std::vector<DeviceStatus> { deviceStatus }));
    EXPECT_CALL(mockCrossDeviceCommManager_, SubscribeDeviceStatus(_, _, _))
        .WillOnce(Return(ByMove(MakeSubscription())));

    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    // Set ATL with forAddCompanion=true + device not worn -> not-worn timer started
    companion->SetCompanionTokenAuthAtl(ATL3, true);
    ASSERT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());

    // Timer fires -> HostRevokeToken called and token cleared
    EXPECT_CALL(mockSecurityAgent_, HostRevokeToken(_)).WillRepeatedly(Return(ResultCode::SUCCESS));
    RelativeTimer::GetInstance().ExecuteAll();

    EXPECT_FALSE(companion->GetStatus().tokenAuthAtl.has_value());
}

// Device worn recovery cancels enrollment timer
HWTEST_F(CompanionTest, SetCompanionTokenAuthAtl_ForAddCompanionNotWorn_TimerCancelledOnRecovery, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;

    // Device is online but NOT worn
    auto deviceStatus = MakeDeviceStatus(deviceKey, true, false, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    EXPECT_CALL(mockCrossDeviceCommManager_, GetAllDeviceStatus(_))
        .WillOnce(Return(std::vector<DeviceStatus> { deviceStatus }));
    EXPECT_CALL(mockCrossDeviceCommManager_, SubscribeDeviceStatus(_, _, _))
        .WillOnce(Return(ByMove(MakeSubscription())));

    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    // Set ATL with forAddCompanion=true + device not worn -> not-worn timer started
    companion->SetCompanionTokenAuthAtl(ATL3, true);
    ASSERT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());

    // Device becomes worn -> authMaintainInactiveTimer_ cancelled
    auto wornStatus = MakeDeviceStatus(deviceKey, true, true, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    companion->HandleDeviceStatusUpdate(wornStatus);

    // Token should still be present (enrollment timer was cancelled)
    EXPECT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());
}

// Active token revocation (nullopt) cleans enrollment timer
HWTEST_F(CompanionTest, SetCompanionTokenAuthAtl_ForAddCompanionNotWorn_RevokedManually_CleansTimer, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;

    // Device is online but NOT worn
    auto deviceStatus = MakeDeviceStatus(deviceKey, true, false, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    EXPECT_CALL(mockCrossDeviceCommManager_, GetAllDeviceStatus(_))
        .WillOnce(Return(std::vector<DeviceStatus> { deviceStatus }));
    EXPECT_CALL(mockCrossDeviceCommManager_, SubscribeDeviceStatus(_, _, _))
        .WillOnce(Return(ByMove(MakeSubscription())));

    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    // Set ATL with forAddCompanion=true + device not worn -> not-worn timer started
    companion->SetCompanionTokenAuthAtl(ATL3, true);
    ASSERT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());

    // Manually revoke token -> enrollment timer should be cleaned
    EXPECT_CALL(mockSecurityAgent_, HostRevokeToken(_)).WillRepeatedly(Return(ResultCode::SUCCESS));
    companion->SetCompanionTokenAuthAtl(std::nullopt);
    EXPECT_FALSE(companion->GetStatus().tokenAuthAtl.has_value());

    // ExecuteAll should not trigger any stale timer
    RelativeTimer::GetInstance().ExecuteAll();
    EXPECT_FALSE(companion->GetStatus().tokenAuthAtl.has_value());
}

// Repeated SetCompanionTokenAuthAtl refreshes token, old enrollment timer still runs
HWTEST_F(CompanionTest, SetCompanionTokenAuthAtl_ForAddCompanionNotWorn_RefreshAtl_OldTimerStillRuns, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    DeviceKey deviceKey = persistedStatus.companionDeviceKey;

    // Device is online but NOT worn
    auto deviceStatus = MakeDeviceStatus(deviceKey, true, false, std::nullopt, { BUSINESS_ID_1, BUSINESS_ID_2 });
    EXPECT_CALL(mockCrossDeviceCommManager_, GetAllDeviceStatus(_))
        .WillOnce(Return(std::vector<DeviceStatus> { deviceStatus }));
    EXPECT_CALL(mockCrossDeviceCommManager_, SubscribeDeviceStatus(_, _, _))
        .WillOnce(Return(ByMove(MakeSubscription())));

    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    // Set ATL with forAddCompanion=true + device not worn -> not-worn timer started
    companion->SetCompanionTokenAuthAtl(ATL3, true);
    ASSERT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());

    // Token refreshed with forAddCompanion=false (e.g. obtain_token path)
    companion->SetCompanionTokenAuthAtl(ATL1, false);
    ASSERT_TRUE(companion->GetStatus().tokenAuthAtl.has_value());
    EXPECT_EQ(ATL1, companion->GetStatus().tokenAuthAtl.value());

    // Enrollment timer fires -> token revoked (old timer was NOT cancelled by refresh)
    EXPECT_CALL(mockSecurityAgent_, HostRevokeToken(_)).WillRepeatedly(Return(ResultCode::SUCCESS));
    RelativeTimer::GetInstance().ExecuteAll();

    EXPECT_FALSE(companion->GetStatus().tokenAuthAtl.has_value());
}

// Disabling the token always reaches the security layer, even when the token was never
// activated (pre-provisioned at enrollment, mirror already empty).
HWTEST_F(CompanionTest, SetCompanionTokenAuthAtl_DisableWithoutActivation_CleansSecurityLayer, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    // Pre-provisioned token without activation: in-memory ATL stays empty, but the disable
    // still must clean the security-layer rows.
    EXPECT_CALL(mockSecurityAgent_, HostRevokeToken(_)).WillOnce(Return(ResultCode::SUCCESS));

    companion->SetCompanionTokenAuthAtl(std::nullopt);
    EXPECT_FALSE(companion->GetStatus().tokenAuthAtl.has_value());
    testing::Mock::VerifyAndClearExpectations(&mockSecurityAgent_);
}

HWTEST_F(CompanionTest, SetCompanionTokenAuthAtl_DisableSecurityLayerFailure_LogsOnly, TestSize.Level0)
{
    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, USER_ID_100, "test_device_id", USER_ID_200);
    auto companion = Companion::Create(persistedStatus, false, mockCompanionManager_);
    ASSERT_NE(nullptr, companion);

    companion->status_.tokenAuthAtl = ATL2;

    // The security-layer failure is log-only (SetCompanionTokenAuthAtl carries no result);
    // the in-memory token is disabled either way, later disable paths re-clean the leftovers.
    EXPECT_CALL(mockSecurityAgent_, HostRevokeToken(_)).WillOnce(Return(ResultCode::GENERAL_ERROR));

    companion->SetCompanionTokenAuthAtl(std::nullopt);
    EXPECT_FALSE(companion->GetStatus().tokenAuthAtl.has_value());
    testing::Mock::VerifyAndClearExpectations(&mockSecurityAgent_);
}

} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
