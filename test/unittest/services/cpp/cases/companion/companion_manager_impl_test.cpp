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

#include <cstdint>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "mock_guard.h"

#include "companion_icon_store.h"
#include "companion_manager_impl.h"
#include "host_issue_token_request.h"
#include "host_remove_host_binding_request.h"
#include "host_sync_device_status_request.h"
#include "service_common.h"
#include "task_runner_manager.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {

constexpr UserId USER_ID_100 = 100;
constexpr UserId USER_ID_200 = 200;
constexpr UserId USER_ID_999 = 999;
constexpr TemplateId TEMPLATE_ID_12345 = 12345;
constexpr TemplateId TEMPLATE_ID_12346 = 12346;
constexpr BusinessId BUSINESS_ID_1 = static_cast<BusinessId>(1);
constexpr BusinessId BUSINESS_ID_2 = static_cast<BusinessId>(2);
constexpr BusinessId BUSINESS_ID_3 = static_cast<BusinessId>(3);
constexpr int32_t INT32_3 = 3;
constexpr uint32_t UINT32_1 = 1;
constexpr uint32_t UINT32_2 = 2;
constexpr uint32_t UINT32_4 = 4;
const DeviceKey MOCK_COMPANION_DEVICE_KEY = { .idType = DeviceIdType::UNIFIED_DEVICE_ID,
    .deviceId = "mock_companion_device_id",
    .deviceUserId = 200 };
// Each Companion::Initialize() subscribes device status once; a reload of two companions subscribes twice.
constexpr int32_t RELOAD_TWO_COMPANIONS_SUBSCRIBE_CALLS = 2;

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
    // Set addedTime to 0 for MockTimeKeeper compatibility
    status.addedTime = 0;
    status.deviceModelInfo = "TestModel";
    status.deviceUserName = "TestUser";
    status.deviceName = "TestDevice";
    return status;
}

// Default action mocks for host-side lifecycle tests: every host action succeeds while the
// requests themselves run for real.
void SetupHostCompanionActionMocks(MockGuard &guard, UserId activeUserId)
{
    EXPECT_CALL(guard.GetUserKeyManager(), SubscribeUnlockedActiveUserKey(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(guard.GetUserKeyManager(), GetUnlockedActiveUserKey())
        .WillByDefault(Return(UserKey { activeUserId, INVALID_SUB_PROFILE_ID }));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(RELOAD_TWO_COMPANIONS_SUBSCRIBE_CALLS))
        .WillRepeatedly(Invoke([]() { return MakeSubscription(); }));
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(guard.GetSecurityAgent(), HostBeginAddCompanion(_, _))
        .WillByDefault(DoAll(Invoke([](const HostBeginAddCompanionInput &, HostBeginAddCompanionOutput &output) {
            output.secMessage = { UINT32_1, UINT32_2, INT32_3, UINT32_4 };
        }),
            Return(ResultCode::SUCCESS)));
    ON_CALL(guard.GetSecurityAgent(), HostEndAddCompanion(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostRemoveCompanion(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostUpdateCompanionStatus(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostUpdateCompanionEnabledBusinessIds(_))
        .WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetRequestFactory(), CreateHostRemoveHostBindingRequest(_, _, _, _))
        .WillByDefault(Invoke([](const UserKey &hostUserKey, TemplateId templateId, const DeviceKey &companionDeviceKey,
                                  ConnectionMode connectionMode) {
            return std::make_shared<HostRemoveHostBindingRequest>(hostUserKey, templateId, companionDeviceKey,
                connectionMode);
        }));
    ON_CALL(guard.GetRequestFactory(), CreateHostIssueTokenRequest(_, _, _, _))
        .WillByDefault(Invoke([](const UserKey &hostUserKey, TemplateId templateId, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<HostIssueTokenRequest>(hostUserKey, templateId, lockStateAuthTypeValue,
                fwkUnlockMessage, MOCK_COMPANION_DEVICE_KEY);
        }));
    ON_CALL(guard.GetRequestManager(), Start(_)).WillByDefault(Return(true));
}

class CompanionManagerImplTest : public Test {
protected:
    int32_t activeUserId_ = USER_ID_100;
};

HWTEST_F(CompanionManagerImplTest, Create_001, TestSize.Level0)
{
    MockGuard guard;
    // Initialize systemTimeMs to prevent timeout in ReloadSingleCompanion
    guard.GetTimeKeeper().AdvanceSystemTime(5000);

    EXPECT_CALL(guard.GetUserKeyManager(), SubscribeUnlockedActiveUserKey(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(guard.GetUserKeyManager(), GetUnlockedActiveUserKey())
        .WillByDefault(Return(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(guard.GetSecurityAgent(), HostBeginAddCompanion(_, _))
        .WillByDefault(DoAll(Invoke([](const HostBeginAddCompanionInput &, HostBeginAddCompanionOutput &output) {
            output.secMessage = { UINT32_1, UINT32_2, INT32_3, UINT32_4 };
        }),
            Return(ResultCode::SUCCESS)));
    ON_CALL(guard.GetSecurityAgent(), HostEndAddCompanion(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostRemoveCompanion(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostUpdateCompanionStatus(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostUpdateCompanionEnabledBusinessIds(_))
        .WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetRequestFactory(), CreateHostRemoveHostBindingRequest(_, _, _, _))
        .WillByDefault(Invoke([this](const UserKey &hostUserKey, TemplateId templateId,
                                  const DeviceKey &companionDeviceKey, ConnectionMode connectionMode) {
            return std::make_shared<HostRemoveHostBindingRequest>(hostUserKey, templateId, companionDeviceKey,
                connectionMode);
        }));
    ON_CALL(guard.GetRequestFactory(), CreateHostIssueTokenRequest(_, _, _, _))
        .WillByDefault(Invoke([this](const UserKey &hostUserKey, TemplateId templateId, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<HostIssueTokenRequest>(hostUserKey, templateId, lockStateAuthTypeValue,
                fwkUnlockMessage, MOCK_COMPANION_DEVICE_KEY);
        }));
    ON_CALL(guard.GetRequestManager(), Start(_)).WillByDefault(Return(true));

    EXPECT_CALL(guard.GetUserKeyManager(), SubscribeUnlockedActiveUserKey(_))
        .WillOnce(Return(ByMove(MakeSubscription())));

    auto manager = CompanionManagerImpl::Create();
    EXPECT_NE(nullptr, manager);
}

HWTEST_F(CompanionManagerImplTest, Reload_001, TestSize.Level0)
{
    MockGuard guard;
    // Initialize systemTimeMs to prevent timeout in ReloadSingleCompanion
    guard.GetTimeKeeper().AdvanceSystemTime(5000);

    EXPECT_CALL(guard.GetUserKeyManager(), SubscribeUnlockedActiveUserKey(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(guard.GetUserKeyManager(), GetUnlockedActiveUserKey())
        .WillByDefault(Return(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(guard.GetSecurityAgent(), HostBeginAddCompanion(_, _))
        .WillByDefault(DoAll(Invoke([](const HostBeginAddCompanionInput &, HostBeginAddCompanionOutput &output) {
            output.secMessage = { UINT32_1, UINT32_2, INT32_3, UINT32_4 };
        }),
            Return(ResultCode::SUCCESS)));
    ON_CALL(guard.GetSecurityAgent(), HostEndAddCompanion(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostRemoveCompanion(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostUpdateCompanionStatus(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostUpdateCompanionEnabledBusinessIds(_))
        .WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetRequestFactory(), CreateHostRemoveHostBindingRequest(_, _, _, _))
        .WillByDefault(Invoke([this](const UserKey &hostUserKey, TemplateId templateId,
                                  const DeviceKey &companionDeviceKey, ConnectionMode connectionMode) {
            return std::make_shared<HostRemoveHostBindingRequest>(hostUserKey, templateId, companionDeviceKey,
                connectionMode);
        }));
    ON_CALL(guard.GetRequestFactory(), CreateHostIssueTokenRequest(_, _, _, _))
        .WillByDefault(Invoke([this](const UserKey &hostUserKey, TemplateId templateId, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<HostIssueTokenRequest>(hostUserKey, templateId, lockStateAuthTypeValue,
                fwkUnlockMessage, MOCK_COMPANION_DEVICE_KEY);
        }));
    ON_CALL(guard.GetRequestManager(), Start(_)).WillByDefault(Return(true));

    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    std::vector<PersistedCompanionStatus> emptyList;
    std::vector<TemplateId> emptyTemplateIds;
    manager->Reload(emptyList, emptyTemplateIds);

    EXPECT_EQ(0u, manager->GetAllCompanionStatus().size());
}

HWTEST_F(CompanionManagerImplTest, Reload_002, TestSize.Level0)
{
    MockGuard guard;
    // Initialize systemTimeMs to prevent timeout in ReloadSingleCompanion
    guard.GetTimeKeeper().AdvanceSystemTime(5000);

    EXPECT_CALL(guard.GetUserKeyManager(), SubscribeUnlockedActiveUserKey(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(guard.GetUserKeyManager(), GetUnlockedActiveUserKey())
        .WillByDefault(Return(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(guard.GetSecurityAgent(), HostBeginAddCompanion(_, _))
        .WillByDefault(DoAll(Invoke([](const HostBeginAddCompanionInput &, HostBeginAddCompanionOutput &output) {
            output.secMessage = { UINT32_1, UINT32_2, INT32_3, UINT32_4 };
        }),
            Return(ResultCode::SUCCESS)));
    ON_CALL(guard.GetSecurityAgent(), HostEndAddCompanion(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostRemoveCompanion(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostUpdateCompanionStatus(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostUpdateCompanionEnabledBusinessIds(_))
        .WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetRequestFactory(), CreateHostRemoveHostBindingRequest(_, _, _, _))
        .WillByDefault(Invoke([this](const UserKey &hostUserKey, TemplateId templateId,
                                  const DeviceKey &companionDeviceKey, ConnectionMode connectionMode) {
            return std::make_shared<HostRemoveHostBindingRequest>(hostUserKey, templateId, companionDeviceKey,
                connectionMode);
        }));
    ON_CALL(guard.GetRequestFactory(), CreateHostIssueTokenRequest(_, _, _, _))
        .WillByDefault(Invoke([this](const UserKey &hostUserKey, TemplateId templateId, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<HostIssueTokenRequest>(hostUserKey, templateId, lockStateAuthTypeValue,
                fwkUnlockMessage, MOCK_COMPANION_DEVICE_KEY);
        }));
    ON_CALL(guard.GetRequestManager(), Start(_)).WillByDefault(Return(true));

    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    auto status = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList = { status };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    EXPECT_EQ(UINT32_1, manager->GetAllCompanionStatus().size());
}

HWTEST_F(CompanionManagerImplTest, Reload_003, TestSize.Level0)
{
    MockGuard guard;
    // Initialize systemTimeMs to prevent timeout in ReloadSingleCompanion
    guard.GetTimeKeeper().AdvanceSystemTime(5000);

    EXPECT_CALL(guard.GetUserKeyManager(), SubscribeUnlockedActiveUserKey(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(guard.GetUserKeyManager(), GetUnlockedActiveUserKey())
        .WillByDefault(Return(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(guard.GetSecurityAgent(), HostBeginAddCompanion(_, _))
        .WillByDefault(DoAll(Invoke([](const HostBeginAddCompanionInput &, HostBeginAddCompanionOutput &output) {
            output.secMessage = { UINT32_1, UINT32_2, INT32_3, UINT32_4 };
        }),
            Return(ResultCode::SUCCESS)));
    ON_CALL(guard.GetSecurityAgent(), HostEndAddCompanion(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostRemoveCompanion(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostUpdateCompanionStatus(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostUpdateCompanionEnabledBusinessIds(_))
        .WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetSecurityAgent(), HostRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(guard.GetRequestFactory(), CreateHostRemoveHostBindingRequest(_, _, _, _))
        .WillByDefault(Invoke([this](const UserKey &hostUserKey, TemplateId templateId,
                                  const DeviceKey &companionDeviceKey, ConnectionMode connectionMode) {
            return std::make_shared<HostRemoveHostBindingRequest>(hostUserKey, templateId, companionDeviceKey,
                connectionMode);
        }));
    ON_CALL(guard.GetRequestFactory(), CreateHostIssueTokenRequest(_, _, _, _))
        .WillByDefault(Invoke([this](const UserKey &hostUserKey, TemplateId templateId, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<HostIssueTokenRequest>(hostUserKey, templateId, lockStateAuthTypeValue,
                fwkUnlockMessage, MOCK_COMPANION_DEVICE_KEY);
        }));
    ON_CALL(guard.GetRequestManager(), Start(_)).WillByDefault(Return(true));

    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    EXPECT_CALL(guard.GetCrossDeviceCommManager(), SubscribeDeviceStatus(_, _, _)).WillOnce(Return(nullptr));

    auto status = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList = { status };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    EXPECT_EQ(0u, manager->GetAllCompanionStatus().size());
}

HWTEST_F(CompanionManagerImplTest, GetCompanionStatusByTemplateId_001, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    auto status = manager->GetCompanionStatus(TEMPLATE_ID_12345);
    ASSERT_TRUE(status.has_value());
    EXPECT_EQ(TEMPLATE_ID_12345, status->templateId);
    EXPECT_EQ(activeUserId_, status->hostUserKey.userId);
}

HWTEST_F(CompanionManagerImplTest, GetCompanionStatusByTemplateId_002, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    auto status = manager->GetCompanionStatus(TEMPLATE_ID_12345);
    EXPECT_FALSE(status.has_value());
}

HWTEST_F(CompanionManagerImplTest, GetCompanionStatusByDeviceUser_001, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    DeviceKey deviceKey;
    deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    deviceKey.deviceId = "device-1";
    deviceKey.deviceUserId = USER_ID_200;

    auto status = manager->GetCompanionStatus(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }, deviceKey);
    ASSERT_TRUE(status.has_value());
    EXPECT_EQ(TEMPLATE_ID_12345, status->templateId);
}

HWTEST_F(CompanionManagerImplTest, GetCompanionStatusByDeviceUser_002, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    DeviceKey deviceKey;
    deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    deviceKey.deviceId = "device-1";
    deviceKey.deviceUserId = USER_ID_200;

    auto status = manager->GetCompanionStatus(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }, deviceKey);
    EXPECT_FALSE(status.has_value());
}

HWTEST_F(CompanionManagerImplTest, SubscribeCompanionDeviceStatusChange_001, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    bool callbackInvoked = false;
    auto subscription = manager->SubscribeCompanionDeviceStatusChange(
        [&callbackInvoked](const std::vector<CompanionStatus> &statusList) {
            (void)statusList;
            callbackInvoked = true;
        });

    EXPECT_NE(subscription, nullptr);

    manager->NotifyCompanionStatusChange();
    // NotifyCompanionStatusChange coalesces behind a dirty flag: the posted scheduler task builds
    // the snapshot and posts the dispatch, so drain the queue until settled.
    TaskRunnerManager::GetInstance().EnsureAllTaskExecuted();

    EXPECT_TRUE(callbackInvoked);
}

HWTEST_F(CompanionManagerImplTest, SubscribeCompanionDeviceStatusChange_EmptyCallbackReturnsNull, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(manager, nullptr);

    auto subscription = manager->SubscribeCompanionDeviceStatusChange(nullptr);
    EXPECT_EQ(subscription, nullptr);
}

HWTEST_F(CompanionManagerImplTest, UnsubscribeCompanionDeviceStatusChange_001, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    bool callbackInvoked = false;
    {
        auto subscription = manager->SubscribeCompanionDeviceStatusChange(
            [&callbackInvoked](const std::vector<CompanionStatus> &) { callbackInvoked = true; });
        // subscription will be destroyed when leaving this scope
    }

    manager->NotifyCompanionStatusChange();
    TaskRunnerManager::GetInstance().EnsureAllTaskExecuted();

    EXPECT_FALSE(callbackInvoked);
}

// Every trigger fans out its own notify round over the snapshot taken when the trigger fired: the
// first Notify sees the still-empty companion set, the second sees the reloaded set.
HWTEST_F(CompanionManagerImplTest, NotifyCompanionStatusChange_EachTriggerFansOutCurrentSnapshot, TestSize.Level0)
{
    MockGuard guard;
    // Initialize systemTimeMs to prevent timeout in ReloadSingleCompanion
    guard.GetTimeKeeper().AdvanceSystemTime(5000);
    EXPECT_CALL(guard.GetUserKeyManager(), SubscribeUnlockedActiveUserKey(_))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), SubscribeDeviceStatus(_, _, _))
        .Times(AtMost(1))
        .WillOnce(Return(ByMove(MakeSubscription())));

    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    int32_t callbackCount = 0;
    std::vector<size_t> snapshotSizes;
    auto subscription = manager->SubscribeCompanionDeviceStatusChange(
        [&callbackCount, &snapshotSizes](const std::vector<CompanionStatus> &statusList) {
            callbackCount++;
            snapshotSizes.push_back(statusList.size());
        });
    EXPECT_NE(subscription, nullptr);

    // First trigger fans out over the still-empty companion set.
    manager->NotifyCompanionStatusChange();

    // The companion set changes before the second trigger; each trigger carries its own snapshot.
    auto status = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList = { status };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);
    manager->NotifyCompanionStatusChange();

    TaskRunnerManager::GetInstance().EnsureAllTaskExecuted();

    EXPECT_EQ(callbackCount, 2);
    ASSERT_EQ(snapshotSizes.size(), 2u);
    EXPECT_EQ(snapshotSizes[0], 0u);
    EXPECT_EQ(snapshotSizes[1], UINT32_1);
}

HWTEST_F(CompanionManagerImplTest, BeginAddCompanion_001, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = INVALID_USER_ID;

    HostBeginAddCompanionInput params;
    std::vector<uint8_t> beginAddHostBindingReplySecMessage;
    std::vector<SelectedAlgorithms> selectedAlgorithmsList;
    ResultCode ret = manager->BeginAddCompanion(params, beginAddHostBindingReplySecMessage, selectedAlgorithmsList);

    EXPECT_EQ(ret, ResultCode::GENERAL_ERROR);
}

HWTEST_F(CompanionManagerImplTest, BeginAddCompanion_002, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    HostBeginAddCompanionInput params;
    params.hostDeviceKey.deviceUserId = USER_ID_999;
    std::vector<uint8_t> beginAddHostBindingReplySecMessage;
    std::vector<SelectedAlgorithms> selectedAlgorithmsList;
    ResultCode ret = manager->BeginAddCompanion(params, beginAddHostBindingReplySecMessage, selectedAlgorithmsList);

    EXPECT_EQ(ret, ResultCode::GENERAL_ERROR);
}

HWTEST_F(CompanionManagerImplTest, BeginAddCompanion_003, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    EXPECT_CALL(guard.GetSecurityAgent(), HostBeginAddCompanion(_, _)).WillOnce(Return(ResultCode::GENERAL_ERROR));

    HostBeginAddCompanionInput params;
    params.requestId = UINT32_1;
    params.hostDeviceKey.deviceUserId = activeUserId_;
    std::vector<uint8_t> beginAddHostBindingReplySecMessage;
    std::vector<SelectedAlgorithms> selectedAlgorithmsList;
    ResultCode ret = manager->BeginAddCompanion(params, beginAddHostBindingReplySecMessage, selectedAlgorithmsList);

    EXPECT_EQ(ret, ResultCode::GENERAL_ERROR);
}

HWTEST_F(CompanionManagerImplTest, BeginAddCompanion_004, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    EXPECT_CALL(guard.GetSecurityAgent(), HostBeginAddCompanion(_, _))
        .WillOnce(DoAll(Invoke([](const HostBeginAddCompanionInput &, HostBeginAddCompanionOutput &output) {
            output.secMessage.clear();
        }),
            Return(ResultCode::SUCCESS)));

    HostBeginAddCompanionInput params;
    params.requestId = UINT32_1;
    params.hostDeviceKey.deviceUserId = activeUserId_;
    std::vector<uint8_t> beginAddHostBindingReplySecMessage;
    std::vector<SelectedAlgorithms> selectedAlgorithmsList;
    ResultCode ret = manager->BeginAddCompanion(params, beginAddHostBindingReplySecMessage, selectedAlgorithmsList);

    EXPECT_EQ(ret, ResultCode::GENERAL_ERROR);
}

HWTEST_F(CompanionManagerImplTest, BeginAddCompanion_005, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    EXPECT_CALL(guard.GetSecurityAgent(), HostBeginAddCompanion(_, _))
        .WillOnce(DoAll(Invoke([](const HostBeginAddCompanionInput &, HostBeginAddCompanionOutput &output) {
            output.secMessage = { UINT32_1, UINT32_2, INT32_3, UINT32_4 };
            output.selectedAlgorithmsList = { SelectedAlgorithms { .kaAlgorithm = 1 } };
        }),
            Return(ResultCode::SUCCESS)));

    HostBeginAddCompanionInput params;
    params.requestId = UINT32_1;
    params.hostDeviceKey.deviceUserId = activeUserId_;
    std::vector<uint8_t> beginAddHostBindingReplySecMessage;
    std::vector<SelectedAlgorithms> selectedAlgorithmsList;
    ResultCode ret = manager->BeginAddCompanion(params, beginAddHostBindingReplySecMessage, selectedAlgorithmsList);

    EXPECT_EQ(ret, ResultCode::SUCCESS);
}

HWTEST_F(CompanionManagerImplTest, BeginAddCompanion_SubProfileDriftRejected, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    // Begin must apply the same full-key comparison as End: a drifted sub-profile in the request's
    // host device key is rejected before the security agent is ever called.
    manager->activeUserKey_.userId = activeUserId_;
    manager->activeUserKey_.subProfileId = 42;

    EXPECT_CALL(guard.GetSecurityAgent(), HostBeginAddCompanion(_, _)).Times(0);

    HostBeginAddCompanionInput params;
    params.requestId = UINT32_1;
    params.hostDeviceKey.deviceUserId = activeUserId_;
    params.hostDeviceKey.deviceSubProfileId = 43;
    std::vector<uint8_t> beginAddHostBindingReplySecMessage;
    std::vector<SelectedAlgorithms> selectedAlgorithmsList;
    ResultCode ret = manager->BeginAddCompanion(params, beginAddHostBindingReplySecMessage, selectedAlgorithmsList);

    EXPECT_EQ(ret, ResultCode::GENERAL_ERROR);
}

HWTEST_F(CompanionManagerImplTest, EndAddCompanion_001, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = INVALID_USER_ID;

    HostEndAddCompanionInput input;
    HostEndAddCompanionOutput output;
    ResultCode ret = manager->EndAddCompanion(input, output);

    EXPECT_EQ(ret, ResultCode::GENERAL_ERROR);
}

HWTEST_F(CompanionManagerImplTest, EndAddCompanion_002, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    HostEndAddCompanionInput input;
    input.companionStatus.hostUserKey.userId = USER_ID_999;
    HostEndAddCompanionOutput output;
    ResultCode ret = manager->EndAddCompanion(input, output);

    EXPECT_EQ(ret, ResultCode::GENERAL_ERROR);
}

HWTEST_F(CompanionManagerImplTest, EndAddCompanion_003, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    EXPECT_CALL(guard.GetSecurityAgent(), HostEndAddCompanion(_, _)).WillOnce(Return(ResultCode::GENERAL_ERROR));

    HostEndAddCompanionInput input;
    input.companionStatus.hostUserKey.userId = activeUserId_;
    HostEndAddCompanionOutput output;
    ResultCode ret = manager->EndAddCompanion(input, output);

    EXPECT_EQ(ret, ResultCode::GENERAL_ERROR);
}

HWTEST_F(CompanionManagerImplTest, EndAddCompanion_004, TestSize.Level0)
{
    MockGuard guard;
    // Initialize systemTimeMs to prevent timeout
    guard.GetTimeKeeper().AdvanceSystemTime(5000);

    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    HostEndAddCompanionInput input;
    input.companionStatus = MakePersistedStatus(0, activeUserId_, "device-1", USER_ID_200);
    HostEndAddCompanionOutput output;

    EXPECT_CALL(guard.GetSecurityAgent(), HostEndAddCompanion(_, _))
        .WillOnce(DoAll(Invoke([](const HostEndAddCompanionInput &, HostEndAddCompanionOutput &secOutput) {
            secOutput.templateId = TEMPLATE_ID_12345;
            secOutput.fwkResultMessage = { UINT32_4, 6, 7, 8 };
            secOutput.maxAtl = ATL2;
            secOutput.enrolledCapabilityList = { static_cast<uint16_t>(Capability::DELEGATE_AUTH) };
        }),
            Return(ResultCode::SUCCESS)));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), SubscribeDeviceStatus(_, _, _))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));

    ResultCode ret = manager->EndAddCompanion(input, output);

    EXPECT_EQ(ret, ResultCode::SUCCESS);
    EXPECT_EQ(output.fwkResultMessage.size(), UINT32_4);
    EXPECT_FALSE(manager->GetCompanionStatus(TEMPLATE_ID_12345).has_value());
    auto companion = manager->FindCompanionByTemplateId(TEMPLATE_ID_12345);
    ASSERT_NE(companion, nullptr);
    // The negotiated intersection returned by the security layer seeds the enrolled capability list.
    EXPECT_EQ(companion->GetStatus().companionDeviceStatus.capabilities,
        std::vector<Capability> { Capability::DELEGATE_AUTH });
    // The mirror tier comes from the security-layer device capability, not the caller-provided status.
    EXPECT_EQ(companion->GetStatus().companionDeviceStatus.maxAuthTrustLevel, ATL2);
    companion->SetAddedToIdm(true);
    DeviceStatus deviceStatus = companion->GetStatus().companionDeviceStatus;
    deviceStatus.isOnline = true;
    deviceStatus.capabilities = { Capability::TOKEN_AUTH };
    companion->status_.companionDeviceStatus = deviceStatus;
    EXPECT_TRUE(manager->IsCapabilitySupported(TEMPLATE_ID_12345, Capability::TOKEN_AUTH));
    EXPECT_FALSE(manager->IsCapabilitySupported(TEMPLATE_ID_12345, Capability::DELEGATE_AUTH));
}

HWTEST_F(CompanionManagerImplTest, EndAddCompanion_005, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    HostEndAddCompanionInput input;
    input.companionStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    HostEndAddCompanionOutput output;

    EXPECT_CALL(guard.GetSecurityAgent(), HostEndAddCompanion(_, _)).WillOnce(Return(ResultCode::SUCCESS));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), SubscribeDeviceStatus(_, _, _)).WillOnce(Return(nullptr));

    ResultCode ret = manager->EndAddCompanion(input, output);

    EXPECT_EQ(ret, ResultCode::GENERAL_ERROR);
}

// a V2-enrolled companion keeps its protocol across persistence and requires binding signatures
HWTEST_F(CompanionManagerImplTest, EndAddCompanion_006, TestSize.Level0)
{
    MockGuard guard;
    guard.GetTimeKeeper().AdvanceSystemTime(5000);

    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    HostEndAddCompanionInput input;
    input.companionStatus = MakePersistedStatus(0, activeUserId_, "device-1", USER_ID_200);
    input.companionStatus.enrolledProtocolId = ProtocolId::VERSION_2;
    HostEndAddCompanionOutput output;

    EXPECT_CALL(guard.GetSecurityAgent(), HostEndAddCompanion(_, _))
        .WillOnce(DoAll(Invoke([](const HostEndAddCompanionInput &, HostEndAddCompanionOutput &secOutput) {
            secOutput.templateId = TEMPLATE_ID_12345;
        }),
            Return(ResultCode::SUCCESS)));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), SubscribeDeviceStatus(_, _, _))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));

    ResultCode ret = manager->EndAddCompanion(input, output);
    EXPECT_EQ(ret, ResultCode::SUCCESS);

    manager->OnTemplateListChanged(activeUserId_, { TEMPLATE_ID_12345 });
    auto companionStatus = manager->GetCompanionStatus(TEMPLATE_ID_12345);
    ASSERT_TRUE(companionStatus.has_value());
    EXPECT_EQ(companionStatus->enrolledProtocolId, ProtocolId::VERSION_2);
    EXPECT_TRUE(manager->IsBindingSignatureRequired(TEMPLATE_ID_12345));
}

HWTEST_F(CompanionManagerImplTest, EndAddCompanion_007, TestSize.Level0)
{
    MockGuard guard;
    guard.GetTimeKeeper().AdvanceSystemTime(5000);

    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    HostEndAddCompanionInput input;
    input.companionStatus = MakePersistedStatus(0, activeUserId_, "device-1", USER_ID_200);
    HostEndAddCompanionOutput output;

    EXPECT_CALL(guard.GetSecurityAgent(), HostEndAddCompanion(_, _))
        .WillOnce(DoAll(Invoke([](const HostEndAddCompanionInput &, HostEndAddCompanionOutput &secOutput) {
            secOutput.templateId = TEMPLATE_ID_12345;
        }),
            Return(ResultCode::SUCCESS)));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), SubscribeDeviceStatus(_, _, _))
        .WillOnce(Return(ByMove(MakeSubscription())));
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));

    ResultCode ret = manager->EndAddCompanion(input, output);
    EXPECT_EQ(ret, ResultCode::SUCCESS);

    manager->OnTemplateListChanged(activeUserId_, { TEMPLATE_ID_12345 });
    auto companionStatus = manager->GetCompanionStatus(TEMPLATE_ID_12345);
    ASSERT_TRUE(companionStatus.has_value());
    EXPECT_NE(companionStatus->enrolledProtocolId, ProtocolId::VERSION_2);
    EXPECT_FALSE(manager->IsBindingSignatureRequired(TEMPLATE_ID_12345));
}

HWTEST_F(CompanionManagerImplTest, RemoveCompanion_001, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    EXPECT_CALL(guard.GetSecurityAgent(), HostRemoveCompanion(_, _)).WillOnce(Return(ResultCode::GENERAL_ERROR));

    ResultCode ret = manager->RemoveCompanion(TEMPLATE_ID_12345, true, ConnectionMode::FOREGROUND);
    EXPECT_EQ(ret, ResultCode::GENERAL_ERROR);
}

HWTEST_F(CompanionManagerImplTest, RemoveCompanion_002, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    EXPECT_CALL(guard.GetSecurityAgent(), HostRemoveCompanion(_, _)).WillOnce(Return(ResultCode::SUCCESS));
    EXPECT_CALL(guard.GetRequestFactory(), CreateHostRemoveHostBindingRequest(_, _, _, ConnectionMode::FOREGROUND))
        .WillOnce(Return(nullptr));

    ResultCode ret = manager->RemoveCompanion(TEMPLATE_ID_12345, true, ConnectionMode::FOREGROUND);

    EXPECT_EQ(ret, ResultCode::SUCCESS);
    EXPECT_FALSE(manager->GetCompanionStatus(TEMPLATE_ID_12345).has_value());
}

HWTEST_F(CompanionManagerImplTest, RemoveCompanion_003, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    EXPECT_CALL(guard.GetSecurityAgent(), HostRemoveCompanion(_, _)).WillOnce(Return(ResultCode::SUCCESS));
    EXPECT_CALL(guard.GetRequestFactory(), CreateHostRemoveHostBindingRequest(_, _, _, ConnectionMode::FOREGROUND))
        .WillOnce(Invoke([this](const UserKey &hostUserKey, TemplateId templateId, const DeviceKey &companionDeviceKey,
                             ConnectionMode connectionMode) {
            return std::make_shared<HostRemoveHostBindingRequest>(hostUserKey, templateId, companionDeviceKey,
                connectionMode);
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(false));

    ResultCode ret = manager->RemoveCompanion(TEMPLATE_ID_12345, true, ConnectionMode::FOREGROUND);

    EXPECT_EQ(ret, ResultCode::SUCCESS);
    EXPECT_FALSE(manager->GetCompanionStatus(TEMPLATE_ID_12345).has_value());
}

HWTEST_F(CompanionManagerImplTest, RemoveCompanion_004, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    EXPECT_CALL(guard.GetSecurityAgent(), HostRemoveCompanion(_, _)).WillOnce(Return(ResultCode::SUCCESS));
    EXPECT_CALL(guard.GetRequestFactory(), CreateHostRemoveHostBindingRequest(_, _, _, ConnectionMode::FOREGROUND))
        .WillOnce(Invoke([this](const UserKey &hostUserKey, TemplateId templateId, const DeviceKey &companionDeviceKey,
                             ConnectionMode connectionMode) {
            return std::make_shared<HostRemoveHostBindingRequest>(hostUserKey, templateId, companionDeviceKey,
                connectionMode);
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(true));

    ResultCode ret = manager->RemoveCompanion(TEMPLATE_ID_12345, true, ConnectionMode::FOREGROUND);

    EXPECT_EQ(ret, ResultCode::SUCCESS);
    EXPECT_FALSE(manager->GetCompanionStatus(TEMPLATE_ID_12345).has_value()); // Companion is removed
}

HWTEST_F(CompanionManagerImplTest, RemoveCompanion_005, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    // Normal unbind: the explicit disable in RemoveCompanion revokes while the template still exists;
    // the erase-triggered destructor fires a second, idempotent HostRevokeToken — accepted.
    EXPECT_CALL(guard.GetSecurityAgent(), HostRevokeToken(_)).Times(2).WillRepeatedly(Return(ResultCode::SUCCESS));
    EXPECT_CALL(guard.GetSecurityAgent(), HostRemoveCompanion(_, _)).WillOnce(Return(ResultCode::SUCCESS));
    EXPECT_CALL(guard.GetRequestFactory(), CreateHostRemoveHostBindingRequest(_, _, _, ConnectionMode::FOREGROUND))
        .WillOnce(Invoke([this](const UserKey &hostUserKey, TemplateId templateId, const DeviceKey &companionDeviceKey,
                             ConnectionMode connectionMode) {
            return std::make_shared<HostRemoveHostBindingRequest>(hostUserKey, templateId, companionDeviceKey,
                connectionMode);
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(true));

    ResultCode ret = manager->RemoveCompanion(TEMPLATE_ID_12345, true, ConnectionMode::FOREGROUND);

    EXPECT_EQ(ret, ResultCode::SUCCESS);
    EXPECT_FALSE(manager->GetCompanionStatus(TEMPLATE_ID_12345).has_value());
}

HWTEST_F(CompanionManagerImplTest, UpdateCompanionEnabledBusinessIds_001, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    std::vector<BusinessId> businessIds = { BUSINESS_ID_1, BUSINESS_ID_2, BUSINESS_ID_3 };
    ResultCode ret = manager->UpdateCompanionEnabledBusinessIds(TEMPLATE_ID_12345, businessIds);
    EXPECT_EQ(ret, ResultCode::NOT_ENROLLED);
}

HWTEST_F(CompanionManagerImplTest, UpdateCompanionEnabledBusinessIds_002, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    EXPECT_CALL(guard.GetSecurityAgent(), HostUpdateCompanionEnabledBusinessIds(_))
        .WillOnce(Return(ResultCode::NOT_ENROLLED));

    std::vector<BusinessId> businessIds = { BUSINESS_ID_1, BUSINESS_ID_2, BUSINESS_ID_3 };
    ResultCode ret = manager->UpdateCompanionEnabledBusinessIds(TEMPLATE_ID_12345, businessIds);
    EXPECT_EQ(ret, ResultCode::NOT_ENROLLED);
}

HWTEST_F(CompanionManagerImplTest, UpdateCompanionEnabledBusinessIds_003, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    EXPECT_CALL(guard.GetSecurityAgent(), HostUpdateCompanionEnabledBusinessIds(_))
        .WillOnce(Return(ResultCode::SUCCESS));

    std::vector<BusinessId> businessIds = { BUSINESS_ID_1, BUSINESS_ID_2, BUSINESS_ID_3 };
    ResultCode ret = manager->UpdateCompanionEnabledBusinessIds(TEMPLATE_ID_12345, businessIds);
    EXPECT_EQ(ret, ResultCode::SUCCESS);
}

HWTEST_F(CompanionManagerImplTest, SetCompanionTokenAuthAtl_001, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    bool result = manager->SetCompanionTokenAuthAtl(TEMPLATE_ID_12345, std::nullopt, false);
    EXPECT_FALSE(result);
}

HWTEST_F(CompanionManagerImplTest, SetCompanionTokenAuthAtl_002, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    bool result = manager->SetCompanionTokenAuthAtl(TEMPLATE_ID_12345, ATL3, false);
    EXPECT_TRUE(result);

    auto status = manager->GetCompanionStatus(TEMPLATE_ID_12345);
    ASSERT_TRUE(status.has_value());
    ASSERT_TRUE(status->tokenAuthAtl.has_value());
    EXPECT_EQ(status->tokenAuthAtl.value(), ATL3);
}

HWTEST_F(CompanionManagerImplTest, SetCompanionTokenAuthAtl_003, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    bool result = manager->SetCompanionTokenAuthAtl(TEMPLATE_ID_12345, 12345, false);
    EXPECT_TRUE(result);

    auto status = manager->GetCompanionStatus(TEMPLATE_ID_12345);
    ASSERT_TRUE(status.has_value());
    EXPECT_FALSE(status->tokenAuthAtl.has_value());
}

HWTEST_F(CompanionManagerImplTest, OnActiveUserKeyChanged_001, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    manager->OnActiveUserKeyChanged(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID });

    auto status = manager->GetCompanionStatus(TEMPLATE_ID_12345);
    EXPECT_TRUE(status.has_value());
}

HWTEST_F(CompanionManagerImplTest, OnActiveUserKeyChanged_002, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    manager->OnActiveUserKeyChanged(UserKey { USER_ID_200, INVALID_SUB_PROFILE_ID });

    EXPECT_FALSE(manager->GetCompanionStatus(TEMPLATE_ID_12345).has_value());
    EXPECT_EQ(manager->activeUserKey_.userId, USER_ID_200);
}

HWTEST_F(CompanionManagerImplTest, OnActiveUserKeyChanged_003, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    manager->OnActiveUserKeyChanged(UserKey { INVALID_USER_ID, INVALID_SUB_PROFILE_ID });

    EXPECT_FALSE(manager->GetCompanionStatus(TEMPLATE_ID_12345).has_value());
    EXPECT_EQ(manager->activeUserKey_.userId, INVALID_USER_ID);
}

// Token-holding companions notify from their destructors while the companion list is being
// cleared: the notify must observe the already-cleared set, never the half-cleared list.
HWTEST_F(CompanionManagerImplTest, OnActiveUserKeyChanged_TokenHoldersNotifyAfterClear, TestSize.Level0)
{
    MockGuard guard;
    // Initialize systemTimeMs to prevent timeout in ReloadSingleCompanion
    guard.GetTimeKeeper().AdvanceSystemTime(5000);
    SetupHostCompanionActionMocks(guard, activeUserId_);

    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    std::vector<PersistedCompanionStatus> persistedList { MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_,
                                                              "device-1", USER_ID_200),
        MakePersistedStatus(TEMPLATE_ID_12346, activeUserId_, "device-2", USER_ID_200) };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345, TEMPLATE_ID_12346 };
    manager->Reload(persistedList, activeTemplateIds);
    ASSERT_TRUE(manager->GetCompanionStatus(TEMPLATE_ID_12345).has_value());
    ASSERT_TRUE(manager->GetCompanionStatus(TEMPLATE_ID_12346).has_value());
    ASSERT_TRUE(manager->SetCompanionTokenAuthAtl(TEMPLATE_ID_12345, ATL3, false));
    ASSERT_TRUE(manager->SetCompanionTokenAuthAtl(TEMPLATE_ID_12346, ATL3, false));
    TaskRunnerManager::GetInstance().EnsureAllTaskExecuted();

    std::vector<size_t> snapshotSizes;
    auto subscription =
        manager->SubscribeCompanionDeviceStatusChange([&snapshotSizes](const std::vector<CompanionStatus> &statusList) {
            snapshotSizes.push_back(statusList.size());
        });
    ASSERT_NE(subscription, nullptr);
    // Both companions are visible to subscribers before the user key changes.
    manager->NotifyCompanionStatusChange();
    TaskRunnerManager::GetInstance().EnsureAllTaskExecuted();
    ASSERT_EQ(snapshotSizes, std::vector<size_t> { 2u });
    snapshotSizes.clear();

    manager->OnActiveUserKeyChanged(UserKey { INVALID_USER_ID, INVALID_SUB_PROFILE_ID });
    TaskRunnerManager::GetInstance().EnsureAllTaskExecuted();

    EXPECT_TRUE(manager->GetAllCompanionStatus().empty());
    ASSERT_FALSE(snapshotSizes.empty());
    for (size_t size : snapshotSizes) {
        EXPECT_EQ(size, 0u);
    }
}

// Companions without a token do not notify from their destructors: the manager itself must still
// deliver the final empty list when the active user key becomes invalid.
HWTEST_F(CompanionManagerImplTest, OnActiveUserKeyChanged_NotifiesEmptyListWithoutTokenHolders, TestSize.Level0)
{
    MockGuard guard;
    guard.GetTimeKeeper().AdvanceSystemTime(5000);
    SetupHostCompanionActionMocks(guard, activeUserId_);

    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    std::vector<PersistedCompanionStatus> persistedList { MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_,
                                                              "device-1", USER_ID_200),
        MakePersistedStatus(TEMPLATE_ID_12346, activeUserId_, "device-2", USER_ID_200) };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345, TEMPLATE_ID_12346 };
    manager->Reload(persistedList, activeTemplateIds);
    TaskRunnerManager::GetInstance().EnsureAllTaskExecuted();

    std::vector<size_t> snapshotSizes;
    auto subscription =
        manager->SubscribeCompanionDeviceStatusChange([&snapshotSizes](const std::vector<CompanionStatus> &statusList) {
            snapshotSizes.push_back(statusList.size());
        });
    ASSERT_NE(subscription, nullptr);

    manager->OnActiveUserKeyChanged(UserKey { INVALID_USER_ID, INVALID_SUB_PROFILE_ID });
    TaskRunnerManager::GetInstance().EnsureAllTaskExecuted();

    EXPECT_TRUE(manager->GetAllCompanionStatus().empty());
    EXPECT_EQ(snapshotSizes, std::vector<size_t> { 0u });
}

HWTEST_F(CompanionManagerImplTest, AddCompanionInternal_001, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    ResultCode ret = manager->AddCompanionInternal(nullptr);

    EXPECT_EQ(ret, ResultCode::GENERAL_ERROR);
}

HWTEST_F(CompanionManagerImplTest, StartIssueTokenRequests_001, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    std::vector<uint64_t> templateIds;
    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;

    manager->StartIssueTokenRequests(templateIds, lockStateAuthTypeValue, fwkUnlockMessage);
}

HWTEST_F(CompanionManagerImplTest, StartIssueTokenRequests_002, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    std::vector<uint64_t> templateIds = { UINT32_1 };
    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;

    EXPECT_CALL(guard.GetRequestFactory(), CreateHostIssueTokenRequest(_, _, _, _)).Times(0);

    manager->StartIssueTokenRequests(templateIds, lockStateAuthTypeValue, fwkUnlockMessage);
}

HWTEST_F(CompanionManagerImplTest, StartIssueTokenRequests_003, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    persistedStatus.isValid = false;
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    std::vector<uint64_t> templateIds = { TEMPLATE_ID_12345 };
    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;

    EXPECT_CALL(guard.GetRequestFactory(), CreateHostIssueTokenRequest(_, _, _, _)).Times(0);

    manager->StartIssueTokenRequests(templateIds, lockStateAuthTypeValue, fwkUnlockMessage);
}

HWTEST_F(CompanionManagerImplTest, StartIssueTokenRequests_NotPhysicalOnline_Skips, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);

    // Device is online and capable, but IsPhysicalOnline stays false (mock default)
    DeviceStatus deviceStatus;
    deviceStatus.deviceKey = persistedStatus.companionDeviceKey;
    deviceStatus.isOnline = true;
    deviceStatus.isAuthMaintainActive = true;
    deviceStatus.capabilities = { Capability::TOKEN_AUTH };
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(deviceStatus));

    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    std::vector<uint64_t> templateIds = { TEMPLATE_ID_12345 };
    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;

    EXPECT_CALL(guard.GetRequestFactory(), CreateHostIssueTokenRequest(_, _, _, _)).Times(0);

    manager->StartIssueTokenRequests(templateIds, lockStateAuthTypeValue, fwkUnlockMessage);
}

HWTEST_F(CompanionManagerImplTest, StartIssueTokenRequests_004, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);

    // Set up mock to return a DeviceStatus with TOKEN_AUTH capability BEFORE Reload
    DeviceStatus deviceStatus;
    deviceStatus.deviceKey = persistedStatus.companionDeviceKey;
    deviceStatus.isOnline = true;
    deviceStatus.isAuthMaintainActive = true;
    deviceStatus.capabilities = { Capability::TOKEN_AUTH };
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(deviceStatus));
    ON_CALL(guard.GetCrossDeviceCommManager(), IsPhysicalOnline(_)).WillByDefault(Return(true));

    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    std::vector<uint64_t> templateIds = { TEMPLATE_ID_12345 };
    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;

    EXPECT_CALL(guard.GetRequestFactory(), CreateHostIssueTokenRequest(_, _, _, _)).WillOnce(Return(nullptr));

    manager->StartIssueTokenRequests(templateIds, lockStateAuthTypeValue, fwkUnlockMessage);
}

HWTEST_F(CompanionManagerImplTest, StartIssueTokenRequests_005, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);

    // Set up mock to return a DeviceStatus with TOKEN_AUTH capability BEFORE Reload
    DeviceStatus deviceStatus;
    deviceStatus.deviceKey = persistedStatus.companionDeviceKey;
    deviceStatus.isOnline = true;
    deviceStatus.isAuthMaintainActive = true;
    deviceStatus.capabilities = { Capability::TOKEN_AUTH };
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(deviceStatus));
    ON_CALL(guard.GetCrossDeviceCommManager(), IsPhysicalOnline(_)).WillByDefault(Return(true));

    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    std::vector<uint64_t> templateIds = { TEMPLATE_ID_12345 };
    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;

    EXPECT_CALL(guard.GetRequestFactory(), CreateHostIssueTokenRequest(_, _, _, _))
        .WillOnce(Invoke([this](const UserKey &hostUserKey, TemplateId templateId, uint32_t lockStateAuthTypeValue,
                             const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<HostIssueTokenRequest>(hostUserKey, templateId, lockStateAuthTypeValue,
                fwkUnlockMessage, MOCK_COMPANION_DEVICE_KEY);
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(false));

    manager->StartIssueTokenRequests(templateIds, lockStateAuthTypeValue, fwkUnlockMessage);
}

HWTEST_F(CompanionManagerImplTest, StartIssueTokenRequests_006, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);

    // Set up mock to return a DeviceStatus with TOKEN_AUTH capability BEFORE Reload
    DeviceStatus deviceStatus;
    deviceStatus.deviceKey = persistedStatus.companionDeviceKey;
    deviceStatus.isOnline = true;
    deviceStatus.isAuthMaintainActive = true;
    deviceStatus.capabilities = { Capability::TOKEN_AUTH };
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(deviceStatus));
    ON_CALL(guard.GetCrossDeviceCommManager(), IsPhysicalOnline(_)).WillByDefault(Return(true));

    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    std::vector<uint64_t> templateIds = { TEMPLATE_ID_12345 };
    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;

    EXPECT_CALL(guard.GetRequestFactory(), CreateHostIssueTokenRequest(_, _, _, _))
        .WillOnce(Invoke([this](const UserKey &hostUserKey, TemplateId templateId, uint32_t lockStateAuthTypeValue,
                             const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<HostIssueTokenRequest>(hostUserKey, templateId, lockStateAuthTypeValue,
                fwkUnlockMessage, MOCK_COMPANION_DEVICE_KEY);
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(true));

    manager->StartIssueTokenRequests(templateIds, lockStateAuthTypeValue, fwkUnlockMessage);
}

HWTEST_F(CompanionManagerImplTest, StartIssueTokenRequests_RefreshToken_Enabled_CreatesRequest, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);

    DeviceStatus deviceStatus;
    deviceStatus.deviceKey = persistedStatus.companionDeviceKey;
    deviceStatus.isOnline = true;
    deviceStatus.isAuthMaintainActive = true;
    deviceStatus.capabilities = { Capability::TOKEN_AUTH };
    deviceStatus.isTokenRefreshEnabled = true;
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(deviceStatus));
    ON_CALL(guard.GetCrossDeviceCommManager(), IsPhysicalOnline(_)).WillByDefault(Return(true));

    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    auto companion = manager->FindCompanionByTemplateId(TEMPLATE_ID_12345);
    ASSERT_NE(nullptr, companion);
    companion->SetCompanionTokenAuthAtl(30000);

    std::vector<uint64_t> templateIds = { TEMPLATE_ID_12345 };
    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;

    // Token refresh now handled inside HostIssueTokenRequest, always create request
    EXPECT_CALL(guard.GetRequestFactory(), CreateHostIssueTokenRequest(_, _, _, _))
        .WillOnce(Invoke([this](const UserKey &hostUserKey, TemplateId templateId, uint32_t lockStateAuthTypeValue,
                             const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<HostIssueTokenRequest>(hostUserKey, templateId, lockStateAuthTypeValue,
                fwkUnlockMessage, MOCK_COMPANION_DEVICE_KEY);
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(true));

    manager->StartIssueTokenRequests(templateIds, lockStateAuthTypeValue, fwkUnlockMessage);
}

HWTEST_F(CompanionManagerImplTest, StartIssueTokenRequests_RefreshToken_Disabled_Issues, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);

    DeviceStatus deviceStatus;
    deviceStatus.deviceKey = persistedStatus.companionDeviceKey;
    deviceStatus.isOnline = true;
    deviceStatus.isAuthMaintainActive = true;
    deviceStatus.capabilities = { Capability::TOKEN_AUTH };
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(deviceStatus));
    ON_CALL(guard.GetCrossDeviceCommManager(), IsPhysicalOnline(_)).WillByDefault(Return(true));

    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    auto companion = manager->FindCompanionByTemplateId(TEMPLATE_ID_12345);
    ASSERT_NE(nullptr, companion);
    companion->SetCompanionTokenAuthAtl(30000);

    std::vector<uint64_t> templateIds = { TEMPLATE_ID_12345 };
    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;

    // Should still create issue token request — isTokenRefreshEnabled is false
    EXPECT_CALL(guard.GetRequestFactory(), CreateHostIssueTokenRequest(_, _, _, _))
        .WillOnce(Invoke([this](const UserKey &hostUserKey, TemplateId templateId, uint32_t lockStateAuthTypeValue,
                             const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<HostIssueTokenRequest>(hostUserKey, templateId, lockStateAuthTypeValue,
                fwkUnlockMessage, MOCK_COMPANION_DEVICE_KEY);
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(true));

    manager->StartIssueTokenRequests(templateIds, lockStateAuthTypeValue, fwkUnlockMessage);
}

HWTEST_F(CompanionManagerImplTest, StartIssueTokenRequests_RefreshToken_Enabled_NoCachedAtl_Issues, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);

    DeviceStatus deviceStatus;
    deviceStatus.deviceKey = persistedStatus.companionDeviceKey;
    deviceStatus.isOnline = true;
    deviceStatus.isAuthMaintainActive = true;
    deviceStatus.capabilities = { Capability::TOKEN_AUTH };
    deviceStatus.isTokenRefreshEnabled = true;
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(deviceStatus));
    ON_CALL(guard.GetCrossDeviceCommManager(), IsPhysicalOnline(_)).WillByDefault(Return(true));

    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    // Do NOT set tokenAuthAtl — it remains std::nullopt

    std::vector<uint64_t> templateIds = { TEMPLATE_ID_12345 };
    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;

    // Should create issue token request — no cached ATL even though isTokenRefreshEnabled is true
    EXPECT_CALL(guard.GetRequestFactory(), CreateHostIssueTokenRequest(_, _, _, _))
        .WillOnce(Invoke([this](const UserKey &hostUserKey, TemplateId templateId, uint32_t lockStateAuthTypeValue,
                             const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<HostIssueTokenRequest>(hostUserKey, templateId, lockStateAuthTypeValue,
                fwkUnlockMessage, MOCK_COMPANION_DEVICE_KEY);
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(true));

    manager->StartIssueTokenRequests(templateIds, lockStateAuthTypeValue, fwkUnlockMessage);
}

HWTEST_F(CompanionManagerImplTest, StartIssueTokenRequests_RefreshToken_Enabled_AtlMismatch_Issues, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);

    DeviceStatus deviceStatus;
    deviceStatus.deviceKey = persistedStatus.companionDeviceKey;
    deviceStatus.isOnline = true;
    deviceStatus.isAuthMaintainActive = true;
    deviceStatus.capabilities = { Capability::TOKEN_AUTH };
    deviceStatus.isTokenRefreshEnabled = true;
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(deviceStatus));
    ON_CALL(guard.GetCrossDeviceCommManager(), IsPhysicalOnline(_)).WillByDefault(Return(true));

    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    auto companion = manager->FindCompanionByTemplateId(TEMPLATE_ID_12345);
    ASSERT_NE(nullptr, companion);
    companion->SetCompanionTokenAuthAtl(10000);

    std::vector<uint64_t> templateIds = { TEMPLATE_ID_12345 };
    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;

    EXPECT_CALL(guard.GetRequestFactory(), CreateHostIssueTokenRequest(_, _, _, _))
        .WillOnce(Invoke([this](const UserKey &hostUserKey, TemplateId templateId, uint32_t lockStateAuthTypeValue,
                             const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<HostIssueTokenRequest>(hostUserKey, templateId, lockStateAuthTypeValue,
                fwkUnlockMessage, MOCK_COMPANION_DEVICE_KEY);
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(true));

    manager->StartIssueTokenRequests(templateIds, lockStateAuthTypeValue, fwkUnlockMessage);
}

HWTEST_F(CompanionManagerImplTest, StartIssueTokenRequests_RefreshToken_Enabled_AtlZero_CreatesRequest, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);

    DeviceStatus deviceStatus;
    deviceStatus.deviceKey = persistedStatus.companionDeviceKey;
    deviceStatus.isOnline = true;
    deviceStatus.isAuthMaintainActive = true;
    deviceStatus.capabilities = { Capability::TOKEN_AUTH };
    deviceStatus.isTokenRefreshEnabled = true;
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(deviceStatus));
    ON_CALL(guard.GetCrossDeviceCommManager(), IsPhysicalOnline(_)).WillByDefault(Return(true));

    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    auto companion = manager->FindCompanionByTemplateId(TEMPLATE_ID_12345);
    ASSERT_NE(nullptr, companion);
    companion->SetCompanionTokenAuthAtl(0);

    std::vector<uint64_t> templateIds = { TEMPLATE_ID_12345 };
    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;

    EXPECT_CALL(guard.GetRequestFactory(), CreateHostIssueTokenRequest(_, _, _, _))
        .WillOnce(Invoke([this](const UserKey &hostUserKey, TemplateId templateId, uint32_t lockStateAuthTypeValue,
                             const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<HostIssueTokenRequest>(hostUserKey, templateId, lockStateAuthTypeValue,
                fwkUnlockMessage, MOCK_COMPANION_DEVICE_KEY);
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(true));

    manager->StartIssueTokenRequests(templateIds, lockStateAuthTypeValue, fwkUnlockMessage);
}

HWTEST_F(CompanionManagerImplTest, StartIssueTokenRequests_RefreshToken_Enabled_AtlHigher_CreatesRequest,
    TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);

    DeviceStatus deviceStatus;
    deviceStatus.deviceKey = persistedStatus.companionDeviceKey;
    deviceStatus.isOnline = true;
    deviceStatus.isAuthMaintainActive = true;
    deviceStatus.capabilities = { Capability::TOKEN_AUTH };
    deviceStatus.isTokenRefreshEnabled = true;
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(deviceStatus));
    ON_CALL(guard.GetCrossDeviceCommManager(), IsPhysicalOnline(_)).WillByDefault(Return(true));

    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    auto companion = manager->FindCompanionByTemplateId(TEMPLATE_ID_12345);
    ASSERT_NE(nullptr, companion);
    companion->SetCompanionTokenAuthAtl(30000);

    std::vector<uint64_t> templateIds = { TEMPLATE_ID_12345 };
    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;

    EXPECT_CALL(guard.GetRequestFactory(), CreateHostIssueTokenRequest(_, _, _, _))
        .WillOnce(Invoke([this](const UserKey &hostUserKey, TemplateId templateId, uint32_t lockStateAuthTypeValue,
                             const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<HostIssueTokenRequest>(hostUserKey, templateId, lockStateAuthTypeValue,
                fwkUnlockMessage, MOCK_COMPANION_DEVICE_KEY);
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(true));

    manager->StartIssueTokenRequests(templateIds, lockStateAuthTypeValue, fwkUnlockMessage);
}

HWTEST_F(CompanionManagerImplTest, OnTemplateListChanged_001, TestSize.Level0)
{
    MockGuard guard;
    // Initialize systemTimeMs to prevent timeout in ReloadSingleCompanion
    guard.GetTimeKeeper().AdvanceSystemTime(5000);

    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds; // Empty initially, companion not in IDM
    manager->Reload(persistedList, activeTemplateIds);

    auto companion = manager->FindCompanionByTemplateId(TEMPLATE_ID_12345);
    ASSERT_NE(companion, nullptr);
    EXPECT_TRUE(companion->IsAddedToIdm()); // Companion is created with addedToIdm=true

    // Simulate template added to IDM
    std::vector<TemplateId> newTemplateIds = { TEMPLATE_ID_12345 };
    manager->OnTemplateListChanged(activeUserId_, newTemplateIds);

    companion = manager->FindCompanionByTemplateId(TEMPLATE_ID_12345);
    ASSERT_NE(companion, nullptr);
    EXPECT_TRUE(companion->IsAddedToIdm());
}

HWTEST_F(CompanionManagerImplTest, OnTemplateListChanged_002, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    auto companion = manager->FindCompanionByTemplateId(TEMPLATE_ID_12345);
    ASSERT_NE(companion, nullptr);
    EXPECT_TRUE(companion->IsAddedToIdm());

    // Call again with same template list
    std::vector<TemplateId> templateIds = { TEMPLATE_ID_12345 };
    manager->OnTemplateListChanged(activeUserId_, templateIds);

    companion = manager->FindCompanionByTemplateId(TEMPLATE_ID_12345);
    ASSERT_NE(companion, nullptr);
    EXPECT_TRUE(companion->IsAddedToIdm());
}

HWTEST_F(CompanionManagerImplTest, OnTemplateListChanged_003, TestSize.Level0)
{
    MockGuard guard;
    // Initialize systemTimeMs to prevent timeout in ReloadSingleCompanion
    guard.GetTimeKeeper().AdvanceSystemTime(5000);

    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds;
    manager->Reload(persistedList, activeTemplateIds);

    // Call with different user ID (should be ignored)
    std::vector<TemplateId> templateIds = { TEMPLATE_ID_12345 };
    manager->OnTemplateListChanged(USER_ID_200, templateIds);

    auto companion = manager->FindCompanionByTemplateId(TEMPLATE_ID_12345);
    ASSERT_NE(companion, nullptr);
    EXPECT_TRUE(companion->IsAddedToIdm()); // Companion remains addedToIdm=true
}

HWTEST_F(CompanionManagerImplTest, OnTemplateListChanged_004, TestSize.Level0)
{
    MockGuard guard;
    // Initialize systemTimeMs to prevent timeout in ReloadSingleCompanion
    guard.GetTimeKeeper().AdvanceSystemTime(5000);

    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds;
    manager->Reload(persistedList, activeTemplateIds);

    // Call with template ID not in list
    std::vector<TemplateId> templateIds = { 99999 }; // Different template ID
    manager->OnTemplateListChanged(activeUserId_, templateIds);

    auto companion = manager->FindCompanionByTemplateId(TEMPLATE_ID_12345);
    ASSERT_NE(companion, nullptr);
    EXPECT_TRUE(companion->IsAddedToIdm()); // Companion remains addedToIdm=true
}

namespace {
DeviceStatus MakeOnlineStatus(const PersistedCompanionStatus &persistedStatus, std::vector<Capability> capabilities)
{
    DeviceStatus deviceStatus;
    deviceStatus.deviceKey = persistedStatus.companionDeviceKey;
    deviceStatus.deviceModelInfo = persistedStatus.deviceModelInfo;
    deviceStatus.deviceUserName = persistedStatus.deviceUserName;
    deviceStatus.deviceName = persistedStatus.deviceName;
    deviceStatus.supportedBusinessIds = persistedStatus.supportedBusinessIds;
    deviceStatus.deviceSubProfileName = persistedStatus.deviceSubProfileName;
    deviceStatus.isOnline = true;
    deviceStatus.capabilities = std::move(capabilities);
    return deviceStatus;
}
} // namespace

// The gate reads the enrolled capability list seeded from persisted state; an online announcement
// claiming a wider set does not widen it — capability growth only comes from re-enrollment.
HWTEST_F(CompanionManagerImplTest, IsCapabilitySupported_001, TestSize.Level0)
{
    MockGuard guard;
    guard.GetTimeKeeper().AdvanceSystemTime(5000);
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    persistedStatus.enrolledCapabilityList = { Capability::TOKEN_AUTH };
    DeviceStatus deviceStatus =
        MakeOnlineStatus(persistedStatus, { Capability::TOKEN_AUTH, Capability::DELEGATE_AUTH });
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(deviceStatus));

    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    EXPECT_TRUE(manager->IsCapabilitySupported(TEMPLATE_ID_12345, Capability::TOKEN_AUTH));
    EXPECT_FALSE(manager->IsCapabilitySupported(TEMPLATE_ID_12345, Capability::DELEGATE_AUTH));
    EXPECT_FALSE(manager->IsCapabilitySupported(TEMPLATE_ID_12345, Capability::OBTAIN_TOKEN));
}

HWTEST_F(CompanionManagerImplTest, IsCapabilitySupported_004, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    EXPECT_FALSE(manager->IsCapabilitySupported(TEMPLATE_ID_12345, Capability::TOKEN_AUTH));
}

// Configuration-source semantics stay permissive on empty lists; device capability sets
// use the strict gate (IsCapabilitySupported), covered by its own cases below.
HWTEST_F(CompanionManagerImplTest, HasCapability_001, TestSize.Level0)
{
    std::vector<Capability> empty;
    EXPECT_TRUE(HasCapability(empty, Capability::TOKEN_AUTH));

    std::vector<Capability> configured = { Capability::TOKEN_AUTH };
    EXPECT_TRUE(HasCapability(configured, Capability::TOKEN_AUTH));
    EXPECT_FALSE(HasCapability(configured, Capability::DELEGATE_AUTH));
}

// §10.2: SA restart to first sync — no device status announcement yet, the gate reads the
// memory value seeded from the persisted authenticated value carried by PersistedCompanionStatus.
HWTEST_F(CompanionManagerImplTest, IsCapabilitySupported_FallBackToPersisted_001, TestSize.Level0)
{
    MockGuard guard;
    guard.GetTimeKeeper().AdvanceSystemTime(5000);
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    persistedStatus.enrolledCapabilityList = { Capability::TOKEN_AUTH };
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    // No synced device status: the gate must use the persisted authenticated value.
    EXPECT_TRUE(manager->IsCapabilitySupported(TEMPLATE_ID_12345, Capability::TOKEN_AUTH));
    EXPECT_FALSE(manager->IsCapabilitySupported(TEMPLATE_ID_12345, Capability::DELEGATE_AUTH));
}

// An offline announcement carries a placeholder capability field; the gate keeps the
// persisted memory value instead of reading the placeholder as synced-empty.
HWTEST_F(CompanionManagerImplTest, IsCapabilitySupported_FallBackToPersisted_002, TestSize.Level0)
{
    MockGuard guard;
    guard.GetTimeKeeper().AdvanceSystemTime(5000);
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    persistedStatus.enrolledCapabilityList = { Capability::TOKEN_AUTH };
    DeviceStatus deviceStatus = MakeOnlineStatus(persistedStatus, {});
    deviceStatus.isOnline = false;
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(deviceStatus));

    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    EXPECT_TRUE(manager->IsCapabilitySupported(TEMPLATE_ID_12345, Capability::TOKEN_AUTH));
    EXPECT_FALSE(manager->IsCapabilitySupported(TEMPLATE_ID_12345, Capability::DELEGATE_AUTH));
}

// §10.2: an empty persisted capability set stays closed even before the first sync.
HWTEST_F(CompanionManagerImplTest, IsCapabilitySupported_EmptyPersisted_001, TestSize.Level0)
{
    MockGuard guard;
    guard.GetTimeKeeper().AdvanceSystemTime(5000);
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    persistedStatus.enrolledCapabilityList = {};
    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    EXPECT_FALSE(manager->IsCapabilitySupported(TEMPLATE_ID_12345, Capability::TOKEN_AUTH));
    EXPECT_FALSE(manager->IsCapabilitySupported(TEMPLATE_ID_12345, Capability::DELEGATE_AUTH));
    EXPECT_FALSE(manager->IsCapabilitySupported(TEMPLATE_ID_12345, Capability::OBTAIN_TOKEN));
}

// A synced announcement narrower than the enrolled capability list does not shrink the gate; capability
// changes only take effect through re-enrollment.
HWTEST_F(CompanionManagerImplTest, IsCapabilitySupported_SyncedShrinkKeepsEnrolledCapabilities_001, TestSize.Level0)
{
    MockGuard guard;
    guard.GetTimeKeeper().AdvanceSystemTime(5000);
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    persistedStatus.enrolledCapabilityList = { Capability::TOKEN_AUTH, Capability::DELEGATE_AUTH };

    // Synced announcement converges to a narrower set than the enrolled capability list.
    DeviceStatus deviceStatus = MakeOnlineStatus(persistedStatus, { Capability::TOKEN_AUTH });
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(deviceStatus));

    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    EXPECT_TRUE(manager->IsCapabilitySupported(TEMPLATE_ID_12345, Capability::TOKEN_AUTH));
    EXPECT_TRUE(manager->IsCapabilitySupported(TEMPLATE_ID_12345, Capability::DELEGATE_AUTH));
}

// An authenticated sync that converged to the empty set shrinks the per-round effective set
// in the security layer only; the C++ mirror keeps the enrolled capability list, so the gate stays open.
HWTEST_F(CompanionManagerImplTest, IsCapabilitySupported_OnlineEmptyKeepsEnrolledCapabilities_001, TestSize.Level0)
{
    MockGuard guard;
    guard.GetTimeKeeper().AdvanceSystemTime(5000);
    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    persistedStatus.enrolledCapabilityList = { Capability::TOKEN_AUTH };
    DeviceStatus deviceStatus = MakeOnlineStatus(persistedStatus, {});
    ON_CALL(guard.GetCrossDeviceCommManager(), GetDeviceStatus(_)).WillByDefault(Return(deviceStatus));

    std::vector<PersistedCompanionStatus> persistedList { persistedStatus };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    EXPECT_TRUE(manager->IsCapabilitySupported(TEMPLATE_ID_12345, Capability::TOKEN_AUTH));
}

// An icon shared by two companions is deleted only when the last reference goes, under the icon
// directory of the host user.
HWTEST_F(CompanionManagerImplTest, Remove_CompanionIconCleanup_RefCount, TestSize.Level0)
{
    MockGuard guard;
    // Initialize systemTimeMs to prevent timeout in ReloadSingleCompanion
    guard.GetTimeKeeper().AdvanceSystemTime(5000);
    SetupHostCompanionActionMocks(guard, activeUserId_);

    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    auto status1 = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    status1.iconFileName = "watch.png";
    auto status2 = MakePersistedStatus(TEMPLATE_ID_12346, activeUserId_, "device-2", USER_ID_200);
    status2.iconFileName = "watch.png";
    std::vector<PersistedCompanionStatus> persistedList = { status1, status2 };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345, TEMPLATE_ID_12346 };
    manager->Reload(persistedList, activeTemplateIds);
    ASSERT_EQ(UINT32_2, manager->GetAllCompanionStatus().size());

    // Removing one of two references keeps the shared icon file.
    EXPECT_EQ(manager->RemoveCompanion(TEMPLATE_ID_12345, false, ConnectionMode::BACKGROUND), ResultCode::SUCCESS);
    EXPECT_EQ(UINT32_1, manager->GetAllCompanionStatus().size());
    EXPECT_TRUE(guard.GetFileStorageAdapter().GetDeletedFiles().empty());

    // Removing the last reference deletes it.
    EXPECT_EQ(manager->RemoveCompanion(TEMPLATE_ID_12346, false, ConnectionMode::BACKGROUND), ResultCode::SUCCESS);
    EXPECT_EQ(0u, manager->GetAllCompanionStatus().size());
    const std::string expectedIconDir =
        "/data/service/el1/" + std::to_string(activeUserId_) + "/useriam/companion_device_auth/icons";
    EXPECT_EQ(guard.GetFileStorageAdapter().GetDeletedFiles(),
        std::vector<MockFileStorageAdapter::DeletedFile>({ { expectedIconDir, "watch.png" } }));
}

// Kept above the reload timeout so ReloadSingleCompanion does not report one.
constexpr SteadyTimeMs RELOAD_SAFE_SYSTEM_TIME_MS = 5000;

// A failing icon delete is logged and leaves the removal result alone: the companion is gone
// either way.
HWTEST_F(CompanionManagerImplTest, Remove_IconDeleteFailure_KeepsRemovalResult, TestSize.Level0)
{
    MockGuard guard;
    guard.GetTimeKeeper().AdvanceSystemTime(RELOAD_SAFE_SYSTEM_TIME_MS);
    SetupHostCompanionActionMocks(guard, activeUserId_);
    guard.GetFileStorageAdapter().SetDeleteResult(ResultCode::GENERAL_ERROR);

    auto manager = CompanionManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    auto status = MakePersistedStatus(TEMPLATE_ID_12345, activeUserId_, "device-1", USER_ID_200);
    status.iconFileName = "watch.png";
    std::vector<PersistedCompanionStatus> persistedList = { status };
    std::vector<TemplateId> activeTemplateIds = { TEMPLATE_ID_12345 };
    manager->Reload(persistedList, activeTemplateIds);

    EXPECT_EQ(manager->RemoveCompanion(TEMPLATE_ID_12345, false, ConnectionMode::BACKGROUND), ResultCode::SUCCESS);
    EXPECT_EQ(0u, manager->GetAllCompanionStatus().size());
    ASSERT_EQ(guard.GetFileStorageAdapter().GetDeletedFiles().size(), 1u);
}

} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
