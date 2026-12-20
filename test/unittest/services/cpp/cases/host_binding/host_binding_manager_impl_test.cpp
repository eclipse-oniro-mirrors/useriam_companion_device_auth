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

#include "companion_obtain_token_request.h"
#include "companion_request_resync_request.h"
#include "companion_revoke_token_request.h"
#include "host_binding.h"
#include "host_binding_manager_impl.h"
#include "relative_timer.h"
#include "service_common.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {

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

void SetupManagerCreationMocks(MockGuard &guard)
{
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));

    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));

    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));

    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
}

std::shared_ptr<HostBindingManagerImpl> CreateManager(MockGuard &guard, UserId activeUserId)
{
    SetupManagerCreationMocks(guard);
    auto manager = HostBindingManagerImpl::Create();
    if (manager) {
        manager->activeUserKey_.userId = activeUserId;
    }
    return manager;
}

class HostBindingManagerImplTest : public Test {
public:
    // No SetUp/TearDown needed - MockGuard handles everything
};

HWTEST_F(HostBindingManagerImplTest, Create_001, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    EXPECT_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillOnce(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));

    auto manager = HostBindingManagerImpl::Create();
    EXPECT_NE(nullptr, manager);
}

HWTEST_F(HostBindingManagerImplTest, Initialize_001, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->Initialize();
}

HWTEST_F(HostBindingManagerImplTest, GetHostBindingStatusById_001, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    SetupManagerCreationMocks(guard);
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    manager->activeUserKey_.userId = activeUserId_;
    ResultCode ret = manager->AddHostBindingInternal(hostBinding);
    EXPECT_EQ(ResultCode::SUCCESS, ret);

    auto status = manager->GetHostBindingStatus(12345);
    ASSERT_TRUE(status.has_value());
    EXPECT_EQ(12345, status->bindingId);
    EXPECT_EQ(activeUserId_, status->companionUserKey.userId);
}

HWTEST_F(HostBindingManagerImplTest, GetHostBindingStatusById_002, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    auto status = manager->GetHostBindingStatus(12345);
    EXPECT_FALSE(status.has_value());
}

HWTEST_F(HostBindingManagerImplTest, GetHostBindingStatusByDeviceUser_001, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto manager = CreateManager(guard, activeUserId_);
    ASSERT_NE(nullptr, manager);

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    ResultCode ret = manager->AddHostBindingInternal(hostBinding);
    EXPECT_EQ(ResultCode::SUCCESS, ret);

    DeviceKey deviceKey;
    deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    deviceKey.deviceId = "device-1";
    deviceKey.deviceUserId = 200;

    auto status = manager->GetHostBindingStatus(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }, deviceKey);
    ASSERT_TRUE(status.has_value());
    EXPECT_EQ(12345, status->bindingId);
}

// sub-profiles are independent device instances: a same-user different-sub-profile query
// must not hit the binding
HWTEST_F(HostBindingManagerImplTest, GetHostBindingStatusByDeviceUser_003, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto manager = CreateManager(guard, activeUserId_);
    ASSERT_NE(nullptr, manager);

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    persistedStatus.companionUserKey.subProfileId = 1;
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    ResultCode ret = manager->AddHostBindingInternal(hostBinding);
    EXPECT_EQ(ResultCode::SUCCESS, ret);

    DeviceKey deviceKey;
    deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    deviceKey.deviceId = "device-1";
    deviceKey.deviceUserId = 200;

    EXPECT_FALSE(manager->GetHostBindingStatus(UserKey { activeUserId_, 2 }, deviceKey).has_value());
    EXPECT_FALSE(
        manager->GetHostBindingStatus(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }, deviceKey).has_value());

    auto status = manager->GetHostBindingStatus(UserKey { activeUserId_, 1 }, deviceKey);
    ASSERT_TRUE(status.has_value());
    EXPECT_EQ(12345, status->bindingId);
}

HWTEST_F(HostBindingManagerImplTest, GetHostBindingStatusByDeviceUser_002, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    DeviceKey deviceKey;
    deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    deviceKey.deviceId = "device-1";
    deviceKey.deviceUserId = 200;

    auto status = manager->GetHostBindingStatus(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }, deviceKey);
    EXPECT_FALSE(status.has_value());
}

HWTEST_F(HostBindingManagerImplTest, GetAllHostBindingStatus_001, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    manager->AddHostBindingInternal(hostBinding);

    auto statusList = manager->GetAllHostBindingStatus();
    EXPECT_EQ(1u, statusList.size());
}

HWTEST_F(HostBindingManagerImplTest, BeginAddHostBinding_001, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = 999;

    std::vector<uint8_t> request;
    BeginAddHostBindingOutput output;
    ResultCode ret = manager->BeginAddHostBinding(
        { 1, UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }, SecureProtocolId::DEFAULT, request }, output);

    EXPECT_EQ(ResultCode::GENERAL_ERROR, ret);
}

// With no unlocked user the active key is the {-1,-1} sentinel; a request announcing the same
// sentinel must not pass the equality gate, or a stale message could create a binding with an
// unknown owner.
HWTEST_F(HostBindingManagerImplTest, BeginAddHostBinding_RejectsInvalidUserKey, TestSize.Level0)
{
    MockGuard guard;
    auto manager = CreateManager(guard, INVALID_USER_ID);
    ASSERT_NE(nullptr, manager);

    auto &securityAgent = guard.GetSecurityAgent();
    EXPECT_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).Times(0);

    std::vector<uint8_t> request;
    BeginAddHostBindingOutput output;
    ResultCode ret = manager->BeginAddHostBinding(
        { 1, UserKey { INVALID_USER_ID, INVALID_SUB_PROFILE_ID }, SecureProtocolId::DEFAULT, request }, output);

    EXPECT_EQ(ResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(HostBindingManagerImplTest, BeginAddHostBinding_002, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    EXPECT_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillOnce(Return(ResultCode::GENERAL_ERROR));

    std::vector<uint8_t> request;
    BeginAddHostBindingOutput output;
    ResultCode ret = manager->BeginAddHostBinding(
        { 1, UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }, SecureProtocolId::DEFAULT, request }, output);

    EXPECT_EQ(ResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(HostBindingManagerImplTest, BeginAddHostBinding_003, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    auto manager = CreateManager(guard, activeUserId_);
    ASSERT_NE(nullptr, manager);

    EXPECT_CALL(securityAgent, CompanionBeginAddHostBinding(_, _))
        .WillOnce(
            DoAll(Invoke([](const CompanionBeginAddHostBindingInput &, CompanionBeginAddHostBindingOutput &output) {
                output.secMessage.clear();
                output.hostBindingStatus.bindingId = 0;
                output.hostBindingStatus.companionUserKey.subProfileId = INVALID_SUB_PROFILE_ID;
            }),
                Return(ResultCode::SUCCESS)));

    std::vector<uint8_t> request;
    BeginAddHostBindingOutput output;
    ResultCode ret = manager->BeginAddHostBinding(
        { 1, UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }, SecureProtocolId::DEFAULT, request }, output);

    EXPECT_EQ(ResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(HostBindingManagerImplTest, BeginAddHostBinding_004, TestSize.Level0)
{
    MockGuard guard;
    constexpr UserId activeUserId = 100;
    auto manager = CreateManager(guard, activeUserId);
    ASSERT_NE(nullptr, manager);

    auto &securityAgent = guard.GetSecurityAgent();
    EXPECT_CALL(securityAgent, CompanionBeginAddHostBinding(_, _))
        .WillOnce(
            DoAll(Invoke([](const CompanionBeginAddHostBindingInput &, CompanionBeginAddHostBindingOutput &output) {
                output.secMessage = { 1, 2, 3, 4 };
                output.hostBindingStatus.bindingId = 12345;
                output.hostBindingStatus.companionUserKey.userId = 100;
                output.hostBindingStatus.hostDeviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
                output.hostBindingStatus.hostDeviceKey.deviceId = "device-1";
                output.hostBindingStatus.hostDeviceKey.deviceUserId = 200;
                output.hostBindingStatus.companionUserKey.subProfileId = INVALID_SUB_PROFILE_ID;
            }),
                Return(ResultCode::SUCCESS)));

    std::vector<uint8_t> request;
    BeginAddHostBindingOutput output;
    ResultCode ret = manager->BeginAddHostBinding(
        { 1, UserKey { activeUserId, INVALID_SUB_PROFILE_ID }, SecureProtocolId::DEFAULT, request }, output);

    EXPECT_EQ(ResultCode::SUCCESS, ret);
    EXPECT_EQ(4u, output.secMessage.size());
}

HWTEST_F(HostBindingManagerImplTest, BeginAddHostBinding_005, TestSize.Level0)
{
    MockGuard guard;
    constexpr UserId activeUserId = 100;
    auto manager = CreateManager(guard, activeUserId);
    ASSERT_NE(nullptr, manager);

    auto persistedStatus = MakePersistedStatus(12346, activeUserId, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);
    manager->AddHostBindingInternal(hostBinding);

    auto &securityAgent = guard.GetSecurityAgent();
    EXPECT_CALL(securityAgent, CompanionBeginAddHostBinding(_, _))
        .WillOnce(
            DoAll(Invoke([](const CompanionBeginAddHostBindingInput &, CompanionBeginAddHostBindingOutput &output) {
                output.secMessage = { 1, 2, 3, 4 };
                output.hostBindingStatus.bindingId = 12345;
                output.hostBindingStatus.companionUserKey.userId = 100;
                output.hostBindingStatus.hostDeviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
                output.hostBindingStatus.hostDeviceKey.deviceId = "device-1";
                output.hostBindingStatus.hostDeviceKey.deviceUserId = 200;
                output.hostBindingStatus.companionUserKey.subProfileId = INVALID_SUB_PROFILE_ID;
                output.replacedBindingId = 12346;
            }),
                Return(ResultCode::SUCCESS)));

    std::vector<uint8_t> request;
    BeginAddHostBindingOutput output;
    ResultCode ret = manager->BeginAddHostBinding(
        { 1, UserKey { activeUserId, INVALID_SUB_PROFILE_ID }, SecureProtocolId::DEFAULT, request }, output);

    EXPECT_EQ(ResultCode::SUCCESS, ret);
    EXPECT_FALSE(manager->GetHostBindingStatus(12346).has_value());
    EXPECT_TRUE(manager->GetHostBindingStatus(12345).has_value());
}

HWTEST_F(HostBindingManagerImplTest, BeginAddHostBinding_006, TestSize.Level0)
{
    MockGuard guard;
    constexpr UserId activeUserId = 100;
    auto manager = CreateManager(guard, activeUserId);
    ASSERT_NE(nullptr, manager);

    auto &securityAgent = guard.GetSecurityAgent();
    EXPECT_CALL(securityAgent, CompanionBeginAddHostBinding(_, _))
        .WillOnce(
            DoAll(Invoke([](const CompanionBeginAddHostBindingInput &, CompanionBeginAddHostBindingOutput &output) {
                output.secMessage = { 1, 2, 3, 4 };
                output.hostBindingStatus.bindingId = 12345;
                output.hostBindingStatus.companionUserKey.userId = 100;
                output.hostBindingStatus.hostDeviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
                output.hostBindingStatus.hostDeviceKey.deviceId = "device-1";
                output.hostBindingStatus.hostDeviceKey.deviceUserId = 200;
                output.hostBindingStatus.companionUserKey.subProfileId = INVALID_SUB_PROFILE_ID;
            }),
                Return(ResultCode::SUCCESS)));

    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    EXPECT_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _)).WillOnce(Return(nullptr));

    std::vector<uint8_t> request = { 1, 2, 3 };
    BeginAddHostBindingOutput output;
    ResultCode ret = manager->BeginAddHostBinding(
        { 1, UserKey { activeUserId, INVALID_SUB_PROFILE_ID }, SecureProtocolId::DEFAULT, request }, output);

    EXPECT_EQ(ResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(HostBindingManagerImplTest, EndAddHostBinding_001, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    EXPECT_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillOnce(Return(ResultCode::GENERAL_ERROR));

    EndAddHostBindingInput input = { .requestId = 1, .resultCode = ResultCode::SUCCESS, .bindingId = 0 };
    CompanionEndAddHostBindingOutput output = {};
    ResultCode ret = manager->EndAddHostBinding(input, output);
    EXPECT_EQ(ResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(HostBindingManagerImplTest, EndAddHostBinding_004_TokenFailurePreservesBinding, TestSize.Level0)
{
    MockGuard guard;
    SetupManagerCreationMocks(guard);
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);
    auto &securityAgent = guard.GetSecurityAgent();

    // Pre-populate hostBindings_ with a binding that has the same ID passed to EndAddHostBinding.
    constexpr BindingId testBindingId = 42;
    auto persistedStatus = MakePersistedStatus(testBindingId, 100, "device-abc", 100);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(hostBinding, nullptr);
    manager->hostBindings_.push_back(hostBinding);
    ASSERT_FALSE(manager->hostBindings_.empty());

    // CompanionEndAddHostBinding failure must preserve the binding: the host may already have
    // persisted its credential, and a token-distribution failure must not split the two devices.
    EXPECT_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillOnce(Return(ResultCode::GENERAL_ERROR));
    EXPECT_CALL(securityAgent, CompanionRemoveHostBinding(_)).Times(0);

    EndAddHostBindingInput input = { .requestId = 1, .resultCode = ResultCode::SUCCESS, .bindingId = testBindingId };
    CompanionEndAddHostBindingOutput output = {};
    ResultCode ret = manager->EndAddHostBinding(input, output);
    EXPECT_EQ(ResultCode::GENERAL_ERROR, ret);
    // Binding is preserved (Rust end() never deletes bindings, only distributes tokens).
    EXPECT_FALSE(manager->hostBindings_.empty());
}

HWTEST_F(HostBindingManagerImplTest, EndAddHostBinding_002, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    EXPECT_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillOnce(Return(ResultCode::SUCCESS));

    EndAddHostBindingInput input = { .requestId = 1, .resultCode = ResultCode::SUCCESS, .bindingId = 0 };
    CompanionEndAddHostBindingOutput output = {};
    ResultCode ret = manager->EndAddHostBinding(input, output);
    EXPECT_EQ(ResultCode::SUCCESS, ret);
}

HWTEST_F(HostBindingManagerImplTest, EndAddHostBinding_003, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    auto manager = CreateManager(guard, activeUserId_);
    ASSERT_NE(nullptr, manager);

    // Pre-populate hostBindings_ with a binding that has the same ID passed to EndAddHostBinding.
    constexpr BindingId testBindingId = 12345;
    auto persistedStatus = MakePersistedStatus(testBindingId, activeUserId_, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);
    manager->AddHostBindingInternal(hostBinding);

    EXPECT_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillOnce(Return(ResultCode::SUCCESS));

    EndAddHostBindingInput input = { .requestId = 1,
        .resultCode = ResultCode::GENERAL_ERROR,
        .bindingId = testBindingId };
    CompanionEndAddHostBindingOutput output = {};
    ResultCode ret = manager->EndAddHostBinding(input, output);
    EXPECT_EQ(ResultCode::GENERAL_ERROR, ret);
    // Binding is preserved: a non-SUCCESS code here comes from local cleanup (the host only ever
    // sends SUCCESS with the final message), so it cannot authorize deleting the row.
    EXPECT_TRUE(manager->GetHostBindingStatus(testBindingId).has_value());
}

HWTEST_F(HostBindingManagerImplTest, RemoveHostBinding_001, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    DeviceKey deviceKey;
    deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    deviceKey.deviceId = "device-1";
    deviceKey.deviceUserId = 200;

    ResultCode ret = manager->RemoveHostBinding(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }, deviceKey);
    EXPECT_EQ(ResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(HostBindingManagerImplTest, RemoveHostBinding_002, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    auto manager = CreateManager(guard, activeUserId_);
    ASSERT_NE(nullptr, manager);

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);
    manager->AddHostBindingInternal(hostBinding);

    DeviceKey deviceKey;
    deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    deviceKey.deviceId = "device-1";
    deviceKey.deviceUserId = 200;

    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _))
        .WillByDefault(Invoke([](const CompanionGetPersistedHostBindingStatusInput &input,
                                  CompanionGetPersistedHostBindingStatusOutput &output) {
            output.hostBindingStatusList = { MakePersistedStatus(12345, input.userKey.userId, "device-1", 200) };
            return ResultCode::SUCCESS;
        }));
    EXPECT_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillOnce(Return(ResultCode::GENERAL_ERROR));

    ResultCode ret = manager->RemoveHostBinding(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }, deviceKey);
    EXPECT_EQ(ResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(HostBindingManagerImplTest, RemoveHostBinding_003, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    auto manager = CreateManager(guard, activeUserId_);
    ASSERT_NE(nullptr, manager);

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);
    manager->AddHostBindingInternal(hostBinding);

    DeviceKey deviceKey;
    deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    deviceKey.deviceId = "device-1";
    deviceKey.deviceUserId = 200;

    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _))
        .WillByDefault(Invoke([](const CompanionGetPersistedHostBindingStatusInput &input,
                                  CompanionGetPersistedHostBindingStatusOutput &output) {
            output.hostBindingStatusList = { MakePersistedStatus(12345, input.userKey.userId, "device-1", 200) };
            return ResultCode::SUCCESS;
        }));
    EXPECT_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillOnce(Return(ResultCode::SUCCESS));

    ResultCode ret = manager->RemoveHostBinding(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }, deviceKey);
    EXPECT_EQ(ResultCode::SUCCESS, ret);
    EXPECT_FALSE(manager->GetHostBindingStatus(12345).has_value());
}

HWTEST_F(HostBindingManagerImplTest, RemoveHostBinding_004, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    auto manager = CreateManager(guard, activeUserId_);
    ASSERT_NE(nullptr, manager);

    // Binding belongs to a NON-active user (200); it is not present in the active-user cache,
    // so RemoveHostBinding must resolve its bindingId from the persisted store.
    constexpr int32_t nonActiveUserId = 200;
    constexpr BindingId nonActiveBindingId = 67890;
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _))
        .WillByDefault(Invoke([](const CompanionGetPersistedHostBindingStatusInput &input,
                                  CompanionGetPersistedHostBindingStatusOutput &output) {
            output.hostBindingStatusList = { MakePersistedStatus(nonActiveBindingId, input.userKey.userId, "device-1",
                200) };
            return ResultCode::SUCCESS;
        }));
    EXPECT_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillOnce(Return(ResultCode::SUCCESS));

    DeviceKey deviceKey;
    deviceKey.idType = DeviceIdType::UNIFIED_DEVICE_ID;
    deviceKey.deviceId = "device-1";
    deviceKey.deviceUserId = 200;

    ResultCode ret = manager->RemoveHostBinding(UserKey { nonActiveUserId, INVALID_SUB_PROFILE_ID }, deviceKey);
    EXPECT_EQ(ResultCode::SUCCESS, ret);
    EXPECT_FALSE(manager->GetHostBindingStatus(nonActiveBindingId).has_value());
}

HWTEST_F(HostBindingManagerImplTest, SetHostBindingTokenValid_001, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    bool result = manager->SetHostBindingTokenValid(12345, true);
    EXPECT_FALSE(result);
}

HWTEST_F(HostBindingManagerImplTest, SetHostBindingTokenValid_002, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    SetupManagerCreationMocks(guard);
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);
    manager->AddHostBindingInternal(hostBinding);

    bool result = manager->SetHostBindingTokenValid(12345, true);
    EXPECT_TRUE(result);

    auto status = manager->GetHostBindingStatus(12345);
    ASSERT_TRUE(status.has_value());
    EXPECT_TRUE(status->isTokenValid);
}

HWTEST_F(HostBindingManagerImplTest, OnActiveUserKeyChanged_001, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);
    manager->AddHostBindingInternal(hostBinding);

    manager->OnActiveUserKeyChanged(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID });

    auto status = manager->GetHostBindingStatus(12345);
    EXPECT_TRUE(status.has_value());
}

HWTEST_F(HostBindingManagerImplTest, OnActiveUserKeyChanged_002, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);
    manager->AddHostBindingInternal(hostBinding);

    EXPECT_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillOnce(Return(ResultCode::SUCCESS));

    manager->OnActiveUserKeyChanged(UserKey { 200, INVALID_SUB_PROFILE_ID });

    EXPECT_FALSE(manager->GetHostBindingStatus(12345).has_value());
    EXPECT_EQ(200, manager->activeUserKey_.userId);
}

HWTEST_F(HostBindingManagerImplTest, OnActiveUserKeyChanged_003, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);
    manager->AddHostBindingInternal(hostBinding);

    manager->OnActiveUserKeyChanged(UserKey { INVALID_USER_ID, INVALID_SUB_PROFILE_ID });

    EXPECT_FALSE(manager->GetHostBindingStatus(12345).has_value());
    EXPECT_EQ(INVALID_USER_ID, manager->activeUserKey_.userId);
}

HWTEST_F(HostBindingManagerImplTest, OnActiveUserKeyChanged_004, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = INVALID_USER_ID;

    EXPECT_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _))
        .WillOnce(Return(ResultCode::GENERAL_ERROR));

    manager->OnActiveUserKeyChanged(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID });

    EXPECT_EQ(activeUserId_, manager->activeUserKey_.userId);
}

HWTEST_F(HostBindingManagerImplTest, OnActiveUserKeyChanged_005, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    auto manager = CreateManager(guard, INVALID_USER_ID);
    ASSERT_NE(nullptr, manager);

    std::vector<PersistedHostBindingStatus> persistedList;
    persistedList.push_back(MakePersistedStatus(12345, activeUserId_, "device-1", 200));

    EXPECT_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _))
        .WillOnce(DoAll(Invoke([persistedList](const CompanionGetPersistedHostBindingStatusInput &,
                                   CompanionGetPersistedHostBindingStatusOutput &output) {
            output.hostBindingStatusList = persistedList;
        }),
            Return(ResultCode::SUCCESS)));

    manager->OnActiveUserKeyChanged(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID });

    EXPECT_EQ(activeUserId_, manager->activeUserKey_.userId);
    EXPECT_TRUE(manager->GetHostBindingStatus(12345).has_value());
}

HWTEST_F(HostBindingManagerImplTest, AddHostBindingInternal_001, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    ResultCode ret = manager->AddHostBindingInternal(nullptr);
    EXPECT_EQ(ResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(HostBindingManagerImplTest, AddHostBindingInternal_002, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);

    ResultCode ret = manager->AddHostBindingInternal(hostBinding);
    EXPECT_EQ(ResultCode::SUCCESS, ret);
}

HWTEST_F(HostBindingManagerImplTest, AddHostBindingInternal_003, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto hostBinding1 = HostBinding::Create(persistedStatus);
    auto hostBinding2 = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding1);
    ASSERT_NE(nullptr, hostBinding2);

    manager->AddHostBindingInternal(hostBinding1);
    ResultCode ret = manager->AddHostBindingInternal(hostBinding2);
    EXPECT_EQ(ResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(HostBindingManagerImplTest, AddHostBindingInternal_004, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto manager = CreateManager(guard, activeUserId_);
    ASSERT_NE(nullptr, manager);

    auto status1 = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto status2 = MakePersistedStatus(12346, activeUserId_, "device-1", 200);

    auto hostBinding1 = HostBinding::Create(status1);
    auto hostBinding2 = HostBinding::Create(status2);
    ASSERT_NE(nullptr, hostBinding1);
    ASSERT_NE(nullptr, hostBinding2);

    manager->AddHostBindingInternal(hostBinding1);
    ResultCode ret = manager->AddHostBindingInternal(hostBinding2);
    EXPECT_EQ(ResultCode::SUCCESS, ret);

    EXPECT_FALSE(manager->GetHostBindingStatus(12345).has_value());
    EXPECT_TRUE(manager->GetHostBindingStatus(12346).has_value());
}

HWTEST_F(HostBindingManagerImplTest, RemoveHostBindingInternal_001, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    ResultCode ret = manager->RemoveHostBindingInternal(12345);
    EXPECT_EQ(ResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(HostBindingManagerImplTest, RemoveHostBindingInternal_002, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);
    manager->AddHostBindingInternal(hostBinding);

    ResultCode ret = manager->RemoveHostBindingInternal(12345);
    EXPECT_EQ(ResultCode::SUCCESS, ret);
    EXPECT_FALSE(manager->GetHostBindingStatus(12345).has_value());
}

HWTEST_F(HostBindingManagerImplTest, StartObtainTokenRequests_001, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = 999;

    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;
    manager->StartObtainTokenRequests(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }, lockStateAuthTypeValue,
        fwkUnlockMessage);
}

HWTEST_F(HostBindingManagerImplTest, StartObtainTokenRequests_002, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;
    manager->StartObtainTokenRequests(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }, lockStateAuthTypeValue,
        fwkUnlockMessage);
}

HWTEST_F(HostBindingManagerImplTest, StartObtainTokenRequests_003, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);
    manager->AddHostBindingInternal(hostBinding);

    EXPECT_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _)).WillOnce(Return(nullptr));

    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;
    manager->StartObtainTokenRequests(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }, lockStateAuthTypeValue,
        fwkUnlockMessage);
}

HWTEST_F(HostBindingManagerImplTest, StartObtainTokenRequests_004, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    auto &requestMgr = guard.GetRequestManager();
    auto manager = CreateManager(guard, activeUserId_);
    ASSERT_NE(nullptr, manager);

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);
    manager->AddHostBindingInternal(hostBinding);

    EXPECT_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillOnce(Invoke([this](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                             const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    EXPECT_CALL(requestMgr, Start(_)).WillOnce(Return(false));

    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;
    manager->StartObtainTokenRequests(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }, lockStateAuthTypeValue,
        fwkUnlockMessage);
}

HWTEST_F(HostBindingManagerImplTest, StartObtainTokenRequests_005, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    auto &requestMgr = guard.GetRequestManager();
    auto manager = CreateManager(guard, activeUserId_);
    ASSERT_NE(nullptr, manager);

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);
    manager->AddHostBindingInternal(hostBinding);

    EXPECT_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillOnce(Invoke([this](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                             const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    EXPECT_CALL(requestMgr, Start(_)).WillOnce(Return(true));

    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;
    manager->StartObtainTokenRequests(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }, lockStateAuthTypeValue,
        fwkUnlockMessage);
}

HWTEST_F(HostBindingManagerImplTest, StartObtainTokenRequests_SkipWhenObtainTokenDisabled, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    // An empty capability list means unrestricted; the companion-side gate reads companionCapabilities,
    // so disable by declaring companion capabilities without OBTAIN_TOKEN.
    LocalDeviceProfile localProfile {};
    localProfile.companionCapabilities = { Capability::DELEGATE_AUTH };
    ON_CALL(guard.GetCrossDeviceCommManager(), GetLocalDeviceProfile()).WillByDefault(Return(localProfile));
    auto &requestFactory = guard.GetRequestFactory();
    auto manager = CreateManager(guard, activeUserId_);
    ASSERT_NE(nullptr, manager);

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);
    manager->AddHostBindingInternal(hostBinding);

    EXPECT_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _)).Times(0);

    uint32_t lockStateAuthTypeValue = 1;
    std::vector<uint8_t> fwkUnlockMessage;
    manager->StartObtainTokenRequests(UserKey { activeUserId_, INVALID_SUB_PROFILE_ID }, lockStateAuthTypeValue,
        fwkUnlockMessage);
}

HWTEST_F(HostBindingManagerImplTest, RevokeTokens_001, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = 999;

    manager->RevokeTokens(activeUserId_);
}

HWTEST_F(HostBindingManagerImplTest, RevokeTokens_002, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    auto &userKeyMgr = guard.GetUserKeyManager();
    ON_CALL(userKeyMgr, SubscribeUnlockedActiveUserKey(_)).WillByDefault(Invoke([](UnlockedActiveUserKeyCallback &&) {
        return MakeSubscription();
    }));
    auto &crossDeviceMgr = guard.GetCrossDeviceCommManager();
    ON_CALL(crossDeviceMgr, SubscribeDeviceStatus(_, _, _))
        .WillByDefault(
            Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
    ON_CALL(crossDeviceMgr, GetDeviceStatus(_)).WillByDefault(Return(std::nullopt));
    ON_CALL(crossDeviceMgr, GetAllDeviceStatus(_)).WillByDefault(Return(std::vector<DeviceStatus> {}));
    ON_CALL(crossDeviceMgr, SubscribeIsAuthMaintainActive(_)).WillByDefault(Invoke([](std::function<void(bool)> &&) {
        return MakeSubscription();
    }));
    ON_CALL(crossDeviceMgr, IsAuthMaintainActive()).WillByDefault(Return(false));
    auto &securityAgent = guard.GetSecurityAgent();
    ON_CALL(securityAgent, CompanionBeginAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionEndAddHostBinding(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRemoveHostBinding(_)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionGetPersistedHostBindingStatus(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(securityAgent, CompanionRevokeToken(_)).WillByDefault(Return(ResultCode::SUCCESS));
    auto &requestFactory = guard.GetRequestFactory();
    ON_CALL(requestFactory, CreateCompanionObtainTokenRequest(_, _, _))
        .WillByDefault(Invoke([](const DeviceKey &hostDeviceKey, uint32_t lockStateAuthTypeValue,
                                  const std::vector<uint8_t> &fwkUnlockMessage) {
            return std::make_shared<CompanionObtainTokenRequest>(hostDeviceKey, lockStateAuthTypeValue,
                fwkUnlockMessage);
        }));
    ON_CALL(requestFactory, CreateCompanionRevokeTokenRequest(_, _, _))
        .WillByDefault(Invoke(
            [](const UserKey &companionUserKey, const DeviceKey &hostDeviceKey, const std::string &triggerReason) {
                return std::make_shared<CompanionRevokeTokenRequest>(companionUserKey, hostDeviceKey, triggerReason);
            }));
    auto &requestMgr = guard.GetRequestManager();
    ON_CALL(requestMgr, Start(_)).WillByDefault(Return(true));
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    manager->RevokeTokens(activeUserId_);
}

HWTEST_F(HostBindingManagerImplTest, RevokeTokens_003, TestSize.Level0)
{
    MockGuard guard;
    int32_t activeUserId_ = 100;
    (void)activeUserId_;
    SetupManagerCreationMocks(guard);
    auto manager = HostBindingManagerImpl::Create();
    ASSERT_NE(nullptr, manager);

    manager->activeUserKey_.userId = activeUserId_;

    auto persistedStatus = MakePersistedStatus(12345, activeUserId_, "device-1", 200);
    auto hostBinding = HostBinding::Create(persistedStatus);
    ASSERT_NE(nullptr, hostBinding);
    hostBinding->SetTokenValid(true, "unknown");
    manager->AddHostBindingInternal(hostBinding);

    manager->RevokeTokens(activeUserId_);

    auto status = manager->GetHostBindingStatus(12345);
    ASSERT_TRUE(status.has_value());
    EXPECT_FALSE(status->isTokenValid);
}

} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
