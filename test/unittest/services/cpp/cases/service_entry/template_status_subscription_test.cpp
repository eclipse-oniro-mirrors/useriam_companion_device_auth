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

#include <memory>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "mock_guard.h"

#include "subscription.h"
#include "subscription_manager.h"
#include "template_status_subscription.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {

constexpr int32_t TEST_ATL2 = 20000;

std::unique_ptr<Subscription> MakeSubscription()
{
    return std::make_unique<Subscription>([]() {});
}

class MockIIpcTemplateStatusCallback : public IIpcTemplateStatusCallback {
public:
    MockIIpcTemplateStatusCallback() = default;
    ~MockIIpcTemplateStatusCallback() override = default;

    MOCK_METHOD(int32_t, OnTemplateStatusChange, (const std::vector<IpcTemplateStatus> &templateStatusList),
        (override));
    MOCK_METHOD(sptr<IRemoteObject>, AsObject, (), (override));
};

class TemplateStatusSubscriptionTest : public Test {};

HWTEST_F(TemplateStatusSubscriptionTest, Create_001, TestSize.Level0)
{
    MockGuard guard;
    auto subscriptionManager = SubscriptionManager::Create();
    UserId userId = 100;

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_))
        .WillOnce(Invoke([](OnCompanionDeviceStatusChange &&callback) { return MakeSubscription(); }));
    EXPECT_CALL(guard.GetCompanionManager(), GetAllCompanionStatus()).WillOnce(Return(std::vector<CompanionStatus> {}));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), GetTemplateStatusSubscribeTimeMs()).WillOnce(Return(std::nullopt));

    auto subscription = TemplateStatusSubscription::Create(userId, subscriptionManager);

    EXPECT_NE(subscription, nullptr);
}

HWTEST_F(TemplateStatusSubscriptionTest, Create_002, TestSize.Level0)
{
    MockGuard guard;
    auto subscriptionManager = SubscriptionManager::Create();
    UserId userId = 100;

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_)).WillOnce(Return(nullptr));

    auto subscription = TemplateStatusSubscription::Create(userId, subscriptionManager);

    EXPECT_EQ(subscription, nullptr);
}

HWTEST_F(TemplateStatusSubscriptionTest, GetUserId_001, TestSize.Level0)
{
    MockGuard guard;
    auto subscriptionManager = SubscriptionManager::Create();
    UserId userId = 100;

    auto subscription = TemplateStatusSubscription::Create(userId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    EXPECT_EQ(subscription->GetUserId(), userId);
}

// The production remote-died path is the manager-wired deathHandler_: firing it must route into
// SubscriptionManager::RemoveTemplateStatusCallback and drop the subscription from the manager map.
HWTEST_F(TemplateStatusSubscriptionTest, DeathHandler_001, TestSize.Level0)
{
    MockGuard guard;
    auto subscriptionManager = SubscriptionManager::Create();
    UserId userId = 100;

    auto subscription = TemplateStatusSubscription::Create(userId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    sptr<MockIIpcTemplateStatusCallback> callback = sptr<MockIIpcTemplateStatusCallback>::MakeSptr();
    ASSERT_NE(callback, nullptr);

    // GetOrCreateTemplateStatusSubscription only wires the handler from AddTemplateStatusCallback.
    (void)subscriptionManager->AddTemplateStatusCallback(userId, CallerInfo {}, callback);
    ASSERT_FALSE(subscriptionManager->templateStatusSubscriptions_.empty());

    auto stored = subscriptionManager->templateStatusSubscriptions_.begin()->second;
    ASSERT_NE(stored, nullptr);
    stored->deathHandler_(callback);

    EXPECT_TRUE(subscriptionManager->templateStatusSubscriptions_.empty());
}

HWTEST_F(TemplateStatusSubscriptionTest, OnCallbackAdded_001, TestSize.Level0)
{
    MockGuard guard;
    auto subscriptionManager = SubscriptionManager::Create();
    UserId userId = 100;

    auto subscription = TemplateStatusSubscription::Create(userId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    sptr<MockIIpcTemplateStatusCallback> callback = sptr<MockIIpcTemplateStatusCallback>::MakeSptr();
    ASSERT_NE(callback, nullptr);

    subscription->OnCallbackAdded(callback);
}

HWTEST_F(TemplateStatusSubscriptionTest, OnCallbackAdded_002, TestSize.Level0)
{
    MockGuard guard;
    auto subscriptionManager = SubscriptionManager::Create();
    UserId userId = 100;

    auto subscription = TemplateStatusSubscription::Create(userId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    sptr<MockIIpcTemplateStatusCallback> callback = nullptr;

    subscription->OnCallbackAdded(callback);
}

HWTEST_F(TemplateStatusSubscriptionTest, HandleCompanionStatusChange_001, TestSize.Level0)
{
    MockGuard guard;
    UserId userId = 100;
    auto subscriptionManager = SubscriptionManager::Create();
    OnCompanionDeviceStatusChange storedCallback;

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_))
        .WillOnce(Invoke([&storedCallback](OnCompanionDeviceStatusChange &&callback) {
            storedCallback = std::move(callback);
            return MakeSubscription();
        }));

    auto subscription = TemplateStatusSubscription::Create(userId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    std::vector<CompanionStatus> companionStatusList = {};

    if (storedCallback) {
        storedCallback(companionStatusList);
    }

    EXPECT_TRUE(subscription->cachedTemplateStatus_.empty());
}

HWTEST_F(TemplateStatusSubscriptionTest, HandleCompanionStatusChange_002, TestSize.Level0)
{
    MockGuard guard;
    UserId userId = 100;
    auto subscriptionManager = SubscriptionManager::Create();
    OnCompanionDeviceStatusChange storedCallback;

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_))
        .WillOnce(Invoke([&storedCallback](OnCompanionDeviceStatusChange &&callback) {
            storedCallback = std::move(callback);
            return MakeSubscription();
        }));

    auto subscription = TemplateStatusSubscription::Create(userId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    CompanionStatus status {};
    status.hostUserKey.userId = userId;

    std::vector<CompanionStatus> companionStatusList = { status };

    if (storedCallback) {
        storedCallback(companionStatusList);
    }

    EXPECT_FALSE(subscription->cachedTemplateStatus_.empty());
}

HWTEST_F(TemplateStatusSubscriptionTest, HandleCompanionStatusChange_003, TestSize.Level0)
{
    MockGuard guard;
    UserId userId = 100;
    auto subscriptionManager = SubscriptionManager::Create();
    OnCompanionDeviceStatusChange storedCallback;

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_))
        .WillOnce(Invoke([&storedCallback](OnCompanionDeviceStatusChange &&callback) {
            storedCallback = std::move(callback);
            return MakeSubscription();
        }));

    auto subscription = TemplateStatusSubscription::Create(userId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    CompanionStatus status {};
    status.hostUserKey.userId = 200;

    std::vector<CompanionStatus> companionStatusList = { status };

    if (storedCallback) {
        storedCallback(companionStatusList);
    }

    EXPECT_TRUE(subscription->cachedTemplateStatus_.empty());
}

// An ATL-only change must update the cache (and push), not be swallowed by dedup.
HWTEST_F(TemplateStatusSubscriptionTest, HandleCompanionStatusChange_004, TestSize.Level0)
{
    MockGuard guard;
    UserId userId = 100;
    auto subscriptionManager = SubscriptionManager::Create();
    OnCompanionDeviceStatusChange storedCallback;

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_))
        .WillOnce(Invoke([&storedCallback](OnCompanionDeviceStatusChange &&callback) {
            storedCallback = std::move(callback);
            return MakeSubscription();
        }));

    auto subscription = TemplateStatusSubscription::Create(userId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    CompanionStatus status {};
    status.hostUserKey.userId = userId;
    status.companionDeviceStatus.isAuthMaintainActive = true;

    if (storedCallback) {
        storedCallback({ status });
    }
    ASSERT_EQ(subscription->cachedTemplateStatus_.size(), 1u);
    EXPECT_FALSE(subscription->cachedTemplateStatus_[0].hasAuthTrustLevel);

    status.tokenAuthAtl = TEST_ATL2;
    if (storedCallback) {
        storedCallback({ status });
    }
    ASSERT_EQ(subscription->cachedTemplateStatus_.size(), 1u);
    EXPECT_TRUE(subscription->cachedTemplateStatus_[0].hasAuthTrustLevel);
    EXPECT_EQ(subscription->cachedTemplateStatus_[0].authTrustLevel, TEST_ATL2);
}

// An unchanged ATL must not be reported as a status change.
HWTEST_F(TemplateStatusSubscriptionTest, HandleCompanionStatusChange_005, TestSize.Level0)
{
    MockGuard guard;
    UserId userId = 100;
    auto subscriptionManager = SubscriptionManager::Create();
    OnCompanionDeviceStatusChange storedCallback;

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_))
        .WillOnce(Invoke([&storedCallback](OnCompanionDeviceStatusChange &&callback) {
            storedCallback = std::move(callback);
            return MakeSubscription();
        }));

    auto subscription = TemplateStatusSubscription::Create(userId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    CompanionStatus status {};
    status.hostUserKey.userId = userId;
    status.companionDeviceStatus.isAuthMaintainActive = true;
    status.tokenAuthAtl = TEST_ATL2;

    if (storedCallback) {
        storedCallback({ status });
    }
    ASSERT_EQ(subscription->cachedTemplateStatus_.size(), 1u);

    if (storedCallback) {
        storedCallback({ status });
    }
    EXPECT_EQ(subscription->cachedTemplateStatus_.size(), 1u);
    EXPECT_TRUE(subscription->cachedTemplateStatus_[0].hasAuthTrustLevel);
    EXPECT_EQ(subscription->cachedTemplateStatus_[0].authTrustLevel, TEST_ATL2);
}

} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
