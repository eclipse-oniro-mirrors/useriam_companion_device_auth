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

#include "continuous_auth_subscription.h"
#include "subscription.h"
#include "subscription_manager.h"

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

class MockIIpcContinuousAuthStatusCallback : public IIpcContinuousAuthStatusCallback {
public:
    MockIIpcContinuousAuthStatusCallback() = default;
    ~MockIIpcContinuousAuthStatusCallback() override = default;

    MOCK_METHOD(int32_t, OnContinuousAuthStatusChange, (const IpcContinuousAuthStatus &status), (override));
    MOCK_METHOD(sptr<IRemoteObject>, AsObject, (), (override));
};

class ContinuousAuthSubscriptionTest : public Test {};

HWTEST_F(ContinuousAuthSubscriptionTest, Create_001, TestSize.Level0)
{
    MockGuard guard;
    auto subscriptionManager = SubscriptionManager::Create();
    UserId userId = 100;
    std::optional<TemplateId> templateId = std::nullopt;

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_))
        .WillOnce(Invoke([](OnCompanionDeviceStatusChange &&callback) { return MakeSubscription(); }));
    EXPECT_CALL(guard.GetCompanionManager(), GetAllCompanionStatus()).WillOnce(Return(std::vector<CompanionStatus> {}));

    auto subscription = ContinuousAuthSubscription::Create(userId, templateId, subscriptionManager);

    EXPECT_NE(subscription, nullptr);
}

HWTEST_F(ContinuousAuthSubscriptionTest, Create_002, TestSize.Level0)
{
    MockGuard guard;
    UserId userId = 100;
    auto subscriptionManager = SubscriptionManager::Create();
    std::optional<TemplateId> templateId = 12345;

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_))
        .WillOnce(Invoke([](OnCompanionDeviceStatusChange &&callback) { return MakeSubscription(); }));
    EXPECT_CALL(guard.GetCompanionManager(), GetAllCompanionStatus()).WillOnce(Return(std::vector<CompanionStatus> {}));

    auto subscription = ContinuousAuthSubscription::Create(userId, templateId, subscriptionManager);

    EXPECT_NE(subscription, nullptr);
}

HWTEST_F(ContinuousAuthSubscriptionTest, Create_003, TestSize.Level0)
{
    MockGuard guard;
    UserId userId = 100;
    auto subscriptionManager = SubscriptionManager::Create();
    std::optional<TemplateId> templateId = std::nullopt;

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_)).WillOnce(Return(nullptr));

    auto subscription = ContinuousAuthSubscription::Create(userId, templateId, subscriptionManager);

    EXPECT_EQ(subscription, nullptr);
}

HWTEST_F(ContinuousAuthSubscriptionTest, GetUserId_001, TestSize.Level0)
{
    MockGuard guard;
    UserId userId = 100;
    auto subscriptionManager = SubscriptionManager::Create();
    std::optional<TemplateId> templateId = std::nullopt;

    auto subscription = ContinuousAuthSubscription::Create(userId, templateId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    EXPECT_EQ(subscription->GetUserId(), userId);
}

HWTEST_F(ContinuousAuthSubscriptionTest, GetTemplateId_001, TestSize.Level0)
{
    MockGuard guard;
    UserId userId = 100;
    auto subscriptionManager = SubscriptionManager::Create();
    std::optional<TemplateId> templateId = 12345;

    auto subscription = ContinuousAuthSubscription::Create(userId, templateId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    EXPECT_EQ(subscription->GetTemplateId(), templateId);
}

// The production remote-died path is the manager-wired deathHandler_: firing it must route into
// SubscriptionManager::RemoveContinuousAuthStatusCallback and drop the subscription from the map.
HWTEST_F(ContinuousAuthSubscriptionTest, DeathHandler_001, TestSize.Level0)
{
    MockGuard guard;
    UserId userId = 100;
    auto subscriptionManager = SubscriptionManager::Create();
    std::optional<TemplateId> templateId = std::nullopt;

    auto subscription = ContinuousAuthSubscription::Create(userId, templateId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    sptr<MockIIpcContinuousAuthStatusCallback> callback = sptr<MockIIpcContinuousAuthStatusCallback>::MakeSptr();
    ASSERT_NE(callback, nullptr);

    (void)subscriptionManager->AddContinuousAuthStatusCallback(userId, templateId, callback);
    ASSERT_FALSE(subscriptionManager->continuousAuthSubscriptions_.empty());

    auto stored = subscriptionManager->continuousAuthSubscriptions_.begin()->second;
    ASSERT_NE(stored, nullptr);
    stored->deathHandler_(callback);

    EXPECT_TRUE(subscriptionManager->continuousAuthSubscriptions_.empty());
}

HWTEST_F(ContinuousAuthSubscriptionTest, OnCallbackAdded_001, TestSize.Level0)
{
    MockGuard guard;
    UserId userId = 100;
    auto subscriptionManager = SubscriptionManager::Create();
    std::optional<TemplateId> templateId = std::nullopt;

    auto subscription = ContinuousAuthSubscription::Create(userId, templateId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    sptr<MockIIpcContinuousAuthStatusCallback> callback = sptr<MockIIpcContinuousAuthStatusCallback>::MakeSptr();
    ASSERT_NE(callback, nullptr);

    subscription->OnCallbackAdded(callback);
}

HWTEST_F(ContinuousAuthSubscriptionTest, OnCallbackAdded_002, TestSize.Level0)
{
    MockGuard guard;
    UserId userId = 100;
    auto subscriptionManager = SubscriptionManager::Create();
    std::optional<TemplateId> templateId = std::nullopt;

    auto subscription = ContinuousAuthSubscription::Create(userId, templateId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    sptr<MockIIpcContinuousAuthStatusCallback> callback = nullptr;

    subscription->OnCallbackAdded(callback);
}

HWTEST_F(ContinuousAuthSubscriptionTest, HandleCompanionStatusChange_001, TestSize.Level0)
{
    MockGuard guard;
    auto subscriptionManager = SubscriptionManager::Create();
    UserId userId = 100;
    std::optional<TemplateId> templateId = std::nullopt;
    OnCompanionDeviceStatusChange storedCallback;

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_))
        .WillOnce(Invoke([&storedCallback](OnCompanionDeviceStatusChange &&callback) {
            storedCallback = std::move(callback);
            return MakeSubscription();
        }));

    auto subscription = ContinuousAuthSubscription::Create(userId, templateId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    std::vector<CompanionStatus> companionStatusList = {};

    if (storedCallback) {
        storedCallback(companionStatusList);
    }

    EXPECT_FALSE(subscription->cachedAuthTrustLevel_.has_value());
}

HWTEST_F(ContinuousAuthSubscriptionTest, HandleCompanionStatusChange_002, TestSize.Level0)
{
    MockGuard guard;
    auto subscriptionManager = SubscriptionManager::Create();
    UserId userId = 100;
    std::optional<TemplateId> templateId = std::nullopt;
    OnCompanionDeviceStatusChange storedCallback;

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_))
        .WillOnce(Invoke([&storedCallback](OnCompanionDeviceStatusChange &&callback) {
            storedCallback = std::move(callback);
            return MakeSubscription();
        }));

    auto subscription = ContinuousAuthSubscription::Create(userId, templateId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    CompanionStatus status {};
    status.hostUserKey.userId = userId;
    status.templateId = 12345;
    status.isValid = true;
    status.tokenAuthAtl = 2;

    std::vector<CompanionStatus> companionStatusList = { status };

    if (storedCallback) {
        storedCallback(companionStatusList);
    }

    EXPECT_TRUE(subscription->cachedAuthTrustLevel_.has_value());
    EXPECT_EQ(subscription->cachedAuthTrustLevel_.value(), status.tokenAuthAtl);
}

HWTEST_F(ContinuousAuthSubscriptionTest, HandleCompanionStatusChange_003, TestSize.Level0)
{
    MockGuard guard;
    auto subscriptionManager = SubscriptionManager::Create();
    UserId userId = 100;
    std::optional<TemplateId> templateId = 12345;
    OnCompanionDeviceStatusChange storedCallback;

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_))
        .WillOnce(Invoke([&storedCallback](OnCompanionDeviceStatusChange &&callback) {
            storedCallback = std::move(callback);
            return MakeSubscription();
        }));

    auto subscription = ContinuousAuthSubscription::Create(userId, templateId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    CompanionStatus status {};
    status.hostUserKey.userId = userId;
    status.templateId = templateId.value();
    status.isValid = true;
    status.tokenAuthAtl = 2;

    std::vector<CompanionStatus> companionStatusList = { status };

    if (storedCallback) {
        storedCallback(companionStatusList);
    }

    EXPECT_TRUE(subscription->cachedAuthTrustLevel_.has_value());
    EXPECT_EQ(subscription->cachedAuthTrustLevel_.value(), status.tokenAuthAtl);
}

HWTEST_F(ContinuousAuthSubscriptionTest, HandleCompanionStatusChange_004, TestSize.Level0)
{
    MockGuard guard;
    auto subscriptionManager = SubscriptionManager::Create();
    UserId userId = 100;
    std::optional<TemplateId> templateId = 12345;
    OnCompanionDeviceStatusChange storedCallback;

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_))
        .WillOnce(Invoke([&storedCallback](OnCompanionDeviceStatusChange &&callback) {
            storedCallback = std::move(callback);
            return MakeSubscription();
        }));

    auto subscription = ContinuousAuthSubscription::Create(userId, templateId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    CompanionStatus status {};
    status.hostUserKey.userId = userId;
    status.templateId = 99999;
    status.isValid = true;
    status.tokenAuthAtl = 2;

    std::vector<CompanionStatus> companionStatusList = { status };

    if (storedCallback) {
        storedCallback(companionStatusList);
    }

    EXPECT_FALSE(subscription->cachedAuthTrustLevel_.has_value());
}

HWTEST_F(ContinuousAuthSubscriptionTest, HandleCompanionStatusChange_005, TestSize.Level0)
{
    MockGuard guard;
    auto subscriptionManager = SubscriptionManager::Create();
    UserId userId = 100;
    std::optional<TemplateId> templateId = std::nullopt;
    OnCompanionDeviceStatusChange storedCallback;

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_))
        .WillOnce(Invoke([&storedCallback](OnCompanionDeviceStatusChange &&callback) {
            storedCallback = std::move(callback);
            return MakeSubscription();
        }));

    auto subscription = ContinuousAuthSubscription::Create(userId, templateId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    CompanionStatus status {};
    status.hostUserKey.userId = 200;
    status.templateId = 12345;
    status.isValid = true;
    status.tokenAuthAtl = 2;

    std::vector<CompanionStatus> companionStatusList = { status };

    if (storedCallback) {
        storedCallback(companionStatusList);
    }

    EXPECT_FALSE(subscription->cachedAuthTrustLevel_.has_value());
}

HWTEST_F(ContinuousAuthSubscriptionTest, HandleCompanionStatusChange_006, TestSize.Level0)
{
    MockGuard guard;
    auto subscriptionManager = SubscriptionManager::Create();
    UserId userId = 100;
    std::optional<TemplateId> templateId = std::nullopt;
    OnCompanionDeviceStatusChange storedCallback;

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_))
        .WillOnce(Invoke([&storedCallback](OnCompanionDeviceStatusChange &&callback) {
            storedCallback = std::move(callback);
            return MakeSubscription();
        }));

    auto subscription = ContinuousAuthSubscription::Create(userId, templateId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    CompanionStatus status {};
    status.hostUserKey.userId = userId;
    status.templateId = 12345;
    status.isValid = false;
    status.tokenAuthAtl = std::nullopt;

    std::vector<CompanionStatus> companionStatusList = { status };

    if (storedCallback) {
        storedCallback(companionStatusList);
    }

    EXPECT_FALSE(subscription->cachedAuthTrustLevel_.has_value());
}

HWTEST_F(ContinuousAuthSubscriptionTest, HandleCompanionStatusChange_007, TestSize.Level0)
{
    MockGuard guard;
    auto subscriptionManager = SubscriptionManager::Create();
    UserId userId = 100;
    std::optional<TemplateId> templateId = std::nullopt;
    OnCompanionDeviceStatusChange storedCallback;

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_))
        .WillOnce(Invoke([&storedCallback](OnCompanionDeviceStatusChange &&callback) {
            storedCallback = std::move(callback);
            return MakeSubscription();
        }));

    auto subscription = ContinuousAuthSubscription::Create(userId, templateId, subscriptionManager);
    ASSERT_NE(subscription, nullptr);

    CompanionStatus status1 {};
    status1.hostUserKey.userId = userId;
    status1.templateId = 12345;
    status1.isValid = true;
    status1.tokenAuthAtl = 1;

    CompanionStatus status2 {};
    status2.hostUserKey.userId = userId;
    status2.templateId = 67890;
    status2.isValid = true;
    status2.tokenAuthAtl = 3;

    std::vector<CompanionStatus> companionStatusList = { status1, status2 };

    if (storedCallback) {
        storedCallback(companionStatusList);
    }

    EXPECT_TRUE(subscription->cachedAuthTrustLevel_.has_value());
    EXPECT_EQ(subscription->cachedAuthTrustLevel_.value(), status2.tokenAuthAtl);
}

HWTEST_F(ContinuousAuthSubscriptionTest, Create_WithNonExistentTemplateId, TestSize.Level0)
{
    MockGuard guard;
    auto subscriptionManager = SubscriptionManager::Create();
    // Test creating subscription with templateId that doesn't exist in current user's companions
    // This should still allow subscription creation, as templateId might exist in other users
    UserId userId = 100;
    std::optional<TemplateId> templateId = 99999; // Non-existent templateId

    EXPECT_CALL(guard.GetCompanionManager(), SubscribeCompanionDeviceStatusChange(_))
        .WillOnce(Invoke([](OnCompanionDeviceStatusChange &&callback) { return MakeSubscription(); }));
    EXPECT_CALL(guard.GetCompanionManager(), GetAllCompanionStatus()).WillOnce(Return(std::vector<CompanionStatus> {}));

    auto subscription = ContinuousAuthSubscription::Create(userId, templateId, subscriptionManager);

    // Subscription should still be created successfully
    // (actual templateId validation happens at service layer if needed)
    EXPECT_NE(subscription, nullptr);
    if (subscription != nullptr) {
        EXPECT_EQ(subscription->GetUserId(), userId);
        EXPECT_EQ(subscription->GetTemplateId(), templateId);
    }
}

} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
