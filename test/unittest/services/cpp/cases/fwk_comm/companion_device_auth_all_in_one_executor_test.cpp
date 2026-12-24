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

#include <climits>
#include <memory>
#include <new>
#include <optional>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "mock_guard.h"

#include "cda_attributes.h"
#include "companion_device_auth_all_in_one_executor.h"
#include "fwk_common.h"
#include "host_add_companion_request.h"
#include "host_mix_auth_request.h"
#include "user_key_manager.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {

const uint32_t ATTR_ROOT = 100000;
const uint32_t ATTR_TEMPLATE_ID_LIST = 100007;
const uint32_t ATTR_DATA = 100020;
const uint32_t ATTR_AUTH_TYPE = 100024;
const uint32_t ATTR_USER_ID = 100041;
const uint32_t ATTR_LOCK_STATE_AUTH_TYPE = 100075;
constexpr int32_t INT32_100 = 100;
constexpr uint64_t UINT64_123 = 123;
constexpr uint64_t UINT64_456 = 456;
constexpr uint64_t UINT64_12345 = 12345;
constexpr int32_t COMMAND_ID_SET_COMPANION_INVALID = 10001;
constexpr int32_t UNKNOWN_AUTH_INTENT = 999999;

// Stand-in encoder for the removed SetUint64ArrayValue: builds little-endian u64 attribute
// bytes the way the framework TLV writer would, so the production GetUint64ArrayValue decode
// path stays exercised.
std::vector<uint8_t> EncodeLittleEndianU64Array(const std::vector<uint64_t> &values)
{
    std::vector<uint8_t> bytes;
    bytes.reserve(values.size() * sizeof(uint64_t));
    for (uint64_t value : values) {
        for (size_t byteIndex = 0; byteIndex < sizeof(uint64_t); ++byteIndex) {
            bytes.push_back(static_cast<uint8_t>((value >> (byteIndex * CHAR_BIT)) & 0xFFU));
        }
    }
    return bytes;
}

class FakeUserKeyManager : public IUserKeyManager {
public:
    bool Initialize()
    {
        return true;
    }

    int32_t GetActiveUserId() const override
    {
        return activeUserId_;
    }

    std::optional<std::string> GetActiveUserName() const override
    {
        return "tester";
    }

    std::string GetActiveUserTypeName() const override
    {
        return "normal";
    }

    std::unique_ptr<Subscription> SubscribeActiveUserId(ActiveUserIdCallback &&callback) override
    {
        activeUserIdCallback_ = std::move(callback);
        return std::make_unique<Subscription>([]() {});
    }

    UserKey GetUnlockedActiveUserKey() const override
    {
        return UserKey { GetActiveUserId(), INVALID_SUB_PROFILE_ID };
    }

    std::unique_ptr<Subscription> SubscribeUnlockedActiveUserKey(UnlockedActiveUserKeyCallback &&callback) override
    {
        activeUserKeyChangeCallback_ = std::move(callback);
        return std::make_unique<Subscription>([]() {});
    }

    bool IsUserIdValid(int32_t userId) override
    {
        return userId == activeUserId_;
    }

    std::optional<std::vector<UserKey>> GetAllValidUserKeys() const override
    {
        return std::vector<UserKey> { { activeUserId_, INVALID_SUB_PROFILE_ID } };
    }

    // Sub profile ID management
    int32_t GetForegroundSubProfileId(UserId userId) const override
    {
        (void)userId;
        return INVALID_SUB_PROFILE_ID;
    }

    std::optional<std::string> GetSubProfileName(const UserKey &userKey) const override
    {
        (void)userKey;
        return std::nullopt;
    }

private:
    int32_t activeUserId_ { INT32_100 };
    ActiveUserIdCallback activeUserIdCallback_ {};
    UnlockedActiveUserKeyCallback activeUserKeyChangeCallback_ {};
};

class MockFwkExecuteCallback : public FwkIExecuteCallback {
public:
    MOCK_METHOD(void, OnResult, (FwkResultCode result, const std::vector<uint8_t> &extraInfo), (override));
    MOCK_METHOD(void, OnResult, (FwkResultCode result), (override));
    MOCK_METHOD(void, OnAcquireInfo, (int32_t acquire, const std::vector<uint8_t> &extraInfo), (override));
    MOCK_METHOD(void, OnMessage, (int destRole, const std::vector<uint8_t> &msg), (override));
};

// Executor stand-in with a controllable GetAuthRequestPolicy override.
class PolicyTestExecutor : public CompanionDeviceAuthAllInOneExecutor {
public:
    static std::shared_ptr<PolicyTestExecutor> CreateWith(const AuthRequestPolicy &policy)
    {
        auto executor = std::make_shared<PolicyTestExecutor>();
        if (!executor->Init()) {
            return nullptr;
        }
        executor->policy_ = policy;
        return executor;
    }

    AuthRequestPolicy GetAuthRequestPolicy(int32_t authIntent, FwkAuthScene authScene) const override
    {
        static_cast<void>(authIntent);
        lastAuthScene_ = authScene;
        ++policyCallCount_;
        return policy_;
    }

    AuthRequestPolicy policy_ {};
    mutable int32_t policyCallCount_ = 0;
    mutable FwkAuthScene lastAuthScene_ { UserAuth::AUTH_SCENE_DEFAULT };
};

struct PolicyAuthOutcome {
    FwkResultCode ret;
    int32_t policyCallCount;
    FwkAuthScene hookReceivedScene;
};

PolicyAuthOutcome RunPolicyAuthenticate(const AuthRequestPolicy &policy, FwkAuthScene scene, MockGuard &guard)
{
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();
    auto executor = PolicyTestExecutor::CreateWith(policy);
    if (executor == nullptr) {
        return { FwkResultCode::GENERAL_ERROR, -1, UserAuth::AUTH_SCENE_DEFAULT };
    }
    FwkAuthenticateParam param;
    param.extraInfo = { 1, 2, 3 };
    param.userId = INT32_100;
    param.templateIdList = { 123 };
    param.authIntent = 1;
    param.authScene = scene;
    FwkResultCode ret = executor->Authenticate(UINT64_12345, param, callback);
    return { ret, executor->policyCallCount_, executor->lastAuthScene_ };
}

void ExpectMixAuthRequestCreated(MockGuard &guard)
{
    EXPECT_CALL(guard.GetRequestFactory(), CreateHostMixAuthRequest(_, _))
        .WillOnce(Invoke([](const HostMixAuthParams &params, FwkResultCallback &&requestCallback) {
            return std::make_shared<HostMixAuthRequest>(params, std::move(requestCallback));
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(true));
}

class CompanionDeviceAuthAllInOneExecutorTest : public Test {
public:
};

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Constructor_001, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    EXPECT_NE(nullptr, executor);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, GetExecutorInfo_001, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkExecutorInfo info;
    FwkResultCode ret = executor->GetExecutorInfo(info);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
    EXPECT_EQ(UserAuth::AuthType::COMPANION_DEVICE, info.authType);
    EXPECT_EQ(UserAuth::ExecutorRole::ALL_IN_ONE, info.executorRole);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, GetExecutorInfo_002, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    EXPECT_CALL(guard.GetSecurityAgent(), GetExecutorInfo(_)).WillOnce(Return(ResultCode::GENERAL_ERROR));

    FwkExecutorInfo info;
    FwkResultCode ret = executor->GetExecutorInfo(info);

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, GetExecutorInfo_003, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);
    executor->inner_ = nullptr;

    FwkExecutorInfo info;
    FwkResultCode ret = executor->GetExecutorInfo(info);

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, OnRegisterFinish_001, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    std::vector<uint64_t> templateIdList = { UINT64_123, UINT64_456 };
    std::vector<uint8_t> fwkPublicKey = { 1, 2, 3 };
    std::vector<uint8_t> extraInfo = { 4, 5, 6 };

    EXPECT_CALL(guard.GetSecurityAgent(), OnRegisterFinish(_)).WillOnce(Return(ResultCode::SUCCESS));

    FwkResultCode ret = executor->OnRegisterFinish(templateIdList, fwkPublicKey, extraInfo);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, OnRegisterFinish_002, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    std::vector<uint64_t> templateIdList;
    std::vector<uint8_t> fwkPublicKey;
    std::vector<uint8_t> extraInfo;

    EXPECT_CALL(guard.GetSecurityAgent(), OnRegisterFinish(_)).WillOnce(Return(ResultCode::GENERAL_ERROR));

    FwkResultCode ret = executor->OnRegisterFinish(templateIdList, fwkPublicKey, extraInfo);

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, OnRegisterFinish_003, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);
    executor->inner_ = nullptr;

    std::vector<uint64_t> templateIdList;
    std::vector<uint8_t> fwkPublicKey;
    std::vector<uint8_t> extraInfo;

    FwkResultCode ret = executor->OnRegisterFinish(templateIdList, fwkPublicKey, extraInfo);

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, SendMessage_001, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    uint64_t scheduleId = UINT64_12345;
    int32_t srcRole = 1;
    std::vector<uint8_t> msg = { 1, 2, 3 };

    FwkResultCode ret = executor->SendMessage(scheduleId, srcRole, msg);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, SendMessage_002, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);
    executor->inner_ = nullptr;

    uint64_t scheduleId = UINT64_12345;
    int32_t srcRole = 1;
    std::vector<uint8_t> msg = { 1, 2, 3 };

    FwkResultCode ret = executor->SendMessage(scheduleId, srcRole, msg);

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Enroll_001, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    uint64_t scheduleId = UINT64_12345;
    FwkEnrollParam param;
    param.extraInfo = { 1, 2, 3 };
    param.tokenId = INT32_100;

    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    EXPECT_CALL(guard.GetRequestFactory(), CreateHostAddCompanionRequest(_, _, _, _, _))
        .WillOnce(Invoke([](ScheduleId scheduleId, const std::vector<uint8_t> &fwkMessage, uint32_t tokenId,
                             const std::string &additionalInfo, FwkResultCallback &&requestCallback) {
            return std::make_shared<HostAddCompanionRequest>(scheduleId, fwkMessage, tokenId, additionalInfo,
                std::move(requestCallback));
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(true));

    FwkResultCode ret = executor->Enroll(scheduleId, param, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Enroll_002, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    uint64_t scheduleId = UINT64_12345;
    FwkEnrollParam param;

    FwkResultCode ret = executor->Enroll(scheduleId, param, nullptr);

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Enroll_003, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    uint64_t scheduleId = UINT64_12345;
    FwkEnrollParam param;

    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    EXPECT_CALL(guard.GetRequestFactory(), CreateHostAddCompanionRequest(_, _, _, _, _)).WillOnce(Return(nullptr));
    EXPECT_CALL(*callback, OnResult(FwkResultCode::GENERAL_ERROR, _)).Times(1);

    FwkResultCode ret = executor->Enroll(scheduleId, param, callback);

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Enroll_004, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    uint64_t scheduleId = UINT64_12345;
    FwkEnrollParam param;

    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    EXPECT_CALL(guard.GetRequestFactory(), CreateHostAddCompanionRequest(_, _, _, _, _))
        .WillOnce(Invoke([](ScheduleId scheduleId, const std::vector<uint8_t> &fwkMessage, uint32_t tokenId,
                             const std::string &additionalInfo, FwkResultCallback &&requestCallback) {
            return std::make_shared<HostAddCompanionRequest>(scheduleId, fwkMessage, tokenId, additionalInfo,
                std::move(requestCallback));
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(false));
    EXPECT_CALL(*callback, OnResult(FwkResultCode::GENERAL_ERROR, _)).Times(1);

    FwkResultCode ret = executor->Enroll(scheduleId, param, callback);

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Enroll_005, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);
    executor->inner_ = nullptr;

    uint64_t scheduleId = UINT64_12345;
    FwkEnrollParam param;
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    FwkResultCode ret = executor->Enroll(scheduleId, param, callback);

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Authenticate_001, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    uint64_t scheduleId = UINT64_12345;
    FwkAuthenticateParam param;
    param.extraInfo = { 1, 2, 3 };
    param.userId = INT32_100;
    param.templateIdList = { 123, 456 };

    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    EXPECT_CALL(guard.GetRequestFactory(), CreateHostMixAuthRequest(_, _))
        .WillOnce(Invoke([](const HostMixAuthParams &params, FwkResultCallback &&requestCallback) {
            return std::make_shared<HostMixAuthRequest>(params, std::move(requestCallback));
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(true));

    FwkResultCode ret = executor->Authenticate(scheduleId, param, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Authenticate_002, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    uint64_t scheduleId = UINT64_12345;
    FwkAuthenticateParam param;

    FwkResultCode ret = executor->Authenticate(scheduleId, param, nullptr);

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Authenticate_003, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    uint64_t scheduleId = UINT64_12345;
    FwkAuthenticateParam param;
    param.userId = INT32_100;
    param.templateIdList = {};

    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    FwkResultCode ret = executor->Authenticate(scheduleId, param, callback);

    EXPECT_EQ(FwkResultCode::NO_VALID_CREDENTIAL, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Authenticate_004, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    uint64_t scheduleId = UINT64_12345;
    FwkAuthenticateParam param;
    param.templateIdList = { 123 };

    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    EXPECT_CALL(guard.GetRequestFactory(), CreateHostMixAuthRequest(_, _)).WillOnce(Return(nullptr));
    EXPECT_CALL(*callback, OnResult(FwkResultCode::GENERAL_ERROR, _)).Times(1);

    FwkResultCode ret = executor->Authenticate(scheduleId, param, callback);

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Authenticate_005, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    uint64_t scheduleId = UINT64_12345;
    FwkAuthenticateParam param;
    param.templateIdList = { 123 };

    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    EXPECT_CALL(guard.GetRequestFactory(), CreateHostMixAuthRequest(_, _))
        .WillOnce(Invoke([](const HostMixAuthParams &params, FwkResultCallback &&requestCallback) {
            return std::make_shared<HostMixAuthRequest>(params, std::move(requestCallback));
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(false));
    EXPECT_CALL(*callback, OnResult(FwkResultCode::GENERAL_ERROR, _)).Times(1);

    FwkResultCode ret = executor->Authenticate(scheduleId, param, callback);

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Authenticate_006, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);
    executor->inner_ = nullptr;

    uint64_t scheduleId = UINT64_12345;
    FwkAuthenticateParam param;
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    FwkResultCode ret = executor->Authenticate(scheduleId, param, callback);

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Authenticate_WithAuthIntent5, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    uint64_t scheduleId = UINT64_12345;
    FwkAuthenticateParam param;
    param.extraInfo = { 1, 2, 3 };
    param.userId = INT32_100;
    param.templateIdList = { 123 };
    param.tokenId = 1000;
    param.authIntent = 5;

    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    // SupportDeviceSelect always returns false, so tokenId should be nullopt
    EXPECT_CALL(guard.GetRequestFactory(), CreateHostMixAuthRequest(_, _))
        .WillOnce(Invoke([](const HostMixAuthParams &params, FwkResultCallback &&requestCallback) {
            // tokenId should NOT have a value since SupportDeviceSelect returns false
            EXPECT_FALSE(params.tokenId.has_value());
            return std::make_shared<HostMixAuthRequest>(params, std::move(requestCallback));
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(true));

    FwkResultCode ret = executor->Authenticate(scheduleId, param, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Authenticate_WithAuthIntentNot5, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    uint64_t scheduleId = UINT64_12345;
    FwkAuthenticateParam param;
    param.extraInfo = { 1, 2, 3 };
    param.userId = INT32_100;
    param.templateIdList = { 123 };
    param.tokenId = 1000;
    param.authIntent = 1;

    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    // When authIntent is not 5, SupportDeviceSelect returns false, so tokenId should be nullopt
    EXPECT_CALL(guard.GetRequestFactory(), CreateHostMixAuthRequest(_, _))
        .WillOnce(Invoke([](const HostMixAuthParams &params, FwkResultCallback &&requestCallback) {
            // tokenId should NOT have a value since authIntent is not 5
            EXPECT_FALSE(params.tokenId.has_value());
            return std::make_shared<HostMixAuthRequest>(params, std::move(requestCallback));
        }));
    EXPECT_CALL(guard.GetRequestManager(), Start(_)).WillOnce(Return(true));

    FwkResultCode ret = executor->Authenticate(scheduleId, param, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

// Decision-table routing (design: AuthIntentRoutingDesign.md), 2x2 policy x 2 scenes.
// allowTokenAuth=true rows create the mix auth request; the rest are rejected at the entry.
HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Authenticate_Policy_AllowBoth_NormalScene, TestSize.Level0)
{
    MockGuard guard;
    ExpectMixAuthRequestCreated(guard);

    auto outcome = RunPolicyAuthenticate(AuthRequestPolicy { true, true }, UserAuth::AUTH_SCENE_DEFAULT, guard);
    EXPECT_EQ(FwkResultCode::SUCCESS, outcome.ret);
    EXPECT_EQ(1, outcome.policyCallCount);
    EXPECT_EQ(UserAuth::AUTH_SCENE_DEFAULT, outcome.hookReceivedScene);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Authenticate_Policy_AllowBoth_NoDisturbScene, TestSize.Level0)
{
    MockGuard guard;
    ExpectMixAuthRequestCreated(guard);

    auto outcome =
        RunPolicyAuthenticate(AuthRequestPolicy { true, true }, UserAuth::AUTH_SCENE_WIDGET_AUTH_NO_DISTURB, guard);
    EXPECT_EQ(FwkResultCode::SUCCESS, outcome.ret);
    EXPECT_EQ(1, outcome.policyCallCount);
    EXPECT_EQ(UserAuth::AUTH_SCENE_WIDGET_AUTH_NO_DISTURB, outcome.hookReceivedScene);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Authenticate_Policy_TokenOnly_NormalScene, TestSize.Level0)
{
    MockGuard guard;
    ExpectMixAuthRequestCreated(guard);

    auto outcome = RunPolicyAuthenticate(AuthRequestPolicy { true, false }, UserAuth::AUTH_SCENE_DEFAULT, guard);
    EXPECT_EQ(FwkResultCode::SUCCESS, outcome.ret);
    EXPECT_EQ(1, outcome.policyCallCount);
    EXPECT_EQ(UserAuth::AUTH_SCENE_DEFAULT, outcome.hookReceivedScene);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Authenticate_Policy_TokenOnly_NoDisturbScene, TestSize.Level0)
{
    MockGuard guard;
    ExpectMixAuthRequestCreated(guard);

    auto outcome =
        RunPolicyAuthenticate(AuthRequestPolicy { true, false }, UserAuth::AUTH_SCENE_WIDGET_AUTH_NO_DISTURB, guard);
    EXPECT_EQ(FwkResultCode::SUCCESS, outcome.ret);
    EXPECT_EQ(1, outcome.policyCallCount);
    EXPECT_EQ(UserAuth::AUTH_SCENE_WIDGET_AUTH_NO_DISTURB, outcome.hookReceivedScene);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Authenticate_Policy_DelegateOnly_NormalScene, TestSize.Level0)
{
    MockGuard guard;
    ExpectMixAuthRequestCreated(guard);

    auto outcome = RunPolicyAuthenticate(AuthRequestPolicy { false, true }, UserAuth::AUTH_SCENE_DEFAULT, guard);
    EXPECT_EQ(FwkResultCode::SUCCESS, outcome.ret);
    EXPECT_EQ(1, outcome.policyCallCount);
    EXPECT_EQ(UserAuth::AUTH_SCENE_DEFAULT, outcome.hookReceivedScene);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Authenticate_Policy_DelegateOnly_NoDisturbScene, TestSize.Level0)
{
    // The hook owns scene folding; a scene-blind {false, true} policy is consumed as-is by the router.
    MockGuard guard;
    ExpectMixAuthRequestCreated(guard);

    auto outcome =
        RunPolicyAuthenticate(AuthRequestPolicy { false, true }, UserAuth::AUTH_SCENE_WIDGET_AUTH_NO_DISTURB, guard);
    EXPECT_EQ(FwkResultCode::SUCCESS, outcome.ret);
    EXPECT_EQ(1, outcome.policyCallCount);
    EXPECT_EQ(UserAuth::AUTH_SCENE_WIDGET_AUTH_NO_DISTURB, outcome.hookReceivedScene);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Authenticate_Policy_AllDenied_NormalScene_Rejected, TestSize.Level0)
{
    MockGuard guard;
    EXPECT_CALL(guard.GetRequestFactory(), CreateHostMixAuthRequest(_, _)).Times(Exactly(0));

    auto outcome = RunPolicyAuthenticate(AuthRequestPolicy { false, false }, UserAuth::AUTH_SCENE_DEFAULT, guard);
    EXPECT_EQ(FwkResultCode::TYPE_NOT_SUPPORT, outcome.ret);
    EXPECT_EQ(1, outcome.policyCallCount);
    EXPECT_EQ(UserAuth::AUTH_SCENE_DEFAULT, outcome.hookReceivedScene);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Authenticate_Policy_AllDenied_NoDisturbScene_Rejected,
    TestSize.Level0)
{
    MockGuard guard;
    EXPECT_CALL(guard.GetRequestFactory(), CreateHostMixAuthRequest(_, _)).Times(Exactly(0));

    auto outcome =
        RunPolicyAuthenticate(AuthRequestPolicy { false, false }, UserAuth::AUTH_SCENE_WIDGET_AUTH_NO_DISTURB, guard);
    EXPECT_EQ(FwkResultCode::TYPE_NOT_SUPPORT, outcome.ret);
    EXPECT_EQ(1, outcome.policyCallCount);
    EXPECT_EQ(UserAuth::AUTH_SCENE_WIDGET_AUTH_NO_DISTURB, outcome.hookReceivedScene);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, GetAuthRequestPolicy_Default_SceneAware, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    for (int32_t authIntent : { 0, 1, 5, UNKNOWN_AUTH_INTENT }) {
        AuthRequestPolicy policy = executor->GetAuthRequestPolicy(authIntent, UserAuth::AUTH_SCENE_DEFAULT);
        EXPECT_TRUE(policy.allowTokenAuth);
        EXPECT_TRUE(policy.allowDelegateAuth);
        AuthRequestPolicy noDisturbPolicy =
            executor->GetAuthRequestPolicy(authIntent, UserAuth::AUTH_SCENE_WIDGET_AUTH_NO_DISTURB);
        EXPECT_TRUE(noDisturbPolicy.allowTokenAuth);
        EXPECT_FALSE(noDisturbPolicy.allowDelegateAuth);
    }
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Delete_001, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    std::vector<uint64_t> templateIdList = { UINT64_123, UINT64_456 };

    EXPECT_CALL(guard.GetCompanionManager(), RemoveCompanion(_, true, ConnectionMode::FOREGROUND))
        .Times(2)
        .WillRepeatedly(Return(ResultCode::SUCCESS));

    FwkResultCode ret = executor->Delete(templateIdList, {});

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Delete_002, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    std::vector<uint64_t> templateIdList = {};

    FwkResultCode ret = executor->Delete(templateIdList, {});

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Delete_003, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    std::vector<uint64_t> templateIdList = { 123 };

    EXPECT_CALL(guard.GetCompanionManager(), RemoveCompanion(_, true, ConnectionMode::FOREGROUND))
        .WillOnce(Return(ResultCode::GENERAL_ERROR));

    FwkResultCode ret = executor->Delete(templateIdList, {});

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Delete_004, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);
    executor->inner_ = nullptr;

    std::vector<uint64_t> templateIdList = { 123 };

    FwkResultCode ret = executor->Delete(templateIdList, {});

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Cancel_001, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    EXPECT_CALL(guard.GetRequestManager(), CancelRequestByScheduleId(_)).WillOnce(Return(true));

    uint64_t scheduleId = UINT64_12345;
    FwkResultCode ret = executor->Cancel(scheduleId);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Cancel_002, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    EXPECT_CALL(guard.GetRequestManager(), CancelRequestByScheduleId(_)).WillOnce(Return(false));

    uint64_t scheduleId = UINT64_12345;
    FwkResultCode ret = executor->Cancel(scheduleId);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, Cancel_003, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);
    executor->inner_ = nullptr;

    uint64_t scheduleId = UINT64_12345;
    FwkResultCode ret = executor->Cancel(scheduleId);

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, SendCommand_001, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = FwkPropertyMode::PROPERTY_MODE_GET;
    std::vector<uint8_t> extraInfo;
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, SendCommand_002, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = FwkPropertyMode::PROPERTY_MODE_FREEZE;
    std::vector<uint8_t> extraInfo;

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, nullptr);

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, SendCommand_003, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = FwkPropertyMode::PROPERTY_MODE_UNFREEZE;
    std::vector<uint8_t> extraInfo;
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, SendCommand_004, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);
    executor->inner_ = nullptr;

    FwkPropertyMode commandId = FwkPropertyMode::PROPERTY_MODE_GET;
    std::vector<uint8_t> extraInfo;
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::GENERAL_ERROR, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, GetProperty_001, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    std::vector<uint64_t> templateIdList;
    std::vector<FwkAttributeKey> keys;
    FwkProperty property;

    EXPECT_CALL(guard.GetMiscManager(), IsCompanionAuthBlocked()).WillOnce(Return(false));
    FwkResultCode ret = executor->GetProperty(templateIdList, keys, property);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
    EXPECT_EQ(property.lockoutDuration, 0);
    EXPECT_EQ(property.remainAttempts, INT32_MAX);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, GetProperty_002_Blocked, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    std::vector<uint64_t> templateIdList;
    std::vector<FwkAttributeKey> keys;
    FwkProperty property;

    EXPECT_CALL(guard.GetMiscManager(), IsCompanionAuthBlocked()).WillOnce(Return(true));
    FwkResultCode ret = executor->GetProperty(templateIdList, keys, property);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
    EXPECT_EQ(property.lockoutDuration, INT32_MAX);
    EXPECT_EQ(property.remainAttempts, 0);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, SetCachedTemplates_001, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    std::vector<uint64_t> templateIdList;

    FwkResultCode ret = executor->SetCachedTemplates(templateIdList);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, HandleFreezeRelatedCommand_001, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = FwkPropertyMode::PROPERTY_MODE_FREEZE;
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    std::vector<uint8_t> extraInfo;

    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, HandleFreezeRelatedCommand_002, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = FwkPropertyMode::PROPERTY_MODE_FREEZE;
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    Attributes info;
    std::vector<uint8_t> rootTlv = { 1 };
    info.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_ROOT), rootTlv);
    std::vector<uint8_t> extraInfo = info.Serialize();

    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, HandleFreezeRelatedCommand_003, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = FwkPropertyMode::PROPERTY_MODE_FREEZE;
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    Attributes dataTlvAttrs;
    dataTlvAttrs.SetUint32Value(static_cast<Attributes::AttributeKey>(ATTR_AUTH_TYPE),
        static_cast<uint32_t>(AuthType::COMPANION_DEVICE));
    std::vector<uint8_t> dataTlv = dataTlvAttrs.Serialize();

    Attributes rootTlvAttrs;
    rootTlvAttrs.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_DATA), dataTlv);
    std::vector<uint8_t> rootTlv = rootTlvAttrs.Serialize();

    Attributes info;
    info.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_ROOT), rootTlv);
    std::vector<uint8_t> extraInfo = info.Serialize();

    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, HandleFreezeRelatedCommand_004, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = FwkPropertyMode::PROPERTY_MODE_FREEZE;
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    Attributes dataTlvAttrs;
    dataTlvAttrs.SetUint32Value(static_cast<Attributes::AttributeKey>(ATTR_AUTH_TYPE),
        static_cast<uint32_t>(AuthType::PIN));
    dataTlvAttrs.SetUint32Value(static_cast<Attributes::AttributeKey>(ATTR_LOCK_STATE_AUTH_TYPE),
        static_cast<uint32_t>(AuthType::PIN));
    dataTlvAttrs.SetInt32Value(static_cast<Attributes::AttributeKey>(ATTR_USER_ID), INT32_100);
    std::vector<uint64_t> templateIdList = { UINT64_123, UINT64_456 };
    dataTlvAttrs.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_TEMPLATE_ID_LIST),
        EncodeLittleEndianU64Array(templateIdList));
    std::vector<uint8_t> dataTlv = dataTlvAttrs.Serialize();

    Attributes rootTlvAttrs;
    rootTlvAttrs.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_DATA), dataTlv);
    std::vector<uint8_t> rootTlv = rootTlvAttrs.Serialize();

    Attributes info;
    info.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_ROOT), rootTlv);
    std::vector<uint8_t> extraInfo = info.Serialize();

    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, HandleFreezeRelatedCommand_005, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = FwkPropertyMode::PROPERTY_MODE_FREEZE;
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    Attributes dataTlvAttrs;
    dataTlvAttrs.SetUint32Value(static_cast<Attributes::AttributeKey>(ATTR_AUTH_TYPE),
        static_cast<uint32_t>(AuthType::COMPANION_DEVICE));
    dataTlvAttrs.SetUint32Value(static_cast<Attributes::AttributeKey>(ATTR_LOCK_STATE_AUTH_TYPE),
        static_cast<uint32_t>(AuthType::FINGERPRINT));
    dataTlvAttrs.SetInt32Value(static_cast<Attributes::AttributeKey>(ATTR_USER_ID), INT32_100);
    std::vector<uint64_t> templateIdList = { UINT64_123, UINT64_456 };
    dataTlvAttrs.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_TEMPLATE_ID_LIST),
        EncodeLittleEndianU64Array(templateIdList));
    std::vector<uint8_t> dataTlv = dataTlvAttrs.Serialize();

    Attributes rootTlvAttrs;
    rootTlvAttrs.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_DATA), dataTlv);
    std::vector<uint8_t> rootTlv = rootTlvAttrs.Serialize();

    Attributes info;
    info.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_ROOT), rootTlv);
    std::vector<uint8_t> extraInfo = info.Serialize();

    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, HandleFreezeRelatedCommand_006, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = FwkPropertyMode::PROPERTY_MODE_FREEZE;
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    Attributes dataTlvAttrs;
    dataTlvAttrs.SetUint32Value(static_cast<Attributes::AttributeKey>(ATTR_AUTH_TYPE),
        static_cast<uint32_t>(AuthType::COMPANION_DEVICE));
    dataTlvAttrs.SetUint32Value(static_cast<Attributes::AttributeKey>(ATTR_LOCK_STATE_AUTH_TYPE),
        static_cast<uint32_t>(AuthType::PIN));
    dataTlvAttrs.SetInt32Value(static_cast<Attributes::AttributeKey>(ATTR_USER_ID), INT32_100);
    std::vector<uint64_t> templateIdList = { UINT64_123, UINT64_456 };
    dataTlvAttrs.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_TEMPLATE_ID_LIST),
        EncodeLittleEndianU64Array(templateIdList));
    std::vector<uint8_t> dataTlv = dataTlvAttrs.Serialize();

    Attributes rootTlvAttrs;
    rootTlvAttrs.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_DATA), dataTlv);
    std::vector<uint8_t> rootTlv = rootTlvAttrs.Serialize();

    Attributes info;
    info.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_ROOT), rootTlv);
    std::vector<uint8_t> extraInfo = info.Serialize();

    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);
    EXPECT_CALL(guard.GetCompanionManager(), SetCompanionTokenAuthAtl(UINT64_123, testing::Eq(std::optional<Atl>()), _))
        .Times(1);
    EXPECT_CALL(guard.GetCompanionManager(), SetCompanionTokenAuthAtl(UINT64_456, testing::Eq(std::optional<Atl>()), _))
        .Times(1);
    EXPECT_CALL(guard.GetHostBindingManager(), RevokeTokens(_, _)).Times(1);
    EXPECT_CALL(guard.GetUserKeyManager(), GetActiveUserId()).WillOnce(Return(INT32_100));
    EXPECT_CALL(guard.GetMiscManager(), SetCompanionAuthBlocked(true)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, HandleFreezeRelatedCommand_011, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = FwkPropertyMode::PROPERTY_MODE_FREEZE;
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    Attributes dataTlvAttrs;
    dataTlvAttrs.SetUint32Value(static_cast<Attributes::AttributeKey>(ATTR_AUTH_TYPE),
        static_cast<uint32_t>(AuthType::COMPANION_DEVICE));
    dataTlvAttrs.SetUint32Value(static_cast<Attributes::AttributeKey>(ATTR_LOCK_STATE_AUTH_TYPE),
        static_cast<uint32_t>(AuthType::PIN));
    dataTlvAttrs.SetInt32Value(static_cast<Attributes::AttributeKey>(ATTR_USER_ID), INT32_100);
    std::vector<uint64_t> templateIdList = { UINT64_123, UINT64_456 };
    dataTlvAttrs.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_TEMPLATE_ID_LIST),
        EncodeLittleEndianU64Array(templateIdList));
    std::vector<uint8_t> dataTlv = dataTlvAttrs.Serialize();

    Attributes rootTlvAttrs;
    rootTlvAttrs.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_DATA), dataTlv);
    std::vector<uint8_t> rootTlv = rootTlvAttrs.Serialize();

    Attributes info;
    info.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_ROOT), rootTlv);
    std::vector<uint8_t> extraInfo = info.Serialize();

    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);
    EXPECT_CALL(guard.GetUserKeyManager(), GetActiveUserId()).WillOnce(Return(INT32_100 + 1));
    EXPECT_CALL(guard.GetCompanionManager(), SetCompanionTokenAuthAtl(UINT64_123, testing::Eq(std::optional<Atl>()), _))
        .Times(1);
    EXPECT_CALL(guard.GetCompanionManager(), SetCompanionTokenAuthAtl(UINT64_456, testing::Eq(std::optional<Atl>()), _))
        .Times(1);
    EXPECT_CALL(guard.GetHostBindingManager(), RevokeTokens(_, _)).Times(1);
    EXPECT_CALL(guard.GetMiscManager(), SetCompanionAuthBlocked(true)).Times(0);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, HandleFreezeRelatedCommand_007, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = FwkPropertyMode::PROPERTY_MODE_UNFREEZE;
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    Attributes dataTlvAttrs;
    dataTlvAttrs.SetUint32Value(static_cast<Attributes::AttributeKey>(ATTR_AUTH_TYPE),
        static_cast<uint32_t>(AuthType::COMPANION_DEVICE));
    dataTlvAttrs.SetUint32Value(static_cast<Attributes::AttributeKey>(ATTR_LOCK_STATE_AUTH_TYPE),
        static_cast<uint32_t>(AuthType::PIN));
    dataTlvAttrs.SetInt32Value(static_cast<Attributes::AttributeKey>(ATTR_USER_ID), INT32_100);
    std::vector<uint64_t> templateIdList = { UINT64_123, UINT64_456 };
    dataTlvAttrs.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_TEMPLATE_ID_LIST),
        EncodeLittleEndianU64Array(templateIdList));
    std::vector<uint8_t> dataTlv = dataTlvAttrs.Serialize();

    Attributes rootTlvAttrs;
    rootTlvAttrs.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_DATA), dataTlv);
    std::vector<uint8_t> rootTlv = rootTlvAttrs.Serialize();

    Attributes info;
    info.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_ROOT), rootTlv);
    std::vector<uint8_t> extraInfo = info.Serialize();

    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);
    EXPECT_CALL(guard.GetMiscManager(), SetCompanionAuthBlocked(false)).Times(1);
    EXPECT_CALL(guard.GetUserKeyManager(), GetUnlockedActiveUserKey())
        .WillOnce(Return(UserKey { INT32_100, INVALID_SUB_PROFILE_ID }));
    ON_CALL(guard.GetCrossDeviceCommManager(), IsAuthMaintainActive()).WillByDefault(Return(true));
    EXPECT_CALL(guard.GetCompanionManager(), StartIssueTokenRequests(_, _, _)).Times(1);
    EXPECT_CALL(guard.GetHostBindingManager(), StartObtainTokenRequests(_, _, _)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, HandleFreezeRelatedCommand_008, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = FwkPropertyMode::PROPERTY_MODE_FREEZE;
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    Attributes dataTlvAttrs;
    dataTlvAttrs.SetUint32Value(static_cast<Attributes::AttributeKey>(ATTR_AUTH_TYPE),
        static_cast<uint32_t>(AuthType::COMPANION_DEVICE));
    dataTlvAttrs.SetUint32Value(static_cast<Attributes::AttributeKey>(ATTR_LOCK_STATE_AUTH_TYPE),
        static_cast<uint32_t>(AuthType::FACE));
    dataTlvAttrs.SetInt32Value(static_cast<Attributes::AttributeKey>(ATTR_USER_ID), INT32_100);
    std::vector<uint64_t> templateIdList = { UINT64_123, UINT64_456 };
    dataTlvAttrs.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_TEMPLATE_ID_LIST),
        EncodeLittleEndianU64Array(templateIdList));
    std::vector<uint8_t> dataTlv = dataTlvAttrs.Serialize();

    Attributes rootTlvAttrs;
    rootTlvAttrs.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_DATA), dataTlv);
    std::vector<uint8_t> rootTlv = rootTlvAttrs.Serialize();

    Attributes info;
    info.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_ROOT), rootTlv);
    std::vector<uint8_t> extraInfo = info.Serialize();

    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, HandleFreezeRelatedCommand_009, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = FwkPropertyMode::PROPERTY_MODE_UNFREEZE;
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    Attributes dataTlvAttrs;
    dataTlvAttrs.SetUint32Value(static_cast<Attributes::AttributeKey>(ATTR_AUTH_TYPE),
        static_cast<uint32_t>(AuthType::COMPANION_DEVICE));
    dataTlvAttrs.SetUint32Value(static_cast<Attributes::AttributeKey>(ATTR_LOCK_STATE_AUTH_TYPE),
        static_cast<uint32_t>(AuthType::FACE));
    dataTlvAttrs.SetInt32Value(static_cast<Attributes::AttributeKey>(ATTR_USER_ID), INT32_100);
    std::vector<uint64_t> templateIdList = { UINT64_123, UINT64_456 };
    dataTlvAttrs.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_TEMPLATE_ID_LIST),
        EncodeLittleEndianU64Array(templateIdList));
    std::vector<uint8_t> dataTlv = dataTlvAttrs.Serialize();

    Attributes rootTlvAttrs;
    rootTlvAttrs.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_DATA), dataTlv);
    std::vector<uint8_t> rootTlv = rootTlvAttrs.Serialize();

    Attributes info;
    info.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_ROOT), rootTlv);
    std::vector<uint8_t> extraInfo = info.Serialize();

    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);
    EXPECT_CALL(guard.GetMiscManager(), SetCompanionAuthBlocked(false)).Times(1);
    EXPECT_CALL(guard.GetUserKeyManager(), GetUnlockedActiveUserKey())
        .WillOnce(Return(UserKey { INT32_100, INVALID_SUB_PROFILE_ID }));
    ON_CALL(guard.GetCrossDeviceCommManager(), IsAuthMaintainActive()).WillByDefault(Return(true));
    EXPECT_CALL(guard.GetCompanionManager(), StartIssueTokenRequests(_, _, _)).Times(1);
    EXPECT_CALL(guard.GetHostBindingManager(), StartObtainTokenRequests(_, _, _)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, HandleFreezeRelatedCommand_010, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = FwkPropertyMode::PROPERTY_MODE_FREEZE;
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    Attributes dataTlvAttrs;
    dataTlvAttrs.SetUint32Value(static_cast<Attributes::AttributeKey>(ATTR_AUTH_TYPE),
        static_cast<uint32_t>(AuthType::COMPANION_DEVICE));
    dataTlvAttrs.SetUint32Value(static_cast<Attributes::AttributeKey>(ATTR_LOCK_STATE_AUTH_TYPE), 999);
    dataTlvAttrs.SetInt32Value(static_cast<Attributes::AttributeKey>(ATTR_USER_ID), INT32_100);
    std::vector<uint64_t> templateIdList = { UINT64_123, UINT64_456 };
    dataTlvAttrs.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_TEMPLATE_ID_LIST),
        EncodeLittleEndianU64Array(templateIdList));
    std::vector<uint8_t> dataTlv = dataTlvAttrs.Serialize();

    Attributes rootTlvAttrs;
    rootTlvAttrs.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_DATA), dataTlv);
    std::vector<uint8_t> rootTlv = rootTlvAttrs.Serialize();

    Attributes info;
    info.SetUint8ArrayValue(static_cast<Attributes::AttributeKey>(ATTR_ROOT), rootTlv);
    std::vector<uint8_t> extraInfo = info.Serialize();

    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, HandleSetCompanionInvalid_001, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = static_cast<FwkPropertyMode>(COMMAND_ID_SET_COMPANION_INVALID);
    std::string jsonStr = R"({"templateId":[123,0,0,0,0,0,0,0]})";
    std::vector<uint8_t> extraInfo(jsonStr.begin(), jsonStr.end());
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    EXPECT_CALL(guard.GetCompanionManager(), SetTemplateInvalid(UINT64_123, _)).Times(1);
    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, HandleSetCompanionInvalid_002, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = static_cast<FwkPropertyMode>(COMMAND_ID_SET_COMPANION_INVALID);
    std::vector<uint8_t> extraInfo = { 0xFF, 0xFE, 0xFD };
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, HandleSetCompanionInvalid_003, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = static_cast<FwkPropertyMode>(COMMAND_ID_SET_COMPANION_INVALID);
    std::string jsonStr = "{}";
    std::vector<uint8_t> extraInfo(jsonStr.begin(), jsonStr.end());
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, HandleSetCompanionInvalid_004, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = static_cast<FwkPropertyMode>(COMMAND_ID_SET_COMPANION_INVALID);
    std::string jsonStr = R"({"templateId":"abc"})";
    std::vector<uint8_t> extraInfo(jsonStr.begin(), jsonStr.end());
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, HandleSetCompanionInvalid_005, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = static_cast<FwkPropertyMode>(COMMAND_ID_SET_COMPANION_INVALID);
    std::string jsonStr = R"({"templateId":[1,2,3]})";
    std::vector<uint8_t> extraInfo(jsonStr.begin(), jsonStr.end());
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

HWTEST_F(CompanionDeviceAuthAllInOneExecutorTest, HandleSetCompanionInvalid_006, TestSize.Level0)
{
    MockGuard guard;

    auto executor = CompanionDeviceAuthAllInOneExecutor::Create();
    ASSERT_NE(nullptr, executor);

    FwkPropertyMode commandId = static_cast<FwkPropertyMode>(COMMAND_ID_SET_COMPANION_INVALID);
    std::string jsonStr = R"({"templateId":{"0":123,"1":0,"2":0,"3":0,"4":0,"5":0,"6":0,"7":0}})";
    std::vector<uint8_t> extraInfo(jsonStr.begin(), jsonStr.end());
    auto callback = std::make_shared<NiceMock<MockFwkExecuteCallback>>();

    EXPECT_CALL(guard.GetCompanionManager(), SetTemplateInvalid(UINT64_123, _)).Times(1);
    EXPECT_CALL(*callback, OnResult(FwkResultCode::SUCCESS, _)).Times(1);

    FwkResultCode ret = executor->SendCommand(commandId, extraInfo, callback);

    EXPECT_EQ(FwkResultCode::SUCCESS, ret);
}

} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
