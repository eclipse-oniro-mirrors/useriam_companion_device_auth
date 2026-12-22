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

#include "mock_companion_manager.h"
#include "mock_cross_device_comm_manager.h"
#include "mock_event_manager_adapter.h"
#include "mock_misc_manager.h"
#include "mock_request.h"
#include "mock_request_manager.h"
#include "mock_security_agent.h"
#include "mock_system_param_manager.h"
#include "mock_time_keeper.h"
#include "mock_user_key_manager.h"

#include "adapter_manager.h"
#include "host_obtain_token_request.h"
#include "obtain_token_message.h"
#include "relative_timer.h"
#include "request_aborted_message.h"
#include "singleton_manager.h"
#include "task_runner_manager.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {

const TemplateId TEST_TEMPLATE_ID = 1;
const std::string CONNECTION_NAME = "test_connection";
const DeviceKey COMPANION_DEVICE_KEY = { .idType = DeviceIdType::UNIFIED_DEVICE_ID,
    .deviceId = "companion_device_id",
    .deviceUserId = 200 };
const DeviceStatus DEVICE_STATUS = { .deviceKey = COMPANION_DEVICE_KEY, .isAuthMaintainActive = true };

std::unique_ptr<Subscription> MakeSubscription()
{
    return std::make_unique<Subscription>([]() {});
}

class HostObtainTokenRequestTest : public Test {
public:
    void SetUp() override
    {
        SingletonManager::GetInstance().Reset();
        InstallMockInstances();

        ON_CALL(mockSystemParamManager_, GetParam(_, _)).WillByDefault(Return(TRUE_STR));

        CompanionStatus companionStatus;
        companionStatus.templateId = TEST_TEMPLATE_ID;
        ON_CALL(mockCompanionManager_, GetCompanionStatus(_, _))
            .WillByDefault(Return(std::make_optional(companionStatus)));
        ON_CALL(mockCompanionManager_, IsCapabilitySupported(_, Capability::OBTAIN_TOKEN)).WillByDefault(Return(true));
        ON_CALL(mockCrossDeviceCommManager_, HostGetSecureProtocolId(_))
            .WillByDefault(Return(std::make_optional(SecureProtocolId::DEFAULT)));
        ON_CALL(mockCrossDeviceCommManager_, GetLocalDeviceProfile()).WillByDefault(Invoke([]() {
            LocalDeviceProfile profile;
            profile.hostCapabilities = { Capability::DELEGATE_AUTH, Capability::TOKEN_AUTH, Capability::OBTAIN_TOKEN };
            return profile;
        }));
        ON_CALL(mockCrossDeviceCommManager_, SubscribeMessage(_, _, _))
            .WillByDefault(Invoke([](const std::string &, MessageType, OnMessage &&) { return MakeSubscription(); }));
        ON_CALL(mockCrossDeviceCommManager_, GetDeviceStatus(_))
            .WillByDefault(Return(std::make_optional(DEVICE_STATUS)));
        ON_CALL(mockCrossDeviceCommManager_, SubscribeDeviceStatus(_, _, _))
            .WillByDefault(
                Invoke([](const DeviceKey &, SyncDemand, OnDeviceStatusChange &&) { return MakeSubscription(); }));
        ON_CALL(mockSecurityAgent_, HostPreObtainToken(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
        ON_CALL(mockSecurityAgent_, HostProcessObtainToken(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
        ON_CALL(mockEventManagerAdapter_, ReportInteractionEvent(_)).WillByDefault(Return());
        // The active user is the request's host user (100) so OnStart's active-user guard passes.
        ON_CALL(mockUserKeyManager_, GetActiveUserId()).WillByDefault(Return(100));
        // SubscribeCancellationEvents subscribes to companion-auth-blocked and active-user changes;
        // provide valid defaults so OnStart reaches its success path instead of aborting on nullptr.
        ON_CALL(mockMiscManager_, SubscribeCompanionAuthBlockedChange(_))
            .WillByDefault(Invoke([](CompanionAuthBlockedCallback &&) { return MakeSubscription(); }));
        ON_CALL(mockUserKeyManager_, SubscribeActiveUserId(_)).WillByDefault(Invoke([](ActiveUserIdCallback &&) {
            return MakeSubscription();
        }));
    }

    void TearDown() override
    {
        RelativeTimer::GetInstance().ExecuteAll();
        TaskRunnerManager::GetInstance().ExecuteAll();
        RelativeTimer::GetInstance().ExecuteAll();
        TaskRunnerManager::GetInstance().ExecuteAll();
        SingletonManager::GetInstance().Reset();
        AdapterManager::GetInstance().Reset();
    }

    Attributes MakePreObtainTokenRequest()
    {
        PreObtainTokenRequest preRequest = { .hostUserKey = UserKey { 100, INVALID_SUB_PROFILE_ID },
            .companionDeviceKey = COMPANION_DEVICE_KEY,
            .secMessage = { 1, 2, 3 } };
        Attributes preObtainTokenRequest;
        EncodePreObtainTokenRequest(preRequest, preObtainTokenRequest);
        preObtainTokenRequest.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
            static_cast<int32_t>(preRequest.companionDeviceKey.idType));
        preObtainTokenRequest.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER,
            preRequest.companionDeviceKey.deviceId);
        return preObtainTokenRequest;
    }

    void InstallMockInstances()
    {
        auto crossDeviceCommMgr =
            std::shared_ptr<ICrossDeviceCommManager>(&mockCrossDeviceCommManager_, [](ICrossDeviceCommManager *) {});
        SingletonManager::GetInstance().SetCrossDeviceCommManager(crossDeviceCommMgr);

        auto requestMgr = std::shared_ptr<IRequestManager>(&mockRequestManager_, [](IRequestManager *) {});
        SingletonManager::GetInstance().SetRequestManager(requestMgr);

        auto companionMgr = std::shared_ptr<ICompanionManager>(&mockCompanionManager_, [](ICompanionManager *) {});
        SingletonManager::GetInstance().SetCompanionManager(companionMgr);

        auto securityAgent = std::shared_ptr<ISecurityAgent>(&mockSecurityAgent_, [](ISecurityAgent *) {});
        SingletonManager::GetInstance().SetSecurityAgent(securityAgent);

        auto miscMgr = std::shared_ptr<IMiscManager>(&mockMiscManager_, [](IMiscManager *) {});
        SingletonManager::GetInstance().SetMiscManager(miscMgr);

        auto userKeyMgr = std::shared_ptr<IUserKeyManager>(&mockUserKeyManager_, [](IUserKeyManager *) {});
        AdapterManager::GetInstance().SetUserKeyManager(userKeyMgr);

        auto timeKeeper = std::make_shared<MockTimeKeeper>();
        AdapterManager::GetInstance().SetTimeKeeper(timeKeeper);

        auto eventManagerAdapter =
            std::shared_ptr<IEventManagerAdapter>(&mockEventManagerAdapter_, [](IEventManagerAdapter *) {});
        AdapterManager::GetInstance().SetEventManagerAdapter(eventManagerAdapter);

        auto systemParamMgr =
            std::shared_ptr<ISystemParamManager>(&mockSystemParamManager_, [](ISystemParamManager *) {});
        AdapterManager::GetInstance().SetSystemParamManager(systemParamMgr);
    }

protected:
    NiceMock<MockCrossDeviceCommManager> mockCrossDeviceCommManager_;
    NiceMock<MockRequestManager> mockRequestManager_;
    NiceMock<MockCompanionManager> mockCompanionManager_;
    NiceMock<MockSecurityAgent> mockSecurityAgent_;
    NiceMock<MockMiscManager> mockMiscManager_;
    NiceMock<MockUserKeyManager> mockUserKeyManager_;
    NiceMock<MockEventManagerAdapter> mockEventManagerAdapter_;
    NiceMock<MockSystemParamManager> mockSystemParamManager_;
};

HWTEST_F(HostObtainTokenRequestTest, OnStart_001, TestSize.Level0)
{
    auto replyCalled = std::make_shared<bool>(false);
    auto receivedResult = std::make_shared<int32_t>(-1);
    OnMessageReply onMessageReply = [&replyCalled, &receivedResult](const Attributes &reply) {
        *replyCalled = true;
        auto decodedReply = DecodePreObtainTokenReply(reply);
        EXPECT_TRUE(decodedReply.has_value());
        *receivedResult = decodedReply.value().result;
    };

    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    CompanionStatus companionStatus;
    companionStatus.templateId = TEST_TEMPLATE_ID;
    EXPECT_CALL(mockCompanionManager_, GetCompanionStatus(_, _)).WillOnce(Return(std::make_optional(companionStatus)));
    EXPECT_CALL(mockCrossDeviceCommManager_, HostGetSecureProtocolId(_))
        .WillOnce(Return(std::make_optional(SecureProtocolId::DEFAULT)));
    EXPECT_CALL(mockSecurityAgent_, HostPreObtainToken(_, _)).WillOnce(Return(ResultCode::SUCCESS));
    EXPECT_CALL(mockCrossDeviceCommManager_, SubscribeMessage(_, _, _)).WillOnce(Return(ByMove(MakeSubscription())));

    // Mirror InboundRequest::Start(): the guard fires right after OnStart returns (not at test exit),
    // so the failure reply is sent before the assertions below check it.
    bool result = false;
    {
        ErrorGuard errorGuard([request](ResultCode r) { request->CompleteWithError(r); });
        result = request->OnStart(errorGuard);
    }

    TaskRunnerManager::GetInstance().ExecuteAll();
    EXPECT_TRUE(result);
    EXPECT_TRUE(*replyCalled);
    EXPECT_EQ(*receivedResult, static_cast<int32_t>(ResultCode::SUCCESS));
}

HWTEST_F(HostObtainTokenRequestTest, OnStart_LocalObtainTokenDisabled, TestSize.Level0)
{
    auto replyCalled = std::make_shared<bool>(false);
    auto receivedResult = std::make_shared<int32_t>(-1);
    OnMessageReply onMessageReply = [&replyCalled, &receivedResult](const Attributes &reply) {
        *replyCalled = true;
        auto decodedReply = DecodePreObtainTokenReply(reply);
        EXPECT_TRUE(decodedReply.has_value());
        *receivedResult = decodedReply.value().result;
    };

    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    // An empty capability list means unrestricted; disable by declaring capabilities without OBTAIN_TOKEN.
    LocalDeviceProfile profile {};
    profile.hostCapabilities = { Capability::DELEGATE_AUTH };
    ON_CALL(mockCrossDeviceCommManager_, GetLocalDeviceProfile()).WillByDefault(Return(profile));

    // Mirror InboundRequest::Start(): the guard fires right after OnStart returns (not at test exit),
    // so the failure reply is sent before the assertions below check it.
    bool result = false;
    {
        ErrorGuard errorGuard([request](ResultCode r) { request->CompleteWithError(r); });
        result = request->OnStart(errorGuard);
    }

    TaskRunnerManager::GetInstance().ExecuteAll();
    EXPECT_FALSE(result);
    EXPECT_TRUE(*replyCalled);
    EXPECT_EQ(*receivedResult, static_cast<int32_t>(ResultCode::TYPE_NOT_SUPPORT));
}

HWTEST_F(HostObtainTokenRequestTest, OnStart_002, TestSize.Level0)
{
    auto replyCalled = std::make_shared<bool>(false);
    auto receivedResult = std::make_shared<int32_t>(-1);
    OnMessageReply onMessageReply = [&replyCalled, &receivedResult](const Attributes &reply) {
        *replyCalled = true;
        auto decodedReply = DecodePreObtainTokenReply(reply);
        EXPECT_TRUE(decodedReply.has_value());
        *receivedResult = decodedReply.value().result;
    };

    Attributes emptyRequest;
    DeviceKey emptyKey {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, emptyRequest,
        OnMessageReply(onMessageReply), emptyKey);

    // Mirror InboundRequest::Start(): the guard fires right after OnStart returns (not at test exit),
    // so the failure reply is sent before the assertions below check it.
    bool result = false;
    {
        ErrorGuard errorGuard([request](ResultCode r) { request->CompleteWithError(r); });
        result = request->OnStart(errorGuard);
    }

    TaskRunnerManager::GetInstance().ExecuteAll();
    EXPECT_FALSE(result);
    EXPECT_TRUE(*replyCalled);
    EXPECT_EQ(*receivedResult, static_cast<int32_t>(ResultCode::GENERAL_ERROR));
}

HWTEST_F(HostObtainTokenRequestTest, OnStart_003, TestSize.Level0)
{
    auto replyCalled = std::make_shared<bool>(false);
    auto receivedResult = std::make_shared<int32_t>(-1);
    OnMessageReply onMessageReply = [&replyCalled, &receivedResult](const Attributes &reply) {
        *replyCalled = true;
        auto decodedReply = DecodePreObtainTokenReply(reply);
        EXPECT_TRUE(decodedReply.has_value());
        *receivedResult = decodedReply.value().result;
    };

    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    EXPECT_CALL(mockCompanionManager_, GetCompanionStatus(_, _)).WillOnce(Return(std::nullopt));

    // Mirror InboundRequest::Start(): the guard fires right after OnStart returns (not at test exit),
    // so the failure reply is sent before the assertions below check it.
    bool result = false;
    {
        ErrorGuard errorGuard([request](ResultCode r) { request->CompleteWithError(r); });
        result = request->OnStart(errorGuard);
    }

    TaskRunnerManager::GetInstance().ExecuteAll();
    EXPECT_FALSE(result);
    EXPECT_TRUE(*replyCalled);
    EXPECT_EQ(*receivedResult, static_cast<int32_t>(ResultCode::GENERAL_ERROR));
}

HWTEST_F(HostObtainTokenRequestTest, OnStart_004, TestSize.Level0)
{
    auto replyCalled = std::make_shared<bool>(false);
    auto receivedResult = std::make_shared<int32_t>(-1);
    OnMessageReply onMessageReply = [&replyCalled, &receivedResult](const Attributes &reply) {
        *replyCalled = true;
        auto decodedReply = DecodePreObtainTokenReply(reply);
        EXPECT_TRUE(decodedReply.has_value());
        *receivedResult = decodedReply.value().result;
    };

    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    CompanionStatus companionStatus;
    companionStatus.templateId = TEST_TEMPLATE_ID;
    EXPECT_CALL(mockCompanionManager_, GetCompanionStatus(_, _)).WillOnce(Return(std::make_optional(companionStatus)));
    EXPECT_CALL(mockCrossDeviceCommManager_, HostGetSecureProtocolId(_)).WillOnce(Return(std::nullopt));

    // Mirror InboundRequest::Start(): the guard fires right after OnStart returns (not at test exit),
    // so the failure reply is sent before the assertions below check it.
    bool result = false;
    {
        ErrorGuard errorGuard([request](ResultCode r) { request->CompleteWithError(r); });
        result = request->OnStart(errorGuard);
    }

    TaskRunnerManager::GetInstance().ExecuteAll();
    EXPECT_FALSE(result);
    EXPECT_TRUE(*replyCalled);
    EXPECT_EQ(*receivedResult, static_cast<int32_t>(ResultCode::GENERAL_ERROR));
}

HWTEST_F(HostObtainTokenRequestTest, OnStart_005, TestSize.Level0)
{
    auto replyCalled = std::make_shared<bool>(false);
    auto receivedResult = std::make_shared<int32_t>(-1);
    OnMessageReply onMessageReply = [&replyCalled, &receivedResult](const Attributes &reply) {
        *replyCalled = true;
        auto decodedReply = DecodePreObtainTokenReply(reply);
        EXPECT_TRUE(decodedReply.has_value());
        *receivedResult = decodedReply.value().result;
    };

    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    CompanionStatus companionStatus;
    companionStatus.templateId = TEST_TEMPLATE_ID;
    EXPECT_CALL(mockCompanionManager_, GetCompanionStatus(_, _)).WillOnce(Return(std::make_optional(companionStatus)));
    EXPECT_CALL(mockCrossDeviceCommManager_, HostGetSecureProtocolId(_))
        .WillOnce(Return(std::make_optional(SecureProtocolId::DEFAULT)));
    EXPECT_CALL(mockSecurityAgent_, HostPreObtainToken(_, _)).WillOnce(Return(ResultCode::GENERAL_ERROR));

    // Mirror InboundRequest::Start(): the guard fires right after OnStart returns (not at test exit),
    // so the failure reply is sent before the assertions below check it.
    bool result = false;
    {
        ErrorGuard errorGuard([request](ResultCode r) { request->CompleteWithError(r); });
        result = request->OnStart(errorGuard);
    }

    TaskRunnerManager::GetInstance().ExecuteAll();
    EXPECT_FALSE(result);
    EXPECT_TRUE(*replyCalled);
    EXPECT_EQ(*receivedResult, static_cast<int32_t>(ResultCode::GENERAL_ERROR));
}

HWTEST_F(HostObtainTokenRequestTest, OnStart_006, TestSize.Level0)
{
    auto replyCalled = std::make_shared<bool>(false);
    auto receivedResult = std::make_shared<int32_t>(-1);
    OnMessageReply onMessageReply = [&replyCalled, &receivedResult](const Attributes &reply) {
        *replyCalled = true;
        auto decodedReply = DecodePreObtainTokenReply(reply);
        EXPECT_TRUE(decodedReply.has_value());
        *receivedResult = decodedReply.value().result;
    };

    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    CompanionStatus companionStatus;
    companionStatus.templateId = TEST_TEMPLATE_ID;
    EXPECT_CALL(mockCompanionManager_, GetCompanionStatus(_, _)).WillOnce(Return(std::make_optional(companionStatus)));
    EXPECT_CALL(mockCrossDeviceCommManager_, HostGetSecureProtocolId(_))
        .WillOnce(Return(std::make_optional(SecureProtocolId::DEFAULT)));
    EXPECT_CALL(mockSecurityAgent_, HostPreObtainToken(_, _)).WillOnce(Return(ResultCode::SUCCESS));
    EXPECT_CALL(mockCrossDeviceCommManager_, SubscribeMessage(_, _, _)).WillOnce(Return(nullptr));

    // Mirror InboundRequest::Start(): the guard fires right after OnStart returns (not at test exit),
    // so the failure reply is sent before the assertions below check it.
    bool result = false;
    {
        ErrorGuard errorGuard([request](ResultCode r) { request->CompleteWithError(r); });
        result = request->OnStart(errorGuard);
    }

    TaskRunnerManager::GetInstance().ExecuteAll();
    EXPECT_FALSE(result);
    EXPECT_TRUE(*replyCalled);
    EXPECT_EQ(*receivedResult, static_cast<int32_t>(ResultCode::GENERAL_ERROR));
}

HWTEST_F(HostObtainTokenRequestTest, HandleObtainTokenMessage_001, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    ErrorGuard errorGuard([](ResultCode) {});
    EXPECT_TRUE(request->OnStart(errorGuard));

    Attributes req;
    ObtainTokenRequest obtainTokenRequest = { .hostUserKey = UserKey { 100, INVALID_SUB_PROFILE_ID },
        .secMessage = { 1, 2, 3 },
        .companionDeviceKey = COMPANION_DEVICE_KEY };
    EncodeObtainTokenRequest(obtainTokenRequest, req);
    req.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(obtainTokenRequest.companionDeviceKey.idType));
    req.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, obtainTokenRequest.companionDeviceKey.deviceId);

    auto replyCalled = std::make_shared<bool>(false);
    auto receivedResult = std::make_shared<int32_t>(-1);
    OnMessageReply messageReply = [&replyCalled, &receivedResult](const Attributes &reply) {
        *replyCalled = true;
        EXPECT_TRUE(reply.GetInt32Value(Attributes::ATTR_CDA_SA_RESULT, *receivedResult));
    };

    EXPECT_CALL(mockSecurityAgent_, HostProcessObtainToken(_, _)).WillOnce(Return(ResultCode::SUCCESS));
    EXPECT_CALL(mockCompanionManager_, SetCompanionTokenAuthAtl(_, _, _)).WillOnce(Return(true));

    request->HandleObtainTokenMessage(req, messageReply);

    TaskRunnerManager::GetInstance().ExecuteAll();
    EXPECT_TRUE(*replyCalled);
    EXPECT_EQ(*receivedResult, static_cast<int32_t>(ResultCode::SUCCESS));
}

HWTEST_F(HostObtainTokenRequestTest, HandleObtainTokenMessage_002, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    Attributes req;
    OnMessageReply messageReply = nullptr;
    ASSERT_NO_THROW(request->HandleObtainTokenMessage(req, messageReply));
}

HWTEST_F(HostObtainTokenRequestTest, HandleObtainTokenMessage_003, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    ErrorGuard errorGuard([](ResultCode) {});
    EXPECT_TRUE(request->OnStart(errorGuard));

    auto replyCalled = std::make_shared<bool>(false);
    auto receivedResult = std::make_shared<int32_t>(-1);
    OnMessageReply messageReply = [&replyCalled, &receivedResult](const Attributes &reply) {
        *replyCalled = true;
        EXPECT_TRUE(reply.GetInt32Value(Attributes::ATTR_CDA_SA_RESULT, *receivedResult));
    };

    Attributes req;
    request->HandleObtainTokenMessage(req, messageReply);

    TaskRunnerManager::GetInstance().ExecuteAll();
    EXPECT_TRUE(*replyCalled);
    EXPECT_EQ(*receivedResult, static_cast<int32_t>(ResultCode::GENERAL_ERROR));
}

HWTEST_F(HostObtainTokenRequestTest, HandleObtainTokenMessage_004, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    ErrorGuard errorGuard([](ResultCode) {});
    EXPECT_TRUE(request->OnStart(errorGuard));

    Attributes req;
    ObtainTokenRequest obtainTokenRequest = { .hostUserKey = UserKey { 101, INVALID_SUB_PROFILE_ID },
        .secMessage = { 1, 2, 3 },
        .companionDeviceKey = COMPANION_DEVICE_KEY };
    EncodeObtainTokenRequest(obtainTokenRequest, req);
    req.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(obtainTokenRequest.companionDeviceKey.idType));
    req.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, obtainTokenRequest.companionDeviceKey.deviceId);

    auto replyCalled = std::make_shared<bool>(false);
    auto receivedResult = std::make_shared<int32_t>(-1);
    OnMessageReply messageReply = [&replyCalled, &receivedResult](const Attributes &reply) {
        *replyCalled = true;
        EXPECT_TRUE(reply.GetInt32Value(Attributes::ATTR_CDA_SA_RESULT, *receivedResult));
    };

    request->HandleObtainTokenMessage(req, messageReply);

    TaskRunnerManager::GetInstance().ExecuteAll();
    EXPECT_TRUE(*replyCalled);
    EXPECT_EQ(*receivedResult, static_cast<int32_t>(ResultCode::INVALID_PARAMETERS));
}

HWTEST_F(HostObtainTokenRequestTest, HandleObtainTokenMessage_005, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    ErrorGuard errorGuard([](ResultCode) {});
    EXPECT_TRUE(request->OnStart(errorGuard));

    Attributes req;
    ObtainTokenRequest obtainTokenRequest = { .hostUserKey = UserKey { 100, INVALID_SUB_PROFILE_ID },
        .secMessage = { 1, 2, 3 },
        .companionDeviceKey = COMPANION_DEVICE_KEY };
    obtainTokenRequest.companionDeviceKey.deviceId = "mismatch_device_id";
    EncodeObtainTokenRequest(obtainTokenRequest, req);
    req.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(obtainTokenRequest.companionDeviceKey.idType));
    req.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, obtainTokenRequest.companionDeviceKey.deviceId);

    auto replyCalled = std::make_shared<bool>(false);
    auto receivedResult = std::make_shared<int32_t>(-1);
    OnMessageReply messageReply = [&replyCalled, &receivedResult](const Attributes &reply) {
        *replyCalled = true;
        EXPECT_TRUE(reply.GetInt32Value(Attributes::ATTR_CDA_SA_RESULT, *receivedResult));
    };

    request->HandleObtainTokenMessage(req, messageReply);

    TaskRunnerManager::GetInstance().ExecuteAll();
    EXPECT_TRUE(*replyCalled);
    EXPECT_EQ(*receivedResult, static_cast<int32_t>(ResultCode::INVALID_PARAMETERS));
}

HWTEST_F(HostObtainTokenRequestTest, HandleObtainTokenMessage_006, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    ErrorGuard errorGuard([](ResultCode) {});
    EXPECT_TRUE(request->OnStart(errorGuard));
    request->peerDeviceKey_ = DeviceKey {};

    Attributes req;
    ObtainTokenRequest obtainTokenRequest = { .hostUserKey = UserKey { 100, INVALID_SUB_PROFILE_ID },
        .secMessage = { 1, 2, 3 },
        .companionDeviceKey = COMPANION_DEVICE_KEY };
    EncodeObtainTokenRequest(obtainTokenRequest, req);
    req.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(obtainTokenRequest.companionDeviceKey.idType));
    req.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, obtainTokenRequest.companionDeviceKey.deviceId);

    auto replyCalled = std::make_shared<bool>(false);
    auto receivedResult = std::make_shared<int32_t>(-1);
    OnMessageReply messageReply = [&replyCalled, &receivedResult](const Attributes &reply) {
        *replyCalled = true;
        EXPECT_TRUE(reply.GetInt32Value(Attributes::ATTR_CDA_SA_RESULT, *receivedResult));
    };

    request->HandleObtainTokenMessage(req, messageReply);

    TaskRunnerManager::GetInstance().ExecuteAll();
    EXPECT_TRUE(*replyCalled);
    EXPECT_EQ(*receivedResult, static_cast<int32_t>(ResultCode::INVALID_PARAMETERS));
}

HWTEST_F(HostObtainTokenRequestTest, HandleObtainTokenMessage_007, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    ErrorGuard errorGuard([](ResultCode) {});
    EXPECT_TRUE(request->OnStart(errorGuard));

    Attributes req;
    ObtainTokenRequest obtainTokenRequest = { .hostUserKey = UserKey { 100, INVALID_SUB_PROFILE_ID },
        .secMessage = { 1, 2, 3 },
        .companionDeviceKey = COMPANION_DEVICE_KEY };
    EncodeObtainTokenRequest(obtainTokenRequest, req);
    req.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(obtainTokenRequest.companionDeviceKey.idType));
    req.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, obtainTokenRequest.companionDeviceKey.deviceId);

    auto replyCalled = std::make_shared<bool>(false);
    auto receivedResult = std::make_shared<int32_t>(-1);
    OnMessageReply messageReply = [&replyCalled, &receivedResult](const Attributes &reply) {
        *replyCalled = true;
        EXPECT_TRUE(reply.GetInt32Value(Attributes::ATTR_CDA_SA_RESULT, *receivedResult));
    };

    EXPECT_CALL(mockSecurityAgent_, CancelRequest(Field(&CancelRequestInput::requestId, request->GetRequestId())))
        .WillOnce(Return(ResultCode::SUCCESS));
    EXPECT_CALL(mockSecurityAgent_, HostProcessObtainToken(_, _)).WillOnce(Return(ResultCode::GENERAL_ERROR));

    request->HandleObtainTokenMessage(req, messageReply);

    TaskRunnerManager::GetInstance().ExecuteAll();
    EXPECT_TRUE(*replyCalled);
    EXPECT_EQ(*receivedResult, static_cast<int32_t>(ResultCode::GENERAL_ERROR));
}

HWTEST_F(HostObtainTokenRequestTest, ValidatePreObtainTokenRequest_001, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    ErrorGuard errorGuard([](ResultCode) {});
    EXPECT_TRUE(request->OnStart(errorGuard));

    DeviceKey deviceKey = { .idType = DeviceIdType::UNIFIED_DEVICE_ID,
        .deviceId = "different_device_id",
        .deviceUserId = 300 };
    request->peerDeviceKey_ = deviceKey;

    bool result = request->ValidatePreObtainTokenRequest(errorGuard);

    EXPECT_FALSE(result);
}

HWTEST_F(HostObtainTokenRequestTest, ValidatePreObtainTokenRequest_002, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    ErrorGuard errorGuard([](ResultCode) {});
    EXPECT_TRUE(request->OnStart(errorGuard));

    EXPECT_CALL(mockCrossDeviceCommManager_, GetDeviceStatus(_)).WillOnce(Return(std::nullopt));

    bool result = request->ValidatePreObtainTokenRequest(errorGuard);

    EXPECT_FALSE(result);
}

HWTEST_F(HostObtainTokenRequestTest, HandleHostProcessObtainToken_001, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    ObtainTokenRequest req = { .hostUserKey = UserKey { 100, INVALID_SUB_PROFILE_ID },
        .secMessage = {},
        .companionDeviceKey = COMPANION_DEVICE_KEY };
    std::vector<uint8_t> obtainTokenReplySecMessage;

    ResultCode result = request->HandleHostProcessObtainToken(req, obtainTokenReplySecMessage);

    EXPECT_EQ(result, ResultCode::GENERAL_ERROR);
}

HWTEST_F(HostObtainTokenRequestTest, HandleHostProcessObtainToken_002, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    ObtainTokenRequest req = { .hostUserKey = UserKey { 100, INVALID_SUB_PROFILE_ID },
        .secMessage = {},
        .companionDeviceKey = COMPANION_DEVICE_KEY };
    std::vector<uint8_t> obtainTokenReplySecMessage;

    request->templateId_ = TEST_TEMPLATE_ID;
    EXPECT_CALL(mockCompanionManager_, SetCompanionTokenAuthAtl(_, _, _)).WillOnce(Return(true));

    ResultCode result = request->HandleHostProcessObtainToken(req, obtainTokenReplySecMessage);

    EXPECT_EQ(result, ResultCode::SUCCESS);
}

HWTEST_F(HostObtainTokenRequestTest, CompleteWithError_001, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    // A pending reply must be answered with an error reply, never with REQUEST_ABORTED.
    EXPECT_CALL(mockCrossDeviceCommManager_, SendMessage(_, MessageType::REQUEST_ABORTED, _, _)).Times(0);
    EXPECT_CALL(mockSecurityAgent_, CancelRequest(_)).WillOnce(Return(ResultCode::SUCCESS));

    request->needCancelObtainToken_ = true;
    ASSERT_NO_THROW(request->CompleteWithError(ResultCode::GENERAL_ERROR));
}

HWTEST_F(HostObtainTokenRequestTest, CompleteWithError_002, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    EXPECT_CALL(mockSecurityAgent_, CancelRequest(_)).WillOnce(Return(ResultCode::GENERAL_ERROR));

    request->needCancelObtainToken_ = true;
    ASSERT_NO_THROW(request->CompleteWithError(ResultCode::GENERAL_ERROR));
}

HWTEST_F(HostObtainTokenRequestTest, CompleteWithError_AbortsCompanionWhenResultNotSent, TestSize.Level0)
{
    // After the PreObtainTokenReply(SUCCESS) is delivered (currentReply_ consumed) the companion waits for
    // OBTAIN_TOKEN; a direct CompleteWithError must emit REQUEST_ABORTED carrying the real result so the companion
    // aborts promptly instead of hanging until the 60s timeout.
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);
    request->currentReply_ = nullptr;

    ResultCode abortedResult = ResultCode::SUCCESS;
    EXPECT_CALL(mockCrossDeviceCommManager_, SendMessage(_, MessageType::REQUEST_ABORTED, _, _))
        .WillOnce(Invoke([&abortedResult](const std::string &, MessageType, const Attributes &attrs, OnMessageReply) {
            auto abortReq = DecodeRequestAbortedRequest(attrs);
            EXPECT_TRUE(abortReq.has_value());
            if (abortReq.has_value()) {
                abortedResult = abortReq->result;
            }
            return true;
        }));

    ASSERT_NO_THROW(request->CompleteWithError(ResultCode::TIMEOUT));
    EXPECT_EQ(abortedResult, ResultCode::TIMEOUT);
}

HWTEST_F(HostObtainTokenRequestTest, GetWeakPtr_001, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    auto weakPtr = request->GetWeakPtr();
    EXPECT_FALSE(weakPtr.expired());
}

HWTEST_F(HostObtainTokenRequestTest, GetMaxConcurrency_001, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    uint32_t concurrency = request->GetMaxConcurrency();
    EXPECT_EQ(concurrency, 10);
}

HWTEST_F(HostObtainTokenRequestTest, ShouldCancelOnNewRequest_001, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    auto newRequest = std::make_shared<MockIRequest>(RequestType::HOST_ADD_COMPANION_REQUEST);
    bool result = request->ShouldCancelOnNewRequest(*newRequest);
    EXPECT_TRUE(result);
}

HWTEST_F(HostObtainTokenRequestTest, ShouldCancelOnNewRequest_002, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    DeviceKey emptyKey {};
    request->peerDeviceKey_ = emptyKey;

    // When peerDeviceKey_ is an empty DeviceKey and new request has nullopt, they don't match
    auto newRequest = std::make_shared<MockIRequest>(RequestType::HOST_OBTAIN_TOKEN_REQUEST);
    bool result = request->ShouldCancelOnNewRequest(*newRequest);
    EXPECT_FALSE(result);
}

HWTEST_F(HostObtainTokenRequestTest, ShouldCancelOnNewRequest_003, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    auto newRequest = std::make_shared<MockIRequest>(RequestType::HOST_OBTAIN_TOKEN_REQUEST);
    bool result = request->ShouldCancelOnNewRequest(*newRequest);
    EXPECT_FALSE(result);
}

HWTEST_F(HostObtainTokenRequestTest, CheckAndSubscribeAuthMaintainActive_001, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    ErrorGuard errorGuard([](ResultCode) {});
    EXPECT_TRUE(request->OnStart(errorGuard));

    EXPECT_CALL(mockCrossDeviceCommManager_, GetDeviceStatus(_))
        .WillOnce(Return(
            std::make_optional(DeviceStatus { .deviceKey = COMPANION_DEVICE_KEY, .isAuthMaintainActive = false })));

    bool result = request->CheckAndSubscribeAuthMaintainActive(COMPANION_DEVICE_KEY, SyncDemand::BACKGROUND,
        [](const std::vector<DeviceStatus> &) {});

    EXPECT_FALSE(result);
}

HWTEST_F(HostObtainTokenRequestTest, CheckAndSubscribeAuthMaintainActive_002, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    ErrorGuard errorGuard([](ResultCode) {});
    EXPECT_TRUE(request->OnStart(errorGuard));

    EXPECT_CALL(mockCrossDeviceCommManager_, SubscribeDeviceStatus(_, _, _)).WillOnce(Return(nullptr));

    bool result = request->CheckAndSubscribeAuthMaintainActive(COMPANION_DEVICE_KEY, SyncDemand::BACKGROUND,
        [](const std::vector<DeviceStatus> &) {});

    EXPECT_FALSE(result);
}

HWTEST_F(HostObtainTokenRequestTest, HandlePeerDeviceStatusChanged_001, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    DeviceKey deviceKey;
    DeviceStatus status;
    status.deviceKey = deviceKey;
    std::vector<DeviceStatus> deviceStatusList = { status };

    ASSERT_NO_THROW(request->HandlePeerDeviceStatusChanged(deviceStatusList));
}

HWTEST_F(HostObtainTokenRequestTest, HandlePeerDeviceStatusChanged_002, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    DeviceKey deviceKey = request->peerDeviceKey_;
    DeviceStatus status;
    status.deviceKey = deviceKey;
    status.isAuthMaintainActive = true;
    std::vector<DeviceStatus> deviceStatusList = { status };

    ASSERT_NO_THROW(request->HandlePeerDeviceStatusChanged(deviceStatusList));
}

HWTEST_F(HostObtainTokenRequestTest, HandlePeerDeviceStatusChanged_003, TestSize.Level0)
{
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    DeviceKey deviceKey = request->peerDeviceKey_;
    DeviceStatus status;
    status.deviceKey = deviceKey;
    status.isAuthMaintainActive = false;
    std::vector<DeviceStatus> deviceStatusList = { status };

    ASSERT_NO_THROW(request->HandlePeerDeviceStatusChanged(deviceStatusList));
}

HWTEST_F(HostObtainTokenRequestTest, HandlePeerDeviceStatusChanged_AbortsCompanionOnInactive, TestSize.Level0)
{
    // After OnStart replies PreObtainTokenReply(SUCCESS), the companion waits for OBTAIN_TOKEN. If the companion
    // device drops out of auth-maintain, the request must Cancel() so REQUEST_ABORTED reaches the companion (its
    // OutboundRequest subscribes to it during OpenConnection); a bare CompleteWithError would leave the companion
    // hanging until the 60s timeout.
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    ErrorGuard errorGuard([](ResultCode) {});
    EXPECT_TRUE(request->OnStart(errorGuard));

    bool abortedSent = false;
    EXPECT_CALL(mockCrossDeviceCommManager_, SendMessage(_, MessageType::REQUEST_ABORTED, _, _))
        .WillOnce(Invoke([&abortedSent](const std::string &, MessageType, const Attributes &, OnMessageReply) {
            abortedSent = true;
            return true;
        }));
    EXPECT_CALL(mockSecurityAgent_, CancelRequest(_)).WillOnce(Return(ResultCode::SUCCESS));

    DeviceStatus status = { .deviceKey = COMPANION_DEVICE_KEY, .isAuthMaintainActive = false };
    std::vector<DeviceStatus> deviceStatusList = { status };

    ASSERT_NO_THROW(request->HandlePeerDeviceStatusChanged(deviceStatusList));
    EXPECT_TRUE(abortedSent);
}

HWTEST_F(HostObtainTokenRequestTest, Cancel_DoesNotAbortAfterCompletion, TestSize.Level0)
{
    // HostObtainTokenRequest never sets resultSent_ (it replies via onMessageReply, not SendRequestAborted), so the
    // InboundRequest::Cancel guard reduces to !completed_. After the obtain-token reply is delivered and the request
    // completes, a late Cancel (e.g. a delayed timeout) must not emit REQUEST_ABORTED to the companion.
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    // Reach the completed state (completed_ = true) without sending REQUEST_ABORTED.
    request->CompleteWithSuccess();

    int abortCount = 0;
    EXPECT_CALL(mockCrossDeviceCommManager_, SendMessage(_, MessageType::REQUEST_ABORTED, _, _))
        .WillRepeatedly(Invoke([&abortCount](const std::string &, MessageType, const Attributes &, OnMessageReply) {
            abortCount++;
            return true;
        }));

    ASSERT_TRUE(request->Cancel(ResultCode::TIMEOUT));
    EXPECT_EQ(abortCount, 0);
}

HWTEST_F(HostObtainTokenRequestTest, HandlePeerDeviceStatusChanged_AfterFinished_DropsLateCallback, TestSize.Level0)
{
    // A late device-status callback arriving after the request is already cancelled must be dropped by the
    // IsFinished() guard. The legitimate Cancel path itself aborts the companion once (REQUEST_ABORTED plus one
    // CancelRequest for the in-flight obtain-token TA context); without the guard the late callback would re-enter
    // Cancel and risk a second abort — it must add neither.
    auto preObtainTokenRequest = MakePreObtainTokenRequest();
    auto onMessageReply = [](const Attributes &) {};
    auto request = std::make_shared<HostObtainTokenRequest>(CONNECTION_NAME, preObtainTokenRequest,
        OnMessageReply(onMessageReply), COMPANION_DEVICE_KEY);

    ErrorGuard errorGuard([](ResultCode) {});
    EXPECT_TRUE(request->OnStart(errorGuard));

    // Finish through the real Cancel path: exactly one REQUEST_ABORTED and one CancelRequest are expected here.
    int abortCount = 0;
    EXPECT_CALL(mockCrossDeviceCommManager_, SendMessage(_, MessageType::REQUEST_ABORTED, _, _))
        .WillOnce(Invoke([&abortCount](const std::string &, MessageType, const Attributes &, OnMessageReply) {
            abortCount++;
            return true;
        }));
    EXPECT_CALL(mockSecurityAgent_, CancelRequest(_)).WillOnce(Return(ResultCode::SUCCESS));
    ASSERT_TRUE(request->Cancel(ResultCode::GENERAL_ERROR));
    EXPECT_EQ(abortCount, 1);

    // Late phase: neither a second abort nor a second CancelRequest may fire.
    EXPECT_CALL(mockCrossDeviceCommManager_, SendMessage(_, MessageType::REQUEST_ABORTED, _, _)).Times(0);
    EXPECT_CALL(mockSecurityAgent_, CancelRequest(_)).Times(0);

    DeviceStatus inactiveStatus = { .deviceKey = COMPANION_DEVICE_KEY, .isAuthMaintainActive = false };
    std::vector<DeviceStatus> deviceStatusList = { inactiveStatus };

    ASSERT_NO_THROW(request->HandlePeerDeviceStatusChanged(deviceStatusList));
    TaskRunnerManager::GetInstance().ExecuteAll();
    EXPECT_EQ(abortCount, 1);
}

} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
