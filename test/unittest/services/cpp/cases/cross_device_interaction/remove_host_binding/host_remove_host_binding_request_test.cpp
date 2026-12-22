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
#include "mock_request.h"

#include "adapter_manager.h"
#include "host_remove_host_binding_request.h"
#include "relative_timer.h"
#include "remove_host_binding_message.h"
#include "singleton_manager.h"
#include "task_runner_manager.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {

constexpr UserId HOST_USER_ID = 100;
constexpr TemplateId TEMPLATE_ID = 1;
const DeviceKey COMPANION_DEVICE_KEY = { .idType = DeviceIdType::UNIFIED_DEVICE_ID,
    .deviceId = "companion_device_id",
    .deviceUserId = 200 };
const DeviceKey HOST_DEVICE_KEY = { .idType = DeviceIdType::UNIFIED_DEVICE_ID,
    .deviceId = "host_device_id",
    .deviceUserId = 100 };
constexpr ConnectionMode CONNECTION_MODE = ConnectionMode::BACKGROUND;

std::unique_ptr<Subscription> MakeSubscription()
{
    return std::make_unique<Subscription>([]() {});
}

class HostRemoveHostBindingRequestTest : public Test {
protected:
};

HWTEST_F(HostRemoveHostBindingRequestTest, OnStart_001, TestSize.Level0)
{
    MockGuard guard;

    auto request = std::make_shared<HostRemoveHostBindingRequest>(UserKey { HOST_USER_ID, INVALID_SUB_PROFILE_ID },
        TEMPLATE_ID, COMPANION_DEVICE_KEY, CONNECTION_MODE);

    EXPECT_CALL(guard.GetCrossDeviceCommManager(), SubscribeConnectionStatus(_, _))
        .WillOnce(Return(ByMove(MakeSubscription())));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), OpenConnection(_, _, _)).WillOnce(Return(true));

    ErrorGuard errorGuard([](ResultCode) {});
    bool result = request->OnStart(errorGuard);

    EXPECT_TRUE(result);
}

HWTEST_F(HostRemoveHostBindingRequestTest, OnStart_002, TestSize.Level0)
{
    MockGuard guard;

    auto request = std::make_shared<HostRemoveHostBindingRequest>(UserKey { HOST_USER_ID, INVALID_SUB_PROFILE_ID },
        TEMPLATE_ID, COMPANION_DEVICE_KEY, CONNECTION_MODE);

    EXPECT_CALL(guard.GetCrossDeviceCommManager(), OpenConnection(_, _, _)).WillOnce(Return(false));

    ErrorGuard errorGuard([](ResultCode) {});
    bool result = request->OnStart(errorGuard);

    EXPECT_FALSE(result);
}

HWTEST_F(HostRemoveHostBindingRequestTest, OnStart_003, TestSize.Level0)
{
    MockGuard guard;

    auto request = std::make_shared<HostRemoveHostBindingRequest>(UserKey { HOST_USER_ID, INVALID_SUB_PROFILE_ID },
        TEMPLATE_ID, COMPANION_DEVICE_KEY, CONNECTION_MODE);

    EXPECT_CALL(guard.GetCrossDeviceCommManager(), OpenConnection(_, _, _)).WillOnce(Return(true));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), SubscribeConnectionStatus(_, _))
        .Times(AtMost(1))
        .WillOnce(Return(nullptr));

    ErrorGuard errorGuard([](ResultCode) {});
    bool result = request->OnStart(errorGuard);

    EXPECT_FALSE(result);
}

HWTEST_F(HostRemoveHostBindingRequestTest, OnConnected_001, TestSize.Level0)
{
    MockGuard guard;

    auto request = std::make_shared<HostRemoveHostBindingRequest>(UserKey { HOST_USER_ID, INVALID_SUB_PROFILE_ID },
        TEMPLATE_ID, COMPANION_DEVICE_KEY, CONNECTION_MODE);
    request->SetPeerDeviceKey(HOST_DEVICE_KEY);

    EXPECT_CALL(guard.GetCrossDeviceCommManager(), GetLocalDeviceKeyByConnectionName(_))
        .WillOnce(Return(std::make_optional(HOST_DEVICE_KEY)));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), SendMessage(_, _, _, _)).WillOnce(Return(true));

    ASSERT_NO_THROW(request->OnConnected());
}

HWTEST_F(HostRemoveHostBindingRequestTest, SendRemoveHostBindingRequest_001, TestSize.Level0)
{
    MockGuard guard;

    auto request = std::make_shared<HostRemoveHostBindingRequest>(UserKey { HOST_USER_ID, INVALID_SUB_PROFILE_ID },
        TEMPLATE_ID, COMPANION_DEVICE_KEY, CONNECTION_MODE);
    ASSERT_NO_THROW(request->SendRemoveHostBindingRequest());
}

HWTEST_F(HostRemoveHostBindingRequestTest, SendRemoveHostBindingRequest_002, TestSize.Level0)
{
    MockGuard guard;

    auto request = std::make_shared<HostRemoveHostBindingRequest>(UserKey { HOST_USER_ID, INVALID_SUB_PROFILE_ID },
        TEMPLATE_ID, COMPANION_DEVICE_KEY, CONNECTION_MODE);
    request->SetPeerDeviceKey(HOST_DEVICE_KEY);

    EXPECT_CALL(guard.GetCrossDeviceCommManager(), GetLocalDeviceKeyByConnectionName(_)).WillOnce(Return(std::nullopt));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), SendMessage(_, _, _, _)).Times(AtMost(1)).WillOnce(Return(false));

    ASSERT_NO_THROW(request->SendRemoveHostBindingRequest());
}

HWTEST_F(HostRemoveHostBindingRequestTest, HandleRemoveHostBindingReply_001, TestSize.Level0)
{
    MockGuard guard;

    auto request = std::make_shared<HostRemoveHostBindingRequest>(UserKey { HOST_USER_ID, INVALID_SUB_PROFILE_ID },
        TEMPLATE_ID, COMPANION_DEVICE_KEY, CONNECTION_MODE);

    Attributes message;
    RemoveHostBindingReply reply = { .result = ResultCode::SUCCESS };
    EncodeRemoveHostBindingReply(reply, message);

    ASSERT_NO_THROW(request->HandleRemoveHostBindingReply(message));
}

HWTEST_F(HostRemoveHostBindingRequestTest, HandleRemoveHostBindingReply_002, TestSize.Level0)
{
    MockGuard guard;

    auto request = std::make_shared<HostRemoveHostBindingRequest>(UserKey { HOST_USER_ID, INVALID_SUB_PROFILE_ID },
        TEMPLATE_ID, COMPANION_DEVICE_KEY, CONNECTION_MODE);

    Attributes message;
    ASSERT_NO_THROW(request->HandleRemoveHostBindingReply(message));
}

HWTEST_F(HostRemoveHostBindingRequestTest, HandleRemoveHostBindingReply_003, TestSize.Level0)
{
    MockGuard guard;

    auto request = std::make_shared<HostRemoveHostBindingRequest>(UserKey { HOST_USER_ID, INVALID_SUB_PROFILE_ID },
        TEMPLATE_ID, COMPANION_DEVICE_KEY, CONNECTION_MODE);

    Attributes message;
    RemoveHostBindingReply reply = { .result = ResultCode::GENERAL_ERROR };
    EncodeRemoveHostBindingReply(reply, message);

    ASSERT_NO_THROW(request->HandleRemoveHostBindingReply(message));
}

HWTEST_F(HostRemoveHostBindingRequestTest, GetMaxConcurrency_001, TestSize.Level0)
{
    MockGuard guard;

    auto request = std::make_shared<HostRemoveHostBindingRequest>(UserKey { HOST_USER_ID, INVALID_SUB_PROFILE_ID },
        TEMPLATE_ID, COMPANION_DEVICE_KEY, CONNECTION_MODE);

    EXPECT_EQ(request->GetMaxConcurrency(), 10);
}

HWTEST_F(HostRemoveHostBindingRequestTest, ShouldCancelOnNewRequest_001, TestSize.Level0)
{
    MockGuard guard;

    auto request = std::make_shared<HostRemoveHostBindingRequest>(UserKey { HOST_USER_ID, INVALID_SUB_PROFILE_ID },
        TEMPLATE_ID, COMPANION_DEVICE_KEY, CONNECTION_MODE);

    auto newRequest = std::make_shared<MockIRequest>(RequestType::HOST_REMOVE_HOST_BINDING_REQUEST);
    newRequest->SetPeerDeviceKey(COMPANION_DEVICE_KEY);
    bool result = request->ShouldCancelOnNewRequest(*newRequest);
    EXPECT_TRUE(result);
}

HWTEST_F(HostRemoveHostBindingRequestTest, ShouldCancelOnNewRequest_002, TestSize.Level0)
{
    MockGuard guard;

    auto request = std::make_shared<HostRemoveHostBindingRequest>(UserKey { HOST_USER_ID, INVALID_SUB_PROFILE_ID },
        TEMPLATE_ID, COMPANION_DEVICE_KEY, CONNECTION_MODE);

    auto newRequest = std::make_shared<MockIRequest>(RequestType::HOST_ADD_COMPANION_REQUEST);
    bool result = request->ShouldCancelOnNewRequest(*newRequest);
    EXPECT_FALSE(result);
}

HWTEST_F(HostRemoveHostBindingRequestTest, ShouldCancelOnNewRequest_003, TestSize.Level0)
{
    MockGuard guard;

    auto request = std::make_shared<HostRemoveHostBindingRequest>(UserKey { HOST_USER_ID, INVALID_SUB_PROFILE_ID },
        TEMPLATE_ID, COMPANION_DEVICE_KEY, CONNECTION_MODE);

    const DeviceKey otherDeviceKey = { .idType = DeviceIdType::UNIFIED_DEVICE_ID,
        .deviceId = "other_device_id",
        .deviceUserId = 200 };
    auto newRequest = std::make_shared<MockIRequest>(RequestType::HOST_REMOVE_HOST_BINDING_REQUEST);
    newRequest->SetPeerDeviceKey(otherDeviceKey);
    bool result = request->ShouldCancelOnNewRequest(*newRequest);
    EXPECT_FALSE(result);
}

HWTEST_F(HostRemoveHostBindingRequestTest, ShouldCancelOnNewRequest_004, TestSize.Level0)
{
    MockGuard guard;

    auto request = std::make_shared<HostRemoveHostBindingRequest>(UserKey { HOST_USER_ID, INVALID_SUB_PROFILE_ID },
        TEMPLATE_ID, COMPANION_DEVICE_KEY, CONNECTION_MODE);

    auto newRequest = std::make_shared<MockIRequest>(RequestType::HOST_REMOVE_HOST_BINDING_REQUEST);
    bool result = request->ShouldCancelOnNewRequest(*newRequest);
    EXPECT_FALSE(result);
}

// Removal is a local teardown driven by security agent output, not by the device status cache:
// it must not spawn a sync round for the binding it is dropping.
HWTEST_F(HostRemoveHostBindingRequestTest, RequireSyncedDevice_IsFalse, TestSize.Level0)
{
    MockGuard guard;

    auto request = std::make_shared<HostRemoveHostBindingRequest>(UserKey { HOST_USER_ID, INVALID_SUB_PROFILE_ID },
        TEMPLATE_ID, COMPANION_DEVICE_KEY, CONNECTION_MODE);

    EXPECT_FALSE(request->RequireSyncedDevice());
}

} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
