/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include <gtest/gtest.h>

#include "mock_guard.h"

#include "companion_request_resync_request.h"
#include "request_resync_message.h"
#include "service_common.h"
#include "task_runner_manager.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {

constexpr int32_t INT32_100 = 100;
constexpr int32_t INT32_200 = 200;

class CompanionRequestResyncRequestTest : public Test {
protected:
    DeviceKey MakeHostKey(const std::string &deviceId, UserId deviceUserId,
        int32_t subProfileId = INVALID_SUB_PROFILE_ID)
    {
        return DeviceKey { .idType = DeviceIdType::UNIFIED_DEVICE_ID,
            .deviceId = deviceId,
            .deviceUserId = deviceUserId,
            .deviceSubProfileId = subProfileId };
    }
};

// Resync exists to repair the host's device status: requiring the host to be synced
// first would make the request that reconciles it unwaitable.
HWTEST_F(CompanionRequestResyncRequestTest, RequireSyncedDevice_IsFalse, TestSize.Level0)
{
    MockGuard guard;
    CompanionRequestResyncRequest request(MakeHostKey("host_A", INT32_100), nullptr);

    EXPECT_FALSE(request.RequireSyncedDevice());
}

HWTEST_F(CompanionRequestResyncRequestTest, ShouldCancelOnNewRequest_SamePhysicalDevice, TestSize.Level0)
{
    MockGuard guard;
    CompanionRequestResyncRequest mine(MakeHostKey("host_A", INT32_100), nullptr);
    CompanionRequestResyncRequest next(MakeHostKey("host_A", INT32_200), nullptr);

    EXPECT_TRUE(mine.ShouldCancelOnNewRequest(next));
}

HWTEST_F(CompanionRequestResyncRequestTest, ShouldCancelOnNewRequest_DifferentPhysicalDevice, TestSize.Level0)
{
    MockGuard guard;
    CompanionRequestResyncRequest mine(MakeHostKey("host_A", INT32_100), nullptr);
    CompanionRequestResyncRequest next(MakeHostKey("host_B", INT32_100), nullptr);

    EXPECT_FALSE(mine.ShouldCancelOnNewRequest(next));
}

HWTEST_F(CompanionRequestResyncRequestTest, GetMaxConcurrency_AllowsMultipleHosts, TestSize.Level0)
{
    MockGuard guard;
    CompanionRequestResyncRequest request(MakeHostKey("host_A", INT32_100), nullptr);

    EXPECT_GT(request.GetMaxConcurrency(), 1u);
}

// A failed send ends the request through the error path: the terminal code is forwarded to onComplete and
// reported to the event collector exactly once.
HWTEST_F(CompanionRequestResyncRequestTest, SendMessageFailure_ReportsCommunicationErrorEvent, TestSize.Level0)
{
    MockGuard guard;

    ResultCode onCompleteResult = ResultCode::SUCCESS;
    auto request = std::make_shared<CompanionRequestResyncRequest>(MakeHostKey("host_A", INT32_100),
        [&onCompleteResult](ResultCode result) { onCompleteResult = result; });

    ResultCode reportedResult = ResultCode::SUCCESS;
    EXPECT_CALL(guard.GetEventManagerAdapter(), ReportInteractionEvent(_))
        .Times(1)
        .WillOnce(Invoke(
            [&reportedResult](const InteractionEventCollector &collector) { reportedResult = collector.GetResult(); }));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), GetLocalDeviceKeyByConnectionName(_))
        .WillOnce(Return(std::make_optional(MakeHostKey("companion_A", INT32_200))));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), SendMessage(_, MessageType::REQUEST_RESYNC, _, _))
        .WillOnce(Return(false));

    request->SendRequestResyncRequest();
    TaskRunnerManager::GetInstance().ExecuteAll();

    EXPECT_EQ(onCompleteResult, ResultCode::COMMUNICATION_ERROR);
    EXPECT_EQ(reportedResult, ResultCode::COMMUNICATION_ERROR);
}

// A SUCCESS reply ends the request through the success path: the terminal code is forwarded to onComplete and
// reported to the event collector exactly once.
HWTEST_F(CompanionRequestResyncRequestTest, HandleRequestResyncReply_Success_ReportsSuccessEvent, TestSize.Level0)
{
    MockGuard guard;

    ResultCode onCompleteResult = ResultCode::GENERAL_ERROR;
    auto request = std::make_shared<CompanionRequestResyncRequest>(MakeHostKey("host_A", INT32_100),
        [&onCompleteResult](ResultCode result) { onCompleteResult = result; });

    ResultCode reportedResult = ResultCode::GENERAL_ERROR;
    EXPECT_CALL(guard.GetEventManagerAdapter(), ReportInteractionEvent(_))
        .Times(1)
        .WillOnce(Invoke(
            [&reportedResult](const InteractionEventCollector &collector) { reportedResult = collector.GetResult(); }));

    Attributes message;
    RequestResyncReply reply = { .result = ResultCode::SUCCESS };
    EncodeRequestResyncReply(reply, message);

    request->HandleRequestResyncReply(message);
    TaskRunnerManager::GetInstance().ExecuteAll();

    EXPECT_EQ(onCompleteResult, ResultCode::SUCCESS);
    EXPECT_EQ(reportedResult, ResultCode::SUCCESS);
}

} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
