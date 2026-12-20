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

#include "cda_attributes.h"
#include "common_message.h"
#include "request_resync_message.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {

constexpr int32_t INT32_200 = 200;

class RequestResyncMessageTest : public Test {
protected:
    DeviceKey companionDeviceKey_ = { .idType = DeviceIdType::UNIFIED_DEVICE_ID,
        .deviceId = "companion_device_id",
        .deviceUserId = INT32_200 };
};

void InjectSrcIdentifier(const DeviceKey &deviceKey, Attributes &attributes)
{
    // The message router injects these from the authenticated connection in production.
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE, static_cast<int32_t>(deviceKey.idType));
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, deviceKey.deviceId);
}

HWTEST_F(RequestResyncMessageTest, EncodeRequestResyncRequest_001, TestSize.Level0)
{
    RequestResyncRequest request = { .companionDeviceKey = companionDeviceKey_ };

    Attributes attributes;
    EncodeRequestResyncRequest(request, attributes);
    InjectSrcIdentifier(companionDeviceKey_, attributes);

    auto result = DecodeRequestResyncRequest(attributes);
    ASSERT_TRUE(result.has_value());
    RequestResyncRequest decoded = result.value();

    EXPECT_EQ(decoded.companionDeviceKey.idType, request.companionDeviceKey.idType);
    EXPECT_EQ(decoded.companionDeviceKey.deviceId, request.companionDeviceKey.deviceId);
    EXPECT_EQ(decoded.companionDeviceKey.deviceUserId, request.companionDeviceKey.deviceUserId);
}

HWTEST_F(RequestResyncMessageTest, DecodeRequestResyncRequest_001, TestSize.Level0)
{
    Attributes attributes;

    auto result = DecodeRequestResyncRequest(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(RequestResyncMessageTest, DecodeRequestResyncRequest_002, TestSize.Level0)
{
    // Missing SRC_IDENTIFIER (empty device id) -> decode fails.
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_COMPANION_USER_ID, companionDeviceKey_.deviceUserId);
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(companionDeviceKey_.idType));

    auto result = DecodeRequestResyncRequest(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(RequestResyncMessageTest, DecodeRequestResyncRequest_003, TestSize.Level0)
{
    // Missing COMPANION_USER_ID -> decode fails.
    Attributes attributes;
    InjectSrcIdentifier(companionDeviceKey_, attributes);

    auto result = DecodeRequestResyncRequest(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(RequestResyncMessageTest, EncodeRequestResyncReply_001, TestSize.Level0)
{
    RequestResyncReply reply = { .result = ResultCode::SUCCESS };

    Attributes attributes;
    EncodeRequestResyncReply(reply, attributes);

    auto result = DecodeRequestResyncReply(attributes);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->result, reply.result);
}

HWTEST_F(RequestResyncMessageTest, EncodeRequestResyncReply_002, TestSize.Level0)
{
    RequestResyncReply reply = { .result = ResultCode::GENERAL_ERROR };

    Attributes attributes;
    EncodeRequestResyncReply(reply, attributes);

    auto result = DecodeRequestResyncReply(attributes);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->result, reply.result);
}

HWTEST_F(RequestResyncMessageTest, DecodeRequestResyncReply_001, TestSize.Level0)
{
    Attributes attributes;

    auto result = DecodeRequestResyncReply(attributes);
    EXPECT_FALSE(result.has_value());
}

} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
