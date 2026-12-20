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

#include <gtest/gtest.h>

#include "cda_attributes.h"
#include "common_message.h"
#include "obtain_token_message.h"
#include "service_common.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {
constexpr int32_t INT32_100 = 100;
constexpr int32_t INT32_200 = 200;

class ObtainTokenMessageTest : public Test {
protected:
    DeviceKey companionDeviceKey_ = { .idType = DeviceIdType::UNIFIED_DEVICE_ID,
        .deviceId = "companion_device_id",
        .deviceUserId = INT32_200 };
    int32_t hostUserId_ = INT32_100;
    std::vector<uint8_t> secMessage_ = { 1, 2, 3, 4, 5 };
};

HWTEST_F(ObtainTokenMessageTest, EncodeDecodePreObtainTokenRequest_001, TestSize.Level0)
{
    PreObtainTokenRequest request = { .hostUserKey = UserKey { hostUserId_, 42 },
        .companionDeviceKey = companionDeviceKey_,
        .secMessage = secMessage_ };

    Attributes attributes;
    EncodePreObtainTokenRequest(request, attributes);

    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(request.companionDeviceKey.idType));
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, request.companionDeviceKey.deviceId);

    auto result = DecodePreObtainTokenRequest(attributes);
    ASSERT_TRUE(result.has_value());
    PreObtainTokenRequest decoded = result.value();

    EXPECT_EQ(decoded.hostUserKey.userId, request.hostUserKey.userId);
    EXPECT_EQ(decoded.companionDeviceKey.idType, request.companionDeviceKey.idType);
    EXPECT_EQ(decoded.companionDeviceKey.deviceId, request.companionDeviceKey.deviceId);
    EXPECT_EQ(decoded.companionDeviceKey.deviceUserId, request.companionDeviceKey.deviceUserId);
    EXPECT_EQ(decoded.secMessage, request.secMessage);
    EXPECT_EQ(decoded.hostUserKey.subProfileId, request.hostUserKey.subProfileId);
}

HWTEST_F(ObtainTokenMessageTest, EncodeDecodePreObtainTokenRequest_002, TestSize.Level0)
{
    PreObtainTokenRequest request = { .hostUserKey = UserKey { hostUserId_, 42 },
        .companionDeviceKey = companionDeviceKey_,
        .secMessage = {} };

    Attributes attributes;
    EncodePreObtainTokenRequest(request, attributes);

    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(request.companionDeviceKey.idType));
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, request.companionDeviceKey.deviceId);

    auto result = DecodePreObtainTokenRequest(attributes);
    ASSERT_TRUE(result.has_value());
    PreObtainTokenRequest decoded = result.value();

    EXPECT_EQ(decoded.hostUserKey.userId, request.hostUserKey.userId);
    EXPECT_TRUE(decoded.secMessage.empty());
    EXPECT_EQ(decoded.hostUserKey.subProfileId, request.hostUserKey.subProfileId);
}

HWTEST_F(ObtainTokenMessageTest, DecodePreObtainTokenRequest_001, TestSize.Level0)
{
    Attributes attributes;

    auto result = DecodePreObtainTokenRequest(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(ObtainTokenMessageTest, DecodePreObtainTokenRequest_002, TestSize.Level0)
{
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_HOST_USER_ID, hostUserId_);

    auto result = DecodePreObtainTokenRequest(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(ObtainTokenMessageTest, DecodePreObtainTokenRequest_003, TestSize.Level0)
{
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_HOST_USER_ID, hostUserId_);
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_COMPANION_USER_ID, 200);
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE, 1);
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, "test");

    auto result = DecodePreObtainTokenRequest(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(ObtainTokenMessageTest, EncodeDecodePreObtainTokenReply_001, TestSize.Level0)
{
    PreObtainTokenReply reply = { .result = ResultCode::SUCCESS, .secMessage = secMessage_ };

    Attributes attributes;
    EncodePreObtainTokenReply(reply, attributes);

    auto result = DecodePreObtainTokenReply(attributes);
    ASSERT_TRUE(result.has_value());
    PreObtainTokenReply decoded = result.value();

    EXPECT_EQ(decoded.result, reply.result);
    EXPECT_EQ(decoded.secMessage, reply.secMessage);
}

HWTEST_F(ObtainTokenMessageTest, EncodeDecodePreObtainTokenReply_002, TestSize.Level0)
{
    PreObtainTokenReply reply = { .result = ResultCode::GENERAL_ERROR, .secMessage = secMessage_ };

    Attributes attributes;
    EncodePreObtainTokenReply(reply, attributes);

    // A failure reply must not carry the extraInfo attribute even when the payload field is populated.
    EXPECT_FALSE(attributes.HasAttribute(Attributes::ATTR_CDA_SA_EXTRA_INFO));

    auto result = DecodePreObtainTokenReply(attributes);
    ASSERT_TRUE(result.has_value());
    PreObtainTokenReply decoded = result.value();

    EXPECT_EQ(decoded.result, reply.result);
}

HWTEST_F(ObtainTokenMessageTest, DecodePreObtainTokenReply_001, TestSize.Level0)
{
    Attributes attributes;

    auto result = DecodePreObtainTokenReply(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(ObtainTokenMessageTest, DecodePreObtainTokenReply_002, TestSize.Level0)
{
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_RESULT, ResultCode::SUCCESS);

    auto result = DecodePreObtainTokenReply(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(ObtainTokenMessageTest, DecodePreObtainTokenReply_003, TestSize.Level0)
{
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_RESULT, ResultCode::SUCCESS);

    auto result = DecodePreObtainTokenReply(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(ObtainTokenMessageTest, EncodeDecodeObtainTokenRequest_001, TestSize.Level0)
{
    ObtainTokenRequest request = { .hostUserKey = UserKey { hostUserId_, 42 },
        .secMessage = secMessage_,
        .companionDeviceKey = companionDeviceKey_ };

    Attributes attributes;
    EncodeObtainTokenRequest(request, attributes);

    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(request.companionDeviceKey.idType));
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, request.companionDeviceKey.deviceId);

    auto result = DecodeObtainTokenRequest(attributes);
    ASSERT_TRUE(result.has_value());
    ObtainTokenRequest decoded = result.value();

    EXPECT_EQ(decoded.hostUserKey.userId, request.hostUserKey.userId);
    EXPECT_EQ(decoded.secMessage, request.secMessage);
    EXPECT_EQ(decoded.companionDeviceKey.idType, request.companionDeviceKey.idType);
    EXPECT_EQ(decoded.companionDeviceKey.deviceId, request.companionDeviceKey.deviceId);
    EXPECT_EQ(decoded.companionDeviceKey.deviceUserId, request.companionDeviceKey.deviceUserId);
    EXPECT_EQ(decoded.hostUserKey.subProfileId, request.hostUserKey.subProfileId);
}

HWTEST_F(ObtainTokenMessageTest, EncodeDecodeObtainTokenRequest_002, TestSize.Level0)
{
    ObtainTokenRequest request = { .hostUserKey = UserKey { hostUserId_, 42 },
        .secMessage = {},
        .companionDeviceKey = companionDeviceKey_ };

    Attributes attributes;
    EncodeObtainTokenRequest(request, attributes);

    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(request.companionDeviceKey.idType));
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, request.companionDeviceKey.deviceId);

    auto result = DecodeObtainTokenRequest(attributes);
    ASSERT_TRUE(result.has_value());
    ObtainTokenRequest decoded = result.value();

    EXPECT_TRUE(decoded.secMessage.empty());
    EXPECT_EQ(decoded.hostUserKey.subProfileId, request.hostUserKey.subProfileId);
}

HWTEST_F(ObtainTokenMessageTest, DecodeObtainTokenRequest_001, TestSize.Level0)
{
    Attributes attributes;

    auto result = DecodeObtainTokenRequest(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(ObtainTokenMessageTest, DecodeObtainTokenRequest_002, TestSize.Level0)
{
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_HOST_USER_ID, hostUserId_);

    auto result = DecodeObtainTokenRequest(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(ObtainTokenMessageTest, DecodeObtainTokenRequest_003, TestSize.Level0)
{
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_HOST_USER_ID, hostUserId_);

    auto result = DecodeObtainTokenRequest(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(ObtainTokenMessageTest, DecodeObtainTokenRequest_004, TestSize.Level0)
{
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_HOST_USER_ID, hostUserId_);
    attributes.SetUint8ArrayValue(Attributes::ATTR_CDA_SA_EXTRA_INFO, secMessage_);

    auto result = DecodeObtainTokenRequest(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(ObtainTokenMessageTest, EncodeDecodeObtainTokenReply_001, TestSize.Level0)
{
    ObtainTokenReply reply = { .result = ResultCode::SUCCESS, .secMessage = secMessage_ };

    Attributes attributes;
    EncodeObtainTokenReply(reply, attributes);

    auto result = DecodeObtainTokenReply(attributes);
    ASSERT_TRUE(result.has_value());
    ObtainTokenReply decoded = result.value();

    EXPECT_EQ(decoded.result, reply.result);
    EXPECT_EQ(decoded.secMessage, reply.secMessage);
}

HWTEST_F(ObtainTokenMessageTest, EncodeDecodeObtainTokenReply_002, TestSize.Level0)
{
    ObtainTokenReply reply = { .result = ResultCode::GENERAL_ERROR, .secMessage = secMessage_ };

    Attributes attributes;
    EncodeObtainTokenReply(reply, attributes);

    // A failure reply must not carry the extraInfo attribute even when the payload field is populated.
    EXPECT_FALSE(attributes.HasAttribute(Attributes::ATTR_CDA_SA_EXTRA_INFO));

    auto result = DecodeObtainTokenReply(attributes);
    ASSERT_TRUE(result.has_value());
    ObtainTokenReply decoded = result.value();

    EXPECT_EQ(decoded.result, reply.result);
}

HWTEST_F(ObtainTokenMessageTest, DecodeObtainTokenReply_001, TestSize.Level0)
{
    Attributes attributes;

    auto result = DecodeObtainTokenReply(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(ObtainTokenMessageTest, DecodeObtainTokenReply_002, TestSize.Level0)
{
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_RESULT, ResultCode::SUCCESS);

    auto result = DecodeObtainTokenReply(attributes);
    EXPECT_FALSE(result.has_value());
}

} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
