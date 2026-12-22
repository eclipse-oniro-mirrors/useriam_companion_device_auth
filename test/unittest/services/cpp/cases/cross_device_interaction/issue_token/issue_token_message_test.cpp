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

#include "mock_guard.h"

#include "cda_attributes.h"
#include "issue_token_message.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {

class IssueTokenMessageTest : public Test {
protected:
    DeviceKey hostDeviceKey_ = { .idType = DeviceIdType::UNIFIED_DEVICE_ID,
        .deviceId = "host_device_id",
        .deviceUserId = 100 };
    int32_t companionUserId_ = 200;
    std::vector<uint8_t> secMessage_ = { 1, 2, 3, 4, 5 };
};

HWTEST_F(IssueTokenMessageTest, EncodeDecodePreIssueTokenRequest_001, TestSize.Level0)
{
    MockGuard guard;
    PreIssueTokenRequest request = { .hostDeviceKey = hostDeviceKey_,
        .companionUserKey = UserKey { companionUserId_, 42 },
        .secMessage = secMessage_ };

    Attributes attributes;
    EncodePreIssueTokenRequest(request, attributes);

    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(request.hostDeviceKey.idType));
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, request.hostDeviceKey.deviceId);

    auto result = DecodePreIssueTokenRequest(attributes);
    ASSERT_TRUE(result.has_value());
    PreIssueTokenRequest decoded = result.value();

    EXPECT_EQ(decoded.hostDeviceKey.deviceUserId, request.hostDeviceKey.deviceUserId);
    EXPECT_EQ(decoded.companionUserKey.userId, request.companionUserKey.userId);
    EXPECT_EQ(decoded.secMessage, request.secMessage);
    EXPECT_EQ(decoded.companionUserKey.subProfileId, request.companionUserKey.subProfileId);
}

HWTEST_F(IssueTokenMessageTest, EncodeDecodePreIssueTokenRequest_WithBindingSignature, TestSize.Level0)
{
    MockGuard guard;
    PreIssueTokenRequest request = { .hostDeviceKey = hostDeviceKey_,
        .companionUserKey = UserKey { companionUserId_, 42 },
        .secMessage = secMessage_ };

    Attributes attributes;
    EncodePreIssueTokenRequest(request, attributes);
    std::vector<uint8_t> challenge(BINDING_SIGNATURE_CHALLENGE_LEN, 0xAB);
    std::vector<uint8_t> signature = { 0xCD, 0xEF };
    AttachBindingSignatureAttributes(challenge, signature, attributes);

    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(request.hostDeviceKey.idType));
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, request.hostDeviceKey.deviceId);

    auto result = DecodePreIssueTokenRequest(attributes);
    ASSERT_TRUE(result.has_value());
    ASSERT_TRUE(result->bindingSignatureProof.has_value());
    EXPECT_EQ(result->bindingSignatureProof->challenge, challenge);
    EXPECT_EQ(result->bindingSignatureProof->signature, signature);
}

HWTEST_F(IssueTokenMessageTest, DecodePreIssueTokenRequest_001, TestSize.Level0)
{
    MockGuard guard;
    Attributes attributes;

    auto result = DecodePreIssueTokenRequest(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(IssueTokenMessageTest, DecodePreIssueTokenRequest_002, TestSize.Level0)
{
    MockGuard guard;
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_HOST_USER_ID, 100);
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE, 1);
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, "test");

    auto result = DecodePreIssueTokenRequest(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(IssueTokenMessageTest, DecodePreIssueTokenRequest_003, TestSize.Level0)
{
    MockGuard guard;
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_HOST_USER_ID, 100);
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE, 1);
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, "test");
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_COMPANION_USER_ID, 200);

    auto result = DecodePreIssueTokenRequest(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(IssueTokenMessageTest, EncodeDecodePreIssueTokenReply_001, TestSize.Level0)
{
    MockGuard guard;
    PreIssueTokenReply reply = { .result = ResultCode::SUCCESS, .secMessage = secMessage_ };

    Attributes attributes;
    EncodePreIssueTokenReply(reply, attributes);

    auto result = DecodePreIssueTokenReply(attributes);
    ASSERT_TRUE(result.has_value());
    PreIssueTokenReply decoded = result.value();

    EXPECT_EQ(decoded.result, reply.result);
    EXPECT_EQ(decoded.secMessage, reply.secMessage);
}

HWTEST_F(IssueTokenMessageTest, EncodeDecodePreIssueTokenReply_002, TestSize.Level0)
{
    MockGuard guard;
    PreIssueTokenReply reply = { .result = ResultCode::GENERAL_ERROR, .secMessage = {} };

    Attributes attributes;
    EncodePreIssueTokenReply(reply, attributes);

    auto result = DecodePreIssueTokenReply(attributes);
    ASSERT_TRUE(result.has_value());
    PreIssueTokenReply decoded = result.value();

    EXPECT_EQ(decoded.result, reply.result);
    EXPECT_TRUE(decoded.secMessage.empty());
}

HWTEST_F(IssueTokenMessageTest, DecodePreIssueTokenReply_001, TestSize.Level0)
{
    MockGuard guard;
    Attributes attributes;

    auto result = DecodePreIssueTokenReply(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(IssueTokenMessageTest, DecodePreIssueTokenReply_002, TestSize.Level0)
{
    MockGuard guard;
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_RESULT, 0);

    auto result = DecodePreIssueTokenReply(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(IssueTokenMessageTest, EncodeDecodeIssueTokenRequest_001, TestSize.Level0)
{
    MockGuard guard;
    IssueTokenRequest request = { .hostDeviceKey = hostDeviceKey_,
        .companionUserKey = UserKey { companionUserId_, 42 },
        .secMessage = secMessage_ };

    Attributes attributes;
    EncodeIssueTokenRequest(request, attributes);

    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(request.hostDeviceKey.idType));
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, request.hostDeviceKey.deviceId);

    auto result = DecodeIssueTokenRequest(attributes);
    ASSERT_TRUE(result.has_value());
    IssueTokenRequest decoded = result.value();

    EXPECT_EQ(decoded.hostDeviceKey.deviceUserId, request.hostDeviceKey.deviceUserId);
    EXPECT_EQ(decoded.companionUserKey.userId, request.companionUserKey.userId);
    EXPECT_EQ(decoded.secMessage, request.secMessage);
    EXPECT_EQ(decoded.companionUserKey.subProfileId, request.companionUserKey.subProfileId);
}

HWTEST_F(IssueTokenMessageTest, EncodeDecodeIssueTokenRequest_WithBindingSignature, TestSize.Level0)
{
    MockGuard guard;
    IssueTokenRequest request = { .hostDeviceKey = hostDeviceKey_,
        .companionUserKey = UserKey { companionUserId_, 42 },
        .secMessage = secMessage_ };

    Attributes attributes;
    EncodeIssueTokenRequest(request, attributes);
    std::vector<uint8_t> challenge(BINDING_SIGNATURE_CHALLENGE_LEN, 0xAB);
    std::vector<uint8_t> signature = { 0xCD, 0xEF };
    AttachBindingSignatureAttributes(challenge, signature, attributes);

    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(request.hostDeviceKey.idType));
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, request.hostDeviceKey.deviceId);

    auto result = DecodeIssueTokenRequest(attributes);
    ASSERT_TRUE(result.has_value());
    ASSERT_TRUE(result->bindingSignatureProof.has_value());
    EXPECT_EQ(result->bindingSignatureProof->challenge, challenge);
    EXPECT_EQ(result->bindingSignatureProof->signature, signature);
}

HWTEST_F(IssueTokenMessageTest, DecodeIssueTokenRequest_001, TestSize.Level0)
{
    MockGuard guard;
    Attributes attributes;

    auto result = DecodeIssueTokenRequest(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(IssueTokenMessageTest, DecodeIssueTokenRequest_002, TestSize.Level0)
{
    MockGuard guard;
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_HOST_USER_ID, 100);
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE, 1);
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, "test");

    auto result = DecodeIssueTokenRequest(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(IssueTokenMessageTest, DecodeIssueTokenRequest_003, TestSize.Level0)
{
    MockGuard guard;
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_HOST_USER_ID, 100);
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE, 1);
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, "test");
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_COMPANION_USER_ID, 200);

    auto result = DecodeIssueTokenRequest(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(IssueTokenMessageTest, EncodeDecodeIssueTokenReply_001, TestSize.Level0)
{
    MockGuard guard;
    IssueTokenReply reply = { .result = ResultCode::SUCCESS, .secMessage = secMessage_ };

    Attributes attributes;
    EncodeIssueTokenReply(reply, attributes);

    auto result = DecodeIssueTokenReply(attributes);
    ASSERT_TRUE(result.has_value());
    IssueTokenReply decoded = result.value();

    EXPECT_EQ(decoded.result, reply.result);
    EXPECT_EQ(decoded.secMessage, reply.secMessage);
}

HWTEST_F(IssueTokenMessageTest, EncodeDecodeIssueTokenReply_Error_002, TestSize.Level0)
{
    MockGuard guard;
    IssueTokenReply reply = { .result = ResultCode::GENERAL_ERROR, .secMessage = {} };

    Attributes attributes;
    EncodeIssueTokenReply(reply, attributes);

    auto result = DecodeIssueTokenReply(attributes);
    ASSERT_TRUE(result.has_value());
    IssueTokenReply decoded = result.value();

    EXPECT_EQ(decoded.result, reply.result);
    EXPECT_TRUE(decoded.secMessage.empty());
}

HWTEST_F(IssueTokenMessageTest, DecodeIssueTokenReply_001, TestSize.Level0)
{
    MockGuard guard;
    Attributes attributes;

    auto result = DecodeIssueTokenReply(attributes);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(IssueTokenMessageTest, DecodeIssueTokenReply_002, TestSize.Level0)
{
    MockGuard guard;
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_RESULT, 0);

    auto result = DecodeIssueTokenReply(attributes);
    EXPECT_FALSE(result.has_value());
}

} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
