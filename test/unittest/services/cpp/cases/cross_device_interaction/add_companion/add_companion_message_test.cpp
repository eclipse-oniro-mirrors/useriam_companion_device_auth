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

#include "add_companion_message.h"
#include "cda_attributes.h"
#include "common_message.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {

class AddCompanionMessageTest : public Test {
public:
protected:
    DeviceKey hostDeviceKey_ = { .idType = DeviceIdType::UNIFIED_DEVICE_ID,
        .deviceId = "host_device_id",
        .deviceUserId = 100 };
    int32_t companionUserId_ = 200;
    std::vector<uint8_t> secMessage_ = { 1, 2, 3, 4, 5 };
};

HWTEST_F(AddCompanionMessageTest, EncodeDecodeInitKeyNegotiationRequest_001, TestSize.Level0)
{
    InitKeyNegotiationRequest request = { .hostDeviceKey = hostDeviceKey_, .secMessage = secMessage_ };

    Attributes attributes;
    EncodeInitKeyNegotiationRequest(request, attributes);

    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(request.hostDeviceKey.idType));
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, request.hostDeviceKey.deviceId);

    auto decoded = DecodeInitKeyNegotiationRequest(attributes);
    EXPECT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->hostDeviceKey.idType, request.hostDeviceKey.idType);
    EXPECT_EQ(decoded->hostDeviceKey.deviceId, request.hostDeviceKey.deviceId);
    EXPECT_EQ(decoded->hostDeviceKey.deviceUserId, request.hostDeviceKey.deviceUserId);
    EXPECT_EQ(decoded->secMessage, request.secMessage);
    EXPECT_EQ(decoded->selectedProtocolId, ProtocolId::VERSION_1);
}

HWTEST_F(AddCompanionMessageTest, EncodeDecodeInitKeyNegotiationRequest_002, TestSize.Level0)
{
    InitKeyNegotiationRequest request = { .hostDeviceKey = hostDeviceKey_, .secMessage = {} };

    Attributes attributes;
    EncodeInitKeyNegotiationRequest(request, attributes);

    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(request.hostDeviceKey.idType));
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, request.hostDeviceKey.deviceId);

    auto decoded = DecodeInitKeyNegotiationRequest(attributes);
    EXPECT_TRUE(decoded.has_value());
    EXPECT_TRUE(decoded->secMessage.empty());
}

HWTEST_F(AddCompanionMessageTest, EncodeDecodeInitKeyNegotiationRequest_003, TestSize.Level0)
{
    InitKeyNegotiationRequest request = { .hostDeviceKey = hostDeviceKey_,
        .selectedProtocolId = ProtocolId::VERSION_1,
        .secMessage = secMessage_ };

    Attributes attributes;
    EncodeInitKeyNegotiationRequest(request, attributes);

    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(request.hostDeviceKey.idType));
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, request.hostDeviceKey.deviceId);

    auto decoded = DecodeInitKeyNegotiationRequest(attributes);
    EXPECT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->selectedProtocolId, request.selectedProtocolId);
    EXPECT_EQ(decoded->secMessage, request.secMessage);
}

HWTEST_F(AddCompanionMessageTest, DecodeInitKeyNegotiationRequest_003, TestSize.Level0)
{
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_HOST_USER_ID, hostDeviceKey_.deviceUserId);
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE, static_cast<int32_t>(hostDeviceKey_.idType));
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, hostDeviceKey_.deviceId);
    attributes.SetUint8ArrayValue(Attributes::ATTR_CDA_SA_EXTRA_INFO, secMessage_);

    auto decoded = DecodeInitKeyNegotiationRequest(attributes);
    EXPECT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->hostDeviceKey.deviceId, hostDeviceKey_.deviceId);
    // Absent field decodes as the pre-baseline default VERSION_1 (see InitKeyNegotiationRequest).
    EXPECT_EQ(decoded->selectedProtocolId, ProtocolId::VERSION_1);
    EXPECT_EQ(decoded->secMessage, secMessage_);
}

HWTEST_F(AddCompanionMessageTest, DecodeInitKeyNegotiationRequest_001, TestSize.Level0)
{
    Attributes attributes;

    auto decoded = DecodeInitKeyNegotiationRequest(attributes);
    EXPECT_FALSE(decoded.has_value());
}

HWTEST_F(AddCompanionMessageTest, DecodeInitKeyNegotiationRequest_002, TestSize.Level0)
{
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_HOST_USER_ID, 100);
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE, 1);
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, "test");

    auto decoded = DecodeInitKeyNegotiationRequest(attributes);
    EXPECT_FALSE(decoded.has_value());
}

HWTEST_F(AddCompanionMessageTest, EncodeDecodeInitKeyNegotiationReply_001, TestSize.Level0)
{
    InitKeyNegotiationReply reply = { .result = ResultCode::SUCCESS, .secMessage = secMessage_ };

    Attributes attributes;
    EncodeInitKeyNegotiationReply(reply, attributes);

    auto decoded = DecodeInitKeyNegotiationReply(attributes);
    EXPECT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->result, ResultCode::SUCCESS);
    EXPECT_EQ(decoded->secMessage, reply.secMessage);
}

HWTEST_F(AddCompanionMessageTest, EncodeDecodeInitKeyNegotiationReply_002, TestSize.Level0)
{
    InitKeyNegotiationReply reply = { .result = ResultCode::GENERAL_ERROR, .secMessage = secMessage_ };

    Attributes attributes;
    EncodeInitKeyNegotiationReply(reply, attributes);

    auto decoded = DecodeInitKeyNegotiationReply(attributes);
    EXPECT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->result, ResultCode::GENERAL_ERROR);
    EXPECT_TRUE(decoded->secMessage.empty());
}

HWTEST_F(AddCompanionMessageTest, EncodeDecodeInitKeyNegotiationReply_003, TestSize.Level0)
{
    InitKeyNegotiationReply reply = { .result = ResultCode::SUCCESS, .secMessage = {} };

    Attributes attributes;
    EncodeInitKeyNegotiationReply(reply, attributes);

    auto decoded = DecodeInitKeyNegotiationReply(attributes);
    EXPECT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->result, ResultCode::SUCCESS);
    EXPECT_TRUE(decoded->secMessage.empty());
}

HWTEST_F(AddCompanionMessageTest, DecodeInitKeyNegotiationReply_001, TestSize.Level0)
{
    MockGuard guard;
    Attributes attributes;

    auto decoded = DecodeInitKeyNegotiationReply(attributes);
    EXPECT_FALSE(decoded.has_value());
}

HWTEST_F(AddCompanionMessageTest, DecodeInitKeyNegotiationReply_002, TestSize.Level0)
{
    MockGuard guard;
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_RESULT, static_cast<int32_t>(ResultCode::SUCCESS));

    auto decoded = DecodeInitKeyNegotiationReply(attributes);
    EXPECT_FALSE(decoded.has_value());
}

HWTEST_F(AddCompanionMessageTest, EncodeDecodeBeginAddHostBindingRequest_001, TestSize.Level0)
{
    BeginAddHostBindingRequest request = { .companionUserKey = UserKey { companionUserId_, 42 },
        .secMessage = secMessage_ };

    Attributes attributes;
    EncodeBeginAddHostBindingRequest(request, attributes);

    auto decoded = DecodeBeginAddHostBindingRequest(attributes);
    EXPECT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->companionUserKey.userId, request.companionUserKey.userId);
    EXPECT_EQ(decoded->secMessage, request.secMessage);
    EXPECT_EQ(decoded->companionUserKey.subProfileId, request.companionUserKey.subProfileId);
}

HWTEST_F(AddCompanionMessageTest, EncodeDecodeBeginAddHostBindingRequest_002, TestSize.Level0)
{
    BeginAddHostBindingRequest request = { .companionUserKey = UserKey { companionUserId_, 42 }, .secMessage = {} };

    Attributes attributes;
    EncodeBeginAddHostBindingRequest(request, attributes);

    auto decoded = DecodeBeginAddHostBindingRequest(attributes);
    EXPECT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->companionUserKey.userId, request.companionUserKey.userId);
    EXPECT_TRUE(decoded->secMessage.empty());
    EXPECT_EQ(decoded->companionUserKey.subProfileId, request.companionUserKey.subProfileId);
}

HWTEST_F(AddCompanionMessageTest, DecodeBeginAddHostBindingRequest_001, TestSize.Level0)
{
    Attributes attributes;

    auto decoded = DecodeBeginAddHostBindingRequest(attributes);
    EXPECT_FALSE(decoded.has_value());
}

HWTEST_F(AddCompanionMessageTest, DecodeBeginAddHostBindingRequest_002, TestSize.Level0)
{
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_COMPANION_USER_ID, companionUserId_);

    auto decoded = DecodeBeginAddHostBindingRequest(attributes);
    EXPECT_FALSE(decoded.has_value());
}

HWTEST_F(AddCompanionMessageTest, EncodeDecodeBeginAddHostBindingReply_001, TestSize.Level0)
{
    BeginAddHostBindingReply reply = { .result = ResultCode::SUCCESS, .secMessage = secMessage_ };

    Attributes attributes;
    EncodeBeginAddHostBindingReply(reply, attributes);

    auto decoded = DecodeBeginAddHostBindingReply(attributes);
    EXPECT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->result, ResultCode::SUCCESS);
    EXPECT_EQ(decoded->secMessage, reply.secMessage);
}

HWTEST_F(AddCompanionMessageTest, EncodeDecodeBeginAddHostBindingReply_002, TestSize.Level0)
{
    BeginAddHostBindingReply reply = { .result = ResultCode::GENERAL_ERROR, .secMessage = secMessage_ };

    Attributes attributes;
    EncodeBeginAddHostBindingReply(reply, attributes);

    auto decoded = DecodeBeginAddHostBindingReply(attributes);
    EXPECT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->result, ResultCode::GENERAL_ERROR);
    EXPECT_TRUE(decoded->secMessage.empty());
}

HWTEST_F(AddCompanionMessageTest, EncodeDecodeBeginAddHostBindingReply_003, TestSize.Level0)
{
    BeginAddHostBindingReply reply = { .result = ResultCode::SUCCESS, .secMessage = {} };

    Attributes attributes;
    EncodeBeginAddHostBindingReply(reply, attributes);

    auto decoded = DecodeBeginAddHostBindingReply(attributes);
    EXPECT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->result, ResultCode::SUCCESS);
    EXPECT_TRUE(decoded->secMessage.empty());
}

HWTEST_F(AddCompanionMessageTest, DecodeBeginAddHostBindingReply_001, TestSize.Level0)
{
    MockGuard guard;
    Attributes attributes;

    auto decoded = DecodeBeginAddHostBindingReply(attributes);
    EXPECT_FALSE(decoded.has_value());
}

HWTEST_F(AddCompanionMessageTest, DecodeBeginAddHostBindingReply_002, TestSize.Level0)
{
    MockGuard guard;
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_RESULT, static_cast<int32_t>(ResultCode::SUCCESS));

    auto decoded = DecodeBeginAddHostBindingReply(attributes);
    EXPECT_FALSE(decoded.has_value());
}

HWTEST_F(AddCompanionMessageTest, EncodeDecodeEndAddHostBindingRequest_001, TestSize.Level0)
{
    EndAddHostBindingRequest request = { .hostDeviceKey = hostDeviceKey_,
        .companionUserKey = UserKey { companionUserId_, 42 },
        .result = ResultCode::SUCCESS };

    Attributes attributes;
    EncodeEndAddHostBindingRequest(request, attributes);

    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(request.hostDeviceKey.idType));
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, request.hostDeviceKey.deviceId);

    auto decoded = DecodeEndAddHostBindingRequest(attributes);
    EXPECT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->hostDeviceKey.idType, request.hostDeviceKey.idType);
    EXPECT_EQ(decoded->hostDeviceKey.deviceId, request.hostDeviceKey.deviceId);
    EXPECT_EQ(decoded->hostDeviceKey.deviceUserId, request.hostDeviceKey.deviceUserId);
    EXPECT_EQ(decoded->companionUserKey.userId, request.companionUserKey.userId);
    EXPECT_EQ(decoded->result, request.result);
    EXPECT_EQ(decoded->companionUserKey.subProfileId, request.companionUserKey.subProfileId);
}

HWTEST_F(AddCompanionMessageTest, EncodeDecodeEndAddHostBindingRequest_002, TestSize.Level0)
{
    EndAddHostBindingRequest request = { .hostDeviceKey = hostDeviceKey_,
        .companionUserKey = UserKey { companionUserId_, 42 },
        .result = ResultCode::GENERAL_ERROR };

    Attributes attributes;
    EncodeEndAddHostBindingRequest(request, attributes);

    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(request.hostDeviceKey.idType));
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, request.hostDeviceKey.deviceId);

    auto decoded = DecodeEndAddHostBindingRequest(attributes);
    EXPECT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->result, ResultCode::GENERAL_ERROR);
    EXPECT_EQ(decoded->companionUserKey.subProfileId, request.companionUserKey.subProfileId);
}

HWTEST_F(AddCompanionMessageTest, DecodeEndAddHostBindingRequest_001, TestSize.Level0)
{
    Attributes attributes;

    auto decoded = DecodeEndAddHostBindingRequest(attributes);
    EXPECT_FALSE(decoded.has_value());
}

HWTEST_F(AddCompanionMessageTest, DecodeEndAddHostBindingRequest_002, TestSize.Level0)
{
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_HOST_USER_ID, 100);
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE, 1);
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, "test");

    auto decoded = DecodeEndAddHostBindingRequest(attributes);
    EXPECT_FALSE(decoded.has_value());
}

HWTEST_F(AddCompanionMessageTest, DecodeEndAddHostBindingRequest_003, TestSize.Level0)
{
    Attributes attributes;
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_HOST_USER_ID, 100);
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE, 1);
    attributes.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, "test");
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_COMPANION_USER_ID, companionUserId_);

    auto decoded = DecodeEndAddHostBindingRequest(attributes);
    EXPECT_FALSE(decoded.has_value());
}

HWTEST_F(AddCompanionMessageTest, EncodeDecodeEndAddHostBindingReply_001, TestSize.Level0)
{
    EndAddHostBindingReply reply = { .result = ResultCode::SUCCESS };

    Attributes attributes;
    EncodeEndAddHostBindingReply(reply, attributes);

    auto decoded = DecodeEndAddHostBindingReply(attributes);
    EXPECT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->result, ResultCode::SUCCESS);
}

HWTEST_F(AddCompanionMessageTest, DecodeEndAddHostBindingReply_001, TestSize.Level0)
{
    Attributes attributes;

    auto decoded = DecodeEndAddHostBindingReply(attributes);
    EXPECT_FALSE(decoded.has_value());
}

} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
