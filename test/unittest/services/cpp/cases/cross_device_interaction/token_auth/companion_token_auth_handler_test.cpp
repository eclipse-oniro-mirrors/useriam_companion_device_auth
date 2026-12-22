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

#include "binding_signature_message.h"
#include "companion_token_auth_handler.h"
#include "token_auth_message.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {

// P-256 DER signature upper bound; enforced by the Rust crypto layer, message layer does not clamp.
constexpr size_t BINDING_SIGNATURE_VALUE_MAX_LEN = 72;

class CompanionTokenAuthHandlerTest : public Test {
protected:
    std::unique_ptr<CompanionTokenAuthHandler> handler_;
    int32_t companionUserId_ = 200;
    DeviceKey localDeviceKey_ = { .idType = DeviceIdType::UNIFIED_DEVICE_ID,
        .deviceId = "local_device_id",
        .deviceUserId = companionUserId_ };
    DeviceKey hostDeviceKey_ = { .idType = DeviceIdType::UNIFIED_DEVICE_ID,
        .deviceId = "host_device_id",
        .deviceUserId = 100 };
    std::vector<uint8_t> secMessage_ = { 1, 2, 3, 4 };
    HostBindingStatus hostBindingStatus_;
};

HWTEST_F(CompanionTokenAuthHandlerTest, HandleRequest_001, TestSize.Level0)
{
    MockGuard guard;
    ON_CALL(guard.GetCrossDeviceCommManager(), GetLocalDeviceKeyByConnectionName(_))
        .WillByDefault(Return(std::make_optional(localDeviceKey_)));

    handler_ = std::make_unique<CompanionTokenAuthHandler>();

    Attributes request;
    TokenAuthRequest tokenAuthRequest = { .hostDeviceKey = hostDeviceKey_,
        .companionUserKey = UserKey { companionUserId_ },
        .secMessage = secMessage_ };
    EncodeTokenAuthRequest(tokenAuthRequest, request);
    request.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(tokenAuthRequest.hostDeviceKey.idType));
    request.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, tokenAuthRequest.hostDeviceKey.deviceId);
    request.SetStringValue(Attributes::ATTR_CDA_SA_CONNECTION_NAME, "token_auth_connection");
    std::vector<uint8_t> bindingSignatureChallenge(BINDING_SIGNATURE_CHALLENGE_LEN, 0xAB);
    std::vector<uint8_t> bindingSignatureValue(BINDING_SIGNATURE_VALUE_MAX_LEN, 0xCD);
    AttachBindingSignatureAttributes(bindingSignatureChallenge, bindingSignatureValue, request);

    EXPECT_CALL(guard.GetCrossDeviceCommManager(), IsAuthMaintainActive()).WillOnce(Return(true));
    EXPECT_CALL(guard.GetHostBindingManager(), GetHostBindingStatus(_, _))
        .WillOnce(Return(std::make_optional(hostBindingStatus_)));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), CompanionGetSecureProtocolId())
        .WillOnce(Return(SecureProtocolId::DEFAULT));
    CompanionProcessTokenAuthInput capturedInput = {};
    EXPECT_CALL(guard.GetSecurityAgent(), CompanionProcessTokenAuth(_, _))
        .WillOnce(Invoke(
            [&capturedInput](const CompanionProcessTokenAuthInput &input, CompanionProcessTokenAuthOutput &output) {
                capturedInput = input;
                output.secMessage = { 1 };
                return ResultCode::SUCCESS;
            }));

    Attributes reply;
    handler_->HandleRequest(request, reply);

    int32_t result = -1;
    EXPECT_TRUE(reply.GetInt32Value(Attributes::ATTR_CDA_SA_RESULT, result));
    EXPECT_EQ(result, static_cast<int32_t>(ResultCode::SUCCESS));
    EXPECT_EQ(capturedInput.bindingSignatureProof.challenge, bindingSignatureChallenge);
    EXPECT_EQ(capturedInput.bindingSignatureProof.signature, bindingSignatureValue);
}

HWTEST_F(CompanionTokenAuthHandlerTest, HandleRequest_LocalCapabilityNotSupported, TestSize.Level0)
{
    MockGuard guard;

    LocalDeviceProfile profile = {};
    profile.companionCapabilities = { Capability::DELEGATE_AUTH, Capability::OBTAIN_TOKEN };
    ON_CALL(guard.GetCrossDeviceCommManager(), GetLocalDeviceProfile()).WillByDefault(Return(profile));

    handler_ = std::make_unique<CompanionTokenAuthHandler>();

    Attributes request;
    TokenAuthRequest tokenAuthRequest = { .hostDeviceKey = hostDeviceKey_,
        .companionUserKey = UserKey { companionUserId_ },
        .secMessage = secMessage_ };
    EncodeTokenAuthRequest(tokenAuthRequest, request);

    // Local gate fires before the binding lookup.
    EXPECT_CALL(guard.GetHostBindingManager(), GetHostBindingStatus(_, _)).Times(0);

    Attributes reply;
    handler_->HandleRequest(request, reply);

    int32_t result = -1;
    EXPECT_TRUE(reply.GetInt32Value(Attributes::ATTR_CDA_SA_RESULT, result));
    EXPECT_EQ(result, static_cast<int32_t>(ResultCode::TYPE_NOT_SUPPORT));
}

HWTEST_F(CompanionTokenAuthHandlerTest, HandleRequest_002, TestSize.Level0)
{
    MockGuard guard;

    handler_ = std::make_unique<CompanionTokenAuthHandler>();

    Attributes request;
    Attributes reply;
    handler_->HandleRequest(request, reply);

    int32_t result = -1;
    EXPECT_TRUE(reply.GetInt32Value(Attributes::ATTR_CDA_SA_RESULT, result));
    EXPECT_EQ(result, static_cast<int32_t>(ResultCode::GENERAL_ERROR));
}

HWTEST_F(CompanionTokenAuthHandlerTest, HandleRequest_003, TestSize.Level0)
{
    MockGuard guard;
    ON_CALL(guard.GetCrossDeviceCommManager(), GetLocalDeviceKeyByConnectionName(_))
        .WillByDefault(Return(std::make_optional(localDeviceKey_)));

    handler_ = std::make_unique<CompanionTokenAuthHandler>();

    Attributes request;
    TokenAuthRequest tokenAuthRequest = { .hostDeviceKey = hostDeviceKey_,
        .companionUserKey = UserKey { companionUserId_ },
        .secMessage = secMessage_ };
    EncodeTokenAuthRequest(tokenAuthRequest, request);
    request.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(tokenAuthRequest.hostDeviceKey.idType));
    request.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, tokenAuthRequest.hostDeviceKey.deviceId);

    EXPECT_CALL(guard.GetCrossDeviceCommManager(), IsAuthMaintainActive()).WillOnce(Return(true));
    EXPECT_CALL(guard.GetHostBindingManager(), GetHostBindingStatus(_, _)).WillOnce(Return(std::nullopt));

    Attributes reply;
    handler_->HandleRequest(request, reply);

    int32_t result = -1;
    EXPECT_TRUE(reply.GetInt32Value(Attributes::ATTR_CDA_SA_RESULT, result));
    EXPECT_EQ(result, static_cast<int32_t>(ResultCode::GENERAL_ERROR));
}

HWTEST_F(CompanionTokenAuthHandlerTest, HandleRequest_004, TestSize.Level0)
{
    MockGuard guard;
    ON_CALL(guard.GetCrossDeviceCommManager(), GetLocalDeviceKeyByConnectionName(_))
        .WillByDefault(Return(std::make_optional(localDeviceKey_)));

    handler_ = std::make_unique<CompanionTokenAuthHandler>();

    Attributes request;
    TokenAuthRequest tokenAuthRequest = { .hostDeviceKey = hostDeviceKey_,
        .companionUserKey = UserKey { companionUserId_ },
        .secMessage = secMessage_ };
    EncodeTokenAuthRequest(tokenAuthRequest, request);
    request.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(tokenAuthRequest.hostDeviceKey.idType));
    request.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, tokenAuthRequest.hostDeviceKey.deviceId);

    EXPECT_CALL(guard.GetCrossDeviceCommManager(), IsAuthMaintainActive()).WillOnce(Return(true));
    EXPECT_CALL(guard.GetHostBindingManager(), GetHostBindingStatus(_, _))
        .WillOnce(Return(std::make_optional(hostBindingStatus_)));
    EXPECT_CALL(guard.GetCrossDeviceCommManager(), CompanionGetSecureProtocolId())
        .WillOnce(Return(SecureProtocolId::DEFAULT));
    EXPECT_CALL(guard.GetSecurityAgent(), CompanionProcessTokenAuth(_, _)).WillOnce(Return(ResultCode::FAIL));

    Attributes reply;
    handler_->HandleRequest(request, reply);

    int32_t result = -1;
    EXPECT_TRUE(reply.GetInt32Value(Attributes::ATTR_CDA_SA_RESULT, result));
    EXPECT_EQ(result, static_cast<int32_t>(ResultCode::FAIL));
}

HWTEST_F(CompanionTokenAuthHandlerTest, HandleRequest_005, TestSize.Level0)
{
    MockGuard guard;
    ON_CALL(guard.GetCrossDeviceCommManager(), GetLocalDeviceKeyByConnectionName(_))
        .WillByDefault(Return(std::make_optional(localDeviceKey_)));

    handler_ = std::make_unique<CompanionTokenAuthHandler>();

    Attributes request;
    int32_t mismatchCompanionUserId = companionUserId_ + 1;
    TokenAuthRequest tokenAuthRequest = { .hostDeviceKey = hostDeviceKey_,
        .companionUserKey = UserKey { mismatchCompanionUserId },
        .secMessage = secMessage_ };
    EncodeTokenAuthRequest(tokenAuthRequest, request);
    request.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(tokenAuthRequest.hostDeviceKey.idType));
    request.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, tokenAuthRequest.hostDeviceKey.deviceId);

    EXPECT_CALL(guard.GetCrossDeviceCommManager(), IsAuthMaintainActive()).WillOnce(Return(true));
    EXPECT_CALL(guard.GetHostBindingManager(), GetHostBindingStatus(_, _)).Times(0);
    EXPECT_CALL(guard.GetSecurityAgent(), CompanionProcessTokenAuth(_, _)).Times(0);

    Attributes reply;
    handler_->HandleRequest(request, reply);

    int32_t result = -1;
    EXPECT_TRUE(reply.GetInt32Value(Attributes::ATTR_CDA_SA_RESULT, result));
    EXPECT_EQ(result, static_cast<int32_t>(ResultCode::GENERAL_ERROR));
}

HWTEST_F(CompanionTokenAuthHandlerTest, HandleRequest_006, TestSize.Level0)
{
    MockGuard guard;
    ON_CALL(guard.GetCrossDeviceCommManager(), GetLocalDeviceKeyByConnectionName(_))
        .WillByDefault(Return(std::nullopt));

    handler_ = std::make_unique<CompanionTokenAuthHandler>();

    Attributes request;
    TokenAuthRequest tokenAuthRequest = { .hostDeviceKey = hostDeviceKey_,
        .companionUserKey = UserKey { companionUserId_ },
        .secMessage = secMessage_ };
    EncodeTokenAuthRequest(tokenAuthRequest, request);
    request.SetInt32Value(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER_TYPE,
        static_cast<int32_t>(tokenAuthRequest.hostDeviceKey.idType));
    request.SetStringValue(Attributes::ATTR_CDA_SA_SRC_IDENTIFIER, tokenAuthRequest.hostDeviceKey.deviceId);

    EXPECT_CALL(guard.GetCrossDeviceCommManager(), IsAuthMaintainActive()).WillOnce(Return(true));
    EXPECT_CALL(guard.GetHostBindingManager(), GetHostBindingStatus(_, _)).Times(0);
    EXPECT_CALL(guard.GetSecurityAgent(), CompanionProcessTokenAuth(_, _)).Times(0);

    Attributes reply;
    handler_->HandleRequest(request, reply);

    int32_t result = -1;
    EXPECT_TRUE(reply.GetInt32Value(Attributes::ATTR_CDA_SA_RESULT, result));
    EXPECT_EQ(result, static_cast<int32_t>(ResultCode::GENERAL_ERROR));
}

} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
