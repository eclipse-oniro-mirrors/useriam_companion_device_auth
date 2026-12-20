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

#include "obtain_token_message.h"

#include <optional>

#include "iam_check.h"
#include "iam_logger.h"

#include "common_message.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_OBTAIN_TOKEN_MESSAGE

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
void EncodePreObtainTokenRequest(const PreObtainTokenRequest &request, Attributes &attributes)
{
    EncodeHostUserKey(request.hostUserKey, attributes);
    EncodeCompanionDeviceKey(request.companionDeviceKey, attributes);
    attributes.SetUint8ArrayValue(Attributes::ATTR_CDA_SA_EXTRA_INFO, request.secMessage);
}

std::optional<PreObtainTokenRequest> DecodePreObtainTokenRequest(const Attributes &attributes)
{
    PreObtainTokenRequest request {};
    auto hostUserKeyOpt = DecodeHostUserKey(attributes);
    ENSURE_OR_RETURN_VAL(hostUserKeyOpt.has_value(), std::nullopt);
    request.hostUserKey = *hostUserKeyOpt;
    auto companionDeviceKeyOpt = DecodeCompanionDeviceKey(attributes);
    ENSURE_OR_RETURN_VAL(companionDeviceKeyOpt.has_value(), std::nullopt);
    request.companionDeviceKey = *companionDeviceKeyOpt;
    bool getSecMessageRet = attributes.GetUint8ArrayValue(Attributes::ATTR_CDA_SA_EXTRA_INFO, request.secMessage);
    ENSURE_OR_RETURN_VAL(getSecMessageRet, std::nullopt);
    return request;
}

void EncodePreObtainTokenReply(const PreObtainTokenReply &reply, Attributes &attributes)
{
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_RESULT, reply.result);
    if (reply.result != ResultCode::SUCCESS) {
        return;
    }
    attributes.SetUint8ArrayValue(Attributes::ATTR_CDA_SA_EXTRA_INFO, reply.secMessage);
}

std::optional<PreObtainTokenReply> DecodePreObtainTokenReply(const Attributes &attributes)
{
    PreObtainTokenReply reply {};
    int32_t result = 0;
    bool getResultRet = attributes.GetInt32Value(Attributes::ATTR_CDA_SA_RESULT, result);
    ENSURE_OR_RETURN_VAL(getResultRet, std::nullopt);
    reply.result = static_cast<ResultCode>(result);
    if (reply.result != ResultCode::SUCCESS) {
        return reply;
    }
    bool getSecMessageRet = attributes.GetUint8ArrayValue(Attributes::ATTR_CDA_SA_EXTRA_INFO, reply.secMessage);
    ENSURE_OR_RETURN_VAL(getSecMessageRet, std::nullopt);
    return reply;
}

void EncodeObtainTokenRequest(const ObtainTokenRequest &request, Attributes &attributes)
{
    EncodeHostUserKey(request.hostUserKey, attributes);
    EncodeCompanionDeviceKey(request.companionDeviceKey, attributes);
    attributes.SetUint8ArrayValue(Attributes::ATTR_CDA_SA_EXTRA_INFO, request.secMessage);
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_ATL, request.atl);
}

std::optional<ObtainTokenRequest> DecodeObtainTokenRequest(const Attributes &attributes)
{
    ObtainTokenRequest request {};
    auto hostUserKeyOpt = DecodeHostUserKey(attributes);
    ENSURE_OR_RETURN_VAL(hostUserKeyOpt.has_value(), std::nullopt);
    request.hostUserKey = *hostUserKeyOpt;
    bool getSecMessageRet = attributes.GetUint8ArrayValue(Attributes::ATTR_CDA_SA_EXTRA_INFO, request.secMessage);
    ENSURE_OR_RETURN_VAL(getSecMessageRet, std::nullopt);
    auto companionDeviceKeyOpt = DecodeCompanionDeviceKey(attributes);
    ENSURE_OR_RETURN_VAL(companionDeviceKeyOpt.has_value(), std::nullopt);
    request.companionDeviceKey = *companionDeviceKeyOpt;
    attributes.GetInt32Value(Attributes::ATTR_CDA_SA_ATL, request.atl);
    return request;
}

void EncodeObtainTokenReply(const ObtainTokenReply &reply, Attributes &attributes)
{
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_RESULT, reply.result);
    if (reply.result != ResultCode::SUCCESS) {
        return;
    }
    attributes.SetUint8ArrayValue(Attributes::ATTR_CDA_SA_EXTRA_INFO, reply.secMessage);
}

std::optional<ObtainTokenReply> DecodeObtainTokenReply(const Attributes &attributes)
{
    ObtainTokenReply reply {};
    int32_t result = 0;
    bool getResultRet = attributes.GetInt32Value(Attributes::ATTR_CDA_SA_RESULT, result);
    ENSURE_OR_RETURN_VAL(getResultRet, std::nullopt);
    reply.result = static_cast<ResultCode>(result);
    if (reply.result != ResultCode::SUCCESS) {
        return reply;
    }
    bool getSecMessageRet = attributes.GetUint8ArrayValue(Attributes::ATTR_CDA_SA_EXTRA_INFO, reply.secMessage);
    ENSURE_OR_RETURN_VAL(getSecMessageRet, std::nullopt);
    return reply;
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
