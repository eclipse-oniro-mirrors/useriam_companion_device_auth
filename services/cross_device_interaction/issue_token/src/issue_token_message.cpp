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

#include "issue_token_message.h"

#include <optional>

#include "iam_check.h"
#include "iam_logger.h"

#include "common_message.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_ISSUE_TOKEN_MESSAGE

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
void EncodePreIssueTokenRequest(const PreIssueTokenRequest &request, Attributes &attributes)
{
    EncodeHostDeviceKey(request.hostDeviceKey, attributes);
    EncodeCompanionUserKey(request.companionUserKey, attributes);
    attributes.SetUint8ArrayValue(Attributes::ATTR_CDA_SA_EXTRA_INFO, request.secMessage);
}

std::optional<PreIssueTokenRequest> DecodePreIssueTokenRequest(const Attributes &attributes)
{
    auto hostKeyOpt = DecodeHostDeviceKey(attributes);
    ENSURE_OR_RETURN_VAL(hostKeyOpt.has_value(), std::nullopt);

    PreIssueTokenRequest request {};
    request.hostDeviceKey = *hostKeyOpt;
    auto companionUserKeyOpt = DecodeCompanionUserKey(attributes);
    ENSURE_OR_RETURN_VAL(companionUserKeyOpt.has_value(), std::nullopt);
    request.companionUserKey = *companionUserKeyOpt;
    bool getSecMessageRet = attributes.GetUint8ArrayValue(Attributes::ATTR_CDA_SA_EXTRA_INFO, request.secMessage);
    ENSURE_OR_RETURN_VAL(getSecMessageRet, std::nullopt);
    if (HasBindingSignatureAttributes(attributes)) {
        auto bindingSignatureProofOpt = DecodeBindingSignatureAttributes(attributes);
        ENSURE_OR_RETURN_VAL(bindingSignatureProofOpt.has_value(), std::nullopt);
        request.bindingSignatureProof = *bindingSignatureProofOpt;
    }
    return request;
}

void EncodePreIssueTokenReply(const PreIssueTokenReply &reply, Attributes &attributes)
{
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_RESULT, static_cast<int32_t>(reply.result));
    if (reply.result != ResultCode::SUCCESS) {
        return;
    }
    attributes.SetUint8ArrayValue(Attributes::ATTR_CDA_SA_EXTRA_INFO, reply.secMessage);
}

std::optional<PreIssueTokenReply> DecodePreIssueTokenReply(const Attributes &attributes)
{
    int32_t result = 0;
    bool getResultRet = attributes.GetInt32Value(Attributes::ATTR_CDA_SA_RESULT, result);
    ENSURE_OR_RETURN_VAL(getResultRet, std::nullopt);

    PreIssueTokenReply reply {};
    reply.result = static_cast<ResultCode>(result);
    if (reply.result != ResultCode::SUCCESS) {
        return reply;
    }
    bool getSecMessageRet = attributes.GetUint8ArrayValue(Attributes::ATTR_CDA_SA_EXTRA_INFO, reply.secMessage);
    ENSURE_OR_RETURN_VAL(getSecMessageRet, std::nullopt);
    return reply;
}

void EncodeIssueTokenRequest(const IssueTokenRequest &request, Attributes &attributes)
{
    EncodeHostDeviceKey(request.hostDeviceKey, attributes);
    EncodeCompanionUserKey(request.companionUserKey, attributes);
    attributes.SetUint8ArrayValue(Attributes::ATTR_CDA_SA_EXTRA_INFO, request.secMessage);
}

std::optional<IssueTokenRequest> DecodeIssueTokenRequest(const Attributes &attributes)
{
    auto hostKeyOpt = DecodeHostDeviceKey(attributes);
    ENSURE_OR_RETURN_VAL(hostKeyOpt.has_value(), std::nullopt);

    IssueTokenRequest request {};
    request.hostDeviceKey = *hostKeyOpt;
    auto companionUserKeyOpt = DecodeCompanionUserKey(attributes);
    ENSURE_OR_RETURN_VAL(companionUserKeyOpt.has_value(), std::nullopt);
    request.companionUserKey = *companionUserKeyOpt;
    bool getSecMessageRet = attributes.GetUint8ArrayValue(Attributes::ATTR_CDA_SA_EXTRA_INFO, request.secMessage);
    ENSURE_OR_RETURN_VAL(getSecMessageRet, std::nullopt);
    if (HasBindingSignatureAttributes(attributes)) {
        auto bindingSignatureProofOpt = DecodeBindingSignatureAttributes(attributes);
        ENSURE_OR_RETURN_VAL(bindingSignatureProofOpt.has_value(), std::nullopt);
        request.bindingSignatureProof = *bindingSignatureProofOpt;
    }
    return request;
}

void EncodeIssueTokenReply(const IssueTokenReply &reply, Attributes &attributes)
{
    attributes.SetInt32Value(Attributes::ATTR_CDA_SA_RESULT, static_cast<int32_t>(reply.result));
    if (reply.result != ResultCode::SUCCESS) {
        return;
    }
    attributes.SetUint8ArrayValue(Attributes::ATTR_CDA_SA_EXTRA_INFO, reply.secMessage);
}

std::optional<IssueTokenReply> DecodeIssueTokenReply(const Attributes &attributes)
{
    int32_t result = 0;
    bool getResultRet = attributes.GetInt32Value(Attributes::ATTR_CDA_SA_RESULT, result);
    ENSURE_OR_RETURN_VAL(getResultRet, std::nullopt);

    IssueTokenReply reply {};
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
