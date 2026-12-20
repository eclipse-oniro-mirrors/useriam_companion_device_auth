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

#include "companion_issue_token_request.h"

#include <utility>

#include "iam_check.h"
#include "iam_logger.h"

#include "adapter_manager.h"
#include "binding_signature_message.h"
#include "common_message.h"
#include "error_guard.h"
#include "host_binding_manager.h"
#include "iam_log_tracer.h"
#include "issue_token_message.h"
#include "request_stages.h"
#include "security_agent.h"
#include "singleton_manager.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_COMPANION_ISSUE_TOKEN_REQUEST

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
CompanionIssueTokenRequest::CompanionIssueTokenRequest(const std::string &connectionName, const Attributes &request,
    OnMessageReply &&replyCallback, const DeviceKey &hostDeviceKey)
    : InboundRequest(RequestType::COMPANION_ISSUE_TOKEN_REQUEST, connectionName, hostDeviceKey),
      request_(request),
      currentReply_(std::move(replyCallback))
{
}

bool CompanionIssueTokenRequest::OnStart(ErrorGuard &errorGuard)
{
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    auto localProfile = GetCrossDeviceCommManager().GetLocalDeviceProfile();
    if (!HasCapability(localProfile.companionCapabilities, Capability::TOKEN_AUTH)) {
        IAM_LOGE("%{public}s TOKEN_AUTH capability not supported by local product", GetDescription());
        errorGuard.UpdateErrorCode(ResultCode::TYPE_NOT_SUPPORT);
        return false;
    }
    if (!GetCrossDeviceCommManager().IsAuthMaintainActive()) {
        IAM_LOGE("%{public}s local auth maintain inactive", GetDescription());
        return false;
    }
    localDeviceStatusSubscription_ =
        GetCrossDeviceCommManager().SubscribeIsAuthMaintainActive([weakSelf = weak_from_this()](bool isActive) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleAuthMaintainActiveChanged(isActive);
        });
    if (localDeviceStatusSubscription_ == nullptr) {
        IAM_LOGE("%{public}s failed to subscribe auth maintain active", GetDescription());
        return false;
    }

    std::vector<uint8_t> preIssueTokenReplySecMessage;
    bool preIssueTokenRet = CompanionPreIssueToken(preIssueTokenReplySecMessage);
    if (!preIssueTokenRet) {
        IAM_LOGE("%{public}s CompanionPreIssueToken failed", GetDescription());
        return false;
    }

    issueTokenSubscription_ =
        GetCrossDeviceCommManager().SubscribeMessage(GetConnectionName(), MessageType::ISSUE_TOKEN,
            [weakSelf = weak_from_this()](const Attributes &request, OnMessageReply &onMessageReply) {
                auto self = weakSelf.lock();
                ENSURE_OR_RETURN(self != nullptr);
                self->HandleIssueTokenMessage(request, onMessageReply);
            });
    if (issueTokenSubscription_ == nullptr) {
        IAM_LOGE("%{public}s subscribe issue token failed", GetDescription());
        errorGuard.UpdateErrorCode(ResultCode::COMMUNICATION_ERROR);
        return false;
    }

    SendPreIssueTokenReply(ResultCode::SUCCESS, preIssueTokenReplySecMessage);
    eventCollector_.EnterWait(CompanionIssueTokenStages::WAIT_ISSUE_TOKEN);
    errorGuard.Cancel();
    return true;
}

bool CompanionIssueTokenRequest::CompanionPreIssueToken(std::vector<uint8_t> &preIssueTokenReplySecMessage)
{
    IAM_LOGI("%{public}s start", GetDescription());
    auto preIssueTokenRequestOpt = DecodePreIssueTokenRequest(request_);
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), preIssueTokenRequestOpt.has_value(), false);
    const auto &preIssueTokenRequest = *preIssueTokenRequestOpt;
    if (preIssueTokenRequest.hostDeviceKey != PeerDeviceKey()) {
        IAM_LOGE("%{public}s host device key mismatch", GetDescription());
        return false;
    }
    companionUserKey_ = preIssueTokenRequest.companionUserKey;

    auto localDeviceKey = GetCrossDeviceCommManager().GetLocalDeviceKeyByConnectionName(GetConnectionName());
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), localDeviceKey.has_value(), false);
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), companionUserKey_.userId == localDeviceKey->deviceUserId, false);
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), companionUserKey_.subProfileId == localDeviceKey->deviceSubProfileId,
        false);

    preIssueTokenRequestSecMessage_ = preIssueTokenRequest.secMessage;

    eventCollector_.SetHostDeviceKey(PeerDeviceKey());
    eventCollector_.SetCompanionUserKey(companionUserKey_);
    eventCollector_.SetConnectionName(GetConnectionName());

    SecureProtocolId secureProtocolId = QuerySecureProtocolId();
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), secureProtocolId != SecureProtocolId::INVALID, false);
    secureProtocolId_ = secureProtocolId;

    auto bindingIdOpt = QueryBindingIdFromHostBinding();
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), bindingIdOpt.has_value(), false);
    bindingId_ = *bindingIdOpt;
    desc_.SetBindingId(bindingId_);
    eventCollector_.SetBindingId(bindingId_);

    return CallCompanionPreIssueToken(preIssueTokenRequest.bindingSignatureProof.value_or(BindingSignatureProof {}),
        preIssueTokenReplySecMessage);
}

SecureProtocolId CompanionIssueTokenRequest::QuerySecureProtocolId()
{
    return GetCrossDeviceCommManager().CompanionGetSecureProtocolId();
}

std::optional<BindingId> CompanionIssueTokenRequest::QueryBindingIdFromHostBinding()
{
    auto hostBindingStatus = GetHostBindingManager().GetHostBindingStatus(companionUserKey_, PeerDeviceKey());
    if (!hostBindingStatus.has_value()) {
        IAM_LOGE("%{public}s GetHostBindingStatus failed", GetDescription());
        return std::nullopt;
    }
    return hostBindingStatus->bindingId;
}

bool CompanionIssueTokenRequest::CallCompanionPreIssueToken(const BindingSignatureProof &bindingSignatureProof,
    std::vector<uint8_t> &preIssueTokenReplySecMessage)
{
    auto input = BuildCompanionPreIssueTokenInput(bindingSignatureProof);
    CompanionPreIssueTokenOutput output = {};
    ResultCode ret = GetSecurityAgent().CompanionPreIssueToken(input, output);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s CompanionPreIssueToken failed ret=%{public}d", GetDescription(), ret);
        return false;
    }
    needCancelIssueToken_ = true;
    preIssueTokenReplySecMessage = output.secMessage;
    return true;
}

CompanionPreIssueTokenInput CompanionIssueTokenRequest::BuildCompanionPreIssueTokenInput(
    const BindingSignatureProof &bindingSignatureProof) const
{
    CompanionPreIssueTokenInput input = {};
    input.requestId = GetRequestId();
    input.bindingId = bindingId_;
    input.secureProtocolId = secureProtocolId_;
    input.secMessage = preIssueTokenRequestSecMessage_;
    input.bindingSignatureProof = bindingSignatureProof;
    return input;
}

void CompanionIssueTokenRequest::SendPreIssueTokenReply(ResultCode result,
    const std::vector<uint8_t> &preIssueTokenReplySecMessage)
{
    ENSURE_OR_RETURN_DESC(GetDescription(), currentReply_ != nullptr);

    Attributes reply = {};
    PreIssueTokenReply replyMsg = { .result = result, .secMessage = preIssueTokenReplySecMessage };
    EncodePreIssueTokenReply(replyMsg, reply);

    currentReply_(reply);
    currentReply_ = nullptr;
}

void CompanionIssueTokenRequest::HandleIssueTokenMessage(const Attributes &request, OnMessageReply &onMessageReply)
{
    eventCollector_.ExitWait(CompanionIssueTokenStages::DONE_ISSUE_TOKEN);
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    ENSURE_OR_RETURN_DESC(GetDescription(), onMessageReply != nullptr);
    if (IsFinished()) {
        IAM_LOGI("%{public}s already cancelled/completed, drop late message", GetDescription());
        return;
    }
    currentReply_ = std::move(onMessageReply);
    ErrorGuard errorGuard([this](ResultCode code) { CompleteWithError(code); });

    auto issueRequestOpt = DecodeIssueTokenRequest(request);
    ENSURE_OR_RETURN_DESC(GetDescription(), issueRequestOpt.has_value());
    const auto &issueRequest = *issueRequestOpt;

    std::vector<uint8_t> issueTokenReplySecMessage;
    ResultCode ret =
        CallCompanionProcessIssueToken(issueRequest.bindingSignatureProof.value_or(BindingSignatureProof {}),
            issueRequest.secMessage, issueTokenReplySecMessage);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s CallCompanionProcessIssueToken failed", GetDescription());
        errorGuard.UpdateErrorCode(ret);
        return;
    }

    IssueTokenReply replyMsg = { .result = ResultCode::SUCCESS, .secMessage = issueTokenReplySecMessage };
    Attributes reply;
    EncodeIssueTokenReply(replyMsg, reply);
    ENSURE_OR_RETURN_DESC(GetDescription(), currentReply_ != nullptr);
    currentReply_(reply);
    currentReply_ = nullptr;
    errorGuard.Cancel();
    CompleteWithSuccess();
}

ResultCode CompanionIssueTokenRequest::CallCompanionProcessIssueToken(
    const BindingSignatureProof &bindingSignatureProof, const std::vector<uint8_t> &issueTokenRequestSecMessage,
    std::vector<uint8_t> &issueTokenReplySecMessage)
{
    IAM_LOGI("%{public}s start", GetDescription());
    CompanionProcessIssueTokenInput input = { .requestId = GetRequestId(),
        .bindingId = bindingId_,
        .secureProtocolId = secureProtocolId_,
        .secMessage = issueTokenRequestSecMessage,
        .bindingSignatureProof = bindingSignatureProof };

    CompanionProcessIssueTokenOutput output = {};
    ResultCode ret = GetSecurityAgent().CompanionProcessIssueToken(input, output);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s CompanionProcessIssueToken failed ret=%{public}d", GetDescription(), ret);
        return ret;
    }
    needCancelIssueToken_ = false;

    eventCollector_.SetAtl(output.atl);
    issueTokenReplySecMessage.swap(output.secMessage);
    bool setTokenValidRet = GetHostBindingManager().SetHostBindingTokenValid(bindingId_, true);
    if (!setTokenValidRet) {
        IAM_LOGE("%{public}s SetHostBindingTokenValid failed", GetDescription());
        return ResultCode::GENERAL_ERROR;
    }
    return ResultCode::SUCCESS;
}

std::weak_ptr<InboundRequest> CompanionIssueTokenRequest::GetWeakPtr()
{
    return weak_from_this();
}

void CompanionIssueTokenRequest::CompleteWithError(ResultCode result)
{
    if (!AcquireCompletion()) {
        return;
    }
    IAM_LOGI("%{public}s: issue token request failed, result=%{public}d", GetDescription(), result);
    NotifyFailure(result, currentReply_, "issue token failed before completion");
    localDeviceStatusSubscription_.reset();
    if (needCancelIssueToken_) {
        CancelRequestInput input = { GetRequestId() };
        ResultCode ret = GetSecurityAgent().CancelRequest(input);
        if (ret != ResultCode::SUCCESS) {
            IAM_LOGE("%{public}s CancelRequest failed ret=%{public}d", GetDescription(), ret);
        }
        needCancelIssueToken_ = false;
    }
    ReportAndDestroy(result);
}

void CompanionIssueTokenRequest::CompleteWithSuccess()
{
    if (!AcquireCompletion()) {
        return;
    }
    IAM_LOGI("%{public}s: issue token request completed successfully", GetDescription());
    localDeviceStatusSubscription_.reset();
    ReportAndDestroy(ResultCode::SUCCESS);
}

uint32_t CompanionIssueTokenRequest::GetMaxConcurrency() const
{
    return 10; // Spec: max 10 concurrent CompanionIssueTokenRequest
}

bool CompanionIssueTokenRequest::ShouldCancelOnNewRequest(const IRequest &newRequest) const
{
    // Spec: new CompanionIssueTokenRequest to same device preempts existing one
    if (newRequest.GetRequestType() == RequestType::COMPANION_ISSUE_TOKEN_REQUEST && IsSamePeerDevice(newRequest)) {
        IAM_LOGI("%{public}s: preempted by new CompanionIssueToken to same device", GetDescription());
        return true;
    }

    return false;
}

void CompanionIssueTokenRequest::HandleAuthMaintainActiveChanged(bool isActive)
{
    LogTraceGuard guard;
    if (isActive) {
        return;
    }
    IAM_LOGE("%{public}s local auth maintain inactive, cancel request", GetDescription());
    // host may already hold PreIssueTokenReply(SUCCESS) and be waiting for ISSUE_TOKEN; Cancel() marks the request
    // cancelled (late ISSUE_TOKEN is then dropped) and emits REQUEST_ABORTED so the host can abort promptly.
    Cancel(ResultCode::GENERAL_ERROR);
}

void CompanionIssueTokenRequest::Destroy()
{
    issueTokenSubscription_.reset();
    localDeviceStatusSubscription_.reset();
    InboundRequest::Destroy();
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
