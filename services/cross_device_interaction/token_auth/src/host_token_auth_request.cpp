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

#include "host_token_auth_request.h"

#include "iam_check.h"
#include "iam_logger.h"

#include "adapter_manager.h"
#include "companion_manager.h"
#include "companion_token_auth_handler.h"
#include "error_guard.h"
#include "iam_log_tracer.h"
#include "request_stages.h"
#include "security_agent.h"
#include "singleton_manager.h"
#include "task_runner_manager.h"
#include "token_auth_message.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_HOST_TOKEN_AUTH_REQUEST

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
HostTokenAuthRequest::HostTokenAuthRequest(const AuthRequestParams &params, const DeviceKey &companionDeviceKey,
    FwkResultCallback &&requestCallback)
    : OutboundRequest(RequestType::HOST_TOKEN_AUTH_REQUEST, ConnectionMode::FOREGROUND, params.scheduleId,
          DEFAULT_REQUEST_TIMEOUT_MS),
      fwkMessage_(params.fwkMessage),
      hostUserKey_ { params.hostUserKey },
      requestCallback_(std::move(requestCallback))
{
    templateId_ = params.templateId;
    isDeviceSelected_ = params.isDeviceSelected;
    SetPeerDeviceKey(companionDeviceKey);
    desc_.SetTemplateId(params.templateId);
    desc_.SetDeviceId(companionDeviceKey);
    eventCollector_.SetHostUserKey(hostUserKey_);
    eventCollector_.SetCompanionDeviceKey(companionDeviceKey);
    eventCollector_.SetScheduleId(params.scheduleId);
    eventCollector_.SetTriggerReason("authIntent " + std::to_string(params.authIntent));
    eventCollector_.SetTemplateIdList({ params.templateId });
    eventCollector_.SetIsDeviceSelected(params.isDeviceSelected);
}

HostTokenAuthRequest::~HostTokenAuthRequest()
{
}

bool HostTokenAuthRequest::OnStart(ErrorGuard &errorGuard)
{
    IAM_LOGI("%{public}s start", GetDescription());
    auto localProfile = GetCrossDeviceCommManager().GetLocalDeviceProfile();
    if (!HasCapability(localProfile.hostCapabilities, Capability::TOKEN_AUTH)) {
        IAM_LOGE("%{public}s TOKEN_AUTH capability not supported by local product", GetDescription());
        errorGuard.UpdateErrorCode(ResultCode::TYPE_NOT_SUPPORT);
        return false;
    }
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), templateId_.has_value(), false);
    auto companionStatus = GetCompanionManager().GetCompanionStatus(*templateId_);
    if (!companionStatus.has_value()) {
        return false;
    }

    if (!companionStatus->tokenAuthAtl.has_value()) {
        IAM_LOGE("%{public}s token auth atl is null, companion not authorized for token auth", GetDescription());
        return false;
    }

    if (!GetCompanionManager().IsCapabilitySupported(*templateId_, Capability::TOKEN_AUTH)) {
        IAM_LOGE("%{public}s TOKEN_AUTH capability not supported by companion device", GetDescription());
        return false;
    }

    const DeviceKey &companionDeviceKey = companionStatus->companionDeviceStatus.deviceKey;
    bool subscribeAuthMaintainRet = BaseRequest::CheckAndSubscribeAuthMaintainActive(companionDeviceKey,
        SyncDemand::FOREGROUND, [weakSelf = weak_from_this()](const std::vector<DeviceStatus> &deviceStatusList) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandlePeerDeviceStatusChanged(deviceStatusList);
        });
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), subscribeAuthMaintainRet, false);

    auto secureProtocolOpt = GetCrossDeviceCommManager().HostGetSecureProtocolId(companionDeviceKey);
    if (!secureProtocolOpt.has_value()) {
        return false;
    }
    secureProtocolId_ = secureProtocolOpt.value();
    if (!OpenConnection()) {
        errorGuard.UpdateErrorCode(ResultCode::COMMUNICATION_ERROR);
        return false;
    }
    eventCollector_.SetConnectionName(GetConnectionName());
    return true;
}

void HostTokenAuthRequest::OnConnected()
{
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    SendTokenAuth();
}

std::weak_ptr<OutboundRequest> HostTokenAuthRequest::GetWeakPtr()
{
    return weak_from_this();
}

void HostTokenAuthRequest::SendTokenAuth()
{
    ErrorGuard errorGuard([this](ResultCode resultCode) { CompleteWithError(resultCode); });

    ENSURE_OR_RETURN_DESC(GetDescription(), templateId_.has_value());
    HostBeginTokenAuthInput input = {};
    input.requestId = GetRequestId();
    input.scheduleId = GetScheduleId();
    input.templateId = *templateId_;
    input.secureProtocolId = secureProtocolId_;
    input.fwkMessage = fwkMessage_;
    input.isDeviceSelected = isDeviceSelected_;
    HostBeginTokenAuthOutput output = {};
    ResultCode ret = GetSecurityAgent().HostBeginTokenAuth(input, output);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s HostBeginTokenAuth failed ret=%{public}d", GetDescription(), ret);
        errorGuard.UpdateErrorCode(ret);
        return;
    }
    needEndTokenAuth_ = true;

    bool sendRet = SendTokenAuthRequest(output.secMessage);
    if (!sendRet) {
        IAM_LOGE("%{public}s SendTokenAuthRequest failed", GetDescription());
        errorGuard.UpdateErrorCode(ResultCode::COMMUNICATION_ERROR);
        return;
    }
    errorGuard.Cancel();
}

bool HostTokenAuthRequest::SendTokenAuthRequest(const std::vector<uint8_t> &tokenAuthRequestSecMessage)
{
    auto hostDeviceKey = BuildHostDeviceKey(hostUserKey_);
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), hostDeviceKey.has_value(), false);
    auto peerDeviceKey = GetPeerDeviceKey();
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), peerDeviceKey.has_value(), false);
    TokenAuthRequest requestMsg = { .hostDeviceKey = *hostDeviceKey,
        .companionUserKey = peerDeviceKey->AsUserKey(),
        .secMessage = tokenAuthRequestSecMessage };
    bool sendRet = SendRequest(MessageType::TOKEN_AUTH, HostTokenAuthStages::WAIT_TOKEN_AUTH_REPLY, requestMsg,
        &EncodeTokenAuthRequest, [weakSelf = weak_from_this()](const Attributes &reply) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleTokenAuthReply(reply);
        });
    if (!sendRet) {
        IAM_LOGE("%{public}s SendMessage failed", GetDescription());
        return false;
    }
    return true;
}

void HostTokenAuthRequest::HandleTokenAuthReply(const Attributes &reply)
{
    eventCollector_.ExitWait(HostTokenAuthStages::DONE_TOKEN_AUTH_REPLY);
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    if (IsFinished()) {
        IAM_LOGI("%{public}s already cancelled/completed, drop late token auth", GetDescription());
        return;
    }
    ErrorGuard errorGuard([this](ResultCode resultCode) { CompleteWithError(resultCode); });

    ENSURE_OR_RETURN_DESC(GetDescription(), templateId_.has_value());
    auto replyOpt = DecodeTokenAuthReply(reply);
    if (!replyOpt.has_value()) {
        IAM_LOGE("%{public}s decode reply failed", GetDescription());
        return;
    }
    const auto &replyMsg = *replyOpt;
    if (replyMsg.result != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s companion token auth failed result=%{public}d", GetDescription(),
            static_cast<int32_t>(replyMsg.result));
        if (replyMsg.result == ResultCode::TOKEN_NOT_FOUND) {
            IAM_LOGI("%{public}s token not found, revoke token", GetDescription());
            bool ok = GetCompanionManager().SetCompanionTokenAuthAtl(*templateId_, std::nullopt);
            if (!ok) {
                IAM_LOGE("%{public}s SetCompanionTokenAuthAtl failed", GetDescription());
            }
        }
        errorGuard.UpdateErrorCode(replyMsg.result);
        return;
    }

    std::vector<uint8_t> tokenAuthReplySecMessage = replyMsg.secMessage;
    std::vector<uint8_t> fwkResultMessage = {};
    ResultCode endTokenAuthRet = CallHostEndTokenAuth(tokenAuthReplySecMessage, fwkResultMessage);
    if (endTokenAuthRet != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s CallHostEndTokenAuth failed ret=%{public}d", GetDescription(), endTokenAuthRet);
        if (endTokenAuthRet == ResultCode::TOKEN_VERIFY_FAILED) {
            IAM_LOGI("%{public}s token verify failed, set companion atl null", GetDescription());
            bool ok = GetCompanionManager().SetCompanionTokenAuthAtl(*templateId_, std::nullopt);
            if (!ok) {
                IAM_LOGE("%{public}s SetCompanionTokenAuthAtl failed", GetDescription());
            }
        }
        errorGuard.UpdateErrorCode(endTokenAuthRet);
        return;
    }
    needEndTokenAuth_ = false;
    errorGuard.Cancel();
    CompleteWithSuccess(fwkResultMessage);
}

ResultCode HostTokenAuthRequest::CallHostEndTokenAuth(const std::vector<uint8_t> &tokenAuthReplySecMessage,
    std::vector<uint8_t> &outFwkResultMessage)
{
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), templateId_.has_value(), ResultCode::GENERAL_ERROR);
    HostEndTokenAuthInput input = {};
    input.requestId = GetRequestId();
    input.templateId = *templateId_;
    input.secureProtocolId = secureProtocolId_;
    input.secMessage = tokenAuthReplySecMessage;

    HostEndTokenAuthOutput output = {};
    ResultCode ret = GetSecurityAgent().HostEndTokenAuth(input, output);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s HostEndTokenAuth failed ret=%{public}d", GetDescription(), ret);
        return ret;
    }
    outFwkResultMessage.swap(output.fwkResultMessage);
    return ResultCode::SUCCESS;
}

void HostTokenAuthRequest::InvokeCallback(ResultCode result, const std::vector<uint8_t> &fwkResultMessage)
{
    BaseRequest::InvokeCallback(result, fwkResultMessage, requestCallback_);
}

void HostTokenAuthRequest::CompleteWithError(ResultCode result)
{
    if (!AcquireCompletion()) {
        return;
    }
    IAM_LOGI("%{public}s: token auth request failed, result=%{public}d", GetDescription(), result);
    if (needEndTokenAuth_) {
        ResultCode cancelRet = GetSecurityAgent().CancelRequest({ GetRequestId() });
        if (cancelRet != ResultCode::SUCCESS) {
            IAM_LOGE("%{public}s CancelRequest failed ret=%{public}d", GetDescription(), cancelRet);
        }
        needEndTokenAuth_ = false;
    }
    InvokeCallback(result, {});
    ReportAndDestroy(result);
}

void HostTokenAuthRequest::CompleteWithSuccess(const std::vector<uint8_t> &fwkResultMessage)
{
    if (!AcquireCompletion()) {
        return;
    }
    IAM_LOGI("%{public}s complete with success", GetDescription());
    InvokeCallback(ResultCode::SUCCESS, fwkResultMessage);
    ReportAndDestroy(ResultCode::SUCCESS);
}

uint32_t HostTokenAuthRequest::GetMaxConcurrency() const
{
    return 10; // Spec: max 10 concurrent HostTokenAuthRequest
}

bool HostTokenAuthRequest::CanStart(const std::vector<std::shared_ptr<IRequest>> &prevRequests) const
{
    if (CountSameType(prevRequests) >= GetMaxConcurrency()) {
        return false;
    }
    // Spec: HostTokenAuthRequest cannot run while HostIssueTokenRequest is active on the same device
    for (const auto &req : prevRequests) {
        if (req != nullptr && req->GetRequestType() == RequestType::HOST_ISSUE_TOKEN_REQUEST) {
            if (IsSamePeerDevice(*req)) {
                IAM_LOGI("%{public}s: blocked by HostIssueToken on same device", GetDescription());
                return false;
            }
        }
    }
    return true;
}

bool HostTokenAuthRequest::ShouldCancelOnNewRequest(const IRequest &newRequest) const
{
    // Spec: new HostTokenAuthRequest to same peer device preempts existing one
    // Only preempt when both peerDeviceKeys are valid and equal
    if (newRequest.GetRequestType() == RequestType::HOST_TOKEN_AUTH_REQUEST && IsSamePeerDevice(newRequest)) {
        IAM_LOGI("%{public}s: preempted by new HostTokenAuth to same device", GetDescription());
        return true;
    }

    return false;
}

void HostTokenAuthRequest::HandlePeerDeviceStatusChanged(const std::vector<DeviceStatus> &deviceStatusList)
{
    LogTraceGuard guard;
    if (IsFinished()) {
        return;
    }
    auto peerDeviceKey = GetPeerDeviceKey();
    ENSURE_OR_RETURN_DESC(GetDescription(), peerDeviceKey.has_value());
    for (const auto &status : deviceStatusList) {
        if (status.deviceKey != *peerDeviceKey) {
            continue;
        }
        if (!status.isAuthMaintainActive.value_or(true)) {
            IAM_LOGE("%{public}s companion device left auth maintain state", GetDescription());
            CompleteWithError(ResultCode::GENERAL_ERROR);
        }
        return;
    }
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
