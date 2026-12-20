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

#include "host_issue_token_request.h"

#include "iam_check.h"
#include "iam_logger.h"

#include "adapter_manager.h"
#include "companion_manager.h"
#include "companion_pre_issue_token_handler.h"
#include "error_guard.h"
#include "iam_log_tracer.h"
#include "issue_token_message.h"
#include "request_stages.h"
#include "security_agent.h"
#include "singleton_manager.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_HOST_ISSUE_TOKEN_REQUEST

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
HostIssueTokenRequest::HostIssueTokenRequest(const UserKey &hostUserKey, TemplateId templateId,
    uint32_t lockStateAuthTypeValue, const std::vector<uint8_t> &fwkUnlockMessage, const DeviceKey &companionDeviceKey)
    : OutboundRequest(RequestType::HOST_ISSUE_TOKEN_REQUEST, ConnectionMode::BACKGROUND, 0, DEFAULT_REQUEST_TIMEOUT_MS),
      hostUserKey_(hostUserKey),
      fwkUnlockMessage_(fwkUnlockMessage)
{
    templateId_ = templateId;
    SetPeerDeviceKey(companionDeviceKey);
    desc_.SetTemplateId(templateId);
    desc_.SetDeviceId(companionDeviceKey);
    eventCollector_.SetHostUserKey(hostUserKey_);
    eventCollector_.SetCompanionDeviceKey(companionDeviceKey);
    eventCollector_.SetTriggerReason("host device auth type " + std::to_string(lockStateAuthTypeValue) + " success");
    eventCollector_.SetTemplateIdList({ templateId });
}

bool HostIssueTokenRequest::OnStart(ErrorGuard &errorGuard)
{
    if (hostUserKey_.userId != GetUserKeyManager().GetActiveUserId()) {
        IAM_LOGE("%{public}s hostUserId %{public}d mismatch active %{public}d", GetDescription(), hostUserKey_.userId,
            GetUserKeyManager().GetActiveUserId());
        return false;
    }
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

    if (!GetCompanionManager().IsCapabilitySupported(*templateId_, Capability::TOKEN_AUTH)) {
        IAM_LOGE("%{public}s TOKEN_AUTH capability not supported by companion device", GetDescription());
        return false;
    }

    const DeviceKey &companionDeviceKey = companionStatus->companionDeviceStatus.deviceKey;
    bool subscribeAuthMaintainRet = BaseRequest::CheckAndSubscribeAuthMaintainActive(companionDeviceKey,
        SyncDemand::BACKGROUND, [weakSelf = weak_from_this()](const std::vector<DeviceStatus> &deviceStatusList) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandlePeerDeviceStatusChanged(deviceStatusList);
        });
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), subscribeAuthMaintainRet, false);

    if (TryCompleteWithRefreshedToken(*companionStatus, errorGuard)) {
        return true;
    }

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

void HostIssueTokenRequest::OnConnected()
{
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    SendPreIssueToken();
}

void HostIssueTokenRequest::SendPreIssueToken()
{
    ENSURE_OR_RETURN_DESC(GetDescription(), templateId_.has_value());
    HostPreIssueTokenInput input = {};
    input.requestId = GetRequestId();
    input.templateId = *templateId_;
    input.fwkUnlockMessage = fwkUnlockMessage_;
    HostPreIssueTokenOutput output = {};
    ResultCode ret = GetSecurityAgent().HostPreIssueToken(input, output);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s HostPreIssueToken failed ret=%{public}d", GetDescription(), ret);
        CompleteWithError(ret);
        return;
    }
    needCancelIssueToken_ = true;

    bool sendRet = SendPreIssueTokenRequest(output.secMessage);
    if (!sendRet) {
        IAM_LOGE("%{public}s SendPreIssueTokenRequest failed", GetDescription());
        CompleteWithError(ResultCode::COMMUNICATION_ERROR);
        return;
    }
}

bool HostIssueTokenRequest::SendPreIssueTokenRequest(const std::vector<uint8_t> &preIssueTokenRequestSecMessage)
{
    auto hostDeviceKey = BuildHostDeviceKey(hostUserKey_);
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), hostDeviceKey.has_value(), false);
    auto peerDeviceKey = GetPeerDeviceKey();
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), peerDeviceKey.has_value(), false);
    PreIssueTokenRequest requestMsg = { .hostDeviceKey = *hostDeviceKey,
        .companionUserKey = peerDeviceKey->AsUserKey(),
        .secMessage = preIssueTokenRequestSecMessage };
    bool sendRet = SendRequest(MessageType::PRE_ISSUE_TOKEN, HostIssueTokenStages::WAIT_PRE_ISSUE_TOKEN_REPLY,
        requestMsg, &EncodePreIssueTokenRequest, [weakSelf = weak_from_this()](const Attributes &message) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandlePreIssueTokenReply(message);
        });
    if (!sendRet) {
        IAM_LOGE("%{public}s SendMessage failed", GetDescription());
        return false;
    }
    return true;
}

void HostIssueTokenRequest::HandlePreIssueTokenReply(const Attributes &message)
{
    eventCollector_.ExitWait(HostIssueTokenStages::DONE_PRE_ISSUE_TOKEN_REPLY);
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    if (IsFinished()) {
        IAM_LOGI("%{public}s already cancelled/completed, drop late pre issue token", GetDescription());
        return;
    }
    ErrorGuard errorGuard([this](ResultCode resultCode) { CompleteWithError(resultCode); });

    auto replyOpt = DecodePreIssueTokenReply(message);
    ENSURE_OR_RETURN_DESC(GetDescription(), replyOpt.has_value());
    const auto &reply = *replyOpt;
    if (reply.result != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s pre issue token failed result=%{public}d", GetDescription(),
            static_cast<int32_t>(reply.result));
        errorGuard.UpdateErrorCode(reply.result);
        return;
    }

    HostBeginIssueTokenInput input = {};
    input.requestId = GetRequestId();
    input.secureProtocolId = secureProtocolId_;
    input.secMessage = reply.secMessage;
    HostBeginIssueTokenOutput output = {};
    ResultCode ret = GetSecurityAgent().HostBeginIssueToken(input, output);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s HostBeginIssueToken failed ret=%{public}d", GetDescription(), ret);
        errorGuard.UpdateErrorCode(ret);
        return;
    }
    bool sendRet = SendIssueTokenRequest(output.secMessage);
    if (!sendRet) {
        IAM_LOGE("%{public}s SendIssueTokenRequest failed", GetDescription());
        errorGuard.UpdateErrorCode(ResultCode::COMMUNICATION_ERROR);
        return;
    }
    errorGuard.Cancel();
}

bool HostIssueTokenRequest::SendIssueTokenRequest(const std::vector<uint8_t> &issueTokenRequestSecMessage)
{
    auto hostDeviceKey = BuildHostDeviceKey(hostUserKey_);
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), hostDeviceKey.has_value(), false);
    auto peerDeviceKey = GetPeerDeviceKey();
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), peerDeviceKey.has_value(), false);
    IssueTokenRequest requestMsg = { .hostDeviceKey = *hostDeviceKey,
        .companionUserKey = peerDeviceKey->AsUserKey(),
        .secMessage = issueTokenRequestSecMessage };
    bool sendRet = SendRequest(MessageType::ISSUE_TOKEN, HostIssueTokenStages::WAIT_ISSUE_TOKEN_REPLY, requestMsg,
        &EncodeIssueTokenRequest, [weakSelf = weak_from_this()](const Attributes &message) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleIssueTokenReply(message);
        });
    if (!sendRet) {
        IAM_LOGE("%{public}s SendMessage failed", GetDescription());
        return false;
    }
    return true;
}

ResultCode HostIssueTokenRequest::CallHostEndIssueToken(const std::vector<uint8_t> &issueTokenReplySecMessage, Atl &atl)
{
    HostEndIssueTokenInput input = {};
    input.requestId = GetRequestId();
    input.secureProtocolId = secureProtocolId_;
    input.secMessage = issueTokenReplySecMessage;
    HostEndIssueTokenOutput output = {};
    ResultCode ret = GetSecurityAgent().HostEndIssueToken(input, output);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s HostEndIssueToken failed ret=%{public}d", GetDescription(), ret);
        return ret;
    }
    IAM_LOGI("%{public}s HostEndIssueToken success atl=%{public}d", GetDescription(), output.atl);
    atl = output.atl;
    return ResultCode::SUCCESS;
}

void HostIssueTokenRequest::HandleIssueTokenReply(const Attributes &message)
{
    eventCollector_.ExitWait(HostIssueTokenStages::DONE_ISSUE_TOKEN_REPLY);
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    if (IsFinished()) {
        IAM_LOGI("%{public}s already cancelled/completed, drop late issue token", GetDescription());
        return;
    }
    ErrorGuard errorGuard([this](ResultCode resultCode) { CompleteWithError(resultCode); });

    auto replyOpt = DecodeIssueTokenReply(message);
    ENSURE_OR_RETURN_DESC(GetDescription(), replyOpt.has_value());
    const auto &reply = *replyOpt;
    if (reply.result != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s issue token failed result=%{public}d", GetDescription(),
            static_cast<int32_t>(reply.result));
        errorGuard.UpdateErrorCode(reply.result);
        return;
    }
    Atl atl = 0;
    ResultCode ret = CallHostEndIssueToken(reply.secMessage, atl);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s HostEndIssueToken failed ret=%{public}d", GetDescription(), ret);
        errorGuard.UpdateErrorCode(ret);
        return;
    }
    needCancelIssueToken_ = false;
    eventCollector_.SetAtl(atl);
    ENSURE_OR_RETURN_DESC(GetDescription(), templateId_.has_value());
    bool setTokenAuthAtlRet = GetCompanionManager().SetCompanionTokenAuthAtl(*templateId_, atl);
    if (!setTokenAuthAtlRet) {
        IAM_LOGE("%{public}s SetCompanionTokenAuthAtl failed", GetDescription());
        errorGuard.UpdateErrorCode(ResultCode::GENERAL_ERROR);
        return;
    }
    errorGuard.Cancel();
    CompleteWithSuccess();
}

std::weak_ptr<OutboundRequest> HostIssueTokenRequest::GetWeakPtr()
{
    return weak_from_this();
}

bool HostIssueTokenRequest::RequireSyncedDevice() const
{
    return true;
}

bool HostIssueTokenRequest::TryCompleteWithRefreshedToken(const CompanionStatus &companionStatus,
    ErrorGuard &errorGuard)
{
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), templateId_.has_value(), false);
    if (!companionStatus.companionDeviceStatus.isTokenRefreshEnabled || !companionStatus.tokenAuthAtl.has_value()) {
        IAM_LOGI("%{public}s skip token refresh: isTokenRefreshEnabled=%{public}d, hasTokenAuthAtl=%{public}d",
            GetDescription(), companionStatus.companionDeviceStatus.isTokenRefreshEnabled,
            companionStatus.tokenAuthAtl.has_value());
        return false;
    }

    HostRefreshTokenInput input = {};
    input.templateId = *templateId_;
    input.fwkUnlockMessage = fwkUnlockMessage_;
    HostRefreshTokenOutput output = {};
    ResultCode ret = GetSecurityAgent().HostRefreshToken(input, output);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGI("%{public}s HostRefreshToken failed ret=%{public}d", GetDescription(), ret);
        return false;
    }
    if (output.needReissue) {
        IAM_LOGI("%{public}s needs reissue", GetDescription());
        return false;
    }

    IAM_LOGI("%{public}s token still valid (atl=%{public}d), refresh", GetDescription(), output.cachedAtl);
    eventCollector_.SetAtl(output.cachedAtl);
    bool setTokenAuthAtlRet = GetCompanionManager().SetCompanionTokenAuthAtl(*templateId_, output.cachedAtl);
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), setTokenAuthAtlRet, false);
    errorGuard.Cancel();
    CompleteWithSuccess(TOKEN_REFRESH_SUCCESS);
    return true;
}

void HostIssueTokenRequest::HandlePeerDeviceStatusChanged(const std::vector<DeviceStatus> &deviceStatusList)
{
    LogTraceGuard guard;
    if (IsFinished()) {
        IAM_LOGI("%{public}s already cancelled/completed, skip late device-status callback", GetDescription());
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

void HostIssueTokenRequest::CompleteWithError(ResultCode result)
{
    if (!AcquireCompletion()) {
        return;
    }
    IAM_LOGI("%{public}s: issue token request failed, result=%{public}d", GetDescription(), result);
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

void HostIssueTokenRequest::CompleteWithSuccess(ResultCode result)
{
    if (!AcquireCompletion()) {
        return;
    }
    IAM_LOGI("%{public}s complete with success, result=%{public}d", GetDescription(), result);
    ReportAndDestroy(result);
}

uint32_t HostIssueTokenRequest::GetMaxConcurrency() const
{
    return 10; // Spec: max 10 concurrent HostIssueTokenRequest
}

bool HostIssueTokenRequest::CanStart(const std::vector<std::shared_ptr<IRequest>> &prevRequests) const
{
    if (CountSameType(prevRequests) >= GetMaxConcurrency()) {
        return false;
    }
    // Spec: HostIssueTokenRequest cannot run while HostTokenAuthRequest is active on the same device
    for (const auto &req : prevRequests) {
        if (req != nullptr && req->GetRequestType() == RequestType::HOST_TOKEN_AUTH_REQUEST) {
            if (IsSamePeerDevice(*req)) {
                IAM_LOGI("%{public}s: blocked by HostTokenAuth on same device", GetDescription());
                return false;
            }
        }
    }
    return true;
}

bool HostIssueTokenRequest::ShouldCancelOnNewRequest(const IRequest &newRequest) const
{
    // Spec: new HostAddCompanionRequest preempts HostIssueTokenRequest
    if (newRequest.GetRequestType() == RequestType::HOST_ADD_COMPANION_REQUEST) {
        IAM_LOGI("%{public}s: preempted by new HostAddCompanion", GetDescription());
        return true;
    }

    // Spec: new HostIssueTokenRequest to same device preempts existing one
    // Only preempt when both peerDeviceKeys are valid and equal
    if (newRequest.GetRequestType() == RequestType::HOST_ISSUE_TOKEN_REQUEST && IsSamePeerDevice(newRequest)) {
        IAM_LOGI("%{public}s: preempted by new HostIssueToken to same device", GetDescription());
        return true;
    }

    return false;
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
