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

#include "companion_obtain_token_request.h"

#include <optional>

#include "iam_check.h"
#include "iam_logger.h"

#include "adapter_manager.h"
#include "error_guard.h"
#include "host_binding_manager.h"
#include "iam_log_tracer.h"
#include "obtain_token_message.h"
#include "request_stages.h"
#include "security_agent.h"
#include "singleton_manager.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_COMPANION_OBTAIN_TOKEN_REQUEST

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
CompanionObtainTokenRequest::CompanionObtainTokenRequest(const DeviceKey &hostDeviceKey,
    uint32_t lockStateAuthTypeValue, const std::vector<uint8_t> &fwkUnlockMessage)
    : OutboundRequest(RequestType::COMPANION_OBTAIN_TOKEN_REQUEST, ConnectionMode::BACKGROUND, 0,
          DEFAULT_REQUEST_TIMEOUT_MS),
      fwkUnlockMessage_(fwkUnlockMessage)
{
    SetPeerDeviceKey(hostDeviceKey);
    eventCollector_.SetHostDeviceKey(hostDeviceKey);
    eventCollector_.SetTriggerReason(
        "companion device auth type " + std::to_string(lockStateAuthTypeValue) + " success");
}

bool CompanionObtainTokenRequest::OnStart(ErrorGuard &errorGuard)
{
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

    if (!ProceedWithConnection()) {
        errorGuard.UpdateErrorCode(ResultCode::COMMUNICATION_ERROR);
        return false;
    }
    return true;
}

bool CompanionObtainTokenRequest::ProceedWithConnection()
{
    if (!OpenConnection()) {
        IAM_LOGE("%{public}s OpenConnection failed", GetDescription());
        return false;
    }
    eventCollector_.SetConnectionName(GetConnectionName());
    return true;
}

void CompanionObtainTokenRequest::OnConnected()
{
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    ErrorGuard errorGuard([this](ResultCode result) { CompleteWithError(result); });

    auto localDeviceKeyOpt = GetCrossDeviceCommManager().GetLocalDeviceKeyByConnectionName(GetConnectionName());
    ENSURE_OR_RETURN_DESC(GetDescription(), localDeviceKeyOpt.has_value());
    int32_t foregroundSubProfileId = GetUserKeyManager().GetForegroundSubProfileId(localDeviceKeyOpt->deviceUserId);
    ENSURE_OR_RETURN_DESC(GetDescription(), localDeviceKeyOpt->deviceSubProfileId == foregroundSubProfileId);

    companionDeviceKey_ = localDeviceKeyOpt.value();
    secureProtocolId_ = GetCrossDeviceCommManager().CompanionGetSecureProtocolId();
    ENSURE_OR_RETURN_DESC(GetDescription(), secureProtocolId_ != SecureProtocolId::INVALID);
    eventCollector_.SetCompanionUserKey(companionDeviceKey_.AsUserKey());

    bool ret = SendPreObtainTokenRequest();
    if (!ret) {
        IAM_LOGE("%{public}s SendPreObtainTokenRequest failed", GetDescription());
        errorGuard.UpdateErrorCode(ResultCode::COMMUNICATION_ERROR);
        return;
    }
    errorGuard.Cancel();
}

bool CompanionObtainTokenRequest::SendPreObtainTokenRequest()
{
    auto peerDeviceKey = GetPeerDeviceKey();
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), peerDeviceKey.has_value(), false);
    PreObtainTokenRequest preObtainTokenRequest = {
        .hostUserKey = peerDeviceKey.value().AsUserKey(),
        .companionDeviceKey = companionDeviceKey_,
        .secMessage = {},
    };
    bool sendRet = SendRequest(MessageType::PRE_OBTAIN_TOKEN, CompanionObtainTokenStages::WAIT_PRE_OBTAIN_TOKEN_REPLY,
        preObtainTokenRequest, &EncodePreObtainTokenRequest, [weakSelf = weak_from_this()](const Attributes &reply) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandlePreObtainTokenReply(reply);
        });
    if (!sendRet) {
        IAM_LOGE("%{public}s SendMessage failed", GetDescription());
        return false;
    }
    return true;
}

void CompanionObtainTokenRequest::HandlePreObtainTokenReply(const Attributes &reply)
{
    eventCollector_.ExitWait(CompanionObtainTokenStages::DONE_PRE_OBTAIN_TOKEN_REPLY);
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    if (IsFinished()) {
        IAM_LOGI("%{public}s already cancelled/completed, drop late pre obtain token", GetDescription());
        return;
    }
    ErrorGuard errorGuard([this](ResultCode result) { CompleteWithError(result); });

    auto preObtainTokenReplyOpt = DecodePreObtainTokenReply(reply);
    ENSURE_OR_RETURN_DESC(GetDescription(), preObtainTokenReplyOpt.has_value());
    const auto &preObtainTokenReply = *preObtainTokenReplyOpt;

    ResultCode result = preObtainTokenReply.result;
    if (result != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s get result=%{public}d", GetDescription(),
            static_cast<int32_t>(preObtainTokenReply.result));
        errorGuard.UpdateErrorCode(result);
        return;
    }

    ResultCode ret = SendObtainToken(preObtainTokenReply.secMessage);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s CompanionBeginObtainToken failed", GetDescription());
        errorGuard.UpdateErrorCode(ret);
        return;
    }
    errorGuard.Cancel();
}

std::optional<BindingId> CompanionObtainTokenRequest::QueryBindingIdFromHostBinding()
{
    auto peerDeviceKey = GetPeerDeviceKey();
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), peerDeviceKey.has_value(), std::nullopt);
    auto hostBindingStatus =
        GetHostBindingManager().GetHostBindingStatus(companionDeviceKey_.AsUserKey(), peerDeviceKey.value());
    if (!hostBindingStatus.has_value()) {
        IAM_LOGE("%{public}s GetHostBindingStatus failed", GetDescription());
        return std::nullopt;
    }
    return hostBindingStatus->bindingId;
}

bool CompanionObtainTokenRequest::GetBindingIdFromHostBindingStatus()
{
    auto bindingIdOpt = QueryBindingIdFromHostBinding();
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), bindingIdOpt.has_value(), false);
    bindingId_ = *bindingIdOpt;
    desc_.SetBindingId(bindingId_);
    eventCollector_.SetBindingId(bindingId_);
    return true;
}

CompanionBeginObtainTokenInput CompanionObtainTokenRequest::BuildCompanionBeginObtainTokenInput(
    const std::vector<uint8_t> &preObtainTokenReplySecMessage) const
{
    CompanionBeginObtainTokenInput input = {};
    input.requestId = GetRequestId();
    input.bindingId = bindingId_;
    input.fwkUnlockMessage = fwkUnlockMessage_;
    input.secureProtocolId = secureProtocolId_;
    input.secMessage = preObtainTokenReplySecMessage;
    return input;
}

ResultCode CompanionObtainTokenRequest::SendObtainToken(const std::vector<uint8_t> &preObtainTokenReplySecMessage)
{
    if (!GetBindingIdFromHostBindingStatus()) {
        return ResultCode::GENERAL_ERROR;
    }

    auto input = BuildCompanionBeginObtainTokenInput(preObtainTokenReplySecMessage);
    CompanionBeginObtainTokenOutput output = {};
    ResultCode ret = GetSecurityAgent().CompanionBeginObtainToken(input, output);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s CompanionBeginObtainToken failed ret=%{public}d", GetDescription(), ret);
        return ret;
    }

    eventCollector_.SetAtl(output.atl);

    needCancelObtainToken_ = true;
    if (!SendObtainTokenRequest(output.secMessage, output.atl)) {
        return ResultCode::COMMUNICATION_ERROR;
    }
    return ResultCode::SUCCESS;
}

bool CompanionObtainTokenRequest::SendObtainTokenRequest(const std::vector<uint8_t> &obtainTokenRequestSecMessage,
    Atl atl)
{
    auto peerDeviceKey = GetPeerDeviceKey();
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), peerDeviceKey.has_value(), false);
    ObtainTokenRequest obtainRequest = {
        .hostUserKey = peerDeviceKey.value().AsUserKey(),
        .secMessage = obtainTokenRequestSecMessage,
        .companionDeviceKey = companionDeviceKey_,
        .atl = atl,
    };
    bool sendRet = SendRequest(MessageType::OBTAIN_TOKEN, CompanionObtainTokenStages::WAIT_OBTAIN_TOKEN_REPLY,
        obtainRequest, &EncodeObtainTokenRequest, [weakSelf = weak_from_this()](const Attributes &reply) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleObtainTokenReply(reply);
        });
    if (!sendRet) {
        IAM_LOGE("%{public}s SendMessage failed", GetDescription());
        return false;
    }
    return true;
}

void CompanionObtainTokenRequest::HandleObtainTokenReply(const Attributes &reply)
{
    eventCollector_.ExitWait(CompanionObtainTokenStages::DONE_OBTAIN_TOKEN_REPLY);
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    if (IsFinished()) {
        IAM_LOGI("%{public}s already cancelled/completed, drop late obtain token", GetDescription());
        return;
    }
    ErrorGuard errorGuard([this](ResultCode result) { CompleteWithError(result); });

    auto obtainTokenReplyOpt = DecodeObtainTokenReply(reply);
    ENSURE_OR_RETURN_DESC(GetDescription(), obtainTokenReplyOpt.has_value());
    const auto &obtainTokenReply = *obtainTokenReplyOpt;

    ResultCode result = obtainTokenReply.result;
    if (result != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s get result=%{public}d", GetDescription(), static_cast<int32_t>(obtainTokenReply.result));
        errorGuard.UpdateErrorCode(result);
        return;
    }

    ResultCode ret = CompanionEndObtainToken(obtainTokenReply);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s CompanionEndObtainToken failed", GetDescription());
        errorGuard.UpdateErrorCode(ret);
        return;
    }
    needCancelObtainToken_ = false;
    errorGuard.Cancel();
    CompleteWithSuccess();
}

ResultCode CompanionObtainTokenRequest::CompanionEndObtainToken(const ObtainTokenReply &obtainTokenReply)
{
    CompanionEndObtainTokenInput input = {};
    input.requestId = GetRequestId();
    input.secureProtocolId = secureProtocolId_;
    input.secMessage = obtainTokenReply.secMessage;
    ResultCode ret = GetSecurityAgent().CompanionEndObtainToken(input);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s CompanionEndObtainToken failed ret=%{public}d", GetDescription(), ret);
        return ret;
    }
    bool setTokenValidRet = GetHostBindingManager().SetHostBindingTokenValid(bindingId_, true);
    if (!setTokenValidRet) {
        IAM_LOGE("%{public}s SetHostBindingTokenValid failed", GetDescription());
        return ResultCode::GENERAL_ERROR;
    }
    return ResultCode::SUCCESS;
}

void CompanionObtainTokenRequest::CompleteWithError(ResultCode result)
{
    if (!AcquireCompletion()) {
        return;
    }
    IAM_LOGI("%{public}s: obtain token request failed, result=%{public}d", GetDescription(), result);
    localDeviceStatusSubscription_.reset();
    if (needCancelObtainToken_) {
        CancelRequestInput input = { GetRequestId() };
        ResultCode cancelRet = GetSecurityAgent().CancelRequest(input);
        if (cancelRet != ResultCode::SUCCESS) {
            IAM_LOGE("%{public}s CancelRequest failed ret=%{public}d", GetDescription(), cancelRet);
        }
        needCancelObtainToken_ = false;
    }
    ReportAndDestroy(result);
}

void CompanionObtainTokenRequest::CompleteWithSuccess()
{
    if (!AcquireCompletion()) {
        return;
    }
    IAM_LOGI("%{public}s complete with success", GetDescription());
    localDeviceStatusSubscription_.reset();
    ReportAndDestroy(ResultCode::SUCCESS);
}

uint32_t CompanionObtainTokenRequest::GetMaxConcurrency() const
{
    return 10; // Spec: max 10 concurrent CompanionObtainTokenRequest
}

bool CompanionObtainTokenRequest::ShouldCancelOnNewRequest(const IRequest &newRequest) const
{
    // Spec: new CompanionObtainTokenRequest to same device preempts existing one
    if (newRequest.GetRequestType() == RequestType::COMPANION_OBTAIN_TOKEN_REQUEST && IsSamePeerDevice(newRequest)) {
        IAM_LOGI("%{public}s: preempted by new CompanionObtainToken to same device", GetDescription());
        return true;
    }

    return false;
}

std::weak_ptr<OutboundRequest> CompanionObtainTokenRequest::GetWeakPtr()
{
    return weak_from_this();
}

void CompanionObtainTokenRequest::HandleAuthMaintainActiveChanged(bool isActive)
{
    LogTraceGuard guard;

    if (isActive) {
        return;
    }
    IAM_LOGE("%{public}s local auth maintain inactive", GetDescription());
    CompleteWithError(ResultCode::GENERAL_ERROR);
}

void CompanionObtainTokenRequest::Destroy()
{
    localDeviceStatusSubscription_.reset();
    OutboundRequest::Destroy();
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
