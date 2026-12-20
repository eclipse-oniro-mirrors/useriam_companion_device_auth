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

#include "host_delegate_auth_request.h"

#include <cinttypes>

#include <nlohmann/json.hpp>

#include "iam_check.h"
#include "iam_log_tracer.h"
#include "iam_logger.h"

#include "adapter_manager.h"
#include "cda_json_helper.h"
#include "common_defines.h"
#include "companion_manager.h"
#include "delegate_auth_message.h"
#include "error_guard.h"
#include "request_stages.h"
#include "security_agent.h"
#include "singleton_manager.h"
#include "task_runner_manager.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_HOST_DELEGATE_AUTH_REQUEST

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {
constexpr size_t MAX_DEVICE_ID_LEN = 256;
} // namespace

HostDelegateAuthRequest::HostDelegateAuthRequest(const AuthRequestParams &params, const DeviceKey &companionDeviceKey,
    FwkResultCallback &&requestCallback)
    : OutboundRequest(RequestType::HOST_DELEGATE_AUTH_REQUEST, ConnectionMode::FOREGROUND, params.scheduleId,
          DEFAULT_REQUEST_TIMEOUT_MS),
      fwkMessage_(params.fwkMessage),
      hostUserKey_ { params.hostUserKey },
      requestCallback_(std::move(requestCallback)),
      selectContext_(params.selectContext),
      widgetAuthParam_(params.widgetAuthParam)
{
    templateId_ = params.templateId;
    SetPeerDeviceKey(companionDeviceKey);
    desc_.SetTemplateId(params.templateId);
    desc_.SetDeviceId(companionDeviceKey);
    eventCollector_.SetHostUserKey(hostUserKey_);
    eventCollector_.SetCompanionDeviceKey(companionDeviceKey);
    eventCollector_.SetScheduleId(params.scheduleId);
    eventCollector_.SetTriggerReason("authIntent " + std::to_string(params.authIntent));
    eventCollector_.SetTemplateIdList({ params.templateId });
}

bool HostDelegateAuthRequest::OnStart(ErrorGuard &errorGuard)
{
    IAM_LOGI("%{public}s start", GetDescription());
    auto localProfile = GetCrossDeviceCommManager().GetLocalDeviceProfile();
    if (!HasCapability(localProfile.hostCapabilities, Capability::DELEGATE_AUTH)) {
        IAM_LOGE("%{public}s DELEGATE_AUTH capability not supported by local product", GetDescription());
        errorGuard.UpdateErrorCode(ResultCode::TYPE_NOT_SUPPORT);
        return false;
    }
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), templateId_.has_value(), false);
    if (!GetCompanionManager().IsCapabilitySupported(*templateId_, Capability::DELEGATE_AUTH)) {
        IAM_LOGE("%{public}s DELEGATE_AUTH capability not supported by companion device", GetDescription());
        return false;
    }

    auto peerDeviceKey = GetPeerDeviceKey();
    if (!peerDeviceKey.has_value()) {
        IAM_LOGE("%{public}s peerDeviceKey not set", GetDescription());
        return false;
    }
    auto secureProtocolOpt = GetCrossDeviceCommManager().HostGetSecureProtocolId(*peerDeviceKey);
    if (!secureProtocolOpt.has_value()) {
        IAM_LOGE("%{public}s HostGetSecureProtocolId fail", GetDescription());
        return false;
    }
    secureProtocolId_ = secureProtocolOpt.value();
    if (!OpenConnection()) {
        IAM_LOGE("%{public}s OpenConnection fail", GetDescription());
        errorGuard.UpdateErrorCode(ResultCode::COMMUNICATION_ERROR);
        return false;
    }
    eventCollector_.SetConnectionName(GetConnectionName());
    errorGuard.Cancel();
    return true;
}

void HostDelegateAuthRequest::OnConnected()
{
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    SendStartDelegateAuth();
}

bool HostDelegateAuthRequest::InitDelegateResultSubscription()
{
    if (delegateResultSubscription_) {
        return true;
    }
    delegateResultSubscription_ =
        GetCrossDeviceCommManager().SubscribeMessage(GetConnectionName(), MessageType::SEND_DELEGATE_AUTH_RESULT,
            [weakSelf = weak_from_this()](const Attributes &request, OnMessageReply &onMessageReply) {
                auto self = weakSelf.lock();
                ENSURE_OR_RETURN(self != nullptr);
                self->HandleSendDelegateAuthResultMessage(request, onMessageReply);
            });
    if (delegateResultSubscription_ == nullptr) {
        IAM_LOGE("%{public}s subscribe delegate result failed", GetDescription());
        return false;
    }
    return true;
}

void HostDelegateAuthRequest::SendStartDelegateAuth()
{
    ErrorGuard errorGuard([this](ResultCode resultCode) { CompleteWithError(resultCode); });

    if (!InitDelegateResultSubscription()) {
        IAM_LOGE("%{public}s InitDelegateResultSubscription failed", GetDescription());
        return;
    }

    ENSURE_OR_RETURN_DESC(GetDescription(), templateId_.has_value());
    HostBeginDelegateAuthInput input = { GetRequestId(), GetScheduleId(), *templateId_, fwkMessage_ };
    HostBeginDelegateAuthOutput output = {};
    ResultCode ret = GetSecurityAgent().HostBeginDelegateAuth(input, output);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s HostBeginDelegateAuth failed ret=%{public}d", GetDescription(), ret);
        errorGuard.UpdateErrorCode(ret);
        return;
    }

    needCancelDelegateAuth_ = true;
    auto startRequestOpt = BuildStartDelegateAuthRequest(output);
    ENSURE_OR_RETURN_DESC(GetDescription(), startRequestOpt.has_value());
    bool sendRet = SendRequest(MessageType::START_DELEGATE_AUTH, HostDelegateAuthStages::WAIT_DELEGATE_AUTH_REPLY,
        *startRequestOpt, &EncodeStartDelegateAuthRequest, [weakSelf = weak_from_this()](const Attributes &message) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleStartDelegateAuthReply(message);
        });
    if (!sendRet) {
        IAM_LOGE("%{public}s SendMessage failed", GetDescription());
        errorGuard.UpdateErrorCode(ResultCode::COMMUNICATION_ERROR);
        return;
    }
    errorGuard.Cancel();
}

std::optional<StartDelegateAuthRequest> HostDelegateAuthRequest::BuildStartDelegateAuthRequest(
    const HostBeginDelegateAuthOutput &output)
{
    auto peerDeviceKey = GetPeerDeviceKey();
    ENSURE_OR_RETURN_VAL(peerDeviceKey.has_value(), std::nullopt);
    DeviceKey hostDeviceKey = {};
    auto localDeviceKey = GetCrossDeviceCommManager().GetLocalDeviceKeyByConnectionName(GetConnectionName());
    ENSURE_OR_RETURN_VAL(localDeviceKey.has_value(), std::nullopt);
    hostDeviceKey = localDeviceKey.value();
    hostDeviceKey.deviceUserId = hostUserKey_.userId;
    hostDeviceKey.deviceSubProfileId = hostUserKey_.subProfileId;
    std::vector<int32_t> authTypes;
    for (auto type : widgetAuthParam_.authTypes) {
        authTypes.push_back(static_cast<int32_t>(type));
    }
    return StartDelegateAuthRequest { .hostDeviceKey = hostDeviceKey,
        .companionUserKey = peerDeviceKey->AsUserKey(),
        .secMessage = output.secMessage,
        .remoteTokenId = GetRemoteTokenId(*peerDeviceKey),
        .authTypes = authTypes,
        .navigationButtonText = widgetAuthParam_.navigationButtonText };
}

void HostDelegateAuthRequest::HandleStartDelegateAuthReply(const Attributes &message)
{
    eventCollector_.ExitWait(HostDelegateAuthStages::DONE_DELEGATE_AUTH_REPLY);
    IAM_LOGI("%{public}s start", GetDescription());
    if (IsFinished()) {
        IAM_LOGI("%{public}s already cancelled/completed, drop late start delegate auth", GetDescription());
        return;
    }
    ErrorGuard errorGuard([this](ResultCode resultCode) { CompleteWithError(resultCode); });

    auto replyOpt = DecodeStartDelegateAuthReply(message);
    ENSURE_OR_RETURN_DESC(GetDescription(), replyOpt.has_value());
    if (replyOpt->result != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s start delegate auth failed result=%{public}d", GetDescription(),
            static_cast<int32_t>(replyOpt->result));
        errorGuard.UpdateErrorCode(replyOpt->result);
        return;
    }

    IAM_LOGI("%{public}s start delegate auth success", GetDescription());
    eventCollector_.EnterWait(HostDelegateAuthStages::WAIT_DELEGATE_RESULT);
    errorGuard.Cancel();
}

ResultCode HostDelegateAuthRequest::CallHostEndDelegateAuth(
    const std::vector<uint8_t> &sendDelegateAuthResultRequestSecMessage, HostEndDelegateAuthOutput &output)
{
    HostEndDelegateAuthInput input = {};
    input.requestId = GetRequestId();
    input.secureProtocolId = secureProtocolId_;
    input.secMessage = sendDelegateAuthResultRequestSecMessage;
    ResultCode ret = GetSecurityAgent().HostEndDelegateAuth(input, output);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s HostEndDelegateAuth failed ret=%{public}d", GetDescription(), ret);
        return ret;
    }
    return ResultCode::SUCCESS;
}

ResultCode HostDelegateAuthRequest::HandleSendDelegateAuthResult(const Attributes &request,
    std::vector<uint8_t> &outFwkResultMessage)
{
    IAM_LOGI("%{public}s start", GetDescription());

    auto resultMsgOpt = DecodeSendDelegateAuthResultRequest(request);
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), resultMsgOpt.has_value(), ResultCode::GENERAL_ERROR);
    const auto &resultMsg = *resultMsgOpt;
    if (resultMsg.result != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s delegate auth failed result=%{public}d", GetDescription(),
            static_cast<int32_t>(resultMsg.result));
        return resultMsg.result;
    }
    HostEndDelegateAuthOutput output = {};
    ResultCode endRet = CallHostEndDelegateAuth(resultMsg.secMessage, output);
    if (endRet != ResultCode::SUCCESS) {
        return endRet;
    }
    needCancelDelegateAuth_ = false;
    IAM_LOGI("%{public}s delegate auth success authType=%{public}d atl=%{public}d", GetDescription(), output.authType,
        output.atl);
    eventCollector_.SetSuccessAuthType(static_cast<int32_t>(output.authType));
    eventCollector_.SetAtl(output.atl);
    outFwkResultMessage = output.fwkResultMessage;
    return ResultCode::SUCCESS;
}

void HostDelegateAuthRequest::HandleSendDelegateAuthResultMessage(const Attributes &request,
    OnMessageReply &onMessageReply)
{
    eventCollector_.ExitWait(HostDelegateAuthStages::DONE_DELEGATE_RESULT);
    LogTraceGuard guard;
    IAM_LOGI("%{public}s HandleSendDelegateAuthResultMessage", GetDescription());
    ENSURE_OR_RETURN_DESC(GetDescription(), onMessageReply != nullptr);
    if (IsFinished()) {
        IAM_LOGI("%{public}s already cancelled/completed, drop late delegate result", GetDescription());
        return;
    }
    ErrorGuard errorGuard([this, &onMessageReply](ResultCode code) {
        Attributes reply;
        EncodeSendDelegateAuthResultReply(SendDelegateAuthResultReply { .result = code }, reply);
        onMessageReply(reply);
        CompleteWithError(code);
    });

    std::vector<uint8_t> fwkResultMessage;
    ResultCode result = HandleSendDelegateAuthResult(request, fwkResultMessage);
    if (result != ResultCode::SUCCESS) {
        errorGuard.UpdateErrorCode(result);
        return;
    }

    Attributes reply = {};
    EncodeSendDelegateAuthResultReply(SendDelegateAuthResultReply { .result = ResultCode::SUCCESS }, reply);
    onMessageReply(reply);

    errorGuard.Cancel();
    CompleteWithSuccess(fwkResultMessage);
}

std::weak_ptr<OutboundRequest> HostDelegateAuthRequest::GetWeakPtr()
{
    return weak_from_this();
}

std::optional<uint32_t> HostDelegateAuthRequest::GetRemoteTokenId(const DeviceKey &deviceKey)
{
    if (!selectContext_.has_value() || selectContext_->empty()) {
        IAM_LOGE("%{public}s selectContext_ is empty", GetDescription());
        return std::nullopt;
    }

    auto json = TryParseJson(*selectContext_);
    if (!json.has_value()) {
        IAM_LOGE("%{public}s json parse error", GetDescription());
        return std::nullopt;
    }
    auto it = json->find("deviceSelectContext");
    if (it == json->end()) {
        IAM_LOGE("%{public}s deviceSelectContext not found in json", GetDescription());
        return std::nullopt;
    }
    if (!it->is_array()) {
        IAM_LOGE("%{public}s deviceSelectContext is not array", GetDescription());
        return std::nullopt;
    }
    for (const auto &deviceEntry : *it) {
        int32_t idType = 0;
        std::string deviceId;
        int32_t deviceUserId = 0;
        int32_t deviceSubProfileId = INVALID_SUB_PROFILE_ID;
        uint32_t remoteTokenId = 0;
        if (!GetJsonField(deviceEntry, "deviceIdType", idType) ||
            !GetJsonField(deviceEntry, "deviceId", deviceId, MAX_DEVICE_ID_LEN) ||
            !GetJsonField(deviceEntry, "deviceUserId", deviceUserId) ||
            !GetJsonField(deviceEntry, "remoteTokenId", remoteTokenId)) {
            IAM_LOGE("%{public}s invalid json data in deviceSelectContext", GetDescription());
            continue;
        }
        GetJsonField(deviceEntry, "deviceSubProfileId", deviceSubProfileId);
        if (idType == static_cast<int32_t>(deviceKey.idType) && deviceId == deviceKey.deviceId &&
            deviceUserId == deviceKey.deviceUserId && deviceSubProfileId == deviceKey.deviceSubProfileId) {
            IAM_LOGI("GetRemoteTokenId success");
            return remoteTokenId;
        }
    }
    IAM_LOGE("%{public}s device not found in selectContext", GetDescription());
    return std::nullopt;
}

void HostDelegateAuthRequest::InvokeCallback(ResultCode result, const std::vector<uint8_t> &fwkResultMessage)
{
    BaseRequest::InvokeCallback(result, fwkResultMessage, requestCallback_);
}

void HostDelegateAuthRequest::CompleteWithError(ResultCode result)
{
    if (!AcquireCompletion()) {
        return;
    }
    IAM_LOGI("%{public}s: delegate auth request failed, result=%{public}d", GetDescription(), result);
    InvokeCallback(result, {});
    if (needCancelDelegateAuth_) {
        CancelRequestInput input = { GetRequestId() };
        ResultCode ret = GetSecurityAgent().CancelRequest(input);
        if (ret != ResultCode::SUCCESS) {
            IAM_LOGE("%{public}s CancelRequest failed ret=%{public}d", GetDescription(), ret);
        }
        needCancelDelegateAuth_ = false;
    }
    ReportAndDestroy(result);
}

void HostDelegateAuthRequest::CompleteWithSuccess(const std::vector<uint8_t> &fwkResultMessage)
{
    if (!AcquireCompletion()) {
        return;
    }
    IAM_LOGI("%{public}s complete with success", GetDescription());
    needCancelDelegateAuth_ = false;
    InvokeCallback(ResultCode::SUCCESS, fwkResultMessage);
    ReportAndDestroy(ResultCode::SUCCESS);
}

uint32_t HostDelegateAuthRequest::GetMaxConcurrency() const
{
    return 1; // Spec: max 1 concurrent HostDelegateAuthRequest, must specify device
}

bool HostDelegateAuthRequest::ShouldCancelOnNewRequest(const IRequest &newRequest) const
{
    // Spec: new HostAddCompanionRequest preempts HostDelegateAuthRequest
    if (newRequest.GetRequestType() == RequestType::HOST_ADD_COMPANION_REQUEST) {
        IAM_LOGI("%{public}s: preempted by new HostAddCompanion", GetDescription());
        return true;
    }

    // Spec: new HostDelegateAuthRequest to same device preempts existing one
    if (newRequest.GetRequestType() == RequestType::HOST_DELEGATE_AUTH_REQUEST && IsSamePeerDevice(newRequest)) {
        IAM_LOGI("%{public}s: preempted by new HostDelegateAuth to same device", GetDescription());
        return true;
    }

    return false;
}

void HostDelegateAuthRequest::Destroy()
{
    delegateResultSubscription_.reset();
    OutboundRequest::Destroy();
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
