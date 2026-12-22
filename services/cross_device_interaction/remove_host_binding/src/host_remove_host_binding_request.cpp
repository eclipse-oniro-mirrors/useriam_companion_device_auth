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

#include "host_remove_host_binding_request.h"

#include "iam_check.h"
#include "iam_logger.h"

#include "adapter_manager.h"
#include "companion_manager.h"
#include "companion_remove_host_binding_handler.h"
#include "error_guard.h"
#include "iam_log_tracer.h"
#include "remove_host_binding_message.h"
#include "request_stages.h"
#include "singleton_manager.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_HOST_REMOVE_HOST_BINDING_REQUEST

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
HostRemoveHostBindingRequest::HostRemoveHostBindingRequest(const UserKey &hostUserKey, TemplateId templateId,
    const DeviceKey &companionDeviceKey, ConnectionMode connectionMode)
    : OutboundRequest(RequestType::HOST_REMOVE_HOST_BINDING_REQUEST, connectionMode, 0, DEFAULT_REQUEST_TIMEOUT_MS),
      hostUserKey_(hostUserKey),
      companionDeviceKey_(companionDeviceKey)
{
    templateId_ = templateId;
    SetPeerDeviceKey(companionDeviceKey_);
    eventCollector_.SetHostUserKey(hostUserKey_);
    eventCollector_.SetCompanionDeviceKey(companionDeviceKey);
    eventCollector_.SetTemplateIdList({ templateId });
}

bool HostRemoveHostBindingRequest::OnStart(ErrorGuard &errorGuard)
{
    IAM_LOGI("%{public}s start", GetDescription());
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), templateId_.has_value(), false);
    if (!OpenConnection()) {
        errorGuard.UpdateErrorCode(ResultCode::COMMUNICATION_ERROR);
        return false;
    }
    desc_.SetTemplateId(*templateId_);
    desc_.SetDeviceId(companionDeviceKey_);
    eventCollector_.SetConnectionName(GetConnectionName());
    return true;
}

void HostRemoveHostBindingRequest::OnConnected()
{
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    SendRemoveHostBindingRequest();
}

void HostRemoveHostBindingRequest::SendRemoveHostBindingRequest()
{
    ErrorGuard errorGuard([this](ResultCode resultCode) { CompleteWithError(resultCode); });

    auto peerDeviceKey = GetPeerDeviceKey();
    ENSURE_OR_RETURN_DESC(GetDescription(), peerDeviceKey.has_value());
    DeviceKey hostDeviceKey = {};
    auto localDeviceKey = GetCrossDeviceCommManager().GetLocalDeviceKeyByConnectionName(GetConnectionName());
    ENSURE_OR_RETURN_DESC(GetDescription(), localDeviceKey.has_value());
    hostDeviceKey = localDeviceKey.value();
    hostDeviceKey.deviceUserId = hostUserKey_.userId;
    hostDeviceKey.deviceSubProfileId = hostUserKey_.subProfileId;
    RemoveHostBindingRequest requestMsg = {
        .hostDeviceKey = hostDeviceKey,
        .companionUserKey = UserKey { peerDeviceKey->deviceUserId, peerDeviceKey->deviceSubProfileId },
    };
    Attributes request = {};
    EncodeRemoveHostBindingRequest(requestMsg, request);
    eventCollector_.EnterWait(HostRemoveHostBindingStages::WAIT_REMOVE_HOST_BINDING_REPLY);

    bool sendRet = GetCrossDeviceCommManager().SendMessage(GetConnectionName(), MessageType::REMOVE_HOST_BINDING,
        request, [weakSelf = weak_from_this()](const Attributes &message) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleRemoveHostBindingReply(message);
        });
    if (!sendRet) {
        IAM_LOGE("%{public}s SendMessage failed", GetDescription());
        errorGuard.UpdateErrorCode(ResultCode::COMMUNICATION_ERROR);
        return;
    }
    errorGuard.Cancel();
}

void HostRemoveHostBindingRequest::HandleRemoveHostBindingReply(const Attributes &message)
{
    eventCollector_.ExitWait(HostRemoveHostBindingStages::DONE_REMOVE_HOST_BINDING_REPLY);
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    ErrorGuard errorGuard([this](ResultCode resultCode) { CompleteWithError(resultCode); });

    auto replyOpt = DecodeRemoveHostBindingReply(message);
    ENSURE_OR_RETURN_DESC(GetDescription(), replyOpt.has_value());
    if (replyOpt->result != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s remove host binding failed result=%{public}d", GetDescription(),
            static_cast<int32_t>(replyOpt->result));
        errorGuard.UpdateErrorCode(replyOpt->result);
        return;
    }
    errorGuard.Cancel();
    CompleteWithSuccess();
}

std::weak_ptr<OutboundRequest> HostRemoveHostBindingRequest::GetWeakPtr()
{
    return weak_from_this();
}

void HostRemoveHostBindingRequest::CompleteWithError(ResultCode result)
{
    Complete(result);
}

void HostRemoveHostBindingRequest::CompleteWithSuccess()
{
    Complete(ResultCode::SUCCESS);
}

void HostRemoveHostBindingRequest::Complete(ResultCode result)
{
    if (!AcquireCompletion()) {
        return;
    }
    if (result == ResultCode::SUCCESS) {
        IAM_LOGI("%{public}s complete with success", GetDescription());
    } else {
        IAM_LOGI("%{public}s complete with error: %{public}d", GetDescription(), result);
    }
    if (templateId_.has_value()) {
        GetCompanionManager().HandleRemoveHostBindingComplete(*templateId_);
    }
    ReportAndDestroy(result);
}

uint32_t HostRemoveHostBindingRequest::GetMaxConcurrency() const
{
    return 10; // Spec: max 10 concurrent HostRemoveHostBindingRequest
}

bool HostRemoveHostBindingRequest::ShouldCancelOnNewRequest(const IRequest &newRequest) const
{
    // Spec: new HostRemoveHostBindingRequest to same device preempts existing one
    if (newRequest.GetRequestType() == RequestType::HOST_REMOVE_HOST_BINDING_REQUEST) {
        auto currentPeerDevice = GetPeerDeviceKey();
        auto newPeerDevice = newRequest.GetPeerDeviceKey();
        if (currentPeerDevice.has_value() && newPeerDevice.has_value() &&
            currentPeerDevice.value() == newPeerDevice.value()) {
            IAM_LOGI("%{public}s: preempted by new HostRemoveHostBinding to same device", GetDescription());
            return true;
        }
    }

    return false;
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
