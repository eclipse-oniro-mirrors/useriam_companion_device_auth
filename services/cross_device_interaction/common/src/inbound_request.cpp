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

#include "inbound_request.h"

#include "iam_check.h"
#include "iam_log_tracer.h"
#include "iam_logger.h"

#include "error_guard.h"
#include "request_aborted_message.h"
#include "singleton_manager.h"
#include "task_runner_manager.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_INBOUND_REQUEST

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
InboundRequest::InboundRequest(RequestType requestType, const std::string &connectionName,
    const DeviceKey &peerDeviceKey)
    : BaseRequest(requestType, 0, DEFAULT_REQUEST_TIMEOUT_MS, connectionName),
      connectionName_(connectionName),
      peerDeviceKey_(peerDeviceKey)
{
}

void InboundRequest::Start()
{
    IAM_LOGI("%{public}s start", GetDescription());
    LogTraceGuard guard;

    eventCollector_.Start();
    StartTimeout(GetWeakPtr());

    ErrorGuard errorGuard([this](ResultCode result) { CompleteWithError(result); });

    ENSURE_OR_RETURN_DESC(GetDescription(), !connectionName_.empty());
    connectionStatusSubscription_ = GetCrossDeviceCommManager().SubscribeConnectionStatus(connectionName_,
        [weakSelf = GetWeakPtr()](const std::string &connName, ConnectionStatus status, const ConnReason &reason) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            ENSURE_OR_RETURN(self->connectionName_ == connName);

            self->HandleConnectionStatus(connName, status, reason);
        });
    ENSURE_OR_RETURN_DESC(GetDescription(), connectionStatusSubscription_ != nullptr);

    ConnectionStatus status = GetCrossDeviceCommManager().GetConnectionStatus(connectionName_);
    ENSURE_OR_RETURN_DESC(GetDescription(), status == ConnectionStatus::CONNECTED);

    bool ret = OnStart(errorGuard);
    if (!ret) {
        IAM_LOGE("%{public}s OnStart failed", GetDescription());
        return;
    }

    errorGuard.Cancel();
    IAM_LOGI("%{public}s started successfully", GetDescription());
}

bool InboundRequest::Cancel(ResultCode resultCode)
{
    LogTraceGuard guard;
    if (cancelled_) {
        IAM_LOGI("%{public}s already cancelled, skip", GetDescription());
        return true;
    }
    cancelled_ = true;
    IAM_LOGI("%{public}s cancel", GetDescription());
    if (!completed_ && !resultSent_) {
        SendRequestAborted(resultCode, "request cancelled");
    }
    CompleteWithError(resultCode);
    return true;
}

std::optional<DeviceKey> InboundRequest::GetPeerDeviceKey() const
{
    return peerDeviceKey_;
}

const DeviceKey &InboundRequest::PeerDeviceKey() const
{
    return peerDeviceKey_;
}

const std::string &InboundRequest::GetConnectionName() const
{
    return connectionName_;
}

void InboundRequest::HandleConnectionStatus(const std::string &connName, ConnectionStatus status,
    const ConnReason &reason)
{
    LogTraceGuard guard;
    IAM_LOGI("%{public}s connection status changed: %{public}s, status: %{public}d, reason: %{public}s",
        GetDescription(), connName.c_str(), status, reason.ToString().c_str());

    switch (status) {
        case ConnectionStatus::ESTABLISHING:
            break;
        case ConnectionStatus::CONNECTED:
            break;
        case ConnectionStatus::DISCONNECTED:
            IAM_LOGI("%{public}s disconnected", GetDescription());
            eventCollector_.SetDisconnectReason(reason.ToString());
            CompleteWithError(ResultCode::COMMUNICATION_ERROR);
            break;
        default:
            IAM_LOGE("%{public}s unknown connection status: %{public}d", GetDescription(), status);
    }
}

void InboundRequest::SendRequestAborted(ResultCode result, const std::string &reason)
{
    IAM_LOGI("%{public}s sending RequestAborted: result=%{public}d, reason=%{public}s", GetDescription(), result,
        reason.c_str());

    resultSent_ = true;

    RequestAbortedRequest abortReq {};
    abortReq.result = result;
    abortReq.reason = reason;

    Attributes request;
    EncodeRequestAbortedRequest(abortReq, request);

    GetCrossDeviceCommManager().SendMessage(connectionName_, MessageType::REQUEST_ABORTED, request,
        [](const Attributes &reply) {
            IAM_LOGI("RequestAborted reply received");
            (void)reply;
        });
}

void InboundRequest::SendErrorReply(ResultCode result, OnMessageReply &currentReply)
{
    if (currentReply == nullptr) {
        IAM_LOGI("%{public}s reply already sent", GetDescription());
        return;
    }
    Attributes reply;
    reply.SetInt32Value(Attributes::ATTR_CDA_SA_RESULT, result);
    currentReply(reply);
    currentReply = nullptr;
}

void InboundRequest::NotifyFailure(ResultCode result, OnMessageReply &currentReply, const std::string &reason)
{
    if (currentReply != nullptr) {
        SendErrorReply(result, currentReply);
        resultSent_ = true;
        return;
    }
    NotifyFailure(result, reason);
}

void InboundRequest::NotifyFailure(ResultCode result, const std::string &reason)
{
    if (resultSent_) {
        return;
    }
    SendRequestAborted(result, reason);
}

void InboundRequest::Destroy()
{
    connectionStatusSubscription_.reset();
    BaseRequest::Destroy();
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
