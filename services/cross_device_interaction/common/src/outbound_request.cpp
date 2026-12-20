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

#include "outbound_request.h"

#include "iam_check.h"
#include "iam_log_tracer.h"
#include "iam_logger.h"

#include "relative_timer.h"
#include "request_aborted_message.h"
#include "request_stages.h"
#include "security_agent.h"
#include "singleton_manager.h"
#include "task_runner_manager.h"

#include "host_binding_proof_obtainer.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_OUTBOUND_REQUEST

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
OutboundRequest::OutboundRequest(RequestType requestType, ConnectionMode connectionMode, ScheduleId scheduleId,
    uint32_t timeoutMs)
    : BaseRequest(requestType, scheduleId, timeoutMs, "-"),
      connectionMode_(connectionMode)
{
}

void OutboundRequest::Start()
{
    IAM_LOGI("%{public}s start", GetDescription());
    LogTraceGuard guard;

    eventCollector_.Start();
    eventCollector_.SetConnectionMode(connectionMode_);
    StartTimeout(GetWeakPtr());

    BringPeerOnline();
}

bool OutboundRequest::RequireSyncedDevice() const
{
    return false;
}

void OutboundRequest::BringPeerOnline()
{
    if (!RequireSyncedDevice() || !GetPeerDeviceKey().has_value()) {
        TaskRunnerManager::GetInstance().PostTaskOnResident([weakSelf = GetWeakPtr()]() {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->RunOnStart();
        });
        return;
    }
    DeviceKey peerDeviceKey = *GetPeerDeviceKey();

    eventCollector_.EnterWait(CommonStages::WAIT_BRING_ONLINE);
    SyncDemand peerDemand =
        connectionMode_ == ConnectionMode::FOREGROUND ? SyncDemand::FOREGROUND : SyncDemand::BACKGROUND;
    peerDeviceSubscription_ = GetCrossDeviceCommManager().SubscribeDeviceStatus(peerDeviceKey, peerDemand, nullptr);
    if (peerDeviceSubscription_ == nullptr) {
        IAM_LOGE("%{public}s subscribe device status failed, abort bring online", GetDescription());
        CompleteWithError(ResultCode::COMMUNICATION_ERROR);
        return;
    }
    GetCrossDeviceCommManager().EnsureDeviceSynced(peerDeviceKey.AsPhysical(),
        [weakSelf = GetWeakPtr()](ResultCode resultCode) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleBringOnlineResult(resultCode);
        });
    IAM_LOGI("%{public}s waiting for bring online device sync", GetDescription());
}

void OutboundRequest::HandleBringOnlineResult(ResultCode resultCode)
{
    if (IsFinished()) {
        return;
    }

    eventCollector_.ExitWait(CommonStages::DONE_BRING_ONLINE);

    if (resultCode != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s bring online failed: %{public}d", GetDescription(), static_cast<int32_t>(resultCode));
        CompleteWithError(resultCode);
        return;
    }

    IAM_LOGI("%{public}s bring online done", GetDescription());
    RunOnStart();
}

void OutboundRequest::RunOnStart()
{
    if (IsFinished()) {
        return;
    }

    ErrorGuard errorGuard([this](ResultCode result) { CompleteWithError(result); });

    bool onStartRet = OnStart(errorGuard);
    ENSURE_OR_RETURN_DESC(GetDescription(), onStartRet);

    errorGuard.Cancel();
    IAM_LOGI("%{public}s started successfully", GetDescription());
}

bool OutboundRequest::OnStart(ErrorGuard &errorGuard)
{
    if (!OpenConnection()) {
        errorGuard.UpdateErrorCode(ResultCode::COMMUNICATION_ERROR);
        return false;
    }
    return true;
}

bool OutboundRequest::Cancel(ResultCode resultCode)
{
    LogTraceGuard guard;
    if (cancelled_) {
        IAM_LOGI("%{public}s already cancelled, skip", GetDescription());
        return true;
    }
    cancelled_ = true;
    IAM_LOGI("%{public}s cancel", GetDescription());

    CompleteWithError(resultCode);
    return true;
}

void OutboundRequest::Destroy()
{
    connectionStatusSubscription_.reset();
    requestAbortedSubscription_.reset();
    peerDeviceSubscription_.reset();
    bindingProofObtainer_.reset();
    CloseConnection();
    BaseRequest::Destroy();
}

void OutboundRequest::SetPeerDeviceKey(const DeviceKey &peerDeviceKey)
{
    peerDeviceKey_ = peerDeviceKey;
}

std::optional<DeviceKey> OutboundRequest::GetPeerDeviceKey() const
{
    return peerDeviceKey_;
}

std::optional<DeviceKey> OutboundRequest::BuildHostDeviceKey(const UserKey &hostUserKey) const
{
    auto localDeviceKey = GetCrossDeviceCommManager().GetLocalDeviceKeyByConnectionName(GetConnectionName());
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), localDeviceKey.has_value(), std::nullopt);
    DeviceKey hostDeviceKey = localDeviceKey.value();
    hostDeviceKey.deviceUserId = hostUserKey.userId;
    hostDeviceKey.deviceSubProfileId = hostUserKey.subProfileId;
    return hostDeviceKey;
}

const std::string &OutboundRequest::GetConnectionName() const
{
    return connectionName_;
}

bool OutboundRequest::SendMessage(MessageType msgType, Attributes request, OnMessageReply &&onMessageReply)
{
    ENSURE_OR_RETURN_VAL(onMessageReply != nullptr, false);
    bool needBindingSignature = HostBindingProofObtainer::NeedBindingSignature(msgType, GetTemplateId());
    bool alreadySigned = request.HasAttribute(Attributes::ATTR_CDA_SA_BINDING_SIGNATURE);
    if (!needBindingSignature || alreadySigned) {
        return GetCrossDeviceCommManager().SendMessage(GetConnectionName(), msgType, request,
            std::move(onMessageReply));
    }

    if (bindingProofObtainer_ != nullptr && bindingProofObtainer_->AttachProof(request)) {
        return GetCrossDeviceCommManager().SendMessage(GetConnectionName(), msgType, request,
            std::move(onMessageReply));
    }

    auto templateId = GetTemplateId();
    ENSURE_OR_RETURN_VAL(templateId.has_value(), false);
    auto sharedRequest = std::make_shared<Attributes>(std::move(request));
    ENSURE_OR_RETURN_VAL(sharedRequest != nullptr, false);
    auto sharedReply = std::make_shared<OnMessageReply>(std::move(onMessageReply));
    ENSURE_OR_RETURN_VAL(sharedReply != nullptr, false);

    if (bindingProofObtainer_ == nullptr) {
        bindingProofObtainer_ = std::make_shared<HostBindingProofObtainer>();
        ENSURE_OR_RETURN_VAL(bindingProofObtainer_ != nullptr, false);
    }

    eventCollector_.EnterWait(CommonStages::WAIT_BINDING_SIGNATURE);
    bindingProofObtainer_->ObtainAndAttach(GetConnectionName(), *templateId, msgType, sharedRequest,
        [weakSelf = GetWeakPtr(), msgType, sharedRequest, sharedReply](ResultCode result) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleBindingSignatureResult(msgType, sharedRequest, sharedReply, result);
        });
    return true;
}

void OutboundRequest::HandleBindingSignatureResult(MessageType msgType,
    const std::shared_ptr<Attributes> &sharedRequest, const std::shared_ptr<OnMessageReply> &sharedReply,
    ResultCode result)
{
    ENSURE_OR_RETURN(sharedRequest != nullptr);
    ENSURE_OR_RETURN(sharedReply != nullptr);
    if (IsFinished()) {
        return;
    }
    eventCollector_.ExitWait(CommonStages::DONE_BINDING_SIGNATURE);
    if (result != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s acquire binding signature failed ret:%{public}d", GetDescription(),
            static_cast<int32_t>(result));
        CompleteWithError(result);
        return;
    }
    // clang-format off
    if (!GetCrossDeviceCommManager().SendMessage(GetConnectionName(), msgType, *sharedRequest,
        std::move(*sharedReply))) {
        // clang-format on
        IAM_LOGE("%{public}s send signed message failed", GetDescription());
        CompleteWithError(ResultCode::COMMUNICATION_ERROR);
    }
}

bool OutboundRequest::OpenConnection()
{
    IAM_LOGI("%{public}s open connection", GetDescription());

    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), peerDeviceKey_.has_value(), false);

    if (!GetCrossDeviceCommManager().OpenConnection(*peerDeviceKey_, connectionMode_, connectionName_)) {
        IAM_LOGE("%{public}s OpenConnection failed", GetDescription());
        return false;
    }

    IAM_LOGI("%{public}s open connection %{public}s success", GetDescription(), connectionName_.c_str());

    desc_.SetConnectionName(connectionName_);

    auto connectionStatusSubscription = GetCrossDeviceCommManager().SubscribeConnectionStatus(connectionName_,
        [weakSelf = GetWeakPtr()](const std::string &connectionName, ConnectionStatus status,
            const ConnReason &reason) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            if (self->connectionName_ != connectionName) {
                return;
            }

            self->HandleConnectionStatus(connectionName, status, reason);
        });
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), connectionStatusSubscription != nullptr, false);

    auto requestAbortedSubscription =
        GetCrossDeviceCommManager().SubscribeMessage(connectionName_, MessageType::REQUEST_ABORTED,
            [weakSelf = GetWeakPtr()](const Attributes &request, std::function<void(const Attributes &)> onReply) {
                auto self = weakSelf.lock();
                ENSURE_OR_RETURN(self != nullptr);
                self->HandleRequestAborted(request, onReply);
            });
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), requestAbortedSubscription != nullptr, false);

    connectionStatusSubscription_ = std::move(connectionStatusSubscription);
    requestAbortedSubscription_ = std::move(requestAbortedSubscription);
    eventCollector_.EnterWait(CommonStages::WAIT_CONNECTION_OPEN);
    return true;
}

void OutboundRequest::CloseConnection()
{
    if (connectionName_.empty()) {
        IAM_LOGI("%{public}s connection is not open", GetDescription());
        return;
    }

    IAM_LOGI("%{public}s closing connection %{public}s", GetDescription(), connectionName_.c_str());
    TaskRunnerManager::GetInstance().PostTaskOnResident([connectionName = connectionName_]() {
        GetCrossDeviceCommManager().CloseConnection(connectionName, ConnReasonCode::REQUEST_COMPLETED);
    });
    connectionName_.clear();
}

void OutboundRequest::HandleConnectionStatus(const std::string &connName, ConnectionStatus status,
    const ConnReason &reason)
{
    LogTraceGuard guard;
    IAM_LOGI("%{public}s connection status changed: %{public}s, status: %{public}d, reason: %{public}s",
        GetDescription(), connName.c_str(), status, reason.ToString().c_str());

    switch (status) {
        case ConnectionStatus::ESTABLISHING:
            break;
        case ConnectionStatus::CONNECTED:
            eventCollector_.ExitWait(CommonStages::DONE_CONNECTION_OPEN);
            OnConnected();
            break;
        case ConnectionStatus::DISCONNECTED:
            IAM_LOGI("%{public}s disconnected", GetDescription());
            eventCollector_.SetDisconnectReason(reason.ToString());
            switch (reason.code) {
                case ConnReasonCode::PEER_SERVICE_NOT_AVAILABLE:
                    CompleteWithError(ResultCode::PEER_SERVICE_NOT_AVAILABLE);
                    break;
                case ConnReasonCode::COORDINATOR_REJECTED:
                    CompleteWithError(ResultCode::COORDINATOR_REJECTED);
                    break;
                case ConnReasonCode::COORDINATOR_TIMEOUT:
                    CompleteWithError(ResultCode::TIMEOUT);
                    break;
                case ConnReasonCode::DISCONNECT_REQUESTED:
                    CompleteWithError(ResultCode::COMMUNICATION_ERROR);
                    break;
                default:
                    CompleteWithError(ResultCode::COMMUNICATION_ERROR);
                    break;
            }
            break;
        default:
            IAM_LOGE("%{public}s unknown connection status: %{public}d", GetDescription(), status);
    }
}

void OutboundRequest::HandleRequestAborted(const Attributes &request,
    [[maybe_unused]] std::function<void(const Attributes &)> onReply)
{
    LogTraceGuard guard;
    ErrorGuard errorGuard([this](ResultCode result) { CompleteWithError(result); });

    auto abortReqOpt = DecodeRequestAbortedRequest(request);
    ENSURE_OR_RETURN_DESC(GetDescription(), abortReqOpt.has_value());
    const auto &abortReq = *abortReqOpt;

    ENSURE_OR_RETURN_DESC(GetDescription(), abortReq.result != ResultCode::SUCCESS);
    IAM_LOGI("%{public}s received RequestAborted: result=%{public}d, reason=%{public}s", GetDescription(),
        abortReq.result, abortReq.reason.c_str());

    errorGuard.UpdateErrorCode(abortReq.result);
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
