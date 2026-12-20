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

#include "companion_revoke_token_request.h"

#include "iam_check.h"
#include "iam_logger.h"

#include "adapter_manager.h"
#include "error_guard.h"
#include "host_revoke_token_handler.h"
#include "iam_log_tracer.h"
#include "request_stages.h"
#include "revoke_token_message.h"
#include "singleton_manager.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_COMPANION_REVOKE_TOKEN_REQUEST

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
CompanionRevokeTokenRequest::CompanionRevokeTokenRequest(const UserKey &companionUserKey,
    const DeviceKey &hostDeviceKey, const std::string &triggerReason)
    : OutboundRequest(RequestType::COMPANION_REVOKE_TOKEN_REQUEST, ConnectionMode::BACKGROUND, 0,
          DEFAULT_REQUEST_TIMEOUT_MS),
      companionUserKey_(companionUserKey)
{
    SetPeerDeviceKey(hostDeviceKey);
    eventCollector_.SetHostDeviceKey(hostDeviceKey);
    eventCollector_.SetCompanionUserKey(companionUserKey_);
    eventCollector_.SetTriggerReason(triggerReason);
}

void CompanionRevokeTokenRequest::OnConnected()
{
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    eventCollector_.SetConnectionName(GetConnectionName());
    SendRevokeTokenRequest();
}

std::weak_ptr<OutboundRequest> CompanionRevokeTokenRequest::GetWeakPtr()
{
    return weak_from_this();
}

void CompanionRevokeTokenRequest::SendRevokeTokenRequest()
{
    ErrorGuard errorGuard([this](ResultCode resultCode) { CompleteWithError(resultCode); });

    auto peerDeviceKey = GetPeerDeviceKey();
    ENSURE_OR_RETURN_DESC(GetDescription(), peerDeviceKey.has_value());
    DeviceKey companionDeviceKey = {};
    auto localDeviceKey = GetCrossDeviceCommManager().GetLocalDeviceKeyByConnectionName(GetConnectionName());
    ENSURE_OR_RETURN_DESC(GetDescription(), localDeviceKey.has_value());
    companionDeviceKey = localDeviceKey.value();
    companionDeviceKey.deviceUserId = companionUserKey_.userId;
    companionDeviceKey.deviceSubProfileId = companionUserKey_.subProfileId;
    RevokeTokenRequest requestMsg = { .hostUserKey =
                                          UserKey { peerDeviceKey->deviceUserId, peerDeviceKey->deviceSubProfileId },
        .companionDeviceKey = companionDeviceKey };
    Attributes request = {};
    EncodeRevokeTokenRequest(requestMsg, request);
    eventCollector_.EnterWait(CompanionRevokeTokenStages::WAIT_REVOKE_TOKEN_REPLY);

    bool sendRet = SendMessage(MessageType::COMPANION_REVOKE_TOKEN, std::move(request),
        [weakSelf = weak_from_this()](const Attributes &reply) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleRevokeTokenReply(reply);
        });
    if (!sendRet) {
        IAM_LOGE("%{public}s SendMessage failed", GetDescription());
        errorGuard.UpdateErrorCode(ResultCode::COMMUNICATION_ERROR);
        return;
    }
    errorGuard.Cancel();
}

void CompanionRevokeTokenRequest::HandleRevokeTokenReply(const Attributes &message)
{
    eventCollector_.ExitWait(CompanionRevokeTokenStages::DONE_REVOKE_TOKEN_REPLY);
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    ErrorGuard errorGuard([this](ResultCode resultCode) { CompleteWithError(resultCode); });

    auto replyOpt = DecodeRevokeTokenReply(message);
    ENSURE_OR_RETURN_DESC(GetDescription(), replyOpt.has_value());
    const auto &reply = *replyOpt;
    if (reply.result != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s revoke token failed result=%{public}d", GetDescription(),
            static_cast<int32_t>(reply.result));
        errorGuard.UpdateErrorCode(reply.result);
        return;
    }
    errorGuard.Cancel();
    CompleteWithSuccess();
}

void CompanionRevokeTokenRequest::CompleteWithError(ResultCode result)
{
    Complete(result);
}

void CompanionRevokeTokenRequest::CompleteWithSuccess()
{
    Complete(ResultCode::SUCCESS);
}

void CompanionRevokeTokenRequest::Complete(ResultCode result)
{
    if (!AcquireCompletion()) {
        return;
    }
    if (result == ResultCode::SUCCESS) {
        IAM_LOGI("%{public}s complete with success", GetDescription());
    } else {
        IAM_LOGI("%{public}s: revoke token request failed, result=%{public}d", GetDescription(), result);
    }
    ReportAndDestroy(result);
}

uint32_t CompanionRevokeTokenRequest::GetMaxConcurrency() const
{
    return 10; // Spec: max 10 concurrent CompanionRevokeTokenRequest
}

bool CompanionRevokeTokenRequest::ShouldCancelOnNewRequest(const IRequest &newRequest) const
{
    // Spec: new CompanionRevokeTokenRequest to same device preempts existing one
    if (newRequest.GetRequestType() == RequestType::COMPANION_REVOKE_TOKEN_REQUEST) {
        auto currentPeerDevice = GetPeerDeviceKey();
        auto newPeerDevice = newRequest.GetPeerDeviceKey();
        if (currentPeerDevice.has_value() && newPeerDevice.has_value() &&
            currentPeerDevice.value() == newPeerDevice.value()) {
            IAM_LOGI("%{public}s: preempted by new CompanionRevokeToken to same device", GetDescription());
            return true;
        }
    }

    return false;
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
