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

#include "host_sync_device_status_request.h"

#include <algorithm>

#include "iam_check.h"
#include "iam_log_tracer.h"
#include "iam_logger.h"
#include "iam_para2str.h"

#include "adapter_manager.h"
#include "binding_signature_message.h"
#include "common_message.h"
#include "companion_manager.h"
#include "companion_sync_device_status_handler.h"
#include "cross_device_common.h"
#include "error_guard.h"
#include "request_stages.h"
#include "security_agent.h"
#include "service_common.h"
#include "singleton_manager.h"
#include "sync_device_status_message.h"
#include "task_runner_manager.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_HOST_SYNC_DEVICE_STATUS_REQUEST

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
HostSyncDeviceStatusRequest::HostSyncDeviceStatusRequest(const UserKey &hostUserKey,
    const DeviceKey &companionDeviceKey, ConnectionMode connectionMode, SyncTriggerReason triggerReason,
    SyncDeviceStatusCallback &&callback)
    : OutboundRequest(RequestType::HOST_SYNC_DEVICE_STATUS_REQUEST, connectionMode, 0, DEFAULT_REQUEST_TIMEOUT_MS),
      hostUserKey_(hostUserKey),
      companionDeviceKey_(companionDeviceKey),
      callback_(std::move(callback))
{
    SetPeerDeviceKey(companionDeviceKey_);
    desc_.SetDeviceId(companionDeviceKey_);
    eventCollector_.SetHostUserKey(hostUserKey_);
    eventCollector_.SetCompanionDeviceKey(companionDeviceKey);
    eventCollector_.SetTriggerReason("syncTriggerReason " + std::to_string(static_cast<int32_t>(triggerReason)));
}

void HostSyncDeviceStatusRequest::OnConnected()
{
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    eventCollector_.SetConnectionName(GetConnectionName());
    BeginCompanionCheck();
}

std::weak_ptr<OutboundRequest> HostSyncDeviceStatusRequest::GetWeakPtr()
{
    return weak_from_this();
}

void HostSyncDeviceStatusRequest::InvokeCallback(ResultCode result, const SyncDeviceStatus &syncDeviceStatus)
{
    if (callback_ == nullptr) {
        IAM_LOGI("%{public}s callback already sent", GetDescription());
        return;
    }
    TaskRunnerManager::GetInstance().PostTaskOnResident(
        [cb = std::move(callback_), result, status = syncDeviceStatus]() mutable {
            if (cb) {
                cb(result, status);
            }
        });
    callback_ = nullptr;
}

void HostSyncDeviceStatusRequest::CompleteWithError(ResultCode result)
{
    ENSURE_OR_RETURN_DESC(GetDescription(), result != SUCCESS);
    if (!AcquireCompletion()) {
        return;
    }
    CancelCompanionCheckIfNeeded();
    InvokeCallback(result, {});
    IAM_LOGE("%{public}s complete with error result=%{public}d", GetDescription(), result);
    ReportAndDestroy(result);
}

void HostSyncDeviceStatusRequest::CompleteWithSuccess(const SyncDeviceStatus &syncDeviceStatus)
{
    if (!AcquireCompletion()) {
        return;
    }
    CancelCompanionCheckIfNeeded();
    InvokeCallback(ResultCode::SUCCESS, syncDeviceStatus);
    IAM_LOGI("%{public}s complete with success", GetDescription());
    ReportAndDestroy(ResultCode::SUCCESS);
}

void HostSyncDeviceStatusRequest::CancelCompanionCheckIfNeeded()
{
    if (!needCancelCompanionCheck_) {
        return;
    }
    CancelRequestInput input = { GetRequestId() };
    ResultCode ret = GetSecurityAgent().CancelRequest(input);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s CancelRequest failed ret=%{public}d", GetDescription(), ret);
    }
    needCancelCompanionCheck_ = false;
}

void HostSyncDeviceStatusRequest::BeginCompanionCheck()
{
    ErrorGuard errorGuard([this](ResultCode resultCode) { CompleteWithError(resultCode); });

    HostBeginCompanionCheckInput input { GetRequestId(), hostUserKey_.userId };
    HostBeginCompanionCheckOutput output {};
    ResultCode ret = GetSecurityAgent().HostBeginCompanionCheck(input, output);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s HostBeginCompanionCheck failed ret=%{public}d", GetDescription(), ret);
        errorGuard.UpdateErrorCode(ret);
        return;
    }

    needCancelCompanionCheck_ = true;

    auto syncRequest = ComposeSyncDeviceStatusRequest(output.salt, output.challenge);

    const auto credentials =
        GetCompanionManager().FilterCompanionStatus(hostUserKey_, companionDeviceKey_.AsPhysical());
    if (credentials.empty()) {
        IAM_LOGI("%{public}s no credentials, unprotected discovery sync", GetDescription());
        SendSyncDeviceStatusRequest(syncRequest, std::nullopt);
        errorGuard.Cancel();
        return;
    }

    const bool hasV2Credential = std::any_of(credentials.begin(), credentials.end(),
        [](const CompanionStatus &status) { return status.enrolledProtocolId == ProtocolId::VERSION_2; });
    if (!hasV2Credential) {
        // V1-only: nothing to sign, and the legacy companion's Rust rejects any list containing V2
        IAM_LOGI("%{public}s v1-only credentials, unprotected v1 sync without challenge round", GetDescription());
        SendSyncDeviceStatusRequest(syncRequest, ProtocolId::VERSION_1);
        errorGuard.Cancel();
        return;
    }

    RequestBindingSignatureChallenge(GetConnectionName(), hostUserKey_, std::nullopt,
        [weakSelf = weak_from_this(), syncRequest](ResultCode resultCode,
            const BindingSignatureChallengeResult &challengeResult) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleBindingSignatureChallengeResult(resultCode, challengeResult, syncRequest);
        });

    errorGuard.Cancel();
}

SyncDeviceStatusRequest HostSyncDeviceStatusRequest::ComposeSyncDeviceStatusRequest(const std::vector<uint8_t> &salt,
    uint64_t challenge)
{
    auto localProfile = GetCrossDeviceCommManager().GetLocalDeviceProfile();
    SyncDeviceStatusRequest request = BuildSyncDeviceStatusRequest(localProfile, salt, challenge);
    eventCollector_.SetHostCapabilityList(CapabilityConverter::ToUnderlyingVec(request.hostCapabilityList));
    return request;
}

SyncDeviceStatusRequest HostSyncDeviceStatusRequest::BuildSyncDeviceStatusRequest(
    const LocalDeviceProfile &localProfile, const std::vector<uint8_t> &salt, uint64_t challenge)
{
    SyncDeviceStatusRequest request = {};
    request.hostProtocolIdList = localProfile.hostProtocols;
    request.hostCapabilityList = localProfile.hostCapabilities;
    request.hostDeviceKey.deviceUserId = hostUserKey_.userId;
    request.hostDeviceKey.deviceSubProfileId = hostUserKey_.subProfileId;
    request.salt = salt;
    request.challenge = challenge;
    return request;
}

void HostSyncDeviceStatusRequest::SendSyncDeviceStatusRequest(SyncDeviceStatusRequest request,
    std::optional<ProtocolId> selectedProtocolId, const std::optional<SignedSyncPayload> &payload)
{
    hostProtocolIdList_ =
        selectedProtocolId.has_value() ? std::vector<ProtocolId> { *selectedProtocolId } : request.hostProtocolIdList;
    request.hostProtocolIdList = hostProtocolIdList_;

    Attributes wireRequest;
    EncodeSyncDeviceStatusRequest(request, wireRequest);

    if (payload.has_value()) {
        EncodeCompanionUserKey(payload->companionUserKey, wireRequest);
        AttachBindingSignatureAttributes(payload->challenge, payload->signature, wireRequest);
    }

    eventCollector_.SetHostProtocolIdList(ProtocolIdConverter::ToUnderlyingVec(hostProtocolIdList_));
    eventCollector_.EnterWait(HostSyncDeviceStatusStages::WAIT_SYNC_DEVICE_STATUS_REPLY);
    // clang-format off
    if (!SendMessage(MessageType::SYNC_DEVICE_STATUS, std::move(wireRequest),
        [weakSelf = weak_from_this()](const Attributes &message) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleSyncDeviceStatusReply(message);
        })) {
        // clang-format on
        IAM_LOGE("%{public}s SendMessage failed", GetDescription());
        CompleteWithError(ResultCode::COMMUNICATION_ERROR);
    }
}

void HostSyncDeviceStatusRequest::HandleBindingSignatureChallengeResult(ResultCode resultCode,
    const BindingSignatureChallengeResult &challengeResult, const SyncDeviceStatusRequest &request)
{
    if (IsFinished()) {
        return;
    }
    if (resultCode == ResultCode::GENERAL_ERROR || resultCode == ResultCode::TYPE_NOT_SUPPORT) {
        IAM_LOGW("%{public}s challenge round rejected ret=%{public}d, downgrade to v1 sync", GetDescription(),
            static_cast<int32_t>(resultCode));
        SendSyncDeviceStatusRequest(request, ProtocolId::VERSION_1);
        return;
    } else if (resultCode == ResultCode::NOT_ENROLLED) {
        IAM_LOGW("%{public}s challenge round not enrolled, redo round as discovery", GetDescription());
        SendSyncDeviceStatusRequest(request, std::nullopt);
        return;
    } else if (resultCode != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s resolve companion identity failed ret:%{public}d", GetDescription(),
            static_cast<int32_t>(resultCode));
        CompleteWithError(resultCode);
        return;
    }

    auto matched = QueryCompanionStatus(challengeResult.companionUserKey);
    if (matched.has_value() && matched->isValid) {
        if (matched->enrolledProtocolId == ProtocolId::VERSION_2) {
            SignAndSendSyncRequest(challengeResult, *matched, request);
            return;
        }

        IAM_LOGI("%{public}s identity resolved: credential version=V1", GetDescription());
        SendSyncDeviceStatusRequest(request, ProtocolId::VERSION_1);
        return;
    }

    IAM_LOGI("%{public}s identity resolved: unprotected discovery sync", GetDescription());
    SendSyncDeviceStatusRequest(request, std::nullopt);
}

void HostSyncDeviceStatusRequest::SignAndSendSyncRequest(const BindingSignatureChallengeResult &challengeResult,
    const CompanionStatus &matched, const SyncDeviceStatusRequest &request)
{
    IAM_LOGI("%{public}s identity resolved: credential version=V2, peerDeviceId=%{public}s", GetDescription(),
        GetTruncatedString(companionDeviceKey_.deviceId).c_str());

    HostGetBindingSignatureInput signInput = {};
    signInput.templateId = matched.templateId;
    signInput.challenge = challengeResult.challenge;
    HostGetBindingSignatureOutput signOutput = {};
    ResultCode ret = GetSecurityAgent().HostGetBindingSignature(signInput, signOutput);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s HostGetBindingSignature failed ret=%{public}d", GetDescription(),
            static_cast<int32_t>(ret));
        CompleteWithError(ResultCode::GENERAL_ERROR);
        return;
    }

    SendSyncDeviceStatusRequest(request, std::nullopt,
        SignedSyncPayload { challengeResult.companionUserKey, challengeResult.challenge, signOutput.signature });
}

void HostSyncDeviceStatusRequest::HandleSyncDeviceStatusReply(const Attributes &reply)
{
    eventCollector_.ExitWait(HostSyncDeviceStatusStages::DONE_SYNC_DEVICE_STATUS_REPLY);
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    if (IsFinished()) {
        IAM_LOGI("%{public}s already cancelled/completed, drop late sync device status", GetDescription());
        return;
    }
    ErrorGuard errorGuard([this](ResultCode resultCode) { CompleteWithError(resultCode); });

    auto replyDataOpt = DecodeSyncDeviceStatusReply(reply);
    ENSURE_OR_RETURN_DESC(GetDescription(), replyDataOpt.has_value());
    const auto &replyData = *replyDataOpt;

    if (replyData.result != ResultCode::SUCCESS) {
        HandlePeerFailureReply(replyData, errorGuard);
        return;
    }

    auto companionStatus = QueryCompanionStatus(replyData.companionDeviceKey.AsUserKey());
    if (ResultCode validationRet = ValidateReplyParameters(replyData); validationRet != ResultCode::SUCCESS) {
        errorGuard.UpdateErrorCode(validationRet);
        return;
    }
    std::vector<Capability> authenticatedCapabilities;
    const bool companionCheckOk = EndCompanionCheck(replyData, companionStatus, authenticatedCapabilities);
    UpdateCompanionUserIdAndSubProfileId(replyData.companionDeviceKey.AsUserKey());

    ProtocolId freshBindingProtocolId = ComputeFreshBindingProtocolId(replyData.companionSupportedProtocolIdList);
    if (freshBindingProtocolId == ProtocolId::INVALID) {
        IAM_LOGE("%{public}s no common protocol with the announced support set", GetDescription());
        errorGuard.UpdateErrorCode(ResultCode::PROTOCOL_NEGOTIATION_FAILED);
        return;
    }
    ProtocolId selectedProtocolId = freshBindingProtocolId;
    if (companionCheckOk) {
        selectedProtocolId = companionStatus->enrolledProtocolId;
    }
    const std::vector<Capability> &selectedCompanionCapabilityList =
        companionCheckOk ? authenticatedCapabilities : replyData.companionCapabilityList;

    SyncDeviceStatus syncDeviceStatus =
        BuildSyncDeviceStatus(replyData, selectedCompanionCapabilityList, selectedProtocolId, freshBindingProtocolId);

    eventCollector_.SetPeerSupportedProtocolIdList(
        ProtocolIdConverter::ToUnderlyingVec(replyData.companionSupportedProtocolIdList));
    eventCollector_.SetSelectedProtocolId(ProtocolIdConverter::ToUnderlying(selectedProtocolId));
    eventCollector_.SetSecureProtocolId(SecureProtocolIdConverter::ToUnderlying(syncDeviceStatus.secureProtocolId));

    errorGuard.Cancel();
    CompleteWithSuccess(syncDeviceStatus);
}
void HostSyncDeviceStatusRequest::HandlePeerFailureReply(const SyncDeviceStatusReply &replyData, ErrorGuard &errorGuard)
{
    IAM_LOGE("%{public}s peer sync failed, peerResult=%{public}d", GetDescription(),
        static_cast<int32_t>(replyData.result));
    if (replyData.result == ResultCode::BINDING_SIGNATURE_VERIFY_FAILED ||
        replyData.result == ResultCode::NOT_ENROLLED) {
        InvalidateCompanion(replyData.companionUserKey, replyData.result);
    }
    ResultCode reportCode = (replyData.result == ResultCode::PROTOCOL_NEGOTIATION_FAILED ||
                                replyData.result == ResultCode::SECURE_PROTOCOL_NOT_SUPPORTED ||
                                replyData.result == ResultCode::NOT_ENROLLED ||
                                replyData.result == ResultCode::BINDING_SIGNATURE_VERIFY_FAILED)
        ? replyData.result
        : ResultCode::PEER_SYNC_FAILED;
    errorGuard.UpdateErrorCode(reportCode);
}

SyncDeviceStatus HostSyncDeviceStatusRequest::BuildSyncDeviceStatus(const SyncDeviceStatusReply &reply,
    const std::vector<Capability> &selectedCompanionCapabilityList, ProtocolId selectedProtocolId,
    ProtocolId freshBindingProtocolId) const
{
    SyncDeviceStatus syncDeviceStatus = {};
    syncDeviceStatus.needSync = true;
    syncDeviceStatus.selectedCompanionCapabilityList = selectedCompanionCapabilityList;
    syncDeviceStatus.companionSupportedBusinessIds = reply.companionSupportedBusinessIds;
    syncDeviceStatus.secureProtocolId = reply.secureProtocolId;
    syncDeviceStatus.deviceUserName = reply.deviceUserName;
    syncDeviceStatus.deviceName = reply.deviceName;
    syncDeviceStatus.companionUserKey = reply.companionDeviceKey.AsUserKey();
    syncDeviceStatus.deviceSubProfileName = reply.deviceSubProfileName;
    syncDeviceStatus.maxAuthTrustLevel = reply.maxAuthTrustLevel;
    syncDeviceStatus.selectedProtocolId = selectedProtocolId;
    syncDeviceStatus.freshBindingProtocolId = freshBindingProtocolId;
    return syncDeviceStatus;
}

std::optional<CompanionStatus> HostSyncDeviceStatusRequest::QueryCompanionStatus(const UserKey &companionUserKey) const
{
    DeviceKey peerKey = companionDeviceKey_;
    peerKey.deviceUserId = companionUserKey.userId;
    peerKey.deviceSubProfileId = companionUserKey.subProfileId;
    return GetCompanionManager().GetCompanionStatus(hostUserKey_, peerKey);
}

void HostSyncDeviceStatusRequest::InvalidateCompanion(const std::optional<UserKey> &companionUserKey,
    ResultCode peerResult)
{
    std::string reason;
    if (peerResult == ResultCode::NOT_ENROLLED) {
        reason = "peer reported binding not enrolled";
    } else if (peerResult == ResultCode::BINDING_SIGNATURE_VERIFY_FAILED) {
        reason = "peer rejected binding signature";
    } else {
        IAM_LOGW("%{public}s unexpected peer result %{public}d, skip credential invalidation", GetDescription(),
            static_cast<int32_t>(peerResult));
        return;
    }

    if (!companionUserKey.has_value()) {
        IAM_LOGW("%{public}s refusal carries no peer identity, skip credential invalidation", GetDescription());
        return;
    }
    auto companionStatus = QueryCompanionStatus(*companionUserKey);
    if (!companionStatus.has_value()) {
        IAM_LOGW("%{public}s %{public}s, no local credential found", GetDescription(), reason.c_str());
        return;
    }
    if (!companionStatus->isValid) {
        IAM_LOGI("%{public}s %{public}s, credential already invalid", GetDescription(), reason.c_str());
        return;
    }
    IAM_LOGE("%{public}s %{public}s, invalidate credential", GetDescription(), reason.c_str());
    GetCompanionManager().SetTemplateInvalid(companionStatus->templateId, reason);
}

ResultCode HostSyncDeviceStatusRequest::ValidateReplyParameters(const SyncDeviceStatusReply &reply) const
{
    if (reply.companionProofProtocolIdList.empty()) {
        return ResultCode::PROTOCOL_NEGOTIATION_FAILED;
    }
    if (IntersectLists(reply.companionProofProtocolIdList, hostProtocolIdList_).empty()) {
        return ResultCode::PROTOCOL_NEGOTIATION_FAILED;
    }
    if (IntersectLists(reply.companionProofProtocolIdList, reply.companionSupportedProtocolIdList).size() !=
        reply.companionProofProtocolIdList.size()) {
        IAM_LOGE("%{public}s announced support set does not cover the proof list", GetDescription());
        return ResultCode::PROTOCOL_NEGOTIATION_FAILED;
    }
    return ResultCode::SUCCESS;
}

bool HostSyncDeviceStatusRequest::EndCompanionCheck(const SyncDeviceStatusReply &reply,
    const std::optional<CompanionStatus> &companionStatus, std::vector<Capability> &outCapabilities)
{
    if (!companionStatus) {
        IAM_LOGI("%{public}s companionStatus not exist", GetDescription());
        return false;
    }

    eventCollector_.SetTemplateIdList({ companionStatus->templateId });
    desc_.SetTemplateId(companionStatus->templateId);

    // an invalid credential is treated as not enrolled (no re-report, no verification, no revival)
    if (!companionStatus->isValid) {
        IAM_LOGI("%{public}s credential already invalid, discovery round", GetDescription());
        return false;
    }

    if (reply.secMessage.empty()) {
        // a bound peer must always prove itself, V1 and V2 alike; silence invalidates
        IAM_LOGE("%{public}s bound peer returned no proof, invalidate", GetDescription());
        GetCompanionManager().SetTemplateInvalid(companionStatus->templateId, "bound peer returned no proof");
        return false;
    }

    HostEndCompanionCheckOutput checkOutput = {};
    ResultCode ret = HostEndCompanionCheck(companionStatus->templateId, reply, checkOutput);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s authenticated companion check failed ret=%{public}d", GetDescription(),
            static_cast<int32_t>(ret));
        std::string reason = "sync companion check failed";
        if (ret == ResultCode::CAPABILITY_NEGOTIATION_FAILED) {
            reason = "sync capability list diverged";
        } else if (ret == ResultCode::PROTOCOL_NEGOTIATION_FAILED) {
            reason = "sync protocol list diverged";
        }
        GetCompanionManager().SetTemplateInvalid(companionStatus->templateId, reason);
        // invalidation does not fail the round: it still concludes as discovery from this reply
        return false;
    }
    needCancelCompanionCheck_ = false;
    outCapabilities = CapabilityConverter::FromUnderlyingVec(checkOutput.companionCapabilityList);
    return true;
}

ResultCode HostSyncDeviceStatusRequest::HostEndCompanionCheck(TemplateId templateId, const SyncDeviceStatusReply &reply,
    HostEndCompanionCheckOutput &output)
{
    HostEndCompanionCheckInput input = BuildHostEndCompanionCheckInput(templateId, reply);
    return GetSecurityAgent().HostEndCompanionCheck(input, output);
}

uint32_t HostSyncDeviceStatusRequest::GetMaxConcurrency() const
{
    return 100; // Spec: max 100 concurrent HostSyncDeviceStatusRequest (Rust limited to 10 by CA)
}

bool HostSyncDeviceStatusRequest::ShouldCancelOnNewRequest([[maybe_unused]] const IRequest &newRequest) const
{
    // Spec: not preempted by any request type
    return false;
}

HostEndCompanionCheckInput HostSyncDeviceStatusRequest::BuildHostEndCompanionCheckInput(TemplateId templateId,
    const SyncDeviceStatusReply &reply) const
{
    HostEndCompanionCheckInput input = {};
    input.requestId = GetRequestId();
    input.templateId = templateId;
    input.secureProtocolId = reply.secureProtocolId;
    input.secMessage = reply.secMessage;
    return input;
}

void HostSyncDeviceStatusRequest::UpdateCompanionUserIdAndSubProfileId(const UserKey &companionUserKey)
{
    IAM_LOGI("companionUserId: %{public}d, companionSubProfileId: %{public}d", companionUserKey.userId,
        companionUserKey.subProfileId);
    companionDeviceKey_.deviceUserId = companionUserKey.userId;
    companionDeviceKey_.deviceSubProfileId = companionUserKey.subProfileId;
    SetPeerDeviceKey(companionDeviceKey_);
    desc_.SetDeviceId(companionDeviceKey_);
    eventCollector_.SetCompanionUserKey(companionUserKey);
    eventCollector_.SetCompanionDeviceKey(companionDeviceKey_);
}

ProtocolId HostSyncDeviceStatusRequest::ComputeFreshBindingProtocolId(
    const std::vector<ProtocolId> &companionSupportedProtocolIdList) const
{
    auto localProfile = GetCrossDeviceCommManager().GetLocalDeviceProfile();
    for (const auto &hostProtocol : localProfile.hostProtocols) {
        if (std::find(companionSupportedProtocolIdList.begin(), companionSupportedProtocolIdList.end(), hostProtocol) !=
            companionSupportedProtocolIdList.end()) {
            return hostProtocol;
        }
    }
    IAM_LOGE("%{public}s no common protocol, hostProtocols:%{public}s companionProtocols:%{public}s", GetDescription(),
        GetVectorString(ProtocolIdConverter::ToUnderlyingVec(localProfile.hostProtocols)).c_str(),
        GetVectorString(ProtocolIdConverter::ToUnderlyingVec(companionSupportedProtocolIdList)).c_str());
    return ProtocolId::INVALID;
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
