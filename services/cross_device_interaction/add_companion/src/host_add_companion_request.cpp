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

#include "host_add_companion_request.h"

#include <algorithm>
#include <nlohmann/json.hpp>

#include "iam_check.h"
#include "iam_log_tracer.h"
#include "iam_logger.h"
#include "iam_para2str.h"

#include "adapter_manager.h"
#include "add_companion_message.h"
#include "business_id_util.h"
#include "cda_json_helper.h"
#include "common_defines.h"
#include "common_message.h"
#include "companion_device_auth_ffi_util.h"
#include "companion_icon_store.h"
#include "companion_manager.h"
#include "error_guard.h"
#include "fwk_common.h"
#include "misc_manager.h"
#include "request_stages.h"
#include "security_agent.h"
#include "singleton_manager.h"
#include "task_runner_manager.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_HOST_ADD_COMPANION_REQUEST

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
HostAddCompanionRequest::HostAddCompanionRequest(ScheduleId scheduleId, const std::vector<uint8_t> &fwkMessage,
    uint32_t tokenId, const std::string &additionalInfo, FwkResultCallback &&requestCallback)
    : OutboundRequest(RequestType::HOST_ADD_COMPANION_REQUEST, ConnectionMode::FOREGROUND, scheduleId,
          DEFAULT_REQUEST_TIMEOUT_MS),
      fwkMessage_(fwkMessage),
      tokenId_(tokenId),
      additionalInfo_(additionalInfo),
      requestCallback_(std::move(requestCallback))
{
    ParseAdditionalInfo();
}

void HostAddCompanionRequest::ParseAdditionalInfo()
{
    if (additionalInfo_.empty()) {
        IAM_LOGI("%{public}s additionalInfo is empty", GetDescription());
        return;
    }

    IAM_LOGI("%{public}s parsing additionalInfo", GetDescription());
    auto json = TryParseJson(additionalInfo_);
    if (!json.has_value()) {
        IAM_LOGE("%{public}s failed to parse additionalInfo JSON", GetDescription());
        return;
    }

    auto it = json->find("enabled_business_ids");
    if (it == json->end() || !it->is_array()) {
        IAM_LOGI("%{public}s no enabled_business_ids array in additionalInfo", GetDescription());
        return;
    }

    std::vector<BusinessId> parsedIds = ParseBusinessIdsFromJson(*it);
    // Validation needs the peer's announced support set, which only exists after device selection;
    // the parsed ids are filtered in HandleDeviceSelectResult before they are written after add companion.
    enabledBusinessIdsFromAdditionalInfo_ = std::move(parsedIds);
}

std::vector<BusinessId> HostAddCompanionRequest::ParseBusinessIdsFromJson(const nlohmann::json &businessIdsArray)
{
    std::vector<BusinessId> parsedIds;
    for (const auto &item : businessIdsArray) {
        ENSURE_OR_CONTINUE_DESC(GetDescription(), item.is_number());
        BusinessId id = static_cast<BusinessId>(item.get<int32_t>());
        parsedIds.push_back(id);
    }
    return parsedIds;
}

void HostAddCompanionRequest::ValidateAndFilterBusinessIds(const DeviceStatus &deviceStatus)
{
    if (enabledBusinessIdsFromAdditionalInfo_.empty()) {
        return;
    }

    auto localProfile = GetCrossDeviceCommManager().GetLocalDeviceProfile();
    std::vector<BusinessId> validIds = FilterEnabledBusinessIds(enabledBusinessIdsFromAdditionalInfo_,
        localProfile.hostSupportedBusinessIds, deviceStatus.supportedBusinessIds);
    for (const auto &id : enabledBusinessIdsFromAdditionalInfo_) {
        if (std::find(validIds.begin(), validIds.end(), id) == validIds.end()) {
            IAM_LOGE("%{public}s enabled business id: %{public}d is not supported, skipping", GetDescription(),
                static_cast<int32_t>(id));
        }
    }

    enabledBusinessIdsFromAdditionalInfo_ = std::move(validIds);
    std::vector<int32_t> businessIdValues;
    for (const auto &id : enabledBusinessIdsFromAdditionalInfo_) {
        businessIdValues.push_back(static_cast<int32_t>(id));
    }
    IAM_LOGI("%{public}s parsed %{public}zu valid business IDs from additionalInfo: %{public}s", GetDescription(),
        enabledBusinessIdsFromAdditionalInfo_.size(), GetVectorString(businessIdValues).c_str());
}

bool HostAddCompanionRequest::OnStart([[maybe_unused]] ErrorGuard &errorGuard)
{
    GetCompanionManager().ReconcileWithSecurityAgent();

    bool selectorSet = GetMiscManager().GetDeviceSelectResult(tokenId_, SelectPurpose::SELECT_ADD_DEVICE,
        [weakSelf = weak_from_this()](const std::vector<DeviceKey> &selectedDevices,
            const std::optional<std::vector<uint8_t>> &selectionContext) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleDeviceSelectResult(selectedDevices, selectionContext);
        });
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), selectorSet, false);
    eventCollector_.EnterWait(HostAddCompanionStages::WAIT_DEVICE_SELECT);
    return true;
}

void HostAddCompanionRequest::HandleDeviceSelectResult(const std::vector<DeviceKey> &selectedDevices,
    const std::optional<std::vector<uint8_t>> &selectionContext)
{
    ENSURE_OR_RETURN_DESC(GetDescription(), !deviceSelectResultHandled_);
    deviceSelectResultHandled_ = true;
    eventCollector_.ExitWait(HostAddCompanionStages::DONE_DEVICE_SELECT);
    IAM_LOGI("%{public}s HandleDeviceSelectResult", GetDescription());
    if (IsFinished()) {
        IAM_LOGI("%{public}s already cancelled/completed, drop late device select", GetDescription());
        return;
    }
    ErrorGuard errorGuard([this](ResultCode result) { CompleteWithError(result); });

    if (selectionContext.has_value()) {
        CompanionIcon icon;
        ResultCode parseRet = ParseIconSelectionContext(*selectionContext, icon);
        if (parseRet != ResultCode::SUCCESS) {
            IAM_LOGE("%{public}s invalid icon selectionContext ret=%{public}d", GetDescription(),
                static_cast<int32_t>(parseRet));
            errorGuard.UpdateErrorCode(ResultCode::INVALID_PARAMETERS);
            return;
        }
        companionIcon_ = std::move(icon);
    } else {
        IAM_LOGI("%{public}s selectionContext absent, no icon to store", GetDescription());
    }

    if (selectedDevices.size() != 1) {
        IAM_LOGE("%{public}s unexpected number of devices selected: %{public}zu", GetDescription(),
            selectedDevices.size());
        return;
    }

    SetPeerDeviceKey(selectedDevices[0]);
    desc_.SetDeviceId(selectedDevices[0]);
    IAM_LOGI("%{public}s selected companion device: %{public}s", GetDescription(),
        selectedDevices[0].GetDesc().c_str());
    ENSURE_OR_RETURN(selectedDevices[0].deviceUserId != INVALID_USER_ID);

    auto status = GetCrossDeviceCommManager().GetDeviceStatus(selectedDevices[0]);
    ENSURE_OR_RETURN_DESC(GetDescription(), status.has_value());
    // Re-adding is a fresh binding: consume the discovery-view candidate each sync recomputes
    // from full support lists, not the binding view pinning the old credential's version.
    ENSURE_OR_RETURN_DESC(GetDescription(), status->freshBindingProtocolId != ProtocolId::INVALID);
    selectedProtocolId_ = status->freshBindingProtocolId;

    ValidateAndFilterBusinessIds(*status);

    if (!OpenConnection()) {
        IAM_LOGE("%{public}s OpenConnection failed", GetDescription());
        errorGuard.UpdateErrorCode(ResultCode::COMMUNICATION_ERROR);
        return;
    }
    errorGuard.Cancel();
}

void HostAddCompanionRequest::OnConnected()
{
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    if (IsFinished()) {
        IAM_LOGI("%{public}s already cancelled/completed, drop late connected", GetDescription());
        return;
    }
    ErrorGuard errorGuard([this](ResultCode result) { CompleteWithError(result); });

    auto hostDeviceKeyOpt = QueryLocalDeviceKey();
    ENSURE_OR_RETURN_DESC(GetDescription(), hostDeviceKeyOpt.has_value());
    hostDeviceKey_ = hostDeviceKeyOpt.value();

    auto peerDeviceKeyOpt = GetPeerDeviceKey();
    ENSURE_OR_RETURN_DESC(GetDescription(), peerDeviceKeyOpt.has_value());
    auto secureProtocolIdOpt = QuerySecureProtocolId(peerDeviceKeyOpt.value());
    ENSURE_OR_RETURN_DESC(GetDescription(), secureProtocolIdOpt.has_value());
    ENSURE_OR_RETURN_DESC(GetDescription(), *secureProtocolIdOpt != SecureProtocolId::INVALID);
    secureProtocolId_ = *secureProtocolIdOpt;

    if (!ValidateSelectedProtocol()) {
        errorGuard.UpdateErrorCode(ResultCode::PROTOCOL_NEGOTIATION_FAILED);
        return;
    }

    eventCollector_.SetHostUserKey(UserKey { hostDeviceKey_.deviceUserId, hostDeviceKey_.deviceSubProfileId });
    eventCollector_.SetCompanionDeviceKey(*peerDeviceKeyOpt);
    eventCollector_.SetConnectionName(GetConnectionName());
    eventCollector_.SetScheduleId(GetScheduleId());

    std::vector<uint8_t> initKeyNegotiationRequestSecMessage;
    ResultCode ret = CallHostGetInitKeyNegotiation(initKeyNegotiationRequestSecMessage);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s CallHostGetInitKeyNegotiation failed", GetDescription());
        errorGuard.UpdateErrorCode(ret);
        return;
    }

    ret = SendInitKeyNegotiationRequest(initKeyNegotiationRequestSecMessage);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s SendInitKeyNegotiationRequest failed", GetDescription());
        errorGuard.UpdateErrorCode(ret);
        return;
    }
    errorGuard.Cancel();
}

std::optional<DeviceKey> HostAddCompanionRequest::QueryLocalDeviceKey()
{
    return GetCrossDeviceCommManager().GetLocalDeviceKeyByConnectionName(GetConnectionName());
}

std::optional<SecureProtocolId> HostAddCompanionRequest::QuerySecureProtocolId(const DeviceKey &peerDeviceKey)
{
    return GetCrossDeviceCommManager().HostGetSecureProtocolId(peerDeviceKey);
}

bool HostAddCompanionRequest::ValidateSelectedProtocol()
{
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), selectedProtocolId_ != ProtocolId::INVALID, false);

    auto localProfile = GetCrossDeviceCommManager().GetLocalDeviceProfile();
    if (std::find(localProfile.hostProtocols.begin(), localProfile.hostProtocols.end(), selectedProtocolId_) ==
        localProfile.hostProtocols.end()) {
        IAM_LOGE("%{public}s negotiated protocol %{public}hu is not locally supported", GetDescription(),
            static_cast<uint16_t>(selectedProtocolId_));
        selectedProtocolId_ = ProtocolId::INVALID;
        return false;
    }
    IAM_LOGI("%{public}s negotiated protocol=%{public}hu", GetDescription(),
        static_cast<uint16_t>(selectedProtocolId_));
    return true;
}

ResultCode HostAddCompanionRequest::CallHostGetInitKeyNegotiation(
    std::vector<uint8_t> &initKeyNegotiationRequestSecMessage)
{
    HostGetInitKeyNegotiationInput input = {
        .requestId = GetRequestId(),
        .secureProtocolId = secureProtocolId_,
        .selectedProtocolId = selectedProtocolId_,
    };
    HostGetInitKeyNegotiationOutput output = {};
    ResultCode ret = GetSecurityAgent().HostGetInitKeyNegotiation(input, output);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s HostGetInitKeyNegotiation failed ret=%{public}d", GetDescription(), ret);
        return ret;
    }
    needCancelAddCompanion_ = true;
    initKeyNegotiationRequestSecMessage = std::move(output.secMessage);
    return ResultCode::SUCCESS;
}

ResultCode HostAddCompanionRequest::SendInitKeyNegotiationRequest(
    const std::vector<uint8_t> &initKeyNegotiationRequestSecMessage)
{
    InitKeyNegotiationRequest initRequest { .hostDeviceKey = hostDeviceKey_,
        .selectedProtocolId = selectedProtocolId_,
        .secMessage = initKeyNegotiationRequestSecMessage };
    Attributes request = {};
    EncodeInitKeyNegotiationRequest(initRequest, request);
    eventCollector_.EnterWait(HostAddCompanionStages::WAIT_INIT_KEY_NEGOTIATION_REPLY);
    bool sendRet = SendMessage(MessageType::INIT_KEY_NEGOTIATION, std::move(request),
        [weakSelf = weak_from_this()](const Attributes &reply) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleInitKeyNegotiationReply(reply);
        });
    if (!sendRet) {
        IAM_LOGE("%{public}s SendMessage failed", GetDescription());
        return ResultCode::COMMUNICATION_ERROR;
    }
    return ResultCode::SUCCESS;
}

std::weak_ptr<OutboundRequest> HostAddCompanionRequest::GetWeakPtr()
{
    return weak_from_this();
}

void HostAddCompanionRequest::HandleInitKeyNegotiationReply(const Attributes &reply)
{
    eventCollector_.ExitWait(HostAddCompanionStages::DONE_INIT_KEY_NEGOTIATION_REPLY);
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    if (IsFinished()) {
        IAM_LOGI("%{public}s already cancelled/completed, drop late init key negotiation", GetDescription());
        return;
    }
    ErrorGuard errorGuard([this](ResultCode result) { CompleteWithError(result); });

    auto initReplyOpt = DecodeInitKeyNegotiationReply(reply);
    ENSURE_OR_RETURN_DESC(GetDescription(), initReplyOpt.has_value());

    const auto &initReply = *initReplyOpt;
    if (initReply.result != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s init key negotiation failed result=%{public}d", GetDescription(),
            static_cast<int32_t>(initReply.result));
        errorGuard.UpdateErrorCode(initReply.result);
        return;
    }

    auto companionDeviceKey = GetPeerDeviceKey();
    ENSURE_OR_RETURN_DESC(GetDescription(), companionDeviceKey.has_value());

    std::vector<uint8_t> beginAddHostBindingRequestSecMessage;
    bool ret = BeginAddCompanion(initReply, beginAddHostBindingRequestSecMessage, errorGuard);
    ENSURE_OR_RETURN_DESC(GetDescription(), ret);
    // clang-format off
    BeginAddHostBindingRequest beginRequest = {
        .companionUserKey = UserKey { companionDeviceKey->deviceUserId, companionDeviceKey->deviceSubProfileId },
        .secMessage = std::move(beginAddHostBindingRequestSecMessage)
    };
    // clang-format on
    Attributes request = {};
    EncodeBeginAddHostBindingRequest(beginRequest, request);
    eventCollector_.EnterWait(HostAddCompanionStages::WAIT_BEGIN_ADD_HOST_BINDING_REPLY);

    bool sendRet = SendMessage(MessageType::BEGIN_ADD_HOST_BINDING, std::move(request),
        [weakSelf = weak_from_this()](const Attributes &message) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleBeginAddHostBindingReply(message);
        });
    if (!sendRet) {
        IAM_LOGE("%{public}s SendMessage failed", GetDescription());
        errorGuard.UpdateErrorCode(ResultCode::COMMUNICATION_ERROR);
        return;
    }
    errorGuard.Cancel();
}

bool HostAddCompanionRequest::BuildBeginAddCompanionInput(const InitKeyNegotiationReply &reply,
    HostBeginAddCompanionInput &input) const
{
    auto companionDeviceKey = GetPeerDeviceKey();
    ENSURE_OR_RETURN_VAL(companionDeviceKey.has_value(), false);
    input.requestId = GetRequestId();
    input.scheduleId = GetScheduleId();
    input.hostDeviceKey = hostDeviceKey_;
    input.companionDeviceKey = *companionDeviceKey;
    input.fwkMessage = fwkMessage_;
    input.secureProtocolId = secureProtocolId_;
    auto localProfile = GetCrossDeviceCommManager().GetLocalDeviceProfile();
    input.hostCapabilityList = CapabilityConverter::ToUnderlyingVec(localProfile.hostCapabilities);
    input.hostProtocolIdList = { ProtocolIdConverter::ToUnderlying(selectedProtocolId_) };
    ENSURE_OR_RETURN_VAL(GetCrossDeviceCommManager().GetDeviceStatus(*companionDeviceKey).has_value(), false);
    input.secMessage = reply.secMessage;
    return true;
}

bool HostAddCompanionRequest::BeginAddCompanion(const InitKeyNegotiationReply &reply,
    std::vector<uint8_t> &beginAddHostBindingRequestSecMessage, ErrorGuard &errorGuard)
{
    HostBeginAddCompanionInput input;
    bool buildOk = BuildBeginAddCompanionInput(reply, input);
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), buildOk, false);
    std::vector<SelectedAlgorithms> selectedAlgorithmsList;
    ResultCode ret =
        GetCompanionManager().BeginAddCompanion(input, beginAddHostBindingRequestSecMessage, selectedAlgorithmsList);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s BeginAddCompanion failed ret=%{public}d", GetDescription(), ret);
        errorGuard.UpdateErrorCode(ret);
        return false;
    }
    eventCollector_.SetSelectedAlgorithms(selectedAlgorithmsList);
    return true;
}

void HostAddCompanionRequest::HandleBeginAddHostBindingReply(const Attributes &reply)
{
    eventCollector_.ExitWait(HostAddCompanionStages::DONE_BEGIN_ADD_HOST_BINDING_REPLY);
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    if (IsFinished()) {
        IAM_LOGI("%{public}s already cancelled/completed, drop late begin add host binding", GetDescription());
        return;
    }
    ErrorGuard errorGuard([this](ResultCode result) { CompleteWithError(result); });

    auto beginReplyOpt = DecodeBeginAddHostBindingReply(reply);
    ENSURE_OR_RETURN_DESC(GetDescription(), beginReplyOpt.has_value());

    if (beginReplyOpt->result != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s begin add host binding reply failed result=%{public}d", GetDescription(),
            static_cast<int32_t>(beginReplyOpt->result));
        errorGuard.UpdateErrorCode(beginReplyOpt->result);
        return;
    }

    ResultCode endRet = EndAddCompanion(*beginReplyOpt, fwkResultMessage_);
    if (endRet != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s EndAddCompanion failed", GetDescription());
        errorGuard.UpdateErrorCode(endRet);
        return;
    }

    bool sendRet = SendEndAddHostBindingRequest(ResultCode::SUCCESS);
    if (!sendRet) {
        IAM_LOGE("%{public}s SendEndAddHostBindingRequest failed", GetDescription());
        errorGuard.UpdateErrorCode(ResultCode::COMMUNICATION_ERROR);
        return;
    }

    errorGuard.Cancel();
}

std::optional<PersistedCompanionStatus> HostAddCompanionRequest::BuildPersistedCompanionStatus(
    const DeviceStatus &deviceStatus)
{
    auto companionDeviceKey = GetPeerDeviceKey();
    if (!companionDeviceKey.has_value()) {
        return std::nullopt;
    }

    PersistedCompanionStatus companionStatus = {};
    // The companion manager compares this key as a whole (sub-profile id included) with the active user key.
    companionStatus.hostUserKey = hostDeviceKey_.AsUserKey();
    companionStatus.companionDeviceKey = *companionDeviceKey;
    companionStatus.deviceModelInfo = deviceStatus.deviceModelInfo;
    companionStatus.deviceUserName = deviceStatus.deviceUserName;
    companionStatus.deviceName = deviceStatus.deviceName;
    companionStatus.deviceType = deviceStatus.deviceType;
    companionStatus.deviceSubProfileName = deviceStatus.deviceSubProfileName;
    companionStatus.isValid = true;
    companionStatus.enrolledProtocolId = selectedProtocolId_;
    companionStatus.iconFileName = companionIcon_.value_or(CompanionIcon {}).fileName;
    return companionStatus;
}

HostEndAddCompanionInput HostAddCompanionRequest::BuildEndAddCompanionInput(
    const PersistedCompanionStatus &companionStatus, const DeviceStatus &deviceStatus,
    const std::vector<uint8_t> &beginAddHostBindingReplySecMessage)
{
    HostEndAddCompanionInput input = {};
    input.requestId = GetRequestId();
    input.companionStatus = companionStatus;
    input.secureProtocolId = secureProtocolId_;
    input.supportedBusinessIds = deviceStatus.supportedBusinessIds;
    input.secMessage = beginAddHostBindingReplySecMessage;
    return input;
}

void HostAddCompanionRequest::ProcessEndAddCompanionOutput(const HostEndAddCompanionOutput &output,
    std::vector<uint8_t> &fwkResultMessage)
{
    needCancelAddCompanion_ = false;
    auto templateId = output.templateId;
    ENSURE_OR_RETURN_DESC(GetDescription(), templateId != 0);
    templateId_ = templateId;
    desc_.SetTemplateId(templateId);

    fwkResultMessage = output.fwkResultMessage;
    endAddHostBindingRequestSecMessage_ = output.secMessage;
    tokenAuthAtl_ = output.tokenAuthAtl;
    enrolledCapabilityList_ = CapabilityConverter::FromUnderlyingVec(output.enrolledCapabilityList);

    eventCollector_.SetTemplateIdList({ templateId });
    eventCollector_.SetAtl(output.maxAtl);
    eventCollector_.SetEsl(output.esl);

    // Update enabled business IDs if parsed from additionalInfo
    if (!enabledBusinessIdsFromAdditionalInfo_.empty()) {
        ResultCode ret =
            GetCompanionManager().UpdateCompanionEnabledBusinessIds(templateId, enabledBusinessIdsFromAdditionalInfo_);
        if (ret != ResultCode::SUCCESS) {
            IAM_LOGE("%{public}s UpdateCompanionEnabledBusinessIds failed ret=%{public}d", GetDescription(), ret);
        } else {
            IAM_LOGI("%{public}s updated enabled business IDs from additionalInfo", GetDescription());
        }
    }
}

ResultCode HostAddCompanionRequest::EndAddCompanion(const BeginAddHostBindingReply &reply,
    std::vector<uint8_t> &fwkResultMessage)
{
    auto companionDeviceKey = GetPeerDeviceKey();
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), companionDeviceKey.has_value(), ResultCode::GENERAL_ERROR);

    auto deviceStatus = GetCrossDeviceCommManager().GetDeviceStatus(*companionDeviceKey);
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), deviceStatus.has_value(), ResultCode::GENERAL_ERROR);

    auto companionStatusOpt = BuildPersistedCompanionStatus(*deviceStatus);
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), companionStatusOpt.has_value(), ResultCode::GENERAL_ERROR);

    HostEndAddCompanionInput input = BuildEndAddCompanionInput(*companionStatusOpt, *deviceStatus, reply.secMessage);
    HostEndAddCompanionOutput output = {};
    ResultCode ret = GetCompanionManager().EndAddCompanion(input, output);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s EndAddCompanion failed ret=%{public}d", GetDescription(), ret);
        return ret;
    }
    addCompanionSucceeded_ = true;

    ProcessEndAddCompanionOutput(output, fwkResultMessage);
    if (companionIcon_.has_value()) {
        // The binding is already persisted; an icon write failure must not flip the add companion result.
        ResultCode saveRet = SaveIcon(hostDeviceKey_.deviceUserId, *companionIcon_);
        if (saveRet != ResultCode::SUCCESS) {
            IAM_LOGE("%{public}s SaveIcon failed ret=%{public}d, keep add companion result", GetDescription(),
                static_cast<int32_t>(saveRet));
        }
    }
    return ResultCode::SUCCESS;
}

bool HostAddCompanionRequest::SendEndAddHostBindingRequest(ResultCode result)
{
    auto companionDeviceKey = GetPeerDeviceKey();
    ENSURE_OR_RETURN_DESC_VAL(GetDescription(), companionDeviceKey.has_value(), false);

    EndAddHostBindingRequest requestMsg = { .hostDeviceKey = hostDeviceKey_,
        .companionUserKey = UserKey { companionDeviceKey->deviceUserId, companionDeviceKey->deviceSubProfileId },
        .result = result,
        .secMessage = std::move(
            endAddHostBindingRequestSecMessage_) }; // Contains encrypted token data (non-empty when successful)
    endAddHostBindingRequestSecMessage_.clear();
    Attributes request = {};
    EncodeEndAddHostBindingRequest(requestMsg, request);
    eventCollector_.EnterWait(HostAddCompanionStages::WAIT_END_ADD_HOST_BINDING_REPLY);

    bool sendRet = SendMessage(MessageType::END_ADD_HOST_BINDING, std::move(request),
        [weakSelf = weak_from_this()](const Attributes &message) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleEndAddHostBindingReply(message);
        });
    if (!sendRet) {
        IAM_LOGE("%{public}s SendMessage failed", GetDescription());
        return false;
    }
    return true;
}

void HostAddCompanionRequest::HandleEndAddHostBindingReply(const Attributes &reply)
{
    eventCollector_.ExitWait(HostAddCompanionStages::DONE_END_ADD_HOST_BINDING_REPLY);
    LogTraceGuard guard;
    IAM_LOGI("%{public}s start", GetDescription());
    if (IsFinished()) {
        IAM_LOGI("%{public}s already cancelled/completed, drop late end add host binding", GetDescription());
        return;
    }
    ErrorGuard errorGuard([this](ResultCode result) { CompleteWithError(result); });

    auto replyMsgOpt = DecodeEndAddHostBindingReply(reply);
    ENSURE_OR_RETURN_DESC(GetDescription(), replyMsgOpt.has_value());

    const auto &replyMsg = *replyMsgOpt;

    if (replyMsg.result != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s token distribution failed result=%{public}d, but add companion succeeded",
            GetDescription(), static_cast<int32_t>(replyMsg.result));
        errorGuard.Cancel();
        CompleteWithSuccess();
        return;
    }

    ENSURE_OR_RETURN_DESC(GetDescription(), templateId_.has_value());
    // clang-format off
    bool tokenAuthNegotiated = std::find(enrolledCapabilityList_.begin(), enrolledCapabilityList_.end(),
        Capability::TOKEN_AUTH) != enrolledCapabilityList_.end();
    // clang-format on
    if (tokenAuthNegotiated) {
        GetCompanionManager().SetCompanionTokenAuthAtl(*templateId_, tokenAuthAtl_, true);
        IAM_LOGI("%{public}s token activated successfully", GetDescription());
    } else {
        IAM_LOGI("%{public}s TokenAuth not negotiated, skip token activation", GetDescription());
    }

    errorGuard.Cancel();
    CompleteWithSuccess();
}

void HostAddCompanionRequest::InvokeCallback(ResultCode result, const std::vector<uint8_t> &fwkResultMessage)
{
    BaseRequest::InvokeCallback(result, fwkResultMessage, requestCallback_);
}

void HostAddCompanionRequest::CompleteWithError(ResultCode result)
{
    if (!AcquireCompletion()) {
        return;
    }
    IAM_LOGE("%{public}s complete with error: %{public}d", GetDescription(), result);

    // After add companion succeeded, token distribution failure is non-critical per spec
    if (addCompanionSucceeded_) {
        IAM_LOGI("%{public}s add companion succeeded, complete with success", GetDescription());
        InvokeCallback(ResultCode::SUCCESS, fwkResultMessage_);
        needCancelAddCompanion_ = false;
        ReportAndDestroy(ResultCode::SUCCESS);
        return;
    }

    if (needCancelAddCompanion_) {
        CancelRequestInput input { GetRequestId() };
        ResultCode ret = GetSecurityAgent().CancelRequest(input);
        if (ret != ResultCode::SUCCESS) {
            IAM_LOGE("%{public}s CancelRequest failed ret=%{public}d", GetDescription(), ret);
        }
        needCancelAddCompanion_ = false;
    }
    InvokeCallback(result, {});
    ReportAndDestroy(result);
}

void HostAddCompanionRequest::CompleteWithSuccess()
{
    if (!AcquireCompletion()) {
        return;
    }
    IAM_LOGI("%{public}s complete with success", GetDescription());
    InvokeCallback(ResultCode::SUCCESS, fwkResultMessage_);
    needCancelAddCompanion_ = false;
    ReportAndDestroy(ResultCode::SUCCESS);
}

uint32_t HostAddCompanionRequest::GetMaxConcurrency() const
{
    return 1; // Spec: max 1 concurrent HostAddCompanionRequest
}

bool HostAddCompanionRequest::ShouldCancelOnNewRequest(const IRequest &newRequest) const
{
    // Spec: new HostAddCompanionRequest preempts existing one
    if (newRequest.GetRequestType() == RequestType::HOST_ADD_COMPANION_REQUEST) {
        IAM_LOGI("%{public}s: preempted by new HostAddCompanion", GetDescription());
        return true;
    }

    // Spec: new HostDelegateAuthRequest preempts HostAddCompanionRequest
    if (newRequest.GetRequestType() == RequestType::HOST_DELEGATE_AUTH_REQUEST) {
        IAM_LOGI("%{public}s: preempted by new HostDelegateAuth", GetDescription());
        return true;
    }

    return false;
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
