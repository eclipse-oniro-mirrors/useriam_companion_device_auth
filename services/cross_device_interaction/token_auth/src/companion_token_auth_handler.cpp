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

#include "companion_token_auth_handler.h"

#include "iam_check.h"
#include "iam_log_tracer.h"
#include "iam_logger.h"

#include "adapter_manager.h"
#include "binding_signature_message.h"
#include "cross_device_comm_manager.h"
#include "error_guard.h"
#include "host_binding_manager.h"
#include "interaction_desc.h"
#include "interaction_event_collector.h"
#include "security_agent.h"
#include "singleton_manager.h"
#include "token_auth_message.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_COMPANION_TOKEN_AUTH_HANDLER

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

CompanionTokenAuthHandler::CompanionTokenAuthHandler() : SyncIncomingMessageHandler(MessageType::TOKEN_AUTH)
{
}

void CompanionTokenAuthHandler::HandleRequest(const Attributes &request, Attributes &reply)
{
    InteractionDesc desc(HANDLER_PREFIX, "HCTkA");
    IAM_LOGI("%{public}s start", desc.GetCStr());
    LogTraceGuard guard;

    InteractionEventCollector eventCollector("HCTkA");
    ErrorGuard errorGuard([&reply, &eventCollector](ResultCode result) {
        (void)reply.SetInt32Value(Attributes::ATTR_CDA_SA_RESULT, static_cast<int32_t>(result));
        eventCollector.Report(result);
    });

    std::string connectionName;
    if (request.GetStringValue(Attributes::ATTR_CDA_SA_CONNECTION_NAME, connectionName)) {
        desc.SetConnectionName(connectionName);
        eventCollector.SetConnectionName(connectionName);
    }

    auto localProfile = GetCrossDeviceCommManager().GetLocalDeviceProfile();
    if (!HasCapability(localProfile.companionCapabilities, Capability::TOKEN_AUTH)) {
        IAM_LOGE("%{public}s TOKEN_AUTH capability not supported by local product", desc.GetCStr());
        errorGuard.UpdateErrorCode(ResultCode::TYPE_NOT_SUPPORT);
        return;
    }

    auto tokenRequestOpt = DecodeTokenAuthRequest(request);
    if (!tokenRequestOpt.has_value()) {
        IAM_LOGE("%{public}s DecodeTokenAuthRequest failed", desc.GetCStr());
        return;
    }
    const auto &tokenRequest = *tokenRequestOpt;

    if (!IsTargetUserActiveAndAuthMaintainActive(connectionName, tokenRequest.companionUserKey.userId, desc)) {
        return;
    }

    auto hostBindingStatus =
        GetHostBindingManager().GetHostBindingStatus(tokenRequest.companionUserKey, tokenRequest.hostDeviceKey);
    ENSURE_OR_RETURN_DESC(desc.GetCStr(), hostBindingStatus.has_value());
    desc.SetBindingId(hostBindingStatus->bindingId);
    eventCollector.SetBindingId(hostBindingStatus->bindingId);

    BindingSignatureProof bindingSignatureProof = tokenRequest.bindingSignatureProof.value_or(BindingSignatureProof {});

    ResultCode ret = ProcessTokenAuth(tokenRequest, *hostBindingStatus, bindingSignatureProof, reply);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("%{public}s CompanionProcessTokenAuth failed ret=%{public}d", desc.GetCStr(), ret);
        errorGuard.UpdateErrorCode(ret);
        return;
    }
    errorGuard.Cancel();
    eventCollector.Report(ResultCode::SUCCESS);
    IAM_LOGI("%{public}s success", desc.GetCStr());
}

bool CompanionTokenAuthHandler::IsTargetUserActiveAndAuthMaintainActive(const std::string &connectionName,
    int32_t companionUserId, const InteractionDesc &desc)
{
    if (!GetCrossDeviceCommManager().IsAuthMaintainActive()) {
        IAM_LOGE("%{public}s local auth maintain inactive", desc.GetCStr());
        return false;
    }

    auto localDeviceKey = GetCrossDeviceCommManager().GetLocalDeviceKeyByConnectionName(connectionName);
    ENSURE_OR_RETURN_DESC_VAL(desc.GetCStr(), localDeviceKey.has_value(), false);
    if (localDeviceKey->deviceUserId == INVALID_USER_ID) {
        IAM_LOGE("%{public}s local active user invalid", desc.GetCStr());
        return false;
    }
    ENSURE_OR_RETURN_DESC_VAL(desc.GetCStr(), companionUserId == localDeviceKey->deviceUserId, false);
    int32_t foregroundSubProfileId = GetUserKeyManager().GetForegroundSubProfileId(localDeviceKey->deviceUserId);
    ENSURE_OR_RETURN_DESC_VAL(desc.GetCStr(), localDeviceKey->deviceSubProfileId == foregroundSubProfileId, false);

    return true;
}

ResultCode CompanionTokenAuthHandler::ProcessTokenAuth(const TokenAuthRequest &tokenRequest,
    const HostBindingStatus &hostBindingStatus, const BindingSignatureProof &bindingSignatureProof, Attributes &reply)
{
    auto secureProtocolId = GetCrossDeviceCommManager().CompanionGetSecureProtocolId();
    ENSURE_OR_RETURN_VAL(secureProtocolId != SecureProtocolId::INVALID, ResultCode::GENERAL_ERROR);

    CompanionProcessTokenAuthInput input = {};
    input.bindingId = hostBindingStatus.bindingId;
    input.secureProtocolId = secureProtocolId;
    input.secMessage = tokenRequest.secMessage;
    input.bindingSignatureProof = bindingSignatureProof;

    CompanionProcessTokenAuthOutput output = {};
    ResultCode ret = GetSecurityAgent().CompanionProcessTokenAuth(input, output);
    if (ret != ResultCode::SUCCESS) {
        return ret;
    }

    TokenAuthReply replyMsg = { .result = ret, .secMessage = output.secMessage };
    EncodeTokenAuthReply(replyMsg, reply);
    return ResultCode::SUCCESS;
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
