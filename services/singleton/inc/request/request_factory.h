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

#ifndef COMPANION_DEVICE_AUTH_REQUEST_FACTORY_H
#define COMPANION_DEVICE_AUTH_REQUEST_FACTORY_H

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "nocopyable.h"

#include "iam_common_defines.h"
#include "security_agent.h"

#include "cda_attributes.h"
#include "cross_device_common.h"
#include "irequest.h"
#include "service_common.h"
#include "user_key_manager.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

using SyncDeviceStatusCallback = std::function<void(ResultCode result, const SyncDeviceStatus &syncDeviceStatus)>;

struct WidgetAuthParam {
    std::vector<UserAuth::AuthType> authTypes;
    std::string navigationButtonText;
};

struct AuthRequestPolicy {
    bool allowTokenAuth = true;
    bool allowDelegateAuth = true;
};

struct AuthRequestParams {
    ScheduleId scheduleId;
    std::vector<uint8_t> fwkMessage;
    UserKey hostUserKey;
    TemplateId templateId;
    int32_t authIntent;
    UserAuth::AuthScene authScene;
    std::optional<std::vector<uint8_t>> selectContext;
    WidgetAuthParam widgetAuthParam;
    bool isDeviceSelected = false;
    AuthRequestPolicy authRequestPolicy {};
};

struct HostMixAuthParams {
    ScheduleId scheduleId;
    std::vector<uint8_t> fwkMessage;
    UserKey hostUserKey;
    std::vector<TemplateId> templateIdList;
    std::optional<uint32_t> tokenId;
    std::optional<BusinessId> businessId;
    int32_t authIntent;
    UserAuth::AuthScene authScene { UserAuth::AUTH_SCENE_DEFAULT };
    std::string title;
    WidgetAuthParam widgetAuthParam;
    AuthRequestPolicy authRequestPolicy {};
};

struct CompanionDelegateAuthParam {
    std::optional<uint32_t> remoteTokenId;
    WidgetAuthParam widgetAuthParam;
};

struct CompanionDelegateAuthParams {
    std::string connectionName;
    UserKey companionUserKey;
    DeviceKey hostDeviceKey;
    std::vector<uint8_t> startDelegateAuthRequestSecMessage;
    CompanionDelegateAuthParam delegateAuthParam;
    BindingSignatureProof bindingSignatureProof {};
};

class IRequestFactory : public NoCopyable {
public:
    virtual ~IRequestFactory() = default;

    virtual std::shared_ptr<IRequest> CreateHostAddCompanionRequest(ScheduleId scheduleId,
        const std::vector<uint8_t> &fwkMessage, uint32_t tokenId, const std::string &additionalInfo,
        FwkResultCallback &&requestCallback) = 0;
    virtual std::shared_ptr<IRequest> CreateHostTokenAuthRequest(const AuthRequestParams &params,
        FwkResultCallback &&requestCallback) = 0;
    virtual std::shared_ptr<IRequest> CreateHostRemoveHostBindingRequest(const UserKey &hostUserKey,
        TemplateId templateId, const DeviceKey &companionDeviceKey, ConnectionMode connectionMode) = 0;
    virtual std::shared_ptr<IRequest> CreateHostSyncDeviceStatusRequest(const UserKey &hostUserKey,
        const DeviceKey &companionDeviceKey, ConnectionMode connectionMode, SyncTriggerReason triggerReason,
        SyncDeviceStatusCallback &&callback) = 0;
    virtual std::shared_ptr<IRequest> CreateHostIssueTokenRequest(const UserKey &hostUserKey, TemplateId templateId,
        uint32_t lockStateAuthTypeValue, const std::vector<uint8_t> &fwkUnlockMessage) = 0;
    virtual std::shared_ptr<IRequest> CreateHostDelegateAuthRequest(const AuthRequestParams &params,
        FwkResultCallback &&requestCallback) = 0;
    virtual std::shared_ptr<IRequest> CreateCompanionAddCompanionRequest(const std::string &connectionName,
        const Attributes &request, OnMessageReply &&replyCallback, const DeviceKey &hostDeviceKey) = 0;
    virtual std::shared_ptr<IRequest> CreateCompanionIssueTokenRequest(const std::string &connectionName,
        const Attributes &request, OnMessageReply &&replyCallback, const DeviceKey &hostDeviceKey) = 0;
    virtual std::shared_ptr<IRequest> CreateHostObtainTokenRequest(const std::string &connectionName,
        const Attributes &request, OnMessageReply &&replyCallback, const DeviceKey &companionDeviceKey) = 0;
    virtual std::shared_ptr<IRequest> CreateCompanionObtainTokenRequest(const DeviceKey &hostDeviceKey,
        uint32_t lockStateAuthTypeValue, const std::vector<uint8_t> &fwkUnlockMessage) = 0;
    virtual std::shared_ptr<IRequest> CreateCompanionDelegateAuthRequest(const CompanionDelegateAuthParams &params) = 0;
    virtual std::shared_ptr<IRequest> CreateCompanionRevokeTokenRequest(const UserKey &companionUserKey,
        const DeviceKey &hostDeviceKey, const std::string &triggerReason) = 0;
    virtual std::shared_ptr<IRequest> CreateCompanionRequestResyncRequest(
        const PhysicalDeviceKey &hostPhysicalDeviceKey, ResultCodeCallback onComplete) = 0;
    virtual std::shared_ptr<IRequest> CreateHostMixAuthRequest(const HostMixAuthParams &params,
        FwkResultCallback &&requestCallback) = 0;
    virtual std::shared_ptr<IRequest> CreateHostSingleMixAuthRequest(const AuthRequestParams &params,
        const DeviceKey &companionDeviceKey, FwkResultCallback &&requestCallback) = 0;

protected:
    IRequestFactory() = default;
};
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_REQUEST_FACTORY_H
