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

#ifndef COMPANION_DEVICE_AUTH_COMPANION_MANAGER_H
#define COMPANION_DEVICE_AUTH_COMPANION_MANAGER_H

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "nocopyable.h"

#include "security_agent.h"
#include "service_common.h"
#include "subscription.h"
#include "user_key_manager.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
using OnCompanionDeviceStatusChange = std::function<void(const std::vector<CompanionStatus> &companionStatusList)>;

class ICompanionManager : public NoCopyable {
public:
    virtual ~ICompanionManager() = default;

    virtual std::optional<CompanionStatus> GetCompanionStatus(TemplateId templateId) = 0;
    virtual std::optional<CompanionStatus> GetCompanionStatus(const UserKey &hostUserKey,
        const DeviceKey &companionDeviceKey) = 0;
    virtual std::vector<CompanionStatus> GetAllCompanionStatus() = 0;
    virtual std::vector<CompanionStatus> FilterCompanionStatus(const UserKey &hostUserKey,
        const PhysicalDeviceKey &companionDeviceKey, std::optional<ProtocolId> protocolId = std::nullopt) = 0;

    virtual bool IsBindingSignatureRequired(TemplateId templateId) = 0;
    virtual bool IsBindingSignatureRequired(const UserKey &hostUserKey, const DeviceKey &companionDeviceKey) = 0;

    virtual std::unique_ptr<Subscription> SubscribeCompanionDeviceStatusChange(
        OnCompanionDeviceStatusChange &&callback) = 0;
    virtual void UnsubscribeCompanionDeviceStatusChange(SubscribeId subscriptionId) = 0;

    virtual ResultCode BeginAddCompanion(const HostBeginAddCompanionInput &input,
        std::vector<uint8_t> &beginAddHostBindingReplySecMessage,
        std::vector<SelectedAlgorithms> &selectedAlgorithmsList) = 0;
    virtual ResultCode EndAddCompanion(const HostEndAddCompanionInput &input, HostEndAddCompanionOutput &output) = 0;
    virtual ResultCode RemoveCompanion(TemplateId templateId, bool removeHostBinding,
        ConnectionMode connectionMode) = 0;

    virtual ResultCode UpdateCompanionEnabledBusinessIds(TemplateId templateId,
        const std::vector<BusinessId> &enabledBusinessIds) = 0;
    virtual bool SetCompanionTokenAuthAtl(TemplateId templateId, std::optional<Atl> atl,
        bool forAddCompanion = false) = 0;

    virtual void StartIssueTokenRequests(const std::vector<TemplateId> &templateIds, uint32_t lockStateAuthTypeValue,
        const std::vector<uint8_t> &fwkUnlockMessage) = 0;
    virtual bool IsCapabilitySupported(TemplateId templateId, Capability capability) = 0;

    virtual void NotifyCompanionStatusChange() = 0;
    virtual void HandleRemoveHostBindingComplete(TemplateId templateId) = 0;
    virtual void SetTemplateInvalid(TemplateId templateId, const std::string &reason) = 0;
    virtual void ReconcileWithSecurityAgent() = 0;
};

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_COMPANION_MANAGER_H
