/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef COMPANION_DEVICE_AUTH_INTERACTION_EVENT_COLLECTOR_H
#define COMPANION_DEVICE_AUTH_INTERACTION_EVENT_COLLECTOR_H

#include <cstdint>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include "common_defines.h"
#include "iam_log_tracer.h"
#include "service_common.h"
#include "timing_tracer.h"
#include "user_key_manager.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

class InteractionEventCollector {
public:
    explicit InteractionEventCollector(const std::string &requestType) : requestType_(requestType)
    {
    }
    ~InteractionEventCollector() = default;

    void SetHostUserKey(const UserKey &hostUserKey);
    void SetHostDeviceKey(const DeviceKey &hostDeviceKey);
    void SetCompanionUserKey(const UserKey &companionUserKey);
    void SetCompanionDeviceKey(const DeviceKey &companionDeviceKey);
    void SetConnectionName(const std::string &connectionName);
    void SetUsbDriverName(const std::string &usbDriverName);
    void SetConnectionMode(ConnectionMode connectionMode);
    void SetIsDeviceSelected(bool isDeviceSelected);
    void SetDisconnectReason(const std::string &reason);
    void SetScheduleId(ScheduleId scheduleId);
    void SetTriggerReason(const std::string &triggerReason);
    void SetCallerUserId(UserId callerUserId);
    void SetCallerUserType(const std::string &callerUserType);

    void SetAtl(Atl atl);
    void SetEsl(int32_t esl);
    void SetBindingId(BindingId bindingId);
    void SetContextId(uint64_t contextId);
    void SetHostProtocolIdList(const std::vector<uint16_t> &protocolIdList);
    void SetPeerSupportedProtocolIdList(const std::vector<uint16_t> &peerSupportedProtocolIdList);
    void SetSelectedProtocolId(uint16_t selectedProtocolId);
    void SetSecureProtocolId(uint16_t secureProtocolId);
    void SetHostCapabilityList(const std::vector<uint16_t> &capabilityList);
    void SetSelectedAlgorithms(const std::vector<SelectedAlgorithms> &selectedAlgorithmsList);
    void SetTemplateIdList(const std::vector<TemplateId> &templateIdList);
    void AddTemplateAuthResult(TemplateId templateId, ResultCode result);
    void SetSuccessTemplateId(TemplateId templateId);
    void SetSuccessAuthType(int32_t authType);

    void Start();
    void Mark(StageId id);
    void EnterWait(StageId id);
    void ExitWait(StageId id);

    void Report(ResultCode result);

    const std::string &GetRequestType() const
    {
        return requestType_;
    }
    ResultCode GetResult() const
    {
        return result_;
    }
    const std::optional<UserKey> &GetHostUserKey() const
    {
        return hostUserKey_;
    }
    const std::optional<DeviceKey> &GetHostDeviceKey() const
    {
        return hostDeviceKey_;
    }
    const std::optional<UserKey> &GetCompanionUserKey() const
    {
        return companionUserKey_;
    }
    const std::optional<DeviceKey> &GetCompanionDeviceKey() const
    {
        return companionDeviceKey_;
    }
    const std::optional<std::string> &GetConnectionName() const
    {
        return connectionName_;
    }
    std::optional<ConnectionMode> GetConnectionMode() const
    {
        return connectionMode_;
    }
    const std::optional<ScheduleId> &GetScheduleId() const
    {
        return scheduleId_;
    }
    const std::optional<std::string> &GetTriggerReason() const
    {
        return triggerReason_;
    }
    const std::optional<std::vector<TemplateId>> &GetTemplateIdList() const
    {
        return templateIdList_;
    }
    std::string GetExtraInfo() const;
    std::optional<uint64_t> GetTotalTime() const;
    std::optional<uint64_t> GetLocalTime() const;

private:
    void BuildExtraInfoStep1(std::ostringstream &oss) const;
    void BuildExtraInfoStep2(std::ostringstream &oss) const;

    std::string requestType_;
    ResultCode result_ = ResultCode::SUCCESS;
    bool reported_ = false;
    std::optional<UserKey> hostUserKey_;
    std::optional<DeviceKey> hostDeviceKey_;
    std::optional<UserKey> companionUserKey_;
    std::optional<DeviceKey> companionDeviceKey_;
    std::optional<std::string> connectionName_;
    std::optional<std::string> usbDriverName_;
    std::optional<ConnectionMode> connectionMode_;
    std::optional<bool> isDeviceSelected_;
    std::string disconnectReason_;
    std::optional<ScheduleId> scheduleId_;
    std::optional<std::string> triggerReason_;
    std::optional<UserId> callerUserId_;
    std::optional<std::string> callerUserType_;
    std::optional<Atl> atl_;
    std::optional<int32_t> esl_;
    std::optional<BindingId> bindingId_;
    std::optional<uint64_t> contextId_;
    std::optional<std::vector<uint16_t>> hostProtocolIdList_;
    std::optional<std::vector<uint16_t>> peerSupportedProtocolIdList_;
    std::optional<uint16_t> selectedProtocolId_;
    std::optional<uint16_t> secureProtocolId_;
    std::optional<std::vector<uint16_t>> hostCapabilityList_;
    std::optional<std::vector<SelectedAlgorithms>> selectedAlgorithmsList_;
    std::optional<std::vector<TemplateId>> templateIdList_;
    std::string templateAuthResult_;
    std::optional<TemplateId> successTemplateId_;
    std::optional<int32_t> successAuthType_;
    std::string logTrace_;
    TimingTracer tracer_;
};

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_INTERACTION_EVENT_COLLECTOR_H
