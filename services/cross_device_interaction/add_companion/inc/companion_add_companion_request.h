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

#ifndef COMPANION_DEVICE_AUTH_COMPANION_ADD_COMPANION_REQUEST_H
#define COMPANION_DEVICE_AUTH_COMPANION_ADD_COMPANION_REQUEST_H

#include <memory>
#include <optional>

#include "add_companion_message.h"
#include "host_binding_manager.h"
#include "inbound_request.h"
#include "security_agent.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
class CompanionAddCompanionRequest : public std::enable_shared_from_this<CompanionAddCompanionRequest>,
                                     public InboundRequest {
public:
    CompanionAddCompanionRequest(const std::string &connectionName, const Attributes &request,
        OnMessageReply &&replyCallback, const DeviceKey &hostDeviceKey);
    ~CompanionAddCompanionRequest() override = default;

    uint32_t GetMaxConcurrency() const override;
    bool ShouldCancelOnNewRequest(const IRequest &newRequest) const override;

protected:
    bool OnStart(ErrorGuard &errorGuard) override;
    std::weak_ptr<InboundRequest> GetWeakPtr() override;
    void Destroy() override;
    void CompleteWithError(ResultCode result) override;
    void CompleteWithSuccess();

private:
    ResultCode CompanionInitKeyNegotiation(const LocalDeviceProfile &localProfile,
        const InitKeyNegotiationRequest &request, std::vector<uint8_t> &initKeyNegotiationReplySecMessage);
    bool SendInitKeyNegotiationReply(ResultCode result, const std::vector<uint8_t> &initKeyNegotiationReplySecMessage);
    ResultCode ValidateHostSelectedProtocol(const LocalDeviceProfile &localProfile,
        const InitKeyNegotiationRequest &request);

    CompanionInitKeyNegotiationInput BuildCompanionInitKeyNegotiationInput(const LocalDeviceProfile &localProfile,
        const std::vector<uint8_t> &initKeyNegotiationRequestSecMessage);
    BeginAddHostBindingInput BuildBeginAddHostBindingInput(const UserKey &companionUserKey,
        const std::vector<uint8_t> &beginAddHostBindingRequestSecMessage) const;
    void ProcessCompanionInitKeyNegotiationOutput(const CompanionInitKeyNegotiationOutput &output,
        std::vector<uint8_t> &initKeyNegotiationReplySecMessage);

    ResultCode BeginAddHostBinding(const UserKey &companionUserKey,
        const std::vector<uint8_t> &beginAddHostBindingRequestSecMessage, BeginAddHostBindingOutput &beginOutput);

    bool SubscribeAddHostBindingMessageHandlers();
    void HandleBeginAddHostBinding(const Attributes &attrInput, OnMessageReply &onMessageReply);
    void HandleEndAddHostBinding(const Attributes &attrInput, OnMessageReply &onMessageReply);
    ResultCode EndAddHostBinding(const EndAddHostBindingRequest &request, CompanionEndAddHostBindingOutput &output);

    Attributes initKeyNegotiationRequestAttrs_ {};
    OnMessageReply currentReply_ {};
    SecureProtocolId secureProtocolId_ { SecureProtocolId::INVALID };
    bool needCancelAddCompanion_ = false;
    std::unique_ptr<Subscription> beginAddHostBindingSubscription_;
    std::unique_ptr<Subscription> endAddHostBindingSubscription_;
    DeviceKey companionDeviceKey_ {};
    std::optional<BindingId> bindingId_;
    ProtocolId selectedProtocolId_ { ProtocolId::INVALID };
};
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_COMPANION_ADD_COMPANION_REQUEST_H
