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

#ifndef COMPANION_DEVICE_AUTH_COMPANION_TOKEN_AUTH_HANDLER_H
#define COMPANION_DEVICE_AUTH_COMPANION_TOKEN_AUTH_HANDLER_H

#include "host_binding_manager.h"
#include "interaction_desc.h"
#include "security_agent.h"
#include "sync_incoming_message_handler.h"
#include "token_auth_message.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
class CompanionTokenAuthHandler : public SyncIncomingMessageHandler {
public:
    CompanionTokenAuthHandler();
    ~CompanionTokenAuthHandler() override = default;

protected:
    void HandleRequest(const Attributes &request, Attributes &reply) override;

private:
    ResultCode ProcessTokenAuth(const TokenAuthRequest &tokenRequest, const HostBindingStatus &hostBindingStatus,
        const BindingSignatureProof &bindingSignatureProof, Attributes &reply);
    bool IsTargetUserActiveAndAuthMaintainActive(const std::string &connectionName, int32_t companionUserId,
        const InteractionDesc &desc);
};
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_COMPANION_TOKEN_AUTH_HANDLER_H
