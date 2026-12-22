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

#ifndef COMPANION_DEVICE_AUTH_HOST_DELEGATE_AUTH_REQUEST_H
#define COMPANION_DEVICE_AUTH_HOST_DELEGATE_AUTH_REQUEST_H

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "companion_manager.h"
#include "delegate_auth_message.h"
#include "outbound_request.h"
#include "request_factory.h"
#include "security_agent.h"
#include "user_key_manager.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
class HostDelegateAuthRequest : public std::enable_shared_from_this<HostDelegateAuthRequest>, public OutboundRequest {
public:
    HostDelegateAuthRequest(const AuthRequestParams &params, const DeviceKey &companionDeviceKey,
        FwkResultCallback &&requestCallback);
    ~HostDelegateAuthRequest() override = default;

    uint32_t GetMaxConcurrency() const override;
    bool ShouldCancelOnNewRequest(const IRequest &newRequest) const override;

protected:
    bool OnStart(ErrorGuard &errorGuard) override;
    void OnConnected() override;
    void CompleteWithError(ResultCode result) override;
    std::weak_ptr<OutboundRequest> GetWeakPtr() override;
    void Destroy() override;

private:
    void HandleDeviceSelectResult(const std::vector<DeviceKey> &selectedDevices);
    bool InitDelegateResultSubscription();
    void SendStartDelegateAuth();
    std::optional<StartDelegateAuthRequest> BuildStartDelegateAuthRequest(const HostBeginDelegateAuthOutput &output);
    void HandleStartDelegateAuthReply(const Attributes &message);
    ResultCode CallHostEndDelegateAuth(const std::vector<uint8_t> &sendDelegateAuthResultRequestSecMessage,
        HostEndDelegateAuthOutput &output);
    ResultCode HandleSendDelegateAuthResult(const Attributes &request, std::vector<uint8_t> &outFwkResultMessage);
    void HandleSendDelegateAuthResultMessage(const Attributes &request, OnMessageReply &onMessageReply);
    void CompleteWithSuccess(const std::vector<uint8_t> &fwkResultMessage);
    void InvokeCallback(ResultCode result, const std::vector<uint8_t> &fwkResultMessage);
    std::optional<uint32_t> GetRemoteTokenId(const DeviceKey &deviceKey);

    std::vector<uint8_t> fwkMessage_;
    UserKey hostUserKey_;
    FwkResultCallback requestCallback_;
    SecureProtocolId secureProtocolId_ = SecureProtocolId::DEFAULT;
    std::unique_ptr<Subscription> delegateResultSubscription_;
    bool needCancelDelegateAuth_ = false;
    std::optional<std::vector<uint8_t>> selectContext_;
    WidgetAuthParam widgetAuthParam_;
};
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_HOST_DELEGATE_AUTH_REQUEST_H
