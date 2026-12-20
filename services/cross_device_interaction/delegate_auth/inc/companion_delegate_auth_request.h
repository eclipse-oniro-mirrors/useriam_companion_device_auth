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

#ifndef COMPANION_DEVICE_AUTH_COMPANION_DELEGATE_AUTH_REQUEST_H
#define COMPANION_DEVICE_AUTH_COMPANION_DELEGATE_AUTH_REQUEST_H

#include <memory>
#include <optional>

#include "host_binding_manager.h"
#include "inbound_request.h"
#include "request_factory.h"
#include "security_agent.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
class CompanionDelegateAuthRequest : public std::enable_shared_from_this<CompanionDelegateAuthRequest>,
                                     public InboundRequest {
public:
    explicit CompanionDelegateAuthRequest(const CompanionDelegateAuthParams &params);
    ~CompanionDelegateAuthRequest() override;

    bool StartUserAuth();

    uint32_t GetMaxConcurrency() const override;
    bool ShouldCancelOnNewRequest(const IRequest &newRequest) const override;

protected:
    bool OnStart(ErrorGuard &errorGuard) override;
    std::weak_ptr<InboundRequest> GetWeakPtr() override;
    void CompleteWithError(ResultCode result) override;
    void CompleteWithSuccess();

private:
    bool ResolveHostBinding();
    std::optional<BindingId> QueryBindingIdFromHostBinding();
    bool CallCompanionBeginDelegateAuth(uint64_t &challenge, Atl &atl);
    CompanionBeginDelegateAuthInput BuildCompanionBeginDelegateAuthInput();
    ResultCode CallCompanionEndDelegateAuth(ResultCode resultCode, const std::vector<uint8_t> &authToken,
        CompanionEndDelegateAuthOutput &output);
    void HandleDelegateAuthResult(ResultCode resultCode, const std::vector<uint8_t> &authToken);
    bool SendDelegateAuthResult(ResultCode resultCode,
        const std::vector<uint8_t> &sendDelegateAuthResultRequestSecMessage);
    void HandleSendDelegateAuthResultReply(const Attributes &message);

    UserKey companionUserKey_;
    std::vector<uint8_t> startDelegateAuthRequestSecMessage_;
    CompanionDelegateAuthParam delegateAuthParam_;
    BindingSignatureProof bindingSignatureProof_;
    std::optional<uint64_t> contextId_ = std::nullopt;
    bool needEndDelegateAuth_ = false;
    SecureProtocolId secureProtocolId_ { SecureProtocolId::INVALID };
    BindingId bindingId_ { 0 };
};
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_COMPANION_DELEGATE_AUTH_REQUEST_H
