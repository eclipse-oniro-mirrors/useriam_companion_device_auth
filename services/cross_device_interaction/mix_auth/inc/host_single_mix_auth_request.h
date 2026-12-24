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

#ifndef COMPANION_DEVICE_AUTH_HOST_SINGLE_MIX_AUTH_REQUEST_H
#define COMPANION_DEVICE_AUTH_HOST_SINGLE_MIX_AUTH_REQUEST_H

#include <vector>

#include "base_request.h"
#include "request_factory.h"
#include "request_manager.h"
#include "subscription.h"
#include "task_runner_manager.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
class HostSingleMixAuthRequest : public std::enable_shared_from_this<HostSingleMixAuthRequest>, public BaseRequest {
public:
    HostSingleMixAuthRequest(const AuthRequestParams &params, const DeviceKey &companionDeviceKey,
        FwkResultCallback &&requestCallback);

    void Start() override final;
    bool Cancel(ResultCode resultCode) override final;

    std::optional<DeviceKey> GetPeerDeviceKey() const override;
    uint32_t GetMaxConcurrency() const override;
    bool ShouldCancelOnNewRequest(const IRequest &newRequest) const override;

private:
    void CompleteWithError(ResultCode result) override;
    void CompleteWithSuccess(const std::vector<uint8_t> &fwkResultMessage);
    void Destroy() override;
    void InvokeCallback(ResultCode result, const std::vector<uint8_t> &fwkResultMessage);

    void HandleTokenAuthResult(ResultCode result, const std::vector<uint8_t> &fwkResultMessage);
    void HandleDeviceSyncResult(ResultCode result);
    void StartTokenAuth();
    void StartDelegateAuth();
    void HandleDelegateAuthResult(ResultCode result, const std::vector<uint8_t> &fwkResultMessage);

    std::vector<uint8_t> fwkMessage_;
    UserKey hostUserKey_;
    int32_t authIntent_ = 0;
    UserAuth::AuthScene authScene_ { UserAuth::AUTH_SCENE_DEFAULT };
    FwkResultCallback requestCallback_;
    std::optional<RequestId> tokenAuthRequestId_;
    std::optional<RequestId> delegateAuthRequestId_;
    DeviceKey peerDeviceKey_ {};
    std::unique_ptr<Subscription> peerDeviceSubscription_;
    std::vector<RequestId> subRequestIds_;
    std::optional<std::vector<uint8_t>> selectContext_;
    WidgetAuthParam widgetAuthParam_;
    AuthRequestPolicy authRequestPolicy_;
    bool isDeviceSelected_ = false;
};
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_HOST_SINGLE_MIX_AUTH_REQUEST_H
