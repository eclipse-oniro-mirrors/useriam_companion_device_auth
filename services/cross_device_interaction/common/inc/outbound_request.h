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

#ifndef COMPANION_DEVICE_AUTH_OUTBOUND_REQUEST_H
#define COMPANION_DEVICE_AUTH_OUTBOUND_REQUEST_H

#include <functional>
#include <memory>
#include <optional>
#include <string>

#include "base_request.h"
#include "cda_attributes.h"
#include "cross_device_comm_manager.h"
#include "error_guard.h"
#include "relative_timer.h"
#include "request_manager.h"
#include "service_common.h"
#include "subscription.h"
#include "task_runner_manager.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

class HostBindingProofObtainer;

class OutboundRequest : public BaseRequest {
public:
    OutboundRequest(RequestType requestType, ConnectionMode connectionMode, ScheduleId scheduleId, uint32_t timeoutMs);
    virtual ~OutboundRequest() = default;

    void Start() override final;
    bool Cancel(ResultCode resultCode) override final;

protected:
    void Destroy() override;

    virtual bool OnStart(ErrorGuard &errorGuard);
    virtual void OnConnected() = 0;

    virtual std::weak_ptr<OutboundRequest> GetWeakPtr() = 0;

    virtual bool RequireSyncedDevice() const;

    bool OpenConnection();
    void SetPeerDeviceKey(const DeviceKey &peerDeviceKey);
    std::optional<DeviceKey> GetPeerDeviceKey() const override;
    const std::string &GetConnectionName() const;
    bool SendMessage(MessageType msgType, Attributes request, OnMessageReply &&onMessageReply);

    std::optional<DeviceKey> BuildHostDeviceKey(const UserKey &hostUserKey) const;

    template <typename Msg>
    bool SendRequest(MessageType msgType, StageId waitStage, const Msg &requestMsg,
        void (*encode)(const Msg &, Attributes &), OnMessageReply &&onMessageReply)
    {
        Attributes request = {};
        encode(requestMsg, request);
        eventCollector_.EnterWait(waitStage);
        return SendMessage(msgType, std::move(request), std::move(onMessageReply));
    }

private:
    void RunOnStart();
    void BringPeerOnline();
    void HandleBringOnlineResult(ResultCode resultCode);

    void CloseConnection();

    void HandleConnectionStatus(const std::string &connName, ConnectionStatus status, const ConnReason &reason);
    void HandleRequestAborted(const Attributes &request, std::function<void(const Attributes &)> onReply);
    void HandleBindingSignatureResult(MessageType msgType, const std::shared_ptr<Attributes> &sharedRequest,
        const std::shared_ptr<OnMessageReply> &sharedReply, ResultCode result);

    std::optional<DeviceKey> peerDeviceKey_;
    std::string connectionName_ = "";
    ConnectionMode connectionMode_;
    std::shared_ptr<HostBindingProofObtainer> bindingProofObtainer_;
    std::unique_ptr<Subscription> peerDeviceSubscription_;
    std::unique_ptr<Subscription> connectionStatusSubscription_;
    std::unique_ptr<Subscription> requestAbortedSubscription_;
};
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_OUTBOUND_REQUEST_H
