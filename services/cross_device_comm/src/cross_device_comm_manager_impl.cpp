/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "cross_device_comm_manager_impl.h"

#include <utility>

#include "iam_check.h"
#include "iam_logger.h"

#include "channel_manager.h"
#include "connection_manager.h"
#include "device_status_manager.h"
#include "local_device_status_manager.h"
#include "message_router.h"
#include "task_runner_manager.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_CROSS_DEVICE_COMM_MANAGER_IMPL

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

std::shared_ptr<CrossDeviceCommManagerImpl> CrossDeviceCommManagerImpl::Create(
    const DeviceCapabilityInfo &deviceCapabilityInfo, const std::vector<std::shared_ptr<ICrossDeviceChannel>> &channels,
    bool hostBindingRevokeTokenOnInactive)
{
    ENSURE_OR_RETURN_VAL(channels.size() > 0, nullptr);

    auto channelMgr = std::make_shared<ChannelManager>(channels);
    ENSURE_OR_RETURN_VAL(channelMgr != nullptr, nullptr);

    auto localDeviceStatusMgr =
        LocalDeviceStatusManager::Create(channelMgr, deviceCapabilityInfo, hostBindingRevokeTokenOnInactive);
    ENSURE_OR_RETURN_VAL(localDeviceStatusMgr != nullptr, nullptr);

    auto connectionMgr = ConnectionManager::Create(channelMgr);
    ENSURE_OR_RETURN_VAL(connectionMgr != nullptr, nullptr);

    auto messageRouter = MessageRouter::Create(connectionMgr, channelMgr);
    ENSURE_OR_RETURN_VAL(messageRouter != nullptr, nullptr);
    connectionMgr->SetMessageRouter(messageRouter);

    auto deviceStatusMgr =
        DeviceStatusManager::Create(deviceCapabilityInfo.hostSupportedBusinessIds, connectionMgr, channelMgr);
    ENSURE_OR_RETURN_VAL(deviceStatusMgr != nullptr, nullptr);

    auto manager = std::shared_ptr<CrossDeviceCommManagerImpl>(new (std::nothrow) CrossDeviceCommManagerImpl(channelMgr,
        localDeviceStatusMgr, connectionMgr, messageRouter, deviceStatusMgr));
    ENSURE_OR_RETURN_VAL(manager != nullptr, nullptr);

    IAM_LOGI("create success");
    return manager;
}

CrossDeviceCommManagerImpl::CrossDeviceCommManagerImpl(std::shared_ptr<ChannelManager> channelMgr,
    std::shared_ptr<LocalDeviceStatusManager> localDeviceStatusMgr, std::shared_ptr<ConnectionManager> connectionMgr,
    std::shared_ptr<MessageRouter> messageRouter, std::shared_ptr<DeviceStatusManager> deviceStatusMgr)
    : channelMgr_(channelMgr),
      localDeviceStatusMgr_(localDeviceStatusMgr),
      connectionMgr_(connectionMgr),
      messageRouter_(messageRouter),
      deviceStatusMgr_(deviceStatusMgr)
{
}

bool CrossDeviceCommManagerImpl::Start()
{
    if (started_) {
        IAM_LOGI("already started");
        return true;
    }

    ENSURE_OR_RETURN_VAL(channelMgr_ != nullptr, false);
    for (const auto &channel : channelMgr_->GetAllChannels()) {
        ENSURE_OR_CONTINUE(channel != nullptr);
        if (!channel->Start()) {
            IAM_LOGE("failed to start channel %{public}d", channel->GetChannelId());
            return false;
        }
    }

    started_ = true;
    IAM_LOGI("start success");
    return true;
}

bool CrossDeviceCommManagerImpl::IsAuthMaintainActive()
{
    ENSURE_OR_RETURN_VAL(localDeviceStatusMgr_ != nullptr, false);
    return localDeviceStatusMgr_->IsAuthMaintainActive();
}

std::unique_ptr<Subscription> CrossDeviceCommManagerImpl::SubscribeIsAuthMaintainActive(
    OnAuthMaintainActiveChange &&callback)
{
    ENSURE_OR_RETURN_VAL(localDeviceStatusMgr_ != nullptr, nullptr);
    return localDeviceStatusMgr_->SubscribeIsAuthMaintainActive(std::move(callback));
}

LocalDeviceProfile CrossDeviceCommManagerImpl::GetLocalDeviceProfile()
{
    ENSURE_OR_RETURN_VAL(localDeviceStatusMgr_ != nullptr, (LocalDeviceProfile {}));
    return localDeviceStatusMgr_->GetLocalDeviceProfile();
}

std::optional<DeviceStatus> CrossDeviceCommManagerImpl::GetDeviceStatus(const DeviceKey &deviceKey)
{
    ENSURE_OR_RETURN_VAL(deviceStatusMgr_ != nullptr, std::nullopt);
    return deviceStatusMgr_->GetDeviceStatus(deviceKey);
}

std::vector<DeviceStatus> CrossDeviceCommManagerImpl::GetAllDeviceStatus(DeviceStatusFilter filter)
{
    ENSURE_OR_RETURN_VAL(deviceStatusMgr_ != nullptr, (std::vector<DeviceStatus> {}));
    return deviceStatusMgr_->GetAllDeviceStatus(filter);
}

std::unique_ptr<Subscription> CrossDeviceCommManagerImpl::SubscribeAllDeviceStatus(
    OnDeviceStatusChange &&onDeviceStatusChange)
{
    ENSURE_OR_RETURN_VAL(deviceStatusMgr_ != nullptr, nullptr);
    return deviceStatusMgr_->SubscribeDeviceStatus(std::move(onDeviceStatusChange));
}

void CrossDeviceCommManagerImpl::SetSubscribeMode(SubscribeMode subscribeMode)
{
    ENSURE_OR_RETURN(deviceStatusMgr_ != nullptr);
    deviceStatusMgr_->SetSubscribeMode(subscribeMode);
}

SubscribeMode CrossDeviceCommManagerImpl::GetSubscribeMode() const
{
    ENSURE_OR_RETURN_VAL(deviceStatusMgr_ != nullptr, SUBSCRIBE_MODE_SUBSCRIBED_ONLY);
    return deviceStatusMgr_->GetSubscribeMode();
}

ConnectionMode CrossDeviceCommManagerImpl::GetCurrentConnectionMode() const
{
    ENSURE_OR_RETURN_VAL(deviceStatusMgr_ != nullptr, ConnectionMode::BACKGROUND);
    return deviceStatusMgr_->GetCurrentConnectionMode();
}

void CrossDeviceCommManagerImpl::RefreshDeviceStatus()
{
    ENSURE_OR_RETURN(deviceStatusMgr_ != nullptr);
    deviceStatusMgr_->RefreshDeviceStatus();
}

void CrossDeviceCommManagerImpl::EnsureDeviceSynced(const PhysicalDeviceKey &physicalKey, OnDeviceSyncResult &&onResult)
{
    ENSURE_OR_RETURN(deviceStatusMgr_ != nullptr);
    auto deviceStatusMgr = deviceStatusMgr_;
    TaskRunnerManager::GetInstance().PostTaskOnResident(
        [deviceStatusMgr, physicalKey, onResult = std::move(onResult)]() mutable {
            deviceStatusMgr->EnsureDeviceSynced(physicalKey, std::move(onResult));
        });
}

void CrossDeviceCommManagerImpl::ResyncDevice(const PhysicalDeviceKey &physicalKey)
{
    ENSURE_OR_RETURN(deviceStatusMgr_ != nullptr);
    auto deviceStatusMgr = deviceStatusMgr_;
    TaskRunnerManager::GetInstance().PostTaskOnResident(
        [deviceStatusMgr, physicalKey]() { deviceStatusMgr->ResyncDevice(physicalKey); });
}

bool CrossDeviceCommManagerImpl::IsPhysicalOnline(const DeviceKey &deviceKey)
{
    ENSURE_OR_RETURN_VAL(deviceStatusMgr_ != nullptr, false);
    return deviceStatusMgr_->IsPhysicalOnline(deviceKey.AsPhysical());
}

std::optional<SteadyTimeMs> CrossDeviceCommManagerImpl::GetTemplateStatusSubscribeTimeMs() const
{
    ENSURE_OR_RETURN_VAL(deviceStatusMgr_ != nullptr, std::nullopt);
    return deviceStatusMgr_->GetTemplateStatusSubscribeTimeMs();
}

void CrossDeviceCommManagerImpl::SetTemplateStatusSubscribed(bool isActive)
{
    ENSURE_OR_RETURN(deviceStatusMgr_ != nullptr);
    deviceStatusMgr_->SetTemplateStatusSubscribed(isActive);
}

std::unique_ptr<Subscription> CrossDeviceCommManagerImpl::SubscribeDeviceStatus(const DeviceKey &deviceKey,
    SyncDemand demand, OnDeviceStatusChange &&onDeviceStatusChange)
{
    ENSURE_OR_RETURN_VAL(deviceStatusMgr_ != nullptr, nullptr);
    return deviceStatusMgr_->SubscribeDeviceStatus(deviceKey, demand, std::move(onDeviceStatusChange));
}

bool CrossDeviceCommManagerImpl::OpenConnection(const DeviceKey &deviceKey, ConnectionMode connectionMode,
    std::string &outConnectionName)
{
    ENSURE_OR_RETURN_VAL(deviceStatusMgr_ != nullptr, false);
    auto channelId = deviceStatusMgr_->GetChannelIdByDeviceKey(deviceKey);
    if (!channelId.has_value()) {
        IAM_LOGE("failed to get channel id for device: %{public}s", deviceKey.GetDesc().c_str());
        return false;
    }

    PhysicalDeviceKey physicalDeviceKey {};
    physicalDeviceKey.idType = deviceKey.idType;
    physicalDeviceKey.deviceId = deviceKey.deviceId;

    ENSURE_OR_RETURN_VAL(connectionMgr_ != nullptr, false);
    return connectionMgr_->OpenConnection(physicalDeviceKey, channelId.value(), connectionMode, outConnectionName);
}

void CrossDeviceCommManagerImpl::CloseConnection(const std::string &connectionName, const ConnReason &reason)
{
    ENSURE_OR_RETURN(connectionMgr_ != nullptr);
    connectionMgr_->CloseConnection(connectionName, reason);
}

bool CrossDeviceCommManagerImpl::IsConnectionOpen(const std::string &connectionName)
{
    return GetConnectionStatus(connectionName) == ConnectionStatus::CONNECTED;
}

ConnectionStatus CrossDeviceCommManagerImpl::GetConnectionStatus(const std::string &connectionName)
{
    ENSURE_OR_RETURN_VAL(connectionMgr_ != nullptr, ConnectionStatus::DISCONNECTED);
    return connectionMgr_->GetConnectionStatus(connectionName);
}

std::optional<DeviceKey> CrossDeviceCommManagerImpl::GetLocalDeviceKeyByConnectionName(
    const std::string &connectionName)
{
    ENSURE_OR_RETURN_VAL(!connectionName.empty(), std::nullopt);
    ENSURE_OR_RETURN_VAL(connectionMgr_ != nullptr, std::nullopt);
    auto connection = connectionMgr_->GetConnection(connectionName);
    if (!connection.has_value()) {
        IAM_LOGE("connection not found %{public}s", connectionName.c_str());
        return std::nullopt;
    }

    ENSURE_OR_RETURN_VAL(localDeviceStatusMgr_ != nullptr, std::nullopt);
    return localDeviceStatusMgr_->GetLocalDeviceKey(connection->channelId);
}

std::optional<DeviceKey> CrossDeviceCommManagerImpl::GetLocalDeviceKey(ChannelId channelId)
{
    ENSURE_OR_RETURN_VAL(localDeviceStatusMgr_ != nullptr, std::nullopt);
    return localDeviceStatusMgr_->GetLocalDeviceKey(channelId);
}

std::unique_ptr<Subscription> CrossDeviceCommManagerImpl::SubscribeConnectionStatus(const std::string &connectionName,
    OnConnectionStatusChange &&onConnectionStatusChange)
{
    ENSURE_OR_RETURN_VAL(connectionMgr_ != nullptr, nullptr);
    return connectionMgr_->SubscribeConnectionStatus(connectionName, std::move(onConnectionStatusChange));
}

std::unique_ptr<Subscription> CrossDeviceCommManagerImpl::SubscribeIncomingMessage(MessageType msgType,
    OnMessage &&onMessage)
{
    ENSURE_OR_RETURN_VAL(onMessage != nullptr, nullptr);
    ENSURE_OR_RETURN_VAL(messageRouter_ != nullptr, nullptr);
    return messageRouter_->SubscribeIncomingMessage(msgType, std::move(onMessage));
}

bool CrossDeviceCommManagerImpl::SendMessage(const std::string &connectionName, MessageType msgType,
    Attributes &request, OnMessageReply &&onMessageReply)
{
    ENSURE_OR_RETURN_VAL(onMessageReply != nullptr, false);
    ENSURE_OR_RETURN_VAL(messageRouter_ != nullptr, false);
    return messageRouter_->SendMessage(connectionName, msgType, request, std::move(onMessageReply));
}

std::unique_ptr<Subscription> CrossDeviceCommManagerImpl::SubscribeMessage(const std::string &connectionName,
    MessageType msgType, OnMessage &&onMessage)
{
    ENSURE_OR_RETURN_VAL(onMessage != nullptr, nullptr);
    ENSURE_OR_RETURN_VAL(messageRouter_ != nullptr, nullptr);
    return messageRouter_->SubscribeMessage(connectionName, msgType, std::move(onMessage));
}

bool CrossDeviceCommManagerImpl::CheckOperationIntent(const DeviceKey &deviceKey, uint32_t tokenId,
    OnCheckOperationIntentResult &&resultCallback)
{
    if (!resultCallback) {
        IAM_LOGE("resultCallback invalid");
        return false;
    }

    ENSURE_OR_RETURN_VAL(deviceStatusMgr_ != nullptr, false);
    auto channelId = deviceStatusMgr_->GetChannelIdByDeviceKey(deviceKey);
    ENSURE_OR_RETURN_VAL(channelId.has_value(), false);

    ENSURE_OR_RETURN_VAL(channelMgr_ != nullptr, false);
    auto channel = channelMgr_->GetChannelById(channelId.value());
    ENSURE_OR_RETURN_VAL(channel != nullptr, false);
    return channel->CheckOperationIntent(deviceKey, tokenId, std::move(resultCallback));
}

std::optional<SecureProtocolId> CrossDeviceCommManagerImpl::HostGetSecureProtocolId(const DeviceKey &companionDeviceKey)
{
    auto deviceStatusOpt = GetDeviceStatus(companionDeviceKey);
    if (!deviceStatusOpt.has_value()) {
        IAM_LOGE("device status not found for device: %{public}s", companionDeviceKey.GetDesc().c_str());
        return std::nullopt;
    }

    return deviceStatusOpt->secureProtocolId;
}

SecureProtocolId CrossDeviceCommManagerImpl::CompanionGetSecureProtocolId()
{
    LocalDeviceProfile profile = GetLocalDeviceProfile();
    return profile.companionSecureProtocolId;
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
