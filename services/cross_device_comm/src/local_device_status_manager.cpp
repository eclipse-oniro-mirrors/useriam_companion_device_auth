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

#include "local_device_status_manager.h"

#include <cinttypes>

#include "iam_check.h"
#include "iam_logger.h"

#include "adapter_manager.h"
#include "channel_manager.h"
#include "singleton_manager.h"
#include "task_runner_manager.h"
#include "user_key_manager.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_LOCAL_DEVICE_STATUS_MANAGER

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

std::shared_ptr<LocalDeviceStatusManager> LocalDeviceStatusManager::Create(std::shared_ptr<ChannelManager> channelMgr,
    const DeviceCapabilityInfo &deviceCapabilityInfo, bool hostBindingRevokeTokenOnInactive)
{
    // clang-format off
    auto manager = std::shared_ptr<LocalDeviceStatusManager>(new (std::nothrow)
        LocalDeviceStatusManager(channelMgr, deviceCapabilityInfo, hostBindingRevokeTokenOnInactive));
    // clang-format on
    ENSURE_OR_RETURN_VAL(manager != nullptr, nullptr);

    if (!manager->Initialize()) {
        IAM_LOGE("failed to initialize LocalDeviceStatusManager");
        return nullptr;
    }

    return manager;
}

LocalDeviceStatusManager::LocalDeviceStatusManager(std::shared_ptr<ChannelManager> channelMgr,
    const DeviceCapabilityInfo &deviceCapabilityInfo, bool hostBindingRevokeTokenOnInactive)
    : channelMgr_(channelMgr)
{
    profile_.hostProtocols = { ProtocolId::VERSION_2, ProtocolId::VERSION_1 };
#ifdef ENABLE_COMPANION_V2
    profile_.companionProtocols = { ProtocolId::VERSION_2, ProtocolId::VERSION_1 };
#else
    profile_.companionProtocols = { ProtocolId::VERSION_1 };
#endif
    profile_.companionSecureProtocolId = SecureProtocolId::INVALID;
    profile_.hostCapabilities = deviceCapabilityInfo.hostCapabilities;
    profile_.companionCapabilities = deviceCapabilityInfo.companionCapabilities;
    profile_.hostSupportedBusinessIds = deviceCapabilityInfo.hostSupportedBusinessIds;
    profile_.companionSupportedBusinessIds = deviceCapabilityInfo.companionSupportedBusinessIds;
    profile_.hostBindingRevokeTokenOnInactive = hostBindingRevokeTokenOnInactive;
    authState_.isAuthMaintainActive = false;
}

bool LocalDeviceStatusManager::Initialize()
{
    ENSURE_OR_RETURN_VAL(channelMgr_ != nullptr, false);

    auto primaryChannel = channelMgr_->GetPrimaryChannel();
    ENSURE_OR_RETURN_VAL(primaryChannel != nullptr, false);

    authMaintainSubscription_ =
        primaryChannel->SubscribeAuthMaintainActive([weakSelf = weak_from_this()](bool isActive) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->SetAuthMaintainActive(isActive);
        });
    ENSURE_OR_RETURN_VAL(authMaintainSubscription_ != nullptr, false);
    SetAuthMaintainActive(primaryChannel->GetAuthMaintainActive());

    profile_.companionSecureProtocolId = primaryChannel->GetCompanionSecureProtocolId();

    unlockedActiveUserKeySubscription_ = GetUserKeyManager().SubscribeUnlockedActiveUserKey(
        [weakSelf = weak_from_this()](const UserKey &userKey, UserKeyEventType eventType) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            if (eventType == UserKeyEventType::USER_KEY_UPDATE) {
                self->OnActiveUserKeyChanged(userKey);
            }
        });
    ENSURE_OR_RETURN_VAL(unlockedActiveUserKeySubscription_ != nullptr, false);
    auto unlockedActiveUser = GetUserKeyManager().GetUnlockedActiveUserKey();
    OnActiveUserKeyChanged(unlockedActiveUser);

    return true;
}

bool LocalDeviceStatusManager::IsAuthMaintainActive()
{
    return authState_.isAuthMaintainActive;
}

std::unique_ptr<Subscription> LocalDeviceStatusManager::SubscribeIsAuthMaintainActive(
    OnAuthMaintainActiveChange &&callback)
{
    ENSURE_OR_RETURN_VAL(callback != nullptr, nullptr);

    SubscribeId subscriptionId = GetMiscManager().GetNextGlobalId();
    statusSubscribers_[subscriptionId] = std::move(callback);

    IAM_LOGD("auth maintain active subscription added: 0x%{public}016" PRIX64 "", subscriptionId);

    bool isActive = authState_.isAuthMaintainActive;
    TaskRunnerManager::GetInstance().PostTaskOnResident([callback, isActive]() {
        if (callback) {
            callback(isActive);
        }
    });

    return std::make_unique<Subscription>([weakSelf = weak_from_this(), subscriptionId]() {
        auto self = weakSelf.lock();
        ENSURE_OR_RETURN(self != nullptr);
        self->Unsubscribe(subscriptionId);
    });
}

std::optional<DeviceKey> LocalDeviceStatusManager::GetLocalDeviceKey(ChannelId channelId)
{
    ENSURE_OR_RETURN_VAL(channelMgr_ != nullptr, std::nullopt);
    auto channel = channelMgr_->GetChannelById(channelId);
    if (channel == nullptr) {
        IAM_LOGE("Channel not found: %{public}d", channelId);
        return std::nullopt;
    }

    auto physicalKeyOpt = channel->GetLocalPhysicalDeviceKey();
    if (!physicalKeyOpt.has_value()) {
        IAM_LOGE("Failed to get physical device key for channel: %{public}d", channelId);
        return std::nullopt;
    }

    const auto &physicalKey = physicalKeyOpt.value();
    DeviceKey deviceKey {};
    deviceKey.idType = physicalKey.idType;
    deviceKey.deviceId = physicalKey.deviceId;
    auto unlockedActiveUser = GetUserKeyManager().GetUnlockedActiveUserKey();
    deviceKey.deviceUserId = unlockedActiveUser.userId;
    deviceKey.deviceSubProfileId = unlockedActiveUser.subProfileId;

    return deviceKey;
}

LocalDeviceProfile LocalDeviceStatusManager::GetLocalDeviceProfile()
{
    return profile_;
}

void LocalDeviceStatusManager::SetAuthMaintainActive(bool isActive)
{
    if (authState_.isAuthMaintainActive == isActive) {
        return;
    }
    authState_.isAuthMaintainActive = isActive;

    IAM_LOGI("auth maintain changed: active=%{public}d", isActive);

    NotifyStatusChange();
}

void LocalDeviceStatusManager::Unsubscribe(SubscribeId subscriptionId)
{
    statusSubscribers_.erase(subscriptionId);
    IAM_LOGD("auth maintain active subscription removed: 0x%{public}016" PRIX64 "", subscriptionId);
}

void LocalDeviceStatusManager::NotifyStatusChange()
{
    std::vector<OnAuthMaintainActiveChange> callbacks;
    callbacks.reserve(statusSubscribers_.size());
    for (const auto &pair : statusSubscribers_) {
        callbacks.emplace_back(pair.second);
    }
    bool isActive = authState_.isAuthMaintainActive;

    TaskRunnerManager::GetInstance().PostTaskOnResident([callbacks = std::move(callbacks), isActive]() mutable {
        for (auto &cb : callbacks) {
            if (cb) {
                cb(isActive);
            }
        }
    });
}

void LocalDeviceStatusManager::OnActiveUserKeyChanged(const UserKey &userKey)
{
    IAM_LOGI("active user key changed: userId=%{public}d, subProfileId=%{public}d", userKey.userId,
        userKey.subProfileId);
    NotifyStatusChange();
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
