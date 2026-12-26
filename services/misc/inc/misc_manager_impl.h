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

#ifndef COMPANION_DEVICE_AUTH_MISC_MANAGER_IMPL_H
#define COMPANION_DEVICE_AUTH_MISC_MANAGER_IMPL_H

#include <functional>
#include <list>
#include <map>
#include <memory>

#include "iremote_object.h"

#include "common_defines.h"
#include "misc_manager.h"
#include "subscription.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

class MiscManagerImpl : public std::enable_shared_from_this<MiscManagerImpl>, public IMiscManager {
public:
    static std::shared_ptr<MiscManagerImpl> Create();

    ~MiscManagerImpl() override = default;

    uint64_t GetNextGlobalId() override;

    bool SetDeviceSelectCallback(uint32_t tokenId, const sptr<IIpcDeviceSelectCallback> &deviceSelectCallback) override;
    bool GetDeviceSelectResult(uint32_t tokenId, SelectPurpose selectPurpose,
        DeviceSelectResultHandler &&resultHandler) override;
    void ClearDeviceSelectCallback(uint32_t tokenId) override;

    bool SetPasscodePromptCallback(uint32_t tokenId,
        const sptr<IIpcPasscodePromptCallback> &passcodePromptCallback) override;
    void ClearPasscodePromptCallback(uint32_t tokenId) override;

    bool PromptPasscode(uint32_t tokenId, const std::vector<uint8_t> &challenge, const std::vector<uint8_t> &publicKey,
        AsymEncryptAlgorithm asymEncryptAlgorithm, PasscodePromptCallback &&promptCallback) override;

    std::optional<std::string> GetLocalUdid() override;

    void SetCompanionAuthBlocked(bool blocked) override;
    bool IsCompanionAuthBlocked() const override;
    std::unique_ptr<Subscription> SubscribeCompanionAuthBlockedChange(CompanionAuthBlockedCallback callback) override;

    void PushPendingUnlock(uint64_t scheduleId, uint64_t templateId) override;
    std::optional<uint64_t> TakePendingUnlock(uint64_t scheduleId) override;

    void SetNotificationUid(int32_t notificationUid) override;
    std::optional<int32_t> GetNotificationUid() const override;

private:
    MiscManagerImpl();
    void NotifyCompanionAuthBlockedChange(bool blocked);
    struct CallbackInfo {
        sptr<IIpcDeviceSelectCallback> callback;
        std::unique_ptr<Subscription> deathSubscription;
    };
    struct PasscodePromptCallbackInfo {
        sptr<IIpcPasscodePromptCallback> callback;
        std::unique_ptr<Subscription> deathSubscription;
    };

    uint64_t globalIdCounter_;
    std::map<uint32_t, CallbackInfo> callbacks_;
    bool companionAuthBlocked_ { true };
    std::map<uint32_t, PasscodePromptCallbackInfo> passcodePromptCallbacks_;
    std::optional<std::string> cachedUdid_;
    std::map<SubscribeId, CompanionAuthBlockedCallback> blockedChangeSubscribers_;
    struct PendingUnlockEntry {
        uint64_t scheduleId;
        uint64_t templateId;
    };
    std::list<PendingUnlockEntry> pendingUnlocks_;
    std::optional<int32_t> notificationUid_;
};

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_MISC_MANAGER_IMPL_H
