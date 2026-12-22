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

#ifndef COMPANION_DEVICE_AUTH_COMPANION_H
#define COMPANION_DEVICE_AUTH_COMPANION_H

#include <cstdint>
#include <memory>
#include <optional>
#include <string>

#include "nocopyable.h"

#include "relative_timer.h"
#include "service_common.h"
#include "singleton_manager.h"
#include "subscription.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

class CompanionManagerImpl;

class Companion : public std::enable_shared_from_this<Companion>, public NoCopyable {
public:
    static std::shared_ptr<Companion> Create(const PersistedCompanionStatus &persistedStatus, bool addedToIdm,
        const std::weak_ptr<CompanionManagerImpl> &managerWeakPtr);

    ~Companion() override;

    bool IsAddedToIdm() const
    {
        return addedToIdm_;
    }

    uint64_t GetTemplateId() const
    {
        return status_.templateId;
    }

    const UserKey &GetHostUserKey() const
    {
        return status_.hostUserKey;
    }

    const DeviceKey &GetCompanionDeviceKey() const
    {
        return status_.companionDeviceStatus.deviceKey;
    }

    const std::string &GetIconFileName() const
    {
        return status_.iconFileName;
    }

    CompanionStatus GetStatus() const
    {
        return status_;
    }

    const char *GetDescription() const
    {
        return description_.c_str();
    }

    void SetEnabledBusinessIds(const std::vector<BusinessId> &enabledBusinessIds);
    void SetCompanionValid(bool isValid);
    void SetCompanionTokenAuthAtl(std::optional<Atl> tokenAuthAtl, bool forAddCompanion = false);
    void NotifySubscribers();
    void SetAddedToIdm(bool addedToIdm);

private:
    explicit Companion(const PersistedCompanionStatus &persistedStatus, bool addedToIdm,
        const std::weak_ptr<CompanionManagerImpl> &managerWeakPtr);
    bool Initialize();
    void HandleDeviceStatusChanged(const std::vector<DeviceStatus> &deviceStatusList);
    void HandleDeviceStatusUpdate(const DeviceStatus &deviceStatus);
    void HandleDeviceOffline();
    void HandleAuthMaintainActiveChanged(const DeviceStatus &deviceStatus);
    void HandleCompanionStatusChange(const DeviceStatus &deviceStatus);
    void StartTemplateAddToIdmTimer();
    void HandleTemplateAddToIdmTimeout();
    // Register a timer that revokes the token when it fires. If the registration fails, revoke
    // immediately instead and return false — a failed registration never silently drops a revoke.
    bool RegisterRevokeTimer(std::unique_ptr<Subscription> &slot, uint32_t delayMs, const char *failMsg,
        const char *fireMsg);
    static std::string BuildDescription(const CompanionStatus &status);

    CompanionStatus status_;
    std::unique_ptr<Subscription> deviceStatusSubscription_;
    std::unique_ptr<Subscription> tokenTimeoutSubscription_;
    std::unique_ptr<Subscription> templateAddToIdmTimer_;
    std::unique_ptr<Subscription> authMaintainInactiveTimer_;
    std::string description_;
    bool addedToIdm_;
    std::weak_ptr<CompanionManagerImpl> weakManager_;
};

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_COMPANION_H
