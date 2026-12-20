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

#ifndef COMPANION_DEVICE_AUTH_HOST_BINDING_MANAGER_IMPL_H
#define COMPANION_DEVICE_AUTH_HOST_BINDING_MANAGER_IMPL_H

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "host_binding.h"
#include "host_binding_manager.h"
#include "security_agent.h"
#include "service_common.h"
#include "singleton.h"
#include "subscription.h"
#include "user_key_manager.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

class HostBindingManagerImpl : public std::enable_shared_from_this<HostBindingManagerImpl>, public IHostBindingManager {
public:
    static std::shared_ptr<HostBindingManagerImpl> Create();

    ~HostBindingManagerImpl() override = default;

    std::optional<HostBindingStatus> GetHostBindingStatus(BindingId bindingId) override;
    std::optional<HostBindingStatus> GetHostBindingStatus(const UserKey &companionUserKey,
        const DeviceKey &hostDeviceKey) override;

    ResultCode BeginAddHostBinding(const BeginAddHostBindingInput &input, BeginAddHostBindingOutput &output) override;

    ResultCode EndAddHostBinding(const EndAddHostBindingInput &input,
        CompanionEndAddHostBindingOutput &output) override;

    ResultCode RemoveHostBinding(const UserKey &companionUserKey, const DeviceKey &hostDeviceKey) override;

    bool SetHostBindingTokenValid(BindingId bindingId, bool isTokenValid) override;

    void StartObtainTokenRequests(const UserKey &activeUserKey, uint32_t lockStateAuthTypeValue,
        const std::vector<uint8_t> &fwkUnlockMessage) override;
    void RevokeTokens(UserId userId, const std::string &reason = "") override;

    std::vector<HostBindingStatus> GetAllHostBindingStatus() override;

private:
    HostBindingManagerImpl() = default;
    bool Initialize();
    void OnActiveUserKeyChanged(const UserKey &activeUserKey);
    void ReloadHostBindingsForSubProfile(const UserKey &activeUserKey);

    std::shared_ptr<HostBinding> FindHostBindingById(BindingId bindingId);
    std::shared_ptr<HostBinding> FindHostBindingByDeviceUser(const UserKey &userKey, const DeviceKey &deviceKey);
    std::optional<BindingId> FindPersistedHostBindingId(const UserKey &companionUserKey,
        const DeviceKey &hostDeviceKey);

    ResultCode AddHostBindingInternal(const std::shared_ptr<HostBinding> &hostBinding);
    ResultCode RemoveHostBindingInternal(BindingId bindingId);

    UserKey activeUserKey_;
    std::vector<std::shared_ptr<HostBinding>> hostBindings_;

    std::unique_ptr<Subscription> unlockedActiveUserKeySubscription_;
};

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_HOST_BINDING_MANAGER_IMPL_H
