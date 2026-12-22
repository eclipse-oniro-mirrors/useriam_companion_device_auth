/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#ifndef COMPANION_DEVICE_AUTH_PENDING_OBTAIN_TOKEN_MANAGER_H
#define COMPANION_DEVICE_AUTH_PENDING_OBTAIN_TOKEN_MANAGER_H

#include <cstdint>
#include <map>
#include <memory>
#include <vector>

#include "nocopyable.h"

#include "subscription.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

struct PendingObtainEntry {
    uint32_t lockStateAuthTypeValue { 0 };
    std::vector<uint8_t> fwkUnlockMessage;
};

class PendingObtainTokenManager : public NoCopyable, public std::enable_shared_from_this<PendingObtainTokenManager> {
public:
    PendingObtainTokenManager() = default;
    ~PendingObtainTokenManager() = default;

    void Defer(int32_t userId, uint32_t lockStateAuthTypeValue, const std::vector<uint8_t> &fwkUnlockMessage);
    void CancelByUserId(int32_t userId);

private:
    void OnAuthMaintainActiveChanged(bool isActive);
    void EnsureSubscription();

    std::map<int32_t, PendingObtainEntry> pendingEntries_;
    std::unique_ptr<Subscription> authMaintainSubscription_;
};

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_PENDING_OBTAIN_TOKEN_MANAGER_H
