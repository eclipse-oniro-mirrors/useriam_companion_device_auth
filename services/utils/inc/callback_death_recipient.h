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

#ifndef COMPANION_DEVICE_AUTH_CALLBACK_DEATH_RECIPIENT_H
#define COMPANION_DEVICE_AUTH_CALLBACK_DEATH_RECIPIENT_H

#include <atomic>
#include <functional>
#include <memory>

#include "iremote_object.h"
#include "nocopyable.h"
#include "subscription.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

class CallbackDeathRecipient : public IRemoteObject::DeathRecipient, public NoCopyable {
public:
    // Thread contract: the registered DeathCallback is invoked on the resident thread —
    // OnRemoteDied posts it there, so callers must NOT wrap it in another PostTaskOnResident.
    using DeathCallback = std::function<void()>;

    static std::unique_ptr<Subscription> Register(const sptr<IRemoteObject> &remoteObj, DeathCallback &&callback);

    ~CallbackDeathRecipient() override = default;
    void OnRemoteDied(const wptr<IRemoteObject> &remote) override;

private:
    explicit CallbackDeathRecipient(DeathCallback &&callback);

    const DeathCallback callback_;
    std::atomic_flag isCallbackCalled_ = ATOMIC_FLAG_INIT;
};

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_CALLBACK_DEATH_RECIPIENT_H
