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

#include <cstdint>
#include <memory>
#include <vector>

#include "fuzzer/FuzzedDataProvider.h"

#include "available_device_subscription.h"
#include "fuzz_constants.h"
#include "fuzz_data_generator.h"
#include "fuzz_registry.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

using AvailableDeviceSubscriptionFuzzFunction = void (*)(std::shared_ptr<AvailableDeviceSubscription> &subscription,
    FuzzedDataProvider &fuzzData);

static void FuzzGetUserId(std::shared_ptr<AvailableDeviceSubscription> &subscription, FuzzedDataProvider &fuzzData)
{
    (void)fuzzData;
    auto userId = subscription->GetUserId();
    (void)userId;
}

static void FuzzSetDeathHandler(std::shared_ptr<AvailableDeviceSubscription> &subscription,
    FuzzedDataProvider &fuzzData)
{
    (void)fuzzData;
    subscription->SetDeathHandler([](const sptr<IIpcAvailableDeviceStatusCallback> &callback) { (void)callback; });
}

static void FuzzOnCallbackAdded(std::shared_ptr<AvailableDeviceSubscription> &subscription,
    FuzzedDataProvider &fuzzData)
{
    (void)fuzzData;
    class FakeCallback : public IIpcAvailableDeviceStatusCallback {
    public:
        ErrCode OnAvailableDeviceStatusChange(const std::vector<IpcDeviceStatus> &deviceStatusList) override
        {
            (void)deviceStatusList;
            return SUCCESS;
        }
        sptr<IRemoteObject> AsObject() override
        {
            return nullptr;
        }
    };
    sptr<FakeCallback> callback = new FakeCallback();
    subscription->OnCallbackAdded(callback);
}

static void FuzzDeathHandler(std::shared_ptr<AvailableDeviceSubscription> &subscription, FuzzedDataProvider &fuzzData)
{
    (void)fuzzData;
    if (!subscription->deathHandler_) {
        return;
    }
    class FakeCallback : public IIpcAvailableDeviceStatusCallback {
    public:
        ErrCode OnAvailableDeviceStatusChange(const std::vector<IpcDeviceStatus> &deviceStatusList) override
        {
            (void)deviceStatusList;
            return SUCCESS;
        }
        sptr<IRemoteObject> AsObject() override
        {
            return nullptr;
        }
    };
    sptr<FakeCallback> callback = new FakeCallback();
    subscription->deathHandler_(callback);
}

static const AvailableDeviceSubscriptionFuzzFunction g_fuzzFuncs[] = {
    FuzzGetUserId,
    FuzzSetDeathHandler,
    FuzzOnCallbackAdded,
    FuzzDeathHandler,
};

constexpr uint8_t NUM_FUZZ_OPERATIONS = sizeof(g_fuzzFuncs) / sizeof(AvailableDeviceSubscriptionFuzzFunction);

void FuzzAvailableDeviceSubscription(FuzzedDataProvider &fuzzData)
{
    UserId userId = fuzzData.ConsumeIntegral<UserId>();
    std::weak_ptr<SubscriptionManager> subscriptionManager;
    auto subscription = AvailableDeviceSubscription::Create(userId, subscriptionManager);
    if (!subscription) {
        return;
    }

    for (size_t i = 0; i < NUM_FUZZ_OPERATIONS; ++i) {
        if (fuzzData.remaining_bytes() < MINIMUM_REMAINING_BYTES) {
            break;
        }
        g_fuzzFuncs[i](subscription, fuzzData);
        EnsureAllTaskExecuted();
    }

    constexpr uint32_t loopCount = BASE_LOOP_COUNT + NUM_FUZZ_OPERATIONS * LOOP_PER_OPERATION;
    for (uint32_t i = 0; i < loopCount; ++i) {
        if (!fuzzData.remaining_bytes()) {
            break;
        }

        uint8_t operation = fuzzData.ConsumeIntegralInRange<uint8_t>(0, NUM_FUZZ_OPERATIONS - 1);
        g_fuzzFuncs[operation](subscription, fuzzData);
        EnsureAllTaskExecuted();
    }
}

FUZZ_REGISTER(FuzzAvailableDeviceSubscription)

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
