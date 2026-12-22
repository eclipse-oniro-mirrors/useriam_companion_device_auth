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

#include "fuzz_constants.h"
#include "fuzz_data_generator.h"
#include "fuzz_registry.h"
#include "host_binding_manager_impl.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

using HostBindingManagerImplFuzzFunction = void (*)(std::shared_ptr<HostBindingManagerImpl> &manager,
    FuzzedDataProvider &fuzzData);

static void FuzzGetHostBindingStatusById(std::shared_ptr<HostBindingManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    BindingId bindingId = fuzzData.ConsumeIntegral<uint64_t>();
    auto status = manager->GetHostBindingStatus(bindingId);
    (void)status;
}

static void FuzzGetHostBindingStatusByUserDevice(std::shared_ptr<HostBindingManagerImpl> &manager,
    FuzzedDataProvider &fuzzData)
{
    UserKey companionUserKey { .userId = fuzzData.ConsumeIntegral<UserId>(),
        .subProfileId = fuzzData.ConsumeIntegral<int32_t>() };
    DeviceKey hostDeviceKey = GenerateFuzzDeviceKey(fuzzData);
    auto status = manager->GetHostBindingStatus(companionUserKey, hostDeviceKey);
    (void)status;
}

static void FuzzBeginAddHostBinding(std::shared_ptr<HostBindingManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    BeginAddHostBindingInput input = {};
    input.requestId = fuzzData.ConsumeIntegral<RequestId>();
    input.companionUserKey = UserKey { fuzzData.ConsumeIntegral<UserId>(), fuzzData.ConsumeIntegral<int32_t>() };
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    uint32_t requestSize = fuzzData.ConsumeIntegralInRange<uint32_t>(0, FUZZ_MAX_MESSAGE_LENGTH);
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(requestSize);
    BeginAddHostBindingOutput output = {};
    ResultCode result = manager->BeginAddHostBinding(input, output);
    (void)result;
}

static void FuzzEndAddHostBinding(std::shared_ptr<HostBindingManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    EndAddHostBindingInput input = {};
    input.requestId = fuzzData.ConsumeIntegral<RequestId>();
    input.resultCode = GenerateFuzzResultCode(fuzzData);
    input.bindingId = fuzzData.ConsumeIntegral<BindingId>();
    uint32_t secMessageSize = fuzzData.ConsumeIntegralInRange<uint32_t>(0, FUZZ_MAX_TOKEN_LENGTH);
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(secMessageSize);
    CompanionEndAddHostBindingOutput output = {};
    ResultCode result = manager->EndAddHostBinding(input, output);
    (void)result;
    (void)output;
}

static void FuzzRemoveHostBinding(std::shared_ptr<HostBindingManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    UserKey companionUserKey { .userId = fuzzData.ConsumeIntegral<UserId>(),
        .subProfileId = fuzzData.ConsumeIntegral<int32_t>() };
    DeviceKey hostDeviceKey = GenerateFuzzDeviceKey(fuzzData);
    ResultCode result = manager->RemoveHostBinding(companionUserKey, hostDeviceKey);
    (void)result;
}

static void FuzzSetHostBindingTokenValid(std::shared_ptr<HostBindingManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    BindingId bindingId = fuzzData.ConsumeIntegral<BindingId>();
    bool isTokenValid = fuzzData.ConsumeBool();
    bool result = manager->SetHostBindingTokenValid(bindingId, isTokenValid);
    (void)result;
}

static void FuzzStartObtainTokenRequests(std::shared_ptr<HostBindingManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    UserKey activeUserKey;
    activeUserKey.userId = fuzzData.ConsumeIntegral<UserId>();
    activeUserKey.subProfileId = fuzzData.ConsumeIntegral<int32_t>();
    uint32_t lockStateAuthTypeValue = fuzzData.ConsumeIntegral<uint32_t>();
    uint32_t msgSize = fuzzData.ConsumeIntegralInRange<uint32_t>(0, FUZZ_MAX_FWK_MESSAGE_LENGTH);
    std::vector<uint8_t> fwkUnlockMessage = fuzzData.ConsumeBytes<uint8_t>(msgSize);
    manager->StartObtainTokenRequests(activeUserKey, lockStateAuthTypeValue, fwkUnlockMessage);
}

static void FuzzRevokeTokens(std::shared_ptr<HostBindingManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    UserId userId = fuzzData.ConsumeIntegral<UserId>();
    manager->RevokeTokens(userId);
}

static void FuzzGetAllHostBindingStatus(std::shared_ptr<HostBindingManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    (void)fuzzData;
    auto allStatus = manager->GetAllHostBindingStatus();
    (void)allStatus;
}

static void FuzzInitialize(std::shared_ptr<HostBindingManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    (void)fuzzData;
    manager->Initialize();
}

static void FuzzOnActiveUserKeyChanged(std::shared_ptr<HostBindingManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    UserId userId = fuzzData.ConsumeIntegral<UserId>();
    int32_t subProfileId = fuzzData.ConsumeIntegral<int32_t>();
    manager->OnActiveUserKeyChanged(UserKey { userId, subProfileId });
}

static void FuzzCreate(std::shared_ptr<HostBindingManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    (void)fuzzData;
    (void)manager;
    auto newMgr = HostBindingManagerImpl::Create();
    (void)newMgr;
}

static void FuzzFindHostBindingById(std::shared_ptr<HostBindingManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    BindingId bindingId = fuzzData.ConsumeIntegral<BindingId>();
    auto hostBinding = manager->FindHostBindingById(bindingId);
    (void)hostBinding;
}

static void FuzzFindHostBindingByDeviceUser(std::shared_ptr<HostBindingManagerImpl> &manager,
    FuzzedDataProvider &fuzzData)
{
    UserId userId = fuzzData.ConsumeIntegral<UserId>();
    DeviceKey deviceKey = GenerateFuzzDeviceKey(fuzzData);
    auto hostBinding = manager->FindHostBindingByDeviceUser(UserKey { userId, INVALID_SUB_PROFILE_ID }, deviceKey);
    (void)hostBinding;
}

static void FuzzAddHostBindingInternal(std::shared_ptr<HostBindingManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    PersistedHostBindingStatus persistedStatus = GenerateFuzzPersistedHostBindingStatus(fuzzData);
    auto hostBinding = HostBinding::Create(persistedStatus);
    if (hostBinding) {
        manager->AddHostBindingInternal(hostBinding);
    }
}

static void FuzzRemoveHostBindingInternal(std::shared_ptr<HostBindingManagerImpl> &manager,
    FuzzedDataProvider &fuzzData)
{
    BindingId bindingId = fuzzData.ConsumeIntegral<BindingId>();
    manager->RemoveHostBindingInternal(bindingId);
}

static const HostBindingManagerImplFuzzFunction g_fuzzFuncs[] = {
    FuzzGetHostBindingStatusById,
    FuzzGetHostBindingStatusByUserDevice,
    FuzzBeginAddHostBinding,
    FuzzEndAddHostBinding,
    FuzzRemoveHostBinding,
    FuzzSetHostBindingTokenValid,
    FuzzStartObtainTokenRequests,
    FuzzRevokeTokens,
    FuzzGetAllHostBindingStatus,
    FuzzInitialize,
    FuzzOnActiveUserKeyChanged,
    FuzzCreate,
    FuzzFindHostBindingById,
    FuzzFindHostBindingByDeviceUser,
    FuzzAddHostBindingInternal,
    FuzzRemoveHostBindingInternal,
};

constexpr uint8_t NUM_FUZZ_OPERATIONS = sizeof(g_fuzzFuncs) / sizeof(HostBindingManagerImplFuzzFunction);

void FuzzHostBindingManagerImpl(FuzzedDataProvider &fuzzData)
{
    auto manager = HostBindingManagerImpl::Create();
    if (!manager) {
        return;
    }

    for (size_t i = 0; i < NUM_FUZZ_OPERATIONS; ++i) {
        if (fuzzData.remaining_bytes() < MINIMUM_REMAINING_BYTES) {
            break;
        }
        g_fuzzFuncs[i](manager, fuzzData);

        EnsureAllTaskExecuted();
    }

    constexpr uint32_t loopCount = BASE_LOOP_COUNT + NUM_FUZZ_OPERATIONS * LOOP_PER_OPERATION;
    for (uint32_t i = 0; i < loopCount; ++i) {
        if (!fuzzData.remaining_bytes()) {
            break;
        }

        uint8_t operation = fuzzData.ConsumeIntegralInRange<uint8_t>(0, NUM_FUZZ_OPERATIONS - 1);
        g_fuzzFuncs[operation](manager, fuzzData);
        EnsureAllTaskExecuted();
    }

    EnsureAllTaskExecuted();
}

FUZZ_REGISTER(FuzzHostBindingManagerImpl)

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
