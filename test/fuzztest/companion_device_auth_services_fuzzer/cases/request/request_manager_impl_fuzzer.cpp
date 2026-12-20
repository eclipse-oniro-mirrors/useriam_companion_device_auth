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
#include "request_factory_impl.h"
#include "request_manager_impl.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

using RequestManagerImplFuzzFunction = void (*)(std::shared_ptr<RequestManagerImpl> &mgr,
    std::shared_ptr<RequestFactoryImpl> &factory, FuzzedDataProvider &fuzzData);

static void FuzzStartHostTokenAuth(std::shared_ptr<RequestManagerImpl> &mgr,
    std::shared_ptr<RequestFactoryImpl> &factory, FuzzedDataProvider &fuzzData)
{
    ScheduleId scheduleId = fuzzData.ConsumeIntegral<ScheduleId>();
    std::vector<uint8_t> fwkMessage =
        fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, FUZZ_MAX_MESSAGE_LENGTH));
    UserId hostUserId = fuzzData.ConsumeIntegral<UserId>();
    TemplateId templateId = fuzzData.ConsumeIntegral<TemplateId>();
    int32_t authIntent = fuzzData.ConsumeIntegral<int32_t>();
    FwkResultCallback callback = [](ResultCode result, const std::vector<uint8_t> &extraInfo) {
        (void)result;
        (void)extraInfo;
    };
    AuthRequestParams params = { .scheduleId = scheduleId,
        .fwkMessage = fwkMessage,
        .hostUserKey = UserKey { hostUserId, INVALID_SUB_PROFILE_ID },
        .templateId = templateId,
        .authIntent = authIntent };
    auto request = factory->CreateHostTokenAuthRequest(params, std::move(callback));
    if (request) {
        mgr->Start(request);
    }
}

static void FuzzStartHostAddCompanion(std::shared_ptr<RequestManagerImpl> &mgr,
    std::shared_ptr<RequestFactoryImpl> &factory, FuzzedDataProvider &fuzzData)
{
    ScheduleId scheduleId = fuzzData.ConsumeIntegral<ScheduleId>();
    std::vector<uint8_t> fwkMessage =
        fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, FUZZ_MAX_MESSAGE_LENGTH));
    uint32_t tokenId = fuzzData.ConsumeIntegral<uint32_t>();
    std::string additionalInfo = fuzzData.ConsumeRandomLengthString(FUZZ_MAX_MESSAGE_LENGTH);
    FwkResultCallback callback = [](ResultCode result, const std::vector<uint8_t> &extraInfo) {
        (void)result;
        (void)extraInfo;
    };
    auto request =
        factory->CreateHostAddCompanionRequest(scheduleId, fwkMessage, tokenId, additionalInfo, std::move(callback));
    if (request) {
        mgr->Start(request);
    }
}

static void FuzzStartHostDelegateAuth(std::shared_ptr<RequestManagerImpl> &mgr,
    std::shared_ptr<RequestFactoryImpl> &factory, FuzzedDataProvider &fuzzData)
{
    ScheduleId scheduleId = fuzzData.ConsumeIntegral<ScheduleId>();
    std::vector<uint8_t> fwkMessage =
        fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, FUZZ_MAX_MESSAGE_LENGTH));
    UserId hostUserId = fuzzData.ConsumeIntegral<UserId>();
    TemplateId templateId = fuzzData.ConsumeIntegral<TemplateId>();
    int32_t authIntent = fuzzData.ConsumeIntegral<int32_t>();
    FwkResultCallback callback = [](ResultCode result, const std::vector<uint8_t> &extraInfo) {
        (void)result;
        (void)extraInfo;
    };
    AuthRequestParams params = { .scheduleId = scheduleId,
        .fwkMessage = fwkMessage,
        .hostUserKey = UserKey { hostUserId, INVALID_SUB_PROFILE_ID },
        .templateId = templateId,
        .authIntent = authIntent };
    auto request = factory->CreateHostDelegateAuthRequest(params, std::move(callback));
    if (request) {
        mgr->Start(request);
    }
}

static void FuzzCancel(std::shared_ptr<RequestManagerImpl> &mgr, std::shared_ptr<RequestFactoryImpl> &factory,
    FuzzedDataProvider &fuzzData)
{
    (void)factory;
    RequestId requestId = fuzzData.ConsumeIntegral<RequestId>();
    bool result = mgr->Cancel(requestId);
    (void)result;
}

static void FuzzCancelRequestByScheduleId(std::shared_ptr<RequestManagerImpl> &mgr,
    std::shared_ptr<RequestFactoryImpl> &factory, FuzzedDataProvider &fuzzData)
{
    (void)factory;
    ScheduleId scheduleId = fuzzData.ConsumeIntegral<ScheduleId>();
    bool result = mgr->CancelRequestByScheduleId(scheduleId);
    (void)result;
}

static void FuzzCancelAll(std::shared_ptr<RequestManagerImpl> &mgr, std::shared_ptr<RequestFactoryImpl> &factory,
    FuzzedDataProvider &fuzzData)
{
    (void)factory;
    (void)fuzzData;
    mgr->CancelAll();
}

static void FuzzGet(std::shared_ptr<RequestManagerImpl> &mgr, std::shared_ptr<RequestFactoryImpl> &factory,
    FuzzedDataProvider &fuzzData)
{
    (void)factory;
    RequestId requestId = fuzzData.ConsumeIntegral<RequestId>();
    auto request = mgr->Get(requestId);
    (void)request;
}

static void FuzzRemove(std::shared_ptr<RequestManagerImpl> &mgr, std::shared_ptr<RequestFactoryImpl> &factory,
    FuzzedDataProvider &fuzzData)
{
    (void)factory;
    RequestId requestId = fuzzData.ConsumeIntegral<RequestId>();
    mgr->Remove(requestId);
}

static const RequestManagerImplFuzzFunction g_fuzzFuncs[] = {
    FuzzStartHostTokenAuth,
    FuzzStartHostAddCompanion,
    FuzzStartHostDelegateAuth,
    FuzzCancel,
    FuzzCancelRequestByScheduleId,
    FuzzCancelAll,
    FuzzGet,
    FuzzRemove,
};

constexpr uint8_t NUM_FUZZ_OPERATIONS = sizeof(g_fuzzFuncs) / sizeof(RequestManagerImplFuzzFunction);

void FuzzRequestManagerImpl(FuzzedDataProvider &fuzzData)
{
    auto mgr = RequestManagerImpl::Create();
    if (!mgr) {
        return;
    }

    auto factory = RequestFactoryImpl::Create();
    if (!factory) {
        return;
    }

    for (size_t i = 0; i < NUM_FUZZ_OPERATIONS; ++i) {
        if (fuzzData.remaining_bytes() < MINIMUM_REMAINING_BYTES) {
            break;
        }
        g_fuzzFuncs[i](mgr, factory, fuzzData);
        EnsureAllTaskExecuted();
    }

    constexpr uint32_t loopCount = BASE_LOOP_COUNT + NUM_FUZZ_OPERATIONS * LOOP_PER_OPERATION;
    for (uint32_t i = 0; i < loopCount; ++i) {
        if (!fuzzData.remaining_bytes()) {
            break;
        }

        uint8_t operation = fuzzData.ConsumeIntegralInRange<uint8_t>(0, NUM_FUZZ_OPERATIONS - 1);
        g_fuzzFuncs[operation](mgr, factory, fuzzData);
        EnsureAllTaskExecuted();
    }

    EnsureAllTaskExecuted();
}

FUZZ_REGISTER(FuzzRequestManagerImpl)

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
