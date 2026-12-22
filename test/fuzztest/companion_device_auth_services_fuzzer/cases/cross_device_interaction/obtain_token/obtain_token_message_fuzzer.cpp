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
#include "obtain_token_message.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {
}

using ObtainTokenMessageFuzzFunction = void (*)(FuzzedDataProvider &fuzzData);

static void FuzzEncodePreObtainTokenRequest(FuzzedDataProvider &fuzzData)
{
    PreObtainTokenRequest request;
    request.hostUserKey.userId = fuzzData.ConsumeIntegral<int32_t>();
    request.companionDeviceKey.idType = GenerateFuzzDeviceIdType(fuzzData);
    request.companionDeviceKey.deviceId = GenerateFuzzString(fuzzData, TEST_VAL64);
    request.companionDeviceKey.deviceUserId = fuzzData.ConsumeIntegral<int32_t>();
    request.secMessage =
        fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<uint32_t>(0, FUZZ_MAX_MESSAGE_LENGTH));

    Attributes attr;
    EncodePreObtainTokenRequest(request, attr);
}

static void FuzzDecodePreObtainTokenRequest(FuzzedDataProvider &fuzzData)
{
    Attributes attr = GenerateFuzzAttributes(fuzzData);
    auto result = DecodePreObtainTokenRequest(attr);
    (void)result;
}

static void FuzzEncodePreObtainTokenReply(FuzzedDataProvider &fuzzData)
{
    PreObtainTokenReply reply;
    reply.result = static_cast<ResultCode>(fuzzData.ConsumeIntegral<int32_t>());
    reply.secMessage =
        fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<uint32_t>(0, FUZZ_MAX_MESSAGE_LENGTH));

    Attributes attr;
    EncodePreObtainTokenReply(reply, attr);
}

static void FuzzDecodePreObtainTokenReply(FuzzedDataProvider &fuzzData)
{
    Attributes attr = GenerateFuzzAttributes(fuzzData);
    auto result = DecodePreObtainTokenReply(attr);
    (void)result;
}

static void FuzzEncodeObtainTokenRequest(FuzzedDataProvider &fuzzData)
{
    ObtainTokenRequest request;
    request.hostUserKey.userId = fuzzData.ConsumeIntegral<int32_t>();
    request.companionDeviceKey.idType = GenerateFuzzDeviceIdType(fuzzData);
    request.companionDeviceKey.deviceId = GenerateFuzzString(fuzzData, TEST_VAL64);
    request.companionDeviceKey.deviceUserId = fuzzData.ConsumeIntegral<int32_t>();
    request.secMessage =
        fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<uint32_t>(0, FUZZ_MAX_MESSAGE_LENGTH));

    Attributes attr;
    EncodeObtainTokenRequest(request, attr);
}

static void FuzzDecodeObtainTokenRequest(FuzzedDataProvider &fuzzData)
{
    Attributes attr = GenerateFuzzAttributes(fuzzData);
    auto result = DecodeObtainTokenRequest(attr);
    (void)result;
}

static void FuzzEncodeObtainTokenReply(FuzzedDataProvider &fuzzData)
{
    ObtainTokenReply reply;
    reply.result = static_cast<ResultCode>(fuzzData.ConsumeIntegral<int32_t>());
    reply.secMessage =
        fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<uint32_t>(0, FUZZ_MAX_MESSAGE_LENGTH));

    Attributes attr;
    EncodeObtainTokenReply(reply, attr);
}

static void FuzzDecodeObtainTokenReply(FuzzedDataProvider &fuzzData)
{
    Attributes attr = GenerateFuzzAttributes(fuzzData);
    auto result = DecodeObtainTokenReply(attr);
    (void)result;
}

static const ObtainTokenMessageFuzzFunction g_fuzzFuncs[] = {
    FuzzEncodePreObtainTokenRequest,
    FuzzDecodePreObtainTokenRequest,
    FuzzEncodePreObtainTokenReply,
    FuzzDecodePreObtainTokenReply,
    FuzzEncodeObtainTokenRequest,
    FuzzDecodeObtainTokenRequest,
    FuzzEncodeObtainTokenReply,
    FuzzDecodeObtainTokenReply,
};

constexpr uint8_t NUM_FUZZ_OPERATIONS = sizeof(g_fuzzFuncs) / sizeof(ObtainTokenMessageFuzzFunction);

void FuzzObtainTokenMessage(FuzzedDataProvider &fuzzData)
{
    for (size_t i = 0; i < NUM_FUZZ_OPERATIONS; ++i) {
        if (fuzzData.remaining_bytes() < MINIMUM_REMAINING_BYTES) {
            break;
        }
        g_fuzzFuncs[i](fuzzData);
        EnsureAllTaskExecuted();
    }

    constexpr uint32_t loopCount = BASE_LOOP_COUNT + NUM_FUZZ_OPERATIONS * LOOP_PER_OPERATION;
    for (uint32_t i = 0; i < loopCount; ++i) {
        if (!fuzzData.remaining_bytes()) {
            break;
        }

        uint8_t operation = fuzzData.ConsumeIntegralInRange<uint8_t>(0, NUM_FUZZ_OPERATIONS - 1);
        g_fuzzFuncs[operation](fuzzData);
    }

    EnsureAllTaskExecuted();
}

FUZZ_REGISTER(FuzzObtainTokenMessage)

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
