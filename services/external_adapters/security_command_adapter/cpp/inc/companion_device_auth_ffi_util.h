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

#ifndef COMPANION_DEVICE_AUTH_FFI_UTIL_H
#define COMPANION_DEVICE_AUTH_FFI_UTIL_H

#include <cstdint>
#include <cstring>
#include <string>
#include <type_traits>
#include <vector>

#include "companion_device_auth_ffi.h"
#include "companion_device_auth_ffi_array_util.h"
#include "iam_log_tracer.h"
#include "securec.h"
#include "security_agent.h"
#include "service_common.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
template <typename EnumType, typename UnderlyingType>
class EnumConverter {
public:
    static_assert(std::is_enum<EnumType>::value, "EnumType must be an enum type");
    static_assert(std::is_integral<UnderlyingType>::value, "UnderlyingType must be an integral type");
    static_assert(sizeof(EnumType) == sizeof(UnderlyingType), "EnumType and UnderlyingType must have the same size");

    static UnderlyingType ToUnderlying(const EnumType &value)
    {
        return static_cast<UnderlyingType>(value);
    }

    static EnumType FromUnderlying(const UnderlyingType &value)
    {
        return static_cast<EnumType>(value);
    }

    static std::vector<UnderlyingType> ToUnderlyingVec(const std::vector<EnumType> &enumVec)
    {
        std::vector<UnderlyingType> result;
        result.reserve(enumVec.size());
        for (const auto &value : enumVec) {
            result.push_back(ToUnderlying(value));
        }
        return result;
    }

    static std::vector<EnumType> FromUnderlyingVec(const std::vector<UnderlyingType> &underlyingVec)
    {
        std::vector<EnumType> result;
        result.reserve(underlyingVec.size());
        for (const auto &value : underlyingVec) {
            result.push_back(FromUnderlying(value));
        }
        return result;
    }
};

using ProtocolIdConverter = EnumConverter<ProtocolId, uint16_t>;
using CapabilityConverter = EnumConverter<Capability, uint16_t>;
using SecureProtocolIdConverter = EnumConverter<SecureProtocolId, uint16_t>;
using BusinessIdConverter = EnumConverter<BusinessId, int32_t>;

inline std::vector<uint8_t> ConvertUint64ToUint8Vec(uint64_t value)
{
    std::vector<uint8_t> bytes(sizeof(uint64_t));
    if (!bytes.empty() && memcpy_s(bytes.data(), bytes.size(), &value, sizeof(uint64_t)) != EOK) {
        return {};
    }
    return bytes;
}

bool EncodeDeviceKey(const DeviceKey &key, DeviceKeyFfi &ffi);
bool DecodeDeviceKey(const DeviceKeyFfi &ffi, DeviceKey &key);
bool DecodeSelectedAlgorithms(const SelectedAlgorithmsFfi &ffi, SelectedAlgorithms &algorithms);
bool DecodeSelectedAlgorithmsArray(const SelectedAlgorithmsArrayFfi &ffi,
    std::vector<SelectedAlgorithms> &algorithmsList);
bool EncodePersistedCompanionStatus(const PersistedCompanionStatus &status, PersistedCompanionStatusFfi &ffi);
bool DecodePersistedCompanionStatus(const PersistedCompanionStatusFfi &ffi, PersistedCompanionStatus &status);
bool DecodePersistedCompanionStatusList(const CompanionStatusArrayFfi &ffi,
    std::vector<PersistedCompanionStatus> &list);
bool DecodePersistedHostBindingStatus(const PersistedHostBindingStatusFfi &ffi, PersistedHostBindingStatus &status);
bool DecodePersistedHostBindingStatusList(const HostBindingStatusArrayFfi &ffi,
    std::vector<PersistedHostBindingStatus> &list);

bool DecodeGetExecutorInfoOutput(const GetExecutorInfoOutputFfi &ffi, SecureExecutorInfo &info);

bool EncodeOnRegisterFinishInput(const OnRegisterFinishInput &input, OnRegisterFinishInputFfi &ffi);

bool EncodeHostBeginCompanionCheckInput(const HostBeginCompanionCheckInput &input,
    HostBeginCompanionCheckInputFfi &ffi);
bool DecodeHostBeginCompanionCheckOutput(const HostBeginCompanionCheckOutputFfi &ffi,
    HostBeginCompanionCheckOutput &output);
bool EncodeHostEndCompanionCheckInput(const HostEndCompanionCheckInput &input, HostEndCompanionCheckInputFfi &ffi);
bool DecodeHostEndCompanionCheckOutput(const HostEndCompanionCheckOutputFfi &ffi, HostEndCompanionCheckOutput &output);
bool EncodeHostGetInitKeyNegotiationInput(const HostGetInitKeyNegotiationInput &input,
    HostGetInitKeyNegotiationInputFfi &ffi);
bool DecodeHostGetInitKeyNegotiationOutput(const HostGetInitKeyNegotiationOutputFfi &ffi,
    HostGetInitKeyNegotiationOutput &output);

bool EncodeHostBeginAddCompanionInput(const HostBeginAddCompanionInput &input, HostBeginAddCompanionInputFfi &ffi);
bool DecodeHostBeginAddCompanionOutput(const HostBeginAddCompanionOutputFfi &ffi, HostBeginAddCompanionOutput &output);
bool EncodeHostEndAddCompanionInput(const HostEndAddCompanionInput &input, HostEndAddCompanionInputFfi &ffi);
bool DecodeHostEndAddCompanionOutput(const HostEndAddCompanionOutputFfi &ffi, HostEndAddCompanionOutput &output);

bool EncodeHostPreIssueTokenInput(const HostPreIssueTokenInput &input, HostPreIssueTokenInputFfi &ffi);
bool DecodeHostPreIssueTokenOutput(const HostPreIssueTokenOutputFfi &ffi, HostPreIssueTokenOutput &output);
bool EncodeHostBeginIssueTokenInput(const HostBeginIssueTokenInput &input, HostBeginIssueTokenInputFfi &ffi);
bool DecodeHostBeginIssueTokenOutput(const HostBeginIssueTokenOutputFfi &ffi, HostBeginIssueTokenOutput &output);
bool EncodeHostEndIssueTokenInput(const HostEndIssueTokenInput &input, HostEndIssueTokenInputFfi &ffi);
bool DecodeHostEndIssueTokenOutput(const HostEndIssueTokenOutputFfi &ffi, Atl &atl);

bool EncodeHostBeginTokenAuthInput(const HostBeginTokenAuthInput &input, HostBeginTokenAuthInputFfi &ffi);
bool DecodeHostBeginTokenAuthOutput(const HostBeginTokenAuthOutputFfi &ffi, HostBeginTokenAuthOutput &output);
bool EncodeHostEndTokenAuthInput(const HostEndTokenAuthInput &input, HostEndTokenAuthInputFfi &ffi);
bool DecodeHostEndTokenAuthOutput(const HostEndTokenAuthOutputFfi &ffi, HostEndTokenAuthOutput &output);

bool EncodeHostUpdateCompanionStatusInput(const HostUpdateCompanionStatusInput &input,
    HostUpdateCompanionStatusInputFfi &ffi);
bool EncodeHostUpdateCompanionEnabledBusinessIdsInput(const HostUpdateCompanionEnabledBusinessIdsInput &input,
    HostUpdateCompanionEnabledBusinessIdsInputFfi &ffi);

bool EncodeHostSetCompanionInvalidInput(const HostSetCompanionInvalidInput &input,
    HostSetCompanionInvalidInputFfi &ffi);
bool EncodeHostGetBindingSignatureInput(const HostGetBindingSignatureInput &input,
    HostGetBindingSignatureInputFfi &ffi);
bool DecodeHostGetBindingSignatureOutput(const HostGetBindingSignatureOutputFfi &ffi,
    HostGetBindingSignatureOutput &output);
bool DecodeCompanionGenerateBindingSignatureChallengeOutput(
    const CompanionGenerateBindingSignatureChallengeOutputFfi &ffi,
    CompanionGenerateBindingSignatureChallengeOutput &output);
bool EncodeCompanionPurgeBindingSignatureChallengeInput(const std::vector<uint8_t> &challenge,
    CompanionPurgeBindingSignatureChallengeInputFfi &ffi);
bool EncodeBindingSignatureProof(const BindingSignatureProof &proof, BindingSignatureProofFfi &ffi);

bool EncodeHostCheckTemplateEnrolledInput(const HostCheckTemplateEnrolledInput &input,
    HostCheckTemplateEnrolledInputFfi &ffi);
bool DecodeHostCheckTemplateEnrolledOutput(const HostCheckTemplateEnrolledOutputFfi &ffi,
    HostCheckTemplateEnrolledOutput &output);

bool EncodeHostBeginDelegateAuthInput(const HostBeginDelegateAuthInput &input, HostBeginDelegateAuthInputFfi &ffi);
bool DecodeHostBeginDelegateAuthOutput(const HostBeginDelegateAuthOutputFfi &ffi, HostBeginDelegateAuthOutput &output);
bool EncodeHostEndDelegateAuthInput(const HostEndDelegateAuthInput &input, HostEndDelegateAuthInputFfi &ffi);
bool DecodeHostEndDelegateAuthOutput(const HostEndDelegateAuthOutputFfi &ffi, HostEndDelegateAuthOutput &output);

bool EncodeHostPreObtainTokenInput(const HostPreObtainTokenInput &input, HostPreObtainTokenInputFfi &ffi);
bool DecodeHostPreObtainTokenOutput(const HostPreObtainTokenOutputFfi &ffi, std::vector<uint8_t> &reply);
bool EncodeHostProcessObtainTokenInput(const HostProcessObtainTokenInput &input, HostProcessObtainTokenInputFfi &ffi);
bool DecodeHostProcessObtainTokenOutput(const HostProcessObtainTokenOutputFfi &ffi, std::vector<uint8_t> &reply,
    Atl &atl);

bool EncodeHostRefreshTokenInput(const HostRefreshTokenInput &input, HostRefreshTokenInputFfi &ffi);
bool DecodeHostRefreshTokenOutput(const HostRefreshTokenOutputFfi &ffi, HostRefreshTokenOutput &output);

// Companion operations
bool EncodeCompanionProcessCheckInput(const CompanionProcessCheckInput &input, CompanionProcessCheckInputFfi &ffi);
bool DecodeCompanionProcessCheckOutput(const CompanionProcessCheckOutputFfi &ffi, CompanionProcessCheckOutput &output);

bool EncodeCompanionInitKeyNegotiationInput(const CompanionInitKeyNegotiationInput &input,
    CompanionInitKeyNegotiationInputFfi &ffi);
bool DecodeCompanionInitKeyNegotiationOutput(const CompanionInitKeyNegotiationOutputFfi &ffi,
    CompanionInitKeyNegotiationOutput &output);

bool EncodeCompanionBeginAddHostBindingInput(const CompanionBeginAddHostBindingInput &input,
    CompanionBeginAddHostBindingInputFfi &ffi);
bool DecodeCompanionBeginAddHostBindingOutput(const CompanionBeginAddHostBindingOutputFfi &ffi,
    CompanionBeginAddHostBindingOutput &output);
bool EncodeCompanionEndAddHostBindingInput(const CompanionEndAddHostBindingInput &input,
    CompanionEndAddHostBindingInputFfi &ffi);
bool DecodeCompanionEndAddHostBindingOutput(const CompanionEndAddHostBindingOutputFfi &ffi,
    CompanionEndAddHostBindingOutput &output);

bool EncodeCompanionPreIssueTokenInput(const CompanionPreIssueTokenInput &input, CompanionPreIssueTokenInputFfi &ffi);
bool DecodeCompanionPreIssueTokenOutput(const CompanionPreIssueTokenOutputFfi &ffi,
    CompanionPreIssueTokenOutput &output);
bool EncodeCompanionProcessIssueTokenInput(const CompanionProcessIssueTokenInput &input,
    CompanionProcessIssueTokenInputFfi &ffi);
bool DecodeCompanionProcessIssueTokenOutput(const CompanionProcessIssueTokenOutputFfi &ffi,
    CompanionProcessIssueTokenOutput &output);

bool EncodeCompanionProcessTokenAuthInput(const CompanionProcessTokenAuthInput &input,
    CompanionProcessTokenAuthInputFfi &ffi);
bool DecodeCompanionProcessTokenAuthOutput(const CompanionProcessTokenAuthOutputFfi &ffi,
    CompanionProcessTokenAuthOutput &output);

bool EncodeCompanionBeginDelegateAuthInput(const CompanionBeginDelegateAuthInput &input,
    CompanionBeginDelegateAuthInputFfi &ffi);
bool DecodeCompanionBeginDelegateAuthOutput(const CompanionBeginDelegateAuthOutputFfi &ffi,
    CompanionBeginDelegateAuthOutput &output);
bool EncodeCompanionEndDelegateAuthInput(const CompanionEndDelegateAuthInput &input,
    CompanionEndDelegateAuthInputFfi &ffi);
bool DecodeCompanionEndDelegateAuthOutput(const CompanionEndDelegateAuthOutputFfi &ffi,
    CompanionEndDelegateAuthOutput &output);

bool EncodeCompanionBeginObtainTokenInput(const CompanionBeginObtainTokenInput &input,
    CompanionBeginObtainTokenInputFfi &ffi);
bool DecodeCompanionBeginObtainTokenOutput(const CompanionBeginObtainTokenOutputFfi &ffi, std::vector<uint8_t> &reply,
    Atl &atl);
bool EncodeCompanionEndObtainTokenInput(const CompanionEndObtainTokenInput &input,
    CompanionEndObtainTokenInputFfi &ffi);

// Event and common output structures
struct Event {
    uint64_t time;
    std::string fileName;
    uint32_t lineNumber;
    int32_t eventType;
    std::string eventInfo;
};

struct CommonOutput {
    int32_t result;
    bool hasFatalError;
    std::vector<Event> events;
    std::vector<LogEntry> logTrace;
};

bool DecodeEvent(const EventFfi &ffi, Event &event);
bool DecodeEventArray(const EventArrayFfi &ffi, std::vector<Event> &events);
bool DecodeCommonOutput(const CommonOutputFfi &ffi, CommonOutput &output);
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_FFI_UTIL_H
