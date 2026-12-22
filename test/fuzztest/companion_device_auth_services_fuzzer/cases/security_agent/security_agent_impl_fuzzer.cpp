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
#include "security_agent.h"
#include "security_agent_impl.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {
const size_t SIZE_T_1024 = 1024;
const size_t SIZE_T_128 = 128;
constexpr int32_t INT32_10 = 10;
constexpr int32_t INT32_32 = 32;
constexpr uint32_t SIZE_64 = 64;
} // namespace

using SecurityAgentFuzzFunction = void (*)(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData);

static void FuzzSyncUserKeys(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    SyncUserKeysInput input;
    input.userKey.userId = fuzzData.ConsumeIntegral<int32_t>();
    input.userKey.subProfileId = fuzzData.ConsumeIntegral<int32_t>();
    agent->SyncUserKeys(input);
}

static void FuzzGetExecutorInfo(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    (void)fuzzData;
    GetExecutorInfoOutput output;
    agent->GetExecutorInfo(output);
}

static void FuzzOnRegisterFinish(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    OnRegisterFinishInput input;
    uint8_t count = fuzzData.ConsumeIntegralInRange<uint8_t>(0, INT32_10);
    for (uint8_t i = 0; i < count; ++i) {
        input.templateIdList.push_back(fuzzData.ConsumeIntegral<TemplateId>());
    }
    size_t leftRange = 0;
    size_t rightRange = INT32_32;
    input.fwkPublicKey = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(leftRange, rightRange));
    input.fwkMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    agent->OnRegisterFinish(input);
}

static void FuzzHostGetPersistedCompanionStatus(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostGetPersistedCompanionStatusInput input;
    input.userKey.userId = fuzzData.ConsumeIntegral<int32_t>();
    input.userKey.subProfileId = fuzzData.ConsumeIntegral<int32_t>();
    HostGetPersistedCompanionStatusOutput output;
    agent->HostGetPersistedCompanionStatus(input, output);
}

static void FuzzCompanionGetPersistedHostBindingStatus(std::shared_ptr<ISecurityAgent> &agent,
    FuzzedDataProvider &fuzzData)
{
    CompanionGetPersistedHostBindingStatusInput input;
    input.userKey.userId = fuzzData.ConsumeIntegral<int32_t>();
    input.userKey.subProfileId = fuzzData.ConsumeIntegral<int32_t>();
    CompanionGetPersistedHostBindingStatusOutput output;
    agent->CompanionGetPersistedHostBindingStatus(input, output);
}

static void FuzzHostBeginCompanionCheck(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostBeginCompanionCheckInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    HostBeginCompanionCheckOutput output;
    agent->HostBeginCompanionCheck(input, output);
}

static void FuzzHostEndCompanionCheck(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostEndCompanionCheckInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.templateId = fuzzData.ConsumeIntegral<uint64_t>();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    HostEndCompanionCheckOutput output;
    agent->HostEndCompanionCheck(input, output);
}

static BindingSignatureProof GenerateFuzzBindingSignatureProof(FuzzedDataProvider &fuzzData)
{
    BindingSignatureProof proof;
    proof.challenge = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_128));
    proof.signature = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_128));
    return proof;
}

static void FuzzCompanionProcessCheck(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    CompanionProcessCheckInput input;
    uint8_t protocolCount = fuzzData.ConsumeIntegralInRange<uint8_t>(0, INT32_10);
    for (uint8_t i = 0; i < protocolCount; ++i) {
        input.companionProofProtocolIdList.push_back(fuzzData.ConsumeIntegral<uint16_t>());
    }
    input.bindingSignatureProof = GenerateFuzzBindingSignatureProof(fuzzData);
    CompanionProcessCheckOutput output;
    agent->CompanionProcessCheck(input, output);
}

static void FuzzHostGetInitKeyNegotiation(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostGetInitKeyNegotiationInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    input.selectedProtocolId = static_cast<ProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    HostGetInitKeyNegotiationOutput output;
    agent->HostGetInitKeyNegotiation(input, output);
}

static void FuzzHostBeginAddCompanion(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostBeginAddCompanionInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.scheduleId = fuzzData.ConsumeIntegral<uint64_t>();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    input.hostDeviceKey = GenerateFuzzDeviceKey(fuzzData);
    input.companionDeviceKey = GenerateFuzzDeviceKey(fuzzData);
    input.fwkMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    HostBeginAddCompanionOutput output;
    agent->HostBeginAddCompanion(input, output);
}

static void FuzzHostEndAddCompanion(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostEndAddCompanionInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    input.companionStatus.enrolledProtocolId = static_cast<ProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    input.companionStatus.templateId = fuzzData.ConsumeIntegral<uint64_t>();
    input.companionStatus.hostUserKey.userId = fuzzData.ConsumeIntegral<int32_t>();
    uint32_t supportedBusinessIdsSize = fuzzData.ConsumeIntegralInRange<uint32_t>(0, 64);
    for (uint32_t i = 0; i < supportedBusinessIdsSize; ++i) {
        input.supportedBusinessIds.push_back(static_cast<BusinessId>(fuzzData.ConsumeIntegral<int32_t>()));
    }
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    HostEndAddCompanionOutput output;
    agent->HostEndAddCompanion(input, output);
}

static void FuzzCompanionInitKeyNegotiation(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    CompanionInitKeyNegotiationInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    uint8_t protocolCount = fuzzData.ConsumeIntegralInRange<uint8_t>(0, INT32_10);
    for (uint8_t i = 0; i < protocolCount; ++i) {
        input.companionSupportedProtocolIdList.push_back(fuzzData.ConsumeIntegral<uint16_t>());
    }
    uint8_t capCount = fuzzData.ConsumeIntegralInRange<uint8_t>(0, INT32_10);
    for (uint8_t i = 0; i < capCount; ++i) {
        input.companionCapabilityList.push_back(fuzzData.ConsumeIntegral<uint16_t>());
    }
    input.companionDeviceKey = GenerateFuzzDeviceKey(fuzzData);
    input.hostDeviceKey = GenerateFuzzDeviceKey(fuzzData);
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    CompanionInitKeyNegotiationOutput output;
    agent->CompanionInitKeyNegotiation(input, output);
}

static void FuzzCompanionBeginAddHostBinding(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    CompanionBeginAddHostBindingInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    CompanionBeginAddHostBindingOutput output;
    agent->CompanionBeginAddHostBinding(input, output);
}

static void FuzzCompanionEndAddHostBinding(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    CompanionEndAddHostBindingInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.resultCode = static_cast<ResultCode>(fuzzData.ConsumeIntegral<int32_t>());
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    CompanionEndAddHostBindingOutput output;
    agent->CompanionEndAddHostBinding(input, output);
}

static void FuzzHostRemoveCompanion(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostRemoveCompanionInput input;
    input.templateId = fuzzData.ConsumeIntegral<uint64_t>();
    HostRemoveCompanionOutput output;
    agent->HostRemoveCompanion(input, output);
}

static void FuzzCompanionRemoveHostBinding(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    CompanionRemoveHostBindingInput input;
    input.bindingId = fuzzData.ConsumeIntegral<uint32_t>();
    agent->CompanionRemoveHostBinding(input);
}

static void FuzzHostBeginDelegateAuth(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostBeginDelegateAuthInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.scheduleId = fuzzData.ConsumeIntegral<uint64_t>();
    input.templateId = fuzzData.ConsumeIntegral<uint64_t>();
    input.fwkMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    HostBeginDelegateAuthOutput output;
    agent->HostBeginDelegateAuth(input, output);
}

static void FuzzHostEndDelegateAuth(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostEndDelegateAuthInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    HostEndDelegateAuthOutput output;
    agent->HostEndDelegateAuth(input, output);
}

static void FuzzCompanionBeginDelegateAuth(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    CompanionBeginDelegateAuthInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.bindingId = fuzzData.ConsumeIntegral<uint32_t>();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    input.bindingSignatureProof = GenerateFuzzBindingSignatureProof(fuzzData);
    CompanionBeginDelegateAuthOutput output;
    agent->CompanionBeginDelegateAuth(input, output);
}

static void FuzzCompanionEndDelegateAuth(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    CompanionEndDelegateAuthInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.resultCode = static_cast<ResultCode>(fuzzData.ConsumeIntegral<int32_t>());
    input.authToken = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    CompanionEndDelegateAuthOutput output;
    agent->CompanionEndDelegateAuth(input, output);
}

static void FuzzHostPreIssueToken(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostPreIssueTokenInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.templateId = fuzzData.ConsumeIntegral<uint64_t>();
    input.fwkUnlockMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    HostPreIssueTokenOutput output;
    agent->HostPreIssueToken(input, output);
}

static void FuzzHostBeginIssueToken(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostBeginIssueTokenInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    HostBeginIssueTokenOutput output;
    agent->HostBeginIssueToken(input, output);
}

static void FuzzHostEndIssueToken(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostEndIssueTokenInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    HostEndIssueTokenOutput output;
    agent->HostEndIssueToken(input, output);
}

static void FuzzCompanionPreIssueToken(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    CompanionPreIssueTokenInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.bindingId = fuzzData.ConsumeIntegral<uint32_t>();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    input.bindingSignatureProof = GenerateFuzzBindingSignatureProof(fuzzData);
    CompanionPreIssueTokenOutput output;
    agent->CompanionPreIssueToken(input, output);
}

static void FuzzCompanionProcessIssueToken(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    CompanionProcessIssueTokenInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.bindingId = fuzzData.ConsumeIntegral<uint32_t>();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    input.bindingSignatureProof = GenerateFuzzBindingSignatureProof(fuzzData);
    CompanionProcessIssueTokenOutput output;
    agent->CompanionProcessIssueToken(input, output);
}

static void FuzzHostPreObtainToken(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostPreObtainTokenInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.templateId = fuzzData.ConsumeIntegral<uint64_t>();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    HostPreObtainTokenOutput output;
    agent->HostPreObtainToken(input, output);
}

static void FuzzHostProcessObtainToken(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostProcessObtainTokenInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.templateId = fuzzData.ConsumeIntegral<uint64_t>();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    HostProcessObtainTokenOutput output;
    agent->HostProcessObtainToken(input, output);
}

static void FuzzCompanionBeginObtainToken(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    CompanionBeginObtainTokenInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.bindingId = fuzzData.ConsumeIntegral<uint32_t>();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    input.fwkUnlockMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    CompanionBeginObtainTokenOutput output;
    agent->CompanionBeginObtainToken(input, output);
}

static void FuzzCompanionEndObtainToken(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    CompanionEndObtainTokenInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    agent->CompanionEndObtainToken(input);
}

static void FuzzCancelRequest(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    CancelRequestInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    agent->CancelRequest(input);
}

static void FuzzHostBeginTokenAuth(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostBeginTokenAuthInput input;
    input.scheduleId = fuzzData.ConsumeIntegral<uint64_t>();
    input.templateId = fuzzData.ConsumeIntegral<uint64_t>();
    input.fwkMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    input.isDeviceSelected = fuzzData.ConsumeBool();
    HostBeginTokenAuthOutput output;
    agent->HostBeginTokenAuth(input, output);
}

static void FuzzHostEndTokenAuth(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostEndTokenAuthInput input;
    input.requestId = fuzzData.ConsumeIntegral<uint32_t>();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint16_t>());
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    HostEndTokenAuthOutput output;
    agent->HostEndTokenAuth(input, output);
}

static void FuzzCompanionProcessTokenAuth(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    CompanionProcessTokenAuthInput input;
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    input.bindingSignatureProof = GenerateFuzzBindingSignatureProof(fuzzData);
    CompanionProcessTokenAuthOutput output;
    agent->CompanionProcessTokenAuth(input, output);
}

static void FuzzHostRevokeToken(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostRevokeTokenInput input;
    input.templateId = fuzzData.ConsumeIntegral<uint64_t>();
    agent->HostRevokeToken(input);
}

static void FuzzCompanionRevokeToken(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    CompanionRevokeTokenInput input;
    input.bindingId = fuzzData.ConsumeIntegral<uint32_t>();
    agent->CompanionRevokeToken(input);
}

static void FuzzHostUpdateCompanionStatus(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostUpdateCompanionStatusInput input;
    input.templateId = fuzzData.ConsumeIntegral<uint64_t>();
    uint32_t testVal64 = SIZE_64;
    input.companionDeviceModelInfo = GenerateFuzzString(fuzzData, testVal64);
    input.companionDeviceName = GenerateFuzzString(fuzzData, testVal64);
    input.companionDeviceUserName = GenerateFuzzString(fuzzData, testVal64);
    input.companionDeviceSubProfileName = GenerateFuzzString(fuzzData, testVal64);
    uint8_t count = fuzzData.ConsumeIntegralInRange<uint8_t>(0, INT32_10);
    for (uint8_t i = 0; i < count; ++i) {
        input.supportedBusinessIds.push_back(static_cast<BusinessId>(fuzzData.ConsumeIntegral<uint32_t>()));
    }
    agent->HostUpdateCompanionStatus(input);
}

static void FuzzHostUpdateCompanionEnabledBusinessIds(std::shared_ptr<ISecurityAgent> &agent,
    FuzzedDataProvider &fuzzData)
{
    HostUpdateCompanionEnabledBusinessIdsInput input;
    input.templateId = fuzzData.ConsumeIntegral<uint64_t>();
    uint8_t count = fuzzData.ConsumeIntegralInRange<uint8_t>(0, INT32_10);
    for (uint8_t i = 0; i < count; ++i) {
        input.enabledBusinessIds.push_back(static_cast<BusinessId>(fuzzData.ConsumeIntegral<uint32_t>()));
    }
    agent->HostUpdateCompanionEnabledBusinessIds(input);
}

static void FuzzHostCheckTemplateEnrolled(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostCheckTemplateEnrolledInput input;
    input.templateId = fuzzData.ConsumeIntegral<uint64_t>();
    HostCheckTemplateEnrolledOutput output;
    agent->HostCheckTemplateEnrolled(input, output);
}

static void FuzzHostRefreshToken(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostRefreshTokenInput input;
    input.templateId = fuzzData.ConsumeIntegral<uint64_t>();
    input.fwkUnlockMessage = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_1024));
    HostRefreshTokenOutput output;
    agent->HostRefreshToken(input, output);
}

static void FuzzHostGetBindingSignature(std::shared_ptr<ISecurityAgent> &agent, FuzzedDataProvider &fuzzData)
{
    HostGetBindingSignatureInput input;
    input.templateId = fuzzData.ConsumeIntegral<uint64_t>();
    input.challenge = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_128));
    HostGetBindingSignatureOutput output;
    agent->HostGetBindingSignature(input, output);
}

static void FuzzCompanionGenerateBindingSignatureChallenge(std::shared_ptr<ISecurityAgent> &agent,
    FuzzedDataProvider &fuzzData)
{
    CompanionGenerateBindingSignatureChallengeOutput output;
    agent->CompanionGenerateBindingSignatureChallenge(output);
}

static void FuzzCompanionPurgeBindingSignatureChallenge(std::shared_ptr<ISecurityAgent> &agent,
    FuzzedDataProvider &fuzzData)
{
    auto challengeBytes = fuzzData.ConsumeBytes<uint8_t>(fuzzData.ConsumeIntegralInRange<size_t>(0, SIZE_T_128));
    CompanionPurgeBindingSignatureChallengeInput input;
    input.challenge = challengeBytes;
    agent->CompanionPurgeBindingSignatureChallenge(input);
}

static const SecurityAgentFuzzFunction FUZZ_FUNCS[] = {
    FuzzSyncUserKeys,
    FuzzGetExecutorInfo,
    FuzzOnRegisterFinish,
    FuzzHostGetPersistedCompanionStatus,
    FuzzCompanionGetPersistedHostBindingStatus,
    FuzzHostBeginCompanionCheck,
    FuzzHostEndCompanionCheck,
    FuzzCompanionProcessCheck,
    FuzzHostGetInitKeyNegotiation,
    FuzzHostBeginAddCompanion,
    FuzzHostEndAddCompanion,
    FuzzCompanionInitKeyNegotiation,
    FuzzCompanionBeginAddHostBinding,
    FuzzCompanionEndAddHostBinding,
    FuzzHostRemoveCompanion,
    FuzzCompanionRemoveHostBinding,
    FuzzHostBeginDelegateAuth,
    FuzzHostEndDelegateAuth,
    FuzzCompanionBeginDelegateAuth,
    FuzzCompanionEndDelegateAuth,
    FuzzHostPreIssueToken,
    FuzzHostBeginIssueToken,
    FuzzHostEndIssueToken,
    FuzzCompanionPreIssueToken,
    FuzzCompanionProcessIssueToken,
    FuzzHostPreObtainToken,
    FuzzHostProcessObtainToken,
    FuzzCompanionBeginObtainToken,
    FuzzCompanionEndObtainToken,
    FuzzCancelRequest,
    FuzzHostBeginTokenAuth,
    FuzzHostEndTokenAuth,
    FuzzCompanionProcessTokenAuth,
    FuzzHostRevokeToken,
    FuzzCompanionRevokeToken,
    FuzzHostUpdateCompanionStatus,
    FuzzHostUpdateCompanionEnabledBusinessIds,
    FuzzHostCheckTemplateEnrolled,
    FuzzHostRefreshToken,
    FuzzHostGetBindingSignature,
    FuzzCompanionGenerateBindingSignatureChallenge,
    FuzzCompanionPurgeBindingSignatureChallenge,
};

constexpr uint8_t NUM_FUZZ_OPERATIONS = sizeof(FUZZ_FUNCS) / sizeof(FuzzFunction);

void FuzzSecurityAgentImpl(FuzzedDataProvider &fuzzData)
{
    auto securityAgent = SecurityAgentImpl::Create();
    if (!securityAgent) {
        return;
    }

    for (size_t i = 0; i < NUM_FUZZ_OPERATIONS; ++i) {
        if (fuzzData.remaining_bytes() < MINIMUM_REMAINING_BYTES) {
            break;
        }
        FUZZ_FUNCS[i](securityAgent, fuzzData);

        EnsureAllTaskExecuted();
    }

    constexpr uint32_t loopCount = BASE_LOOP_COUNT + NUM_FUZZ_OPERATIONS * LOOP_PER_OPERATION;
    for (uint32_t i = 0; i < loopCount; ++i) {
        if (!fuzzData.remaining_bytes()) {
            break;
        }

        uint8_t operation = fuzzData.ConsumeIntegralInRange<uint8_t>(0, NUM_FUZZ_OPERATIONS - 1);
        FUZZ_FUNCS[operation](securityAgent, fuzzData);
        EnsureAllTaskExecuted();
    }
}

FUZZ_REGISTER(FuzzSecurityAgentImpl)

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
