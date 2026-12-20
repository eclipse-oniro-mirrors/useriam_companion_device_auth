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
#ifndef COMPANION_DEVICE_AUTH_SECURITY_AGENT_H
#define COMPANION_DEVICE_AUTH_SECURITY_AGENT_H

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "service_common.h"
#include "user_key_manager.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

// Framework interaction input/output structs
struct SyncUserKeysInput {
    UserKey userKey;
    std::vector<UserKey> validUserKeys;
};

struct GetExecutorInfoOutput {
    SecureExecutorInfo executorInfo;
};

struct OnRegisterFinishInput {
    std::vector<TemplateId> templateIdList;
    std::vector<uint8_t> fwkPublicKey;
    std::vector<uint8_t> fwkMessage;
};

struct HostGetPersistedCompanionStatusInput {
    UserKey userKey;
};

struct HostGetPersistedCompanionStatusOutput {
    std::vector<PersistedCompanionStatus> companionStatusList;
};

struct CompanionGetPersistedHostBindingStatusInput {
    UserKey userKey;
};

struct CompanionGetPersistedHostBindingStatusOutput {
    std::vector<PersistedHostBindingStatus> hostBindingStatusList;
};

// Companion check input/output structs
struct HostBeginCompanionCheckInput {
    RequestId requestId;
    int32_t userId;
};

struct HostBeginCompanionCheckOutput {
    std::vector<uint8_t> salt;
    uint64_t challenge;
};

struct HostEndCompanionCheckInput {
    RequestId requestId;
    TemplateId templateId;
    SecureProtocolId secureProtocolId;
    std::vector<uint8_t> secMessage;
};

struct HostEndCompanionCheckOutput {
    std::vector<uint16_t> companionCapabilityList;
};

struct BindingSignatureProof {
    std::vector<uint8_t> challenge;
    std::vector<uint8_t> signature;
};

struct CompanionProcessCheckInput {
    BindingId bindingId;
    std::vector<uint16_t> companionProofProtocolIdList;
    std::vector<uint16_t> companionCapabilityList;
    SecureProtocolId secureProtocolId;
    std::vector<uint8_t> salt;
    uint64_t challenge;
    BindingSignatureProof bindingSignatureProof;
};

struct CompanionProcessCheckOutput {
    std::vector<uint8_t> secMessage;
};

// Add companion device input/output structs
struct HostGetInitKeyNegotiationInput {
    RequestId requestId;
    SecureProtocolId secureProtocolId;
    ProtocolId selectedProtocolId { ProtocolId::INVALID };
};

struct HostGetInitKeyNegotiationOutput {
    std::vector<uint8_t> secMessage;
};

struct HostBeginAddCompanionInput {
    RequestId requestId;
    ScheduleId scheduleId;
    DeviceKey hostDeviceKey;
    DeviceKey companionDeviceKey;
    std::vector<uint8_t> fwkMessage;
    SecureProtocolId secureProtocolId;
    std::vector<uint16_t> hostCapabilityList;
    std::vector<uint16_t> hostProtocolIdList;
    std::vector<uint8_t> secMessage;
};

struct HostBeginAddCompanionOutput {
    std::vector<uint8_t> secMessage;
    std::vector<SelectedAlgorithms> selectedAlgorithmsList;
};

struct HostEndAddCompanionInput {
    RequestId requestId;
    PersistedCompanionStatus companionStatus;
    SecureProtocolId secureProtocolId;
    std::vector<BusinessId> supportedBusinessIds;
    std::vector<uint8_t> secMessage;
};

struct HostEndAddCompanionOutput {
    std::vector<uint8_t> fwkResultMessage;
    TemplateId templateId;
    std::vector<uint8_t> secMessage;
    Atl tokenAuthAtl;
    Atl maxAtl;
    int32_t esl;
    int64_t addedTime;
    std::vector<uint16_t> enrolledCapabilityList;
};

struct CompanionInitKeyNegotiationInput {
    RequestId requestId;
    SecureProtocolId secureProtocolId;
    std::vector<uint16_t> companionSupportedProtocolIdList;
    std::vector<uint16_t> companionCapabilityList;
    ProtocolId selectedProtocolId { ProtocolId::INVALID };
    DeviceKey companionDeviceKey;
    DeviceKey hostDeviceKey;
    std::vector<uint8_t> secMessage;
};

struct CompanionInitKeyNegotiationOutput {
    std::vector<uint8_t> secMessage;
    SelectedAlgorithms selectedAlgorithms;
};

struct CompanionBeginAddHostBindingInput {
    RequestId requestId;
    SecureProtocolId secureProtocolId;
    std::vector<uint8_t> secMessage;
};

struct CompanionBeginAddHostBindingOutput {
    std::vector<uint8_t> secMessage;
    std::optional<BindingId> replacedBindingId;
    PersistedHostBindingStatus hostBindingStatus;
};

struct CompanionEndAddHostBindingInput {
    RequestId requestId;
    ResultCode resultCode;
    std::vector<uint8_t> secMessage;
};

struct CompanionEndAddHostBindingOutput {
    Atl atl;
    int32_t esl;
};

struct HostRemoveCompanionInput {
    TemplateId templateId;
};

struct HostRemoveCompanionOutput {
    UserId userId;
    DeviceKey companionDeviceKey;
};

struct CompanionRemoveHostBindingInput {
    BindingId bindingId;
};

// Delegate auth input/output structs
struct HostBeginDelegateAuthInput {
    RequestId requestId;
    ScheduleId scheduleId;
    TemplateId templateId;
    std::vector<uint8_t> fwkMessage;
};

struct HostBeginDelegateAuthOutput {
    std::vector<uint8_t> secMessage;
};

struct HostEndDelegateAuthInput {
    RequestId requestId;
    SecureProtocolId secureProtocolId;
    std::vector<uint8_t> secMessage;
};

struct HostEndDelegateAuthOutput {
    std::vector<uint8_t> fwkResultMessage;
    AuthType authType;
    Atl atl;
};

struct CompanionBeginDelegateAuthInput {
    RequestId requestId;
    BindingId bindingId;
    SecureProtocolId secureProtocolId;
    std::vector<uint8_t> secMessage;
    BindingSignatureProof bindingSignatureProof;
};

struct CompanionBeginDelegateAuthOutput {
    uint64_t challenge;
    Atl atl;
};

struct CompanionEndDelegateAuthInput {
    RequestId requestId;
    ResultCode resultCode;
    std::vector<uint8_t> authToken;
};

struct CompanionEndDelegateAuthOutput {
    int32_t authType;
    Atl atl;
    std::vector<uint8_t> secMessage;
};

// Issue token input/output structs
struct HostPreIssueTokenInput {
    RequestId requestId;
    TemplateId templateId;
    std::vector<uint8_t> fwkUnlockMessage;
};

struct HostPreIssueTokenOutput {
    std::vector<uint8_t> secMessage;
};

struct HostBeginIssueTokenInput {
    RequestId requestId;
    SecureProtocolId secureProtocolId;
    std::vector<uint8_t> secMessage;
};

struct HostBeginIssueTokenOutput {
    std::vector<uint8_t> secMessage;
};

struct HostEndIssueTokenInput {
    RequestId requestId;
    SecureProtocolId secureProtocolId;
    std::vector<uint8_t> secMessage;
};

struct HostEndIssueTokenOutput {
    Atl atl;
};

struct CompanionPreIssueTokenInput {
    RequestId requestId;
    BindingId bindingId;
    SecureProtocolId secureProtocolId;
    std::vector<uint8_t> secMessage;
    BindingSignatureProof bindingSignatureProof;
};

struct CompanionPreIssueTokenOutput {
    std::vector<uint8_t> secMessage;
};

struct CompanionProcessIssueTokenInput {
    RequestId requestId;
    BindingId bindingId;
    SecureProtocolId secureProtocolId;
    std::vector<uint8_t> secMessage;
    BindingSignatureProof bindingSignatureProof;
};

struct CompanionProcessIssueTokenOutput {
    Atl atl;
    std::vector<uint8_t> secMessage;
};

// Obtain token input/output structs
struct HostPreObtainTokenInput {
    RequestId requestId;
    TemplateId templateId;
    SecureProtocolId secureProtocolId;
};

struct HostPreObtainTokenOutput {
    std::vector<uint8_t> secMessage;
};

struct CompanionBeginObtainTokenInput {
    RequestId requestId;
    BindingId bindingId;
    std::vector<uint8_t> fwkUnlockMessage;
    SecureProtocolId secureProtocolId;
    std::vector<uint8_t> secMessage;
};

struct CompanionBeginObtainTokenOutput {
    Atl atl;
    std::vector<uint8_t> secMessage;
};

struct CompanionEndObtainTokenInput {
    RequestId requestId;
    SecureProtocolId secureProtocolId;
    std::vector<uint8_t> secMessage;
};

struct HostProcessObtainTokenInput {
    RequestId requestId;
    TemplateId templateId;
    SecureProtocolId secureProtocolId;
    std::vector<uint8_t> secMessage;
    Atl atl { 0 };
};

struct HostProcessObtainTokenOutput {
    std::vector<uint8_t> secMessage;
    Atl atl;
};

// Token auth input/output structs
struct HostBeginTokenAuthInput {
    RequestId requestId;
    ScheduleId scheduleId;
    TemplateId templateId;
    SecureProtocolId secureProtocolId;
    std::vector<uint8_t> fwkMessage;
    bool isDeviceSelected = false;
};

struct HostBeginTokenAuthOutput {
    std::vector<uint8_t> secMessage;
};

struct HostEndTokenAuthInput {
    RequestId requestId;
    TemplateId templateId;
    SecureProtocolId secureProtocolId;
    std::vector<uint8_t> secMessage;
};

struct HostEndTokenAuthOutput {
    std::vector<uint8_t> fwkResultMessage;
};

struct CompanionProcessTokenAuthInput {
    BindingId bindingId;
    SecureProtocolId secureProtocolId;
    std::vector<uint8_t> secMessage;
    BindingSignatureProof bindingSignatureProof;
};

struct CompanionProcessTokenAuthOutput {
    std::vector<uint8_t> secMessage;
};

// Refresh token input/output structs
struct HostRefreshTokenInput {
    TemplateId templateId;
    std::vector<uint8_t> fwkUnlockMessage;
};

struct HostRefreshTokenOutput {
    bool needReissue;
    Atl cachedAtl;
};

// Update companion status input/output structs
struct HostUpdateCompanionStatusInput {
    TemplateId templateId;
    std::string companionDeviceModelInfo;
    std::string companionDeviceName;
    std::string companionDeviceUserName;
    std::vector<BusinessId> supportedBusinessIds;
    std::string companionDeviceSubProfileName;
};

struct HostUpdateCompanionEnabledBusinessIdsInput {
    TemplateId templateId;
    std::vector<BusinessId> enabledBusinessIds;
};

struct HostSetCompanionInvalidInput {
    TemplateId templateId;
};

struct HostGetBindingSignatureInput {
    TemplateId templateId;
    std::vector<uint8_t> challenge;
};

struct HostGetBindingSignatureOutput {
    std::vector<uint8_t> signature;
};

struct CompanionGenerateBindingSignatureChallengeOutput {
    std::vector<uint8_t> challenge;
};

struct CompanionPurgeBindingSignatureChallengeInput {
    std::vector<uint8_t> challenge;
};

struct HostCheckTemplateEnrolledInput {
    TemplateId templateId;
};

struct HostCheckTemplateEnrolledOutput {
    bool enrolled;
};

// Revoke operations input structs
struct HostRevokeTokenInput {
    TemplateId templateId;
};

struct CompanionRevokeTokenInput {
    BindingId bindingId;
};

struct CancelRequestInput {
    RequestId requestId;
};

class ISecurityAgent {
public:
    virtual ~ISecurityAgent() = default;

    // Framework interaction
    virtual ResultCode SyncUserKeys(const SyncUserKeysInput &input) = 0;
    virtual ResultCode GetExecutorInfo(GetExecutorInfoOutput &output) = 0;
    virtual ResultCode OnRegisterFinish(const OnRegisterFinishInput &input) = 0;

    // Companion check
    virtual ResultCode HostBeginCompanionCheck(const HostBeginCompanionCheckInput &input,
        HostBeginCompanionCheckOutput &output) = 0;
    virtual ResultCode HostEndCompanionCheck(const HostEndCompanionCheckInput &input,
        HostEndCompanionCheckOutput &output) = 0;

    virtual ResultCode CompanionProcessCheck(const CompanionProcessCheckInput &input,
        CompanionProcessCheckOutput &output) = 0;

    // Add companion device (binding)
    virtual ResultCode HostGetInitKeyNegotiation(const HostGetInitKeyNegotiationInput &input,
        HostGetInitKeyNegotiationOutput &output) = 0;

    virtual ResultCode CompanionInitKeyNegotiation(const CompanionInitKeyNegotiationInput &input,
        CompanionInitKeyNegotiationOutput &output) = 0;

    // Delegate auth
    virtual ResultCode HostBeginDelegateAuth(const HostBeginDelegateAuthInput &input,
        HostBeginDelegateAuthOutput &output) = 0;
    virtual ResultCode HostEndDelegateAuth(const HostEndDelegateAuthInput &input,
        HostEndDelegateAuthOutput &output) = 0;

    virtual ResultCode CompanionBeginDelegateAuth(const CompanionBeginDelegateAuthInput &input,
        CompanionBeginDelegateAuthOutput &output) = 0;
    virtual ResultCode CompanionEndDelegateAuth(const CompanionEndDelegateAuthInput &input,
        CompanionEndDelegateAuthOutput &output) = 0;

    // Issue token
    virtual ResultCode HostPreIssueToken(const HostPreIssueTokenInput &input, HostPreIssueTokenOutput &output) = 0;
    virtual ResultCode HostBeginIssueToken(const HostBeginIssueTokenInput &input,
        HostBeginIssueTokenOutput &output) = 0;
    virtual ResultCode HostEndIssueToken(const HostEndIssueTokenInput &input, HostEndIssueTokenOutput &output) = 0;

    virtual ResultCode CompanionPreIssueToken(const CompanionPreIssueTokenInput &input,
        CompanionPreIssueTokenOutput &output) = 0;
    virtual ResultCode CompanionProcessIssueToken(const CompanionProcessIssueTokenInput &input,
        CompanionProcessIssueTokenOutput &output) = 0;

    // Obtain token
    virtual ResultCode HostPreObtainToken(const HostPreObtainTokenInput &input, HostPreObtainTokenOutput &output) = 0;
    virtual ResultCode HostProcessObtainToken(const HostProcessObtainTokenInput &input,
        HostProcessObtainTokenOutput &output) = 0;

    virtual ResultCode CompanionBeginObtainToken(const CompanionBeginObtainTokenInput &input,
        CompanionBeginObtainTokenOutput &output) = 0;
    virtual ResultCode CompanionEndObtainToken(const CompanionEndObtainTokenInput &input) = 0;

    // Token auth
    virtual ResultCode HostBeginTokenAuth(const HostBeginTokenAuthInput &input, HostBeginTokenAuthOutput &output) = 0;
    virtual ResultCode HostEndTokenAuth(const HostEndTokenAuthInput &input, HostEndTokenAuthOutput &output) = 0;
    virtual ResultCode HostRefreshToken(const HostRefreshTokenInput &input, HostRefreshTokenOutput &output) = 0;

    virtual ResultCode CompanionProcessTokenAuth(const CompanionProcessTokenAuthInput &input,
        CompanionProcessTokenAuthOutput &output) = 0;

    // Update companion device status
    virtual ResultCode HostCheckTemplateEnrolled(const HostCheckTemplateEnrolledInput &input,
        HostCheckTemplateEnrolledOutput &output) = 0;

    // Host — Companion data management
    virtual ResultCode HostGetPersistedCompanionStatus(const HostGetPersistedCompanionStatusInput &input,
        HostGetPersistedCompanionStatusOutput &output) = 0;
    virtual ResultCode HostBeginAddCompanion(const HostBeginAddCompanionInput &input,
        HostBeginAddCompanionOutput &output) = 0;
    virtual ResultCode HostEndAddCompanion(const HostEndAddCompanionInput &input,
        HostEndAddCompanionOutput &output) = 0;
    virtual ResultCode HostRemoveCompanion(const HostRemoveCompanionInput &input,
        HostRemoveCompanionOutput &output) = 0;
    virtual ResultCode HostUpdateCompanionStatus(const HostUpdateCompanionStatusInput &input) = 0;
    virtual ResultCode HostUpdateCompanionEnabledBusinessIds(
        const HostUpdateCompanionEnabledBusinessIdsInput &input) = 0;
    virtual ResultCode HostSetCompanionInvalid(const HostSetCompanionInvalidInput &input) = 0;
    virtual ResultCode HostGetBindingSignature(const HostGetBindingSignatureInput &input,
        HostGetBindingSignatureOutput &output) = 0;

    // Companion binding signature challenge
    virtual ResultCode CompanionGenerateBindingSignatureChallenge(
        CompanionGenerateBindingSignatureChallengeOutput &output) = 0;
    virtual ResultCode CompanionPurgeBindingSignatureChallenge(
        const CompanionPurgeBindingSignatureChallengeInput &input) = 0;

    // Revoke token
    virtual ResultCode HostRevokeToken(const HostRevokeTokenInput &input) = 0;

    // Companion — Host binding data management
    virtual ResultCode CompanionGetPersistedHostBindingStatus(const CompanionGetPersistedHostBindingStatusInput &input,
        CompanionGetPersistedHostBindingStatusOutput &output) = 0;
    virtual ResultCode CompanionBeginAddHostBinding(const CompanionBeginAddHostBindingInput &input,
        CompanionBeginAddHostBindingOutput &output) = 0;
    virtual ResultCode CompanionEndAddHostBinding(const CompanionEndAddHostBindingInput &input,
        CompanionEndAddHostBindingOutput &output) = 0;
    virtual ResultCode CompanionRemoveHostBinding(const CompanionRemoveHostBindingInput &input) = 0;
    virtual ResultCode CompanionRevokeToken(const CompanionRevokeTokenInput &input) = 0;

    // Common request context management
    virtual ResultCode CancelRequest(const CancelRequestInput &input) = 0;
};
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_SECURITY_AGENT_H
