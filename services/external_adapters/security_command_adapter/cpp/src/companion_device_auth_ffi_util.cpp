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

#include "companion_device_auth_ffi_util.h"

static_assert(MAX_LOG_TRACE_NUM_FFI == OHOS::UserIam::CompanionDeviceAuth::MAX_LOG_TRACE_COUNT,
    "FFI and C++ log trace buffer sizes must match");

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_CDA_FFI_UTIL

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
bool DecodeDeviceKey(const DeviceKeyFfi &ffi, DeviceKey &key)
{
    key.idType = static_cast<DeviceIdType>(ffi.deviceIdType);
    key.deviceUserId = ffi.userId;
    key.deviceSubProfileId = ffi.subProfileId;
    if (!DecodeDataArrayToString(ffi.deviceId, key.deviceId)) {
        return false;
    }
    return true;
}

bool EncodeDeviceKey(const DeviceKey &key, DeviceKeyFfi &ffi)
{
    ffi.deviceIdType = static_cast<int32_t>(key.idType);
    ffi.userId = key.deviceUserId;
    ffi.subProfileId = key.deviceSubProfileId;
    return EncodeStringToDataArray(key.deviceId, ffi.deviceId, "device ID");
}

bool DecodeSelectedAlgorithms(const SelectedAlgorithmsFfi &ffi, SelectedAlgorithms &algorithms)
{
    algorithms.kaAlgorithm = ffi.kaAlgorithm;
    algorithms.kdfAlgorithm = ffi.kdfAlgorithm;
    algorithms.aeadAlgorithm = ffi.aeadAlgorithm;
    algorithms.macAlgorithm = ffi.macAlgorithm;
    algorithms.bindingSignatureAlgorithm = ffi.bindingSignatureAlgorithm;
    return true;
}

bool DecodeSelectedAlgorithmsArray(const SelectedAlgorithmsArrayFfi &ffi,
    std::vector<SelectedAlgorithms> &algorithmsList)
{
    if (ffi.len > MAX_PROCESSOR_NUM_PER_DEVICE_FFI) {
        return false;
    }
    algorithmsList.clear();
    algorithmsList.reserve(ffi.len);
    for (uint32_t i = 0; i < ffi.len; i++) {
        SelectedAlgorithms algorithms;
        if (!DecodeSelectedAlgorithms(ffi.data[i], algorithms)) {
            return false;
        }
        algorithmsList.push_back(algorithms);
    }
    return true;
}

bool DecodePersistedCompanionStatus(const PersistedCompanionStatusFfi &ffi, PersistedCompanionStatus &status)
{
    status.templateId = ffi.templateId;
    status.hostUserKey.userId = ffi.hostUserKey.userId;
    status.hostUserKey.subProfileId = ffi.hostUserKey.subProfileId;

    if (!DecodeDeviceKey(ffi.companionDeviceKey, status.companionDeviceKey)) {
        return false;
    }

    status.deviceType = static_cast<DeviceType>(ffi.deviceType);
    status.isValid = (ffi.isValid != 0);

    if (!FfiArrayToVector(ffi.enabledBusinessIds, status.enabledBusinessIds)) {
        return false;
    }

    if (!FfiArrayToVector(ffi.supportedBusinessIds, status.supportedBusinessIds)) {
        return false;
    }

    status.addedTime = ffi.addedTime;
    if (!DecodeDataArrayToString(ffi.deviceModelInfo, status.deviceModelInfo)) {
        return false;
    }
    if (!DecodeDataArrayToString(ffi.deviceUserName, status.deviceUserName)) {
        return false;
    }
    if (!DecodeDataArrayToString(ffi.deviceName, status.deviceName)) {
        return false;
    }
    if (!DecodeDataArrayToString(ffi.deviceSubProfileName, status.deviceSubProfileName)) {
        return false;
    }
    if (!DecodeDataArrayToString(ffi.iconFileName, status.iconFileName)) {
        return false;
    }
    status.enrolledProtocolId = static_cast<ProtocolId>(ffi.enrolledProtocolId);
    if (!FfiArrayToVector(ffi.enrolledCapabilityList, status.enrolledCapabilityList)) {
        IAM_LOGE("failed to decode capability list");
        return false;
    }
    if (IsValidAtl(ffi.maxAuthTrustLevel)) {
        status.maxAuthTrustLevel = ffi.maxAuthTrustLevel;
    } else {
        if (ffi.maxAuthTrustLevel != ATL0) {
            IAM_LOGW("invalid maxAuthTrustLevel %{public}d, leave unset", ffi.maxAuthTrustLevel);
        }
        status.maxAuthTrustLevel = ATL0;
    }

    return true;
}

bool EncodePersistedCompanionStatus(const PersistedCompanionStatus &status, PersistedCompanionStatusFfi &ffi)
{
    ffi.templateId = status.templateId;
    ffi.hostUserKey.userId = status.hostUserKey.userId;
    ffi.hostUserKey.subProfileId = status.hostUserKey.subProfileId;

    if (!EncodeDeviceKey(status.companionDeviceKey, ffi.companionDeviceKey)) {
        return false;
    }

    ffi.deviceType = static_cast<int32_t>(status.deviceType);
    ffi.isValid = status.isValid ? 1 : 0;

    if (!VectorToFfiArray(status.enabledBusinessIds, ffi.enabledBusinessIds, "enabled business IDs")) {
        return false;
    }

    if (!VectorToFfiArray(status.supportedBusinessIds, ffi.supportedBusinessIds, "supported business IDs")) {
        return false;
    }

    ffi.addedTime = status.addedTime;

    if (!EncodeStringToDataArray(status.deviceModelInfo, ffi.deviceModelInfo, "device model info") ||
        !EncodeStringToDataArray(status.deviceUserName, ffi.deviceUserName, "device user name") ||
        !EncodeStringToDataArray(status.deviceName, ffi.deviceName, "device name") ||
        !EncodeStringToDataArray(status.deviceSubProfileName, ffi.deviceSubProfileName, "device sub profile name") ||
        !EncodeStringToDataArray(status.iconFileName, ffi.iconFileName, "icon file name")) {
        return false;
    }
    ffi.enrolledProtocolId = static_cast<uint16_t>(status.enrolledProtocolId);
    if (!VectorToFfiArray(status.enrolledCapabilityList, ffi.enrolledCapabilityList, "capability list")) {
        return false;
    }
    ffi.maxAuthTrustLevel = status.maxAuthTrustLevel;

    return true;
}

bool DecodePersistedHostBindingStatus(const PersistedHostBindingStatusFfi &ffi, PersistedHostBindingStatus &status)
{
    status.bindingId = static_cast<uint32_t>(ffi.bindingId);
    status.companionUserKey.userId = ffi.companionUserKey.userId;
    status.companionUserKey.subProfileId = ffi.companionUserKey.subProfileId;
    status.isTokenValid = ffi.isTokenValid;
    status.enrolledProtocolId = static_cast<ProtocolId>(ffi.enrolledProtocolId);

    return DecodeDeviceKey(ffi.hostDeviceKey, status.hostDeviceKey);
}

bool DecodePersistedCompanionStatusList(const CompanionStatusArrayFfi &ffi, std::vector<PersistedCompanionStatus> &list)
{
    return FfiArrayToVectorWithConvert(ffi, list, DecodePersistedCompanionStatus, "companion status list");
}

bool DecodePersistedHostBindingStatusList(const HostBindingStatusArrayFfi &ffi,
    std::vector<PersistedHostBindingStatus> &list)
{
    return FfiArrayToVectorWithConvert(ffi, list, DecodePersistedHostBindingStatus, "host binding status list");
}

bool DecodeGetExecutorInfoOutput(const GetExecutorInfoOutputFfi &ffi, SecureExecutorInfo &info)
{
    info.esl = ffi.esl;
    info.maxTemplateAcl = static_cast<uint32_t>(ffi.maxTemplateAcl);

    return DecodeMessageArray(ffi.fwkPublicKey, info.fwkPublicKey);
}

bool EncodeOnRegisterFinishInput(const OnRegisterFinishInput &input, OnRegisterFinishInputFfi &ffi)
{
    if (!VectorToFfiArray(input.templateIdList, ffi.templateIds, "template IDs")) {
        return false;
    }

    if (!EncodeMessageArray(input.fwkPublicKey, ffi.fwkPublicKey) ||
        !EncodeMessageArray(input.fwkMessage, ffi.fwkMessage)) {
        return false;
    }

    return true;
}

bool EncodeHostBeginCompanionCheckInput(const HostBeginCompanionCheckInput &input, HostBeginCompanionCheckInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.userId = input.userId;
    return true;
}

bool DecodeHostBeginCompanionCheckOutput(const HostBeginCompanionCheckOutputFfi &ffi,
    HostBeginCompanionCheckOutput &output)
{
    if (ffi.salt.len == 0) {
        IAM_LOGE("salt length is zero");
        return false;
    }
    if (!FfiArrayToVector(ffi.salt, output.salt)) {
        IAM_LOGE("failed to decode salt");
        return false;
    }
    output.challenge = ffi.challenge;
    return true;
}

bool EncodeHostEndCompanionCheckInput(const HostEndCompanionCheckInput &input, HostEndCompanionCheckInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.templateId = input.templateId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);

    return EncodeMessageArray(input.secMessage, ffi.secMessage);
}

bool DecodeHostEndCompanionCheckOutput(const HostEndCompanionCheckOutputFfi &ffi, HostEndCompanionCheckOutput &output)
{
    return FfiArrayToVector(ffi.companionCapabilityList, output.companionCapabilityList);
}

bool EncodeHostGetInitKeyNegotiationInput(const HostGetInitKeyNegotiationInput &input,
    HostGetInitKeyNegotiationInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);
    ffi.selectedProtocolId = static_cast<uint16_t>(input.selectedProtocolId);
    return true;
}

bool DecodeHostGetInitKeyNegotiationOutput(const HostGetInitKeyNegotiationOutputFfi &ffi,
    HostGetInitKeyNegotiationOutput &output)
{
    if (!DecodeMessageArray(ffi.secMessage, output.secMessage)) {
        return false;
    }
    return true;
}

bool EncodeHostBeginAddCompanionInput(const HostBeginAddCompanionInput &input, HostBeginAddCompanionInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.scheduleId = input.scheduleId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);

    if (!EncodeDeviceKey(input.hostDeviceKey, ffi.hostDeviceKey) ||
        !EncodeDeviceKey(input.companionDeviceKey, ffi.companionDeviceKey)) {
        return false;
    }

    if (!VectorToFfiArray(input.hostCapabilityList, ffi.hostCapabilityList, "host capability list")) {
        return false;
    }

    if (!VectorToFfiArray(input.hostProtocolIdList, ffi.hostProtocolIdList, "host protocol id list")) {
        return false;
    }

    if (!EncodeMessageArray(input.fwkMessage, ffi.fwkMessage) ||
        !EncodeMessageArray(input.secMessage, ffi.secMessage)) {
        return false;
    }

    return true;
}

bool DecodeHostBeginAddCompanionOutput(const HostBeginAddCompanionOutputFfi &ffi, HostBeginAddCompanionOutput &output)
{
    if (!DecodeMessageArray(ffi.secMessage, output.secMessage)) {
        return false;
    }
    if (!DecodeSelectedAlgorithmsArray(ffi.selectedAlgorithms, output.selectedAlgorithmsList)) {
        return false;
    }
    return true;
}

bool EncodeHostEndAddCompanionInput(const HostEndAddCompanionInput &input, HostEndAddCompanionInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);

    if (!EncodePersistedCompanionStatus(input.companionStatus, ffi.companionStatus)) {
        return false;
    }

    if (!VectorToFfiArray(input.supportedBusinessIds, ffi.supportedBusinessIds, "supported business IDs")) {
        return false;
    }

    return EncodeMessageArray(input.secMessage, ffi.secMessage);
}

bool DecodeHostEndAddCompanionOutput(const HostEndAddCompanionOutputFfi &ffi, HostEndAddCompanionOutput &output)
{
    output.templateId = ffi.templateId;
    output.tokenAuthAtl = ffi.tokenAuthAtl;
    output.maxAtl = ffi.maxAtl;
    output.esl = ffi.esl;
    output.addedTime = ffi.addedTime;
    if (!DecodeMessageArray(ffi.fwkResultMessage, output.fwkResultMessage) ||
        !DecodeMessageArray(ffi.secMessage, output.secMessage)) {
        return false;
    }

    return FfiArrayToVector(ffi.enrolledCapabilityList, output.enrolledCapabilityList);
}

bool EncodeHostPreIssueTokenInput(const HostPreIssueTokenInput &input, HostPreIssueTokenInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.templateId = input.templateId;

    return EncodeMessageArray(input.fwkUnlockMessage, ffi.fwkUnlockMessage);
}

bool DecodeHostPreIssueTokenOutput(const HostPreIssueTokenOutputFfi &ffi, HostPreIssueTokenOutput &output)
{
    return DecodeMessageArray(ffi.secMessage, output.secMessage);
}

bool EncodeHostBeginIssueTokenInput(const HostBeginIssueTokenInput &input, HostBeginIssueTokenInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);

    return EncodeMessageArray(input.secMessage, ffi.secMessage);
}

bool DecodeHostBeginIssueTokenOutput(const HostBeginIssueTokenOutputFfi &ffi, HostBeginIssueTokenOutput &output)
{
    return DecodeMessageArray(ffi.secMessage, output.secMessage);
}

bool EncodeHostEndIssueTokenInput(const HostEndIssueTokenInput &input, HostEndIssueTokenInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);

    return EncodeMessageArray(input.secMessage, ffi.secMessage);
}

bool DecodeHostEndIssueTokenOutput(const HostEndIssueTokenOutputFfi &ffi, Atl &atl)
{
    atl = ffi.atl;
    return true;
}

bool EncodeHostBeginTokenAuthInput(const HostBeginTokenAuthInput &input, HostBeginTokenAuthInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.scheduleId = input.scheduleId;
    ffi.templateId = input.templateId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);
    ffi.isDeviceSelected = input.isDeviceSelected;

    return EncodeMessageArray(input.fwkMessage, ffi.fwkMessage);
}

bool DecodeHostBeginTokenAuthOutput(const HostBeginTokenAuthOutputFfi &ffi, HostBeginTokenAuthOutput &output)
{
    return DecodeMessageArray(ffi.secMessage, output.secMessage);
}

bool EncodeHostEndTokenAuthInput(const HostEndTokenAuthInput &input, HostEndTokenAuthInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.templateId = input.templateId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);

    return EncodeMessageArray(input.secMessage, ffi.secMessage);
}

bool DecodeHostEndTokenAuthOutput(const HostEndTokenAuthOutputFfi &ffi, HostEndTokenAuthOutput &output)
{
    return DecodeMessageArray(ffi.fwkResultMessage, output.fwkResultMessage);
}

bool EncodeHostUpdateCompanionStatusInput(const HostUpdateCompanionStatusInput &input,
    HostUpdateCompanionStatusInputFfi &ffi)
{
    ffi.templateId = input.templateId;

    if (!EncodeStringToDataArray(input.companionDeviceModelInfo, ffi.deviceModelInfo, "companion device model info") ||
        !EncodeStringToDataArray(input.companionDeviceName, ffi.deviceName, "companion device name") ||
        !EncodeStringToDataArray(input.companionDeviceUserName, ffi.deviceUserName, "companion device user name") ||
        !VectorToFfiArray(input.supportedBusinessIds, ffi.supportedBusinessIds, "supported business IDs") ||
        !EncodeStringToDataArray(input.companionDeviceSubProfileName, ffi.deviceSubProfileName,
            "companion device sub profile name")) {
        return false;
    }

    return true;
}

bool EncodeHostUpdateCompanionEnabledBusinessIdsInput(const HostUpdateCompanionEnabledBusinessIdsInput &input,
    HostUpdateCompanionEnabledBusinessIdsInputFfi &ffi)
{
    ffi.templateId = input.templateId;

    return VectorToFfiArray(input.enabledBusinessIds, ffi.enabledBusinessIds, "enabled business IDs");
}

bool EncodeHostSetCompanionInvalidInput(const HostSetCompanionInvalidInput &input, HostSetCompanionInvalidInputFfi &ffi)
{
    ffi.templateId = input.templateId;
    return true;
}

bool EncodeHostGetBindingSignatureInput(const HostGetBindingSignatureInput &input, HostGetBindingSignatureInputFfi &ffi)
{
    ffi.templateId = input.templateId;
    return VectorToFfiArray(input.challenge, ffi.challenge, "binding signature challenge");
}

bool DecodeHostGetBindingSignatureOutput(const HostGetBindingSignatureOutputFfi &ffi,
    HostGetBindingSignatureOutput &output)
{
    return FfiArrayToVector(ffi.signature, output.signature);
}

bool DecodeCompanionGenerateBindingSignatureChallengeOutput(
    const CompanionGenerateBindingSignatureChallengeOutputFfi &ffi,
    CompanionGenerateBindingSignatureChallengeOutput &output)
{
    return FfiArrayToVector(ffi.challenge, output.challenge);
}

bool EncodeCompanionPurgeBindingSignatureChallengeInput(const std::vector<uint8_t> &challenge,
    CompanionPurgeBindingSignatureChallengeInputFfi &ffi)
{
    return VectorToFfiArray(challenge, ffi.challenge, "binding signature challenge");
}

bool EncodeBindingSignatureProof(const BindingSignatureProof &proof, BindingSignatureProofFfi &ffi)
{
    if (!VectorToFfiArray(proof.challenge, ffi.challenge, "binding signature challenge")) {
        return false;
    }
    return VectorToFfiArray(proof.signature, ffi.signature, "binding signature");
}

bool EncodeHostCheckTemplateEnrolledInput(const HostCheckTemplateEnrolledInput &input,
    HostCheckTemplateEnrolledInputFfi &ffi)
{
    ffi.templateId = input.templateId;
    return true;
}

bool DecodeHostCheckTemplateEnrolledOutput(const HostCheckTemplateEnrolledOutputFfi &ffi,
    HostCheckTemplateEnrolledOutput &output)
{
    output.enrolled = (ffi.enrolled != 0);
    return true;
}

bool EncodeHostBeginDelegateAuthInput(const HostBeginDelegateAuthInput &input, HostBeginDelegateAuthInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.scheduleId = input.scheduleId;
    ffi.templateId = input.templateId;

    return EncodeMessageArray(input.fwkMessage, ffi.fwkMessage);
}

bool DecodeHostBeginDelegateAuthOutput(const HostBeginDelegateAuthOutputFfi &ffi, HostBeginDelegateAuthOutput &output)
{
    return DecodeMessageArray(ffi.secMessage, output.secMessage);
}

bool EncodeHostEndDelegateAuthInput(const HostEndDelegateAuthInput &input, HostEndDelegateAuthInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);

    return EncodeMessageArray(input.secMessage, ffi.secMessage);
}

bool DecodeHostEndDelegateAuthOutput(const HostEndDelegateAuthOutputFfi &ffi, HostEndDelegateAuthOutput &output)
{
    output.authType = static_cast<AuthType>(ffi.authType);
    output.atl = ffi.atl;

    return DecodeMessageArray(ffi.fwkResultMessage, output.fwkResultMessage);
}

bool EncodeHostPreObtainTokenInput(const HostPreObtainTokenInput &input, HostPreObtainTokenInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.templateId = input.templateId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);
    return true;
}

bool DecodeHostPreObtainTokenOutput(const HostPreObtainTokenOutputFfi &ffi, std::vector<uint8_t> &reply)
{
    return DecodeMessageArray(ffi.secMessage, reply);
}

bool EncodeHostProcessObtainTokenInput(const HostProcessObtainTokenInput &input, HostProcessObtainTokenInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.templateId = input.templateId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);
    ffi.atl = input.atl;

    return EncodeMessageArray(input.secMessage, ffi.secMessage);
}

bool DecodeHostProcessObtainTokenOutput(const HostProcessObtainTokenOutputFfi &ffi, std::vector<uint8_t> &reply,
    Atl &atl)
{
    atl = ffi.atl;
    return DecodeMessageArray(ffi.secMessage, reply);
}

bool EncodeHostRefreshTokenInput(const HostRefreshTokenInput &input, HostRefreshTokenInputFfi &ffi)
{
    ffi.templateId = input.templateId;
    return EncodeMessageArray(input.fwkUnlockMessage, ffi.fwkUnlockMessage);
}

bool DecodeHostRefreshTokenOutput(const HostRefreshTokenOutputFfi &ffi, HostRefreshTokenOutput &output)
{
    output.needReissue = ffi.needReissue;
    output.cachedAtl = ffi.cachedAtl;
    return true;
}

bool EncodeCompanionProcessCheckInput(const CompanionProcessCheckInput &input, CompanionProcessCheckInputFfi &ffi)
{
    ffi.bindingId = input.bindingId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);
    ffi.challenge = input.challenge;

    const auto &proofList = input.companionProofProtocolIdList;
    if (!VectorToFfiArray(proofList, ffi.companionProofProtocolIdList, "companion proof protocol id list")) {
        return false;
    }

    if (!VectorToFfiArray(input.companionCapabilityList, ffi.companionCapabilityList, "companion capability list")) {
        return false;
    }

    if (!VectorToFfiArray(input.salt, ffi.salt, "salt")) {
        return false;
    }

    return EncodeBindingSignatureProof(input.bindingSignatureProof, ffi.bindingSignatureProof);
}

bool DecodeCompanionProcessCheckOutput(const CompanionProcessCheckOutputFfi &ffi, CompanionProcessCheckOutput &output)
{
    return DecodeMessageArray(ffi.secMessage, output.secMessage);
}

bool EncodeCompanionInitKeyNegotiationInput(const CompanionInitKeyNegotiationInput &input,
    CompanionInitKeyNegotiationInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);

    const auto &supportedList = input.companionSupportedProtocolIdList;
    // clang-format off
    if (!VectorToFfiArray(supportedList, ffi.companionSupportedProtocolIdList,
        "companion supported protocol id list")) {
        return false;
    }
    // clang-format on

    if (!VectorToFfiArray(input.companionCapabilityList, ffi.companionCapabilityList, "companion capability list")) {
        return false;
    }

    ffi.selectedProtocolId = static_cast<uint16_t>(input.selectedProtocolId);

    if (!EncodeDeviceKey(input.hostDeviceKey, ffi.hostDeviceKey) ||
        !EncodeDeviceKey(input.companionDeviceKey, ffi.companionDeviceKey)) {
        return false;
    }

    return EncodeMessageArray(input.secMessage, ffi.secMessage);
}

bool DecodeCompanionInitKeyNegotiationOutput(const CompanionInitKeyNegotiationOutputFfi &ffi,
    CompanionInitKeyNegotiationOutput &output)
{
    if (!DecodeMessageArray(ffi.secMessage, output.secMessage)) {
        return false;
    }
    if (!DecodeSelectedAlgorithms(ffi.selectedAlgorithms, output.selectedAlgorithms)) {
        return false;
    }
    return true;
}

bool EncodeCompanionBeginAddHostBindingInput(const CompanionBeginAddHostBindingInput &input,
    CompanionBeginAddHostBindingInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);

    return EncodeMessageArray(input.secMessage, ffi.secMessage);
}

bool DecodeCompanionBeginAddHostBindingOutput(const CompanionBeginAddHostBindingOutputFfi &ffi,
    CompanionBeginAddHostBindingOutput &output)
{
    if (!DecodeMessageArray(ffi.secMessage, output.secMessage)) {
        return false;
    }

    if (ffi.replacedBindingId != 0) {
        output.replacedBindingId = ffi.replacedBindingId;
    } else {
        output.replacedBindingId = std::nullopt;
    }

    return DecodePersistedHostBindingStatus(ffi.hostBindingStatus, output.hostBindingStatus);
}

bool EncodeCompanionEndAddHostBindingInput(const CompanionEndAddHostBindingInput &input,
    CompanionEndAddHostBindingInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.result = static_cast<int32_t>(input.resultCode);
    return EncodeMessageArray(input.secMessage, ffi.secMessage);
}

bool DecodeCompanionEndAddHostBindingOutput(const CompanionEndAddHostBindingOutputFfi &ffi,
    CompanionEndAddHostBindingOutput &output)
{
    output.atl = ffi.atl;
    output.esl = ffi.esl;
    return true;
}

bool EncodeCompanionPreIssueTokenInput(const CompanionPreIssueTokenInput &input, CompanionPreIssueTokenInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.bindingId = input.bindingId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);

    if (!EncodeMessageArray(input.secMessage, ffi.secMessage)) {
        return false;
    }

    return EncodeBindingSignatureProof(input.bindingSignatureProof, ffi.bindingSignatureProof);
}

bool DecodeCompanionPreIssueTokenOutput(const CompanionPreIssueTokenOutputFfi &ffi,
    CompanionPreIssueTokenOutput &output)
{
    return DecodeMessageArray(ffi.secMessage, output.secMessage);
}

bool EncodeCompanionProcessIssueTokenInput(const CompanionProcessIssueTokenInput &input,
    CompanionProcessIssueTokenInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.bindingId = input.bindingId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);

    if (!EncodeMessageArray(input.secMessage, ffi.secMessage)) {
        return false;
    }

    return EncodeBindingSignatureProof(input.bindingSignatureProof, ffi.bindingSignatureProof);
}

bool DecodeCompanionProcessIssueTokenOutput(const CompanionProcessIssueTokenOutputFfi &ffi,
    CompanionProcessIssueTokenOutput &output)
{
    output.atl = ffi.atl;
    return DecodeMessageArray(ffi.secMessage, output.secMessage);
}

bool EncodeCompanionProcessTokenAuthInput(const CompanionProcessTokenAuthInput &input,
    CompanionProcessTokenAuthInputFfi &ffi)
{
    ffi.bindingId = input.bindingId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);

    if (!EncodeMessageArray(input.secMessage, ffi.secMessage)) {
        return false;
    }

    return EncodeBindingSignatureProof(input.bindingSignatureProof, ffi.bindingSignatureProof);
}

bool DecodeCompanionProcessTokenAuthOutput(const CompanionProcessTokenAuthOutputFfi &ffi,
    CompanionProcessTokenAuthOutput &output)
{
    return DecodeMessageArray(ffi.secMessage, output.secMessage);
}

bool EncodeCompanionBeginDelegateAuthInput(const CompanionBeginDelegateAuthInput &input,
    CompanionBeginDelegateAuthInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.bindingId = input.bindingId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);

    if (!EncodeMessageArray(input.secMessage, ffi.secMessage)) {
        return false;
    }

    return EncodeBindingSignatureProof(input.bindingSignatureProof, ffi.bindingSignatureProof);
}

bool DecodeCompanionBeginDelegateAuthOutput(const CompanionBeginDelegateAuthOutputFfi &ffi,
    CompanionBeginDelegateAuthOutput &output)
{
    output.challenge = ffi.challenge;
    output.atl = ffi.atl;
    return true;
}

bool EncodeCompanionEndDelegateAuthInput(const CompanionEndDelegateAuthInput &input,
    CompanionEndDelegateAuthInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.result = static_cast<int32_t>(input.resultCode);

    return VectorToFfiArray(input.authToken, ffi.authToken, "auth token");
}

bool DecodeCompanionEndDelegateAuthOutput(const CompanionEndDelegateAuthOutputFfi &ffi,
    CompanionEndDelegateAuthOutput &output)
{
    output.authType = ffi.authType;
    output.atl = ffi.atl;
    return DecodeMessageArray(ffi.secMessage, output.secMessage);
}

bool EncodeCompanionBeginObtainTokenInput(const CompanionBeginObtainTokenInput &input,
    CompanionBeginObtainTokenInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.bindingId = input.bindingId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);

    if (!EncodeMessageArray(input.fwkUnlockMessage, ffi.fwkUnlockMessage) ||
        !EncodeMessageArray(input.secMessage, ffi.secMessage)) {
        return false;
    }

    return true;
}

bool DecodeCompanionBeginObtainTokenOutput(const CompanionBeginObtainTokenOutputFfi &ffi, std::vector<uint8_t> &reply,
    Atl &atl)
{
    atl = ffi.atl;
    return DecodeMessageArray(ffi.secMessage, reply);
}

bool EncodeCompanionEndObtainTokenInput(const CompanionEndObtainTokenInput &input, CompanionEndObtainTokenInputFfi &ffi)
{
    ffi.requestId = input.requestId;
    ffi.secureProtocolId = static_cast<uint16_t>(input.secureProtocolId);

    return EncodeMessageArray(input.secMessage, ffi.secMessage);
}

bool DecodeEvent(const EventFfi &ffi, Event &event)
{
    event.time = ffi.time;
    event.lineNumber = ffi.lineNumber;
    event.eventType = ffi.eventType;

    if (!DecodeDataArrayToString(ffi.fileName, event.fileName)) {
        return false;
    }
    if (!DecodeDataArrayToString(ffi.eventInfo, event.eventInfo)) {
        return false;
    }

    return true;
}

bool DecodeEventArray(const EventArrayFfi &ffi, std::vector<Event> &events)
{
    return FfiArrayToVectorWithConvert(ffi, events, DecodeEvent, "event array");
}

bool DecodeCommonOutput(const CommonOutputFfi &ffi, CommonOutput &output)
{
    output.result = ffi.result;
    output.hasFatalError = ffi.hasFatalError;

    auto decodeLogTrace = [](const LogTraceEntryFfi &src, LogEntry &dst) -> bool {
        dst = { src.code, src.fileId, src.lineNum };
        return true;
    };
    if (!FfiArrayToVectorWithConvert(ffi.logTrace, output.logTrace, decodeLogTrace, "log trace")) {
        return false;
    }

    return DecodeEventArray(ffi.events, output.events);
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
