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

#ifndef COMPANION_DEVICE_AUTH_SYNC_DEVICE_STATUS_MESSAGE_H
#define COMPANION_DEVICE_AUTH_SYNC_DEVICE_STATUS_MESSAGE_H

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "binding_signature_message.h"
#include "cda_attributes.h"
#include "common_message.h"
#include "service_common.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

// Host -> Companion
struct SyncDeviceStatusRequest {
    std::vector<ProtocolId> hostProtocolIdList;
    std::vector<Capability> hostCapabilityList;
    DeviceKey hostDeviceKey {};
    std::vector<uint8_t> salt;
    uint64_t challenge;
    std::optional<BindingSignatureProof> bindingSignatureProof;
    std::optional<UserKey> companionUserKey;
};

// Companion -> Host
struct SyncDeviceStatusReply {
    ResultCode result { ResultCode::GENERAL_ERROR };
    // Proof list: the round-scoped protocol set the companion answers with. In a bound round it
    // mirrors the encrypted inner list (must stay identical, rule of proof-list duality); in an
    // unbound discovery round no proof exists and it degenerates to the full announcement.
    std::vector<ProtocolId> companionProofProtocolIdList;
    std::vector<Capability> companionCapabilityList;
    std::vector<BusinessId> companionSupportedBusinessIds;
    SecureProtocolId secureProtocolId;
    DeviceKey companionDeviceKey {};
    std::string deviceUserName;
    std::string deviceName;
    std::vector<uint8_t> secMessage;
    std::string deviceSubProfileName;
    std::optional<Atl> maxAuthTrustLevel;
    std::optional<UserKey> companionUserKey;
    // Complete support set: the companion's full protocol list, independent of this round's offer.
    // Announcement only (plaintext, never proof material); decode falls back to the proof list
    // for peers predating the dedicated attribute.
    std::vector<ProtocolId> companionSupportedProtocolIdList;
};

void EncodeSyncDeviceStatusRequest(const SyncDeviceStatusRequest &request, Attributes &attributes);

std::optional<SyncDeviceStatusRequest> DecodeSyncDeviceStatusRequest(const Attributes &attributes);

void EncodeSyncDeviceStatusReply(const SyncDeviceStatusReply &reply, Attributes &attributes);

std::optional<SyncDeviceStatusReply> DecodeSyncDeviceStatusReply(const Attributes &attributes);

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_SYNC_DEVICE_STATUS_MESSAGE_H
