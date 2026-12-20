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

#ifndef COMPANION_DEVICE_AUTH_CROSS_DEVICE_COMMON_H
#define COMPANION_DEVICE_AUTH_CROSS_DEVICE_COMMON_H

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "cda_attributes.h"
#include "service_common.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

enum SubscribeMode : int32_t {
    SUBSCRIBE_MODE_SUBSCRIBED_ONLY = 0,
    SUBSCRIBE_MODE_ALL_DEVICES = 1,
};

enum class SyncTriggerReason : int32_t {
    DEVICE_ONLINE = 0,
    BACKOFF_RETRY = 1,
    RESYNC = 2,
    EXTERNAL_REFRESH = 3,
    BRING_ONLINE = 4,
    MODE_ESCALATION = 5,
};

enum class SyncDemand : int32_t {
    NONE = 0,
    BACKGROUND = 1,
    FOLLOW_SUBSCRIBE_MODE = 2,
    FOREGROUND = 3,
};

enum class SyncDemandLevel : int32_t {
    NONE = 0,
    BACKGROUND = 1,
    FOREGROUND = 2,
};

enum class DeviceStatusFilter : int32_t {
    SYNCED_ONLY = 0,
    INCLUDE_UNSYNCED = 1,
};

using OnDeviceSyncResult = std::function<void(ResultCode resultCode)>;

struct PhysicalDeviceStatus {
public:
    PhysicalDeviceKey physicalDeviceKey;
    ChannelId channelId { ChannelId::INVALID };
    std::string deviceName;
    std::string deviceModelInfo;
    std::string networkId {};
    std::optional<bool> isAuthMaintainActive;
    DeviceType deviceType { DeviceType::INVALID };
    std::optional<uint32_t> atlRevokeDelayMs;
    bool isTokenRefreshEnabled { false };
    std::vector<BusinessId> supportedBusinessIds {};
    bool useSyncDeviceName { false };
    bool reportUnsynced { false };
    bool syncOnOnline { true };
    Atl maxAuthTrustLevel { ATL0 };

    bool operator==(const PhysicalDeviceStatus &other) const
    {
        return physicalDeviceKey == other.physicalDeviceKey && channelId == other.channelId &&
            deviceName == other.deviceName && deviceModelInfo == other.deviceModelInfo &&
            networkId == other.networkId && isAuthMaintainActive == other.isAuthMaintainActive &&
            deviceType == other.deviceType && atlRevokeDelayMs == other.atlRevokeDelayMs &&
            isTokenRefreshEnabled == other.isTokenRefreshEnabled &&
            supportedBusinessIds == other.supportedBusinessIds && useSyncDeviceName == other.useSyncDeviceName &&
            reportUnsynced == other.reportUnsynced && syncOnOnline == other.syncOnOnline &&
            maxAuthTrustLevel == other.maxAuthTrustLevel;
    }
};

using OnDeviceStatusChange = std::function<void(const std::vector<DeviceStatus> &deviceStatusList)>;
using OnMessageReply = std::function<void(const Attributes &reply)>;
using OnMessage = std::function<void(const Attributes &request, OnMessageReply &onMessageReply)>;

using OnPhysicalDeviceStatusChange = std::function<void(const std::vector<PhysicalDeviceStatus> &deviceStatusList)>;
using OnAuthMaintainActiveChange = std::function<void(bool isActive)>;

enum class ConnectionStatus : int32_t {
    ESTABLISHING = 0,
    CONNECTED = 1,
    DISCONNECTED = 2,
};

enum class ConnReasonCode : int32_t {
    NONE = 0,
    ESTABLISHING = 1,
    ESTABLISHED = 2,
    INCOMING_CONNECTION = 3,
    PEER_SERVICE_NOT_AVAILABLE = 4,
    COORDINATOR_REJECTED = 5,
    COORDINATOR_TIMEOUT = 6,
    DISCONNECT_REQUESTED = 7,
    MAX_CONNECTIONS_REACHED = 8,
    CREATE_SOCKET_FAILED = 9,
    OPEN_FAILED = 10,
    SOFTBUS_ERROR = 11,
    PEER_SHUTDOWN = 12,
    INBOUND_NAMING_TIMEOUT = 13,
    SOFTBUS_DOWN = 14,
    MANAGER_DESTROY = 15,
    REQUEST_COMPLETED = 16,
    KEEP_ALIVE_REPLY_FAILED = 17,
    DEVICE_DOWN = 18,
    SEND_MSG_FAILED = 19,
    MESSAGE_TIMEOUT = 20,
    NOT_SET = 21,
    PEER_REPORTED = 22,
};

const char *ConnReasonCodeToString(ConnReasonCode reason);

ConnReasonCode ConnReasonCodeFromString(const std::string &text);

struct ConnReason {
    ConnReasonCode code { ConnReasonCode::NONE };
    std::string detail;

    ConnReason() = default;
    // Non-explicit on purpose: producers state the code, canonical texts come from the table.
    ConnReason(ConnReasonCode code) : code(code)
    {
    }
    ConnReason(ConnReasonCode code, std::string detail) : code(code), detail(std::move(detail))
    {
    }

    std::string ToString() const
    {
        return detail.empty() ? ConnReasonCodeToString(code) : detail;
    }
};

using OnConnectionStatusChange =
    std::function<void(const std::string &connectionName, ConnectionStatus status, const ConnReason &reason)>;

using OnRawMessage = std::function<void(const std::string &connectionName, const std::vector<uint8_t> &msg)>;

using OnIncomingConnection =
    std::function<void(const std::string &connectionName, const PhysicalDeviceKey &remotePhysicalDeviceKey)>;

using OnCheckOperationIntentResult = std::function<void(bool confirmed)>;

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_CROSS_DEVICE_COMMON_H
