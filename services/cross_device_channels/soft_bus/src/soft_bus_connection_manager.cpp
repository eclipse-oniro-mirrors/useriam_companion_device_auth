/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

#include "soft_bus_connection_manager.h"

#include <algorithm>
#include <cinttypes>
#include <iomanip>
#include <optional>
#include <sstream>
#include <utility>

#include "system_ability_definition.h"

#include "iam_check.h"
#include "iam_logger.h"

#include "adapter_manager.h"
#include "cda_attributes.h"
#include "cda_scope_guard.h"
#include "iam_safe_arithmetic.h"
#include "relative_timer.h"
#include "sa_status_listener.h"
#include "service_common.h"
#include "singleton_manager.h"
#include "soft_bus_adapter_manager.h"
#include "soft_bus_channel_common.h"
#include "soft_bus_connection.h"
#include "softbus_error_code.h"
#include "subscription.h"
#include "task_runner_manager.h"
#include "time_keeper.h"

#include "iam_para2str.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_SOFT_BUS_CONNECTION_MANAGER

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

namespace {
constexpr const char *SOFTBUS_SA_NAME = "SoftBusServer";
constexpr size_t MAX_SOFTBUS_CONNECTIONS = 200;
constexpr size_t MAX_CONNECTION_NAME_LEN = 256;
// Grace period for an inbound connection to deliver its first message carrying
// the connection name; sockets still unnamed afterwards are force-closed so a
// misbehaving peer cannot exhaust the connection quota.
constexpr uint32_t INBOUND_NAMING_TIMEOUT_MS = 10000;
// Periodic sweep cadence for the naming monitor. With interval = timeout / 2,
// an unnamed socket is reclaimed within [timeout, timeout + interval) of accept.
constexpr uint32_t INBOUND_NAMING_MONITOR_INTERVAL_MS = 5000;
constexpr uint32_t PENDING_OPEN_MONITOR_INTERVAL_MS = PENDING_ARBITRATION_TIMEOUT_MS / 2;

bool IsValidInboundConnectionName(const std::string &connectionName, const PhysicalDeviceKey &peerKey)
{
    if (connectionName.empty() || connectionName.size() > MAX_CONNECTION_NAME_LEN) {
        IAM_LOGE("connectionName length invalid: %{public}zu", connectionName.size());
        return false;
    }
    auto localKeyOpt = GetCrossDeviceCommManager().GetLocalDeviceKey(ChannelId::SOFTBUS);
    if (!localKeyOpt.has_value()) {
        IAM_LOGE("Failed to get local device key");
        return false;
    }
    std::string localShort = GetTruncatedString(localKeyOpt.value().deviceId);
    std::string remoteShort = GetTruncatedString(peerKey.deviceId);
    std::string expectedPrefix = remoteShort + ":" + localShort + ":";
    if (connectionName.compare(0, expectedPrefix.size(), expectedPrefix) != 0) {
        IAM_LOGE("connectionName prefix mismatch: %{public}s, expected prefix: %{public}s", connectionName.c_str(),
            expectedPrefix.c_str());
        return false;
    }
    return true;
}
} // namespace

std::shared_ptr<SoftBusConnectionManager> SoftBusConnectionManager::Create()
{
    auto manager = std::shared_ptr<SoftBusConnectionManager>(new (std::nothrow) SoftBusConnectionManager());
    ENSURE_OR_RETURN_VAL(manager != nullptr, nullptr);
    bool ret = manager->Initialize();
    if (!ret) {
        IAM_LOGE("Initialize SoftBusConnectionManager failed");
        return nullptr;
    }

    return manager;
}

SoftBusConnectionManager::SoftBusConnectionManager()
{
}

SoftBusConnectionManager::~SoftBusConnectionManager()
{
    CloseAllSockets(ConnReasonCode::MANAGER_DESTROY);
    IAM_LOGI("SoftBusConnectionManager destroyed");
}

bool SoftBusConnectionManager::Initialize()
{
    return true;
}

bool SoftBusConnectionManager::Start()
{
    if (started_) {
        IAM_LOGI("SoftBusConnectionManager already started");
        return true;
    }

    // Register callback with SoftBusAdapter
    {
        GetSoftBusAdapter().RegisterCallback(weak_from_this());
    }

    std::weak_ptr<SoftBusConnectionManager> weakSelf = weak_from_this();
    disconnectRequestedSubscription_ =
        GetSoftBusCoordinatorAdapter().RegisterDisconnectRequestedCallback([weakSelf](const std::string &networkId) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleDisconnectRequested(networkId);
        });
    ENSURE_OR_RETURN_VAL(disconnectRequestedSubscription_, false);
    saStatusListener_ = SaStatusListener::Create(
        SOFTBUS_SA_NAME, SOFTBUS_SERVER_SA_ID,
        [weakSelf]() {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleSoftBusServiceReady();
        },
        [weakSelf]() {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleSoftBusServiceUnavailable();
        });
    ENSURE_OR_RETURN_VAL(saStatusListener_, false);

    started_ = true;
    return true;
}

bool SoftBusConnectionManager::StartServerSocket()
{
    if (serverSocketId_.has_value()) {
        IAM_LOGI("Server socket already created: %{public}d", serverSocketId_.value());
        return true;
    }

    auto socketId = GetSoftBusAdapter().CreateServerSocket();
    if (!socketId.has_value()) {
        IAM_LOGE("Create server socket failed");
        return false;
    }

    serverSocketId_ = socketId.value();

    IAM_LOGI("Server socket created and listening: %{public}d", socketId.value());
    return true;
}

bool SoftBusConnectionManager::OpenConnection(const std::string &connectionName, ConnectionMode connectionMode,
    const PhysicalDeviceKey &physicalDeviceKey, const std::string &networkId)
{
    SweepTimedOutPendingOpens();

    if (FindSocketByConnectionName(connectionName) != nullptr) {
        IAM_LOGE("Connection already exists: %{public}s", connectionName.c_str());
        return false;
    }

    if (connections_.size() >= MAX_SOFTBUS_CONNECTIONS) {
        IAM_LOGE("max connections reached (%{public}zu), reject: %{public}s", connections_.size(),
            connectionName.c_str());
        return false;
    }

    auto requestTimeMs = GetTimeKeeper().GetSteadyTimeMs();
    ENSURE_OR_RETURN_VAL(requestTimeMs.has_value(), false);

    pendingOpens_.try_emplace(connectionName, PendingOpen { requestTimeMs.value(), networkId });
    CheckPendingOpenMonitor();
    GetSoftBusCoordinatorAdapter().RequestResource(connectionName, networkId, connectionMode,
        [weakSelf = weak_from_this(), connectionName, physicalDeviceKey, networkId, connectionMode](bool canConnect) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            self->HandleCanConnectResult(connectionName, physicalDeviceKey, networkId, connectionMode, canConnect);
        });

    IAM_LOGI("OpenConnection accepted, waiting for coordinator: %{public}s", connectionName.c_str());
    return true;
}

void SoftBusConnectionManager::SweepTimedOutPendingOpens()
{
    auto now = GetTimeKeeper().GetSteadyTimeMs();
    ENSURE_OR_RETURN(now.has_value());

    std::vector<std::string> expiredOpens;
    for (const auto &pair : pendingOpens_) {
        auto ageMsOpt = SafeSub(now.value(), pair.second.requestTimeMs);
        if (!ageMsOpt.has_value()) {
            IAM_LOGE("Clock anomaly on pending open check, treat as timeout, drop: %{public}s", pair.first.c_str());
            expiredOpens.push_back(pair.first);
        } else if (ageMsOpt.value() >= PENDING_ARBITRATION_TIMEOUT_MS) {
            IAM_LOGE("Pending open never arbitrated within timeout, drop: %{public}s, age=%{public}" PRIu64,
                pair.first.c_str(), ageMsOpt.value());
            expiredOpens.push_back(pair.first);
        }
    }

    for (const auto &connectionName : expiredOpens) {
        pendingOpens_.erase(connectionName);
        ReportConnectionClosed(connectionName, ConnReasonCode::COORDINATOR_TIMEOUT);
    }

    CheckPendingOpenMonitor();
}

void SoftBusConnectionManager::CheckPendingOpenMonitor()
{
    bool needTimer = !pendingOpens_.empty();
    bool hasTimer = pendingOpenSubscription_ != nullptr;

    if (needTimer && !hasTimer) {
        pendingOpenSubscription_ = RelativeTimer::GetInstance().RegisterPeriodic(
            [weakSelf = weak_from_this()]() {
                auto self = weakSelf.lock();
                ENSURE_OR_RETURN(self != nullptr);
                self->SweepTimedOutPendingOpens();
            },
            PENDING_OPEN_MONITOR_INTERVAL_MS);
        ENSURE_OR_RETURN(pendingOpenSubscription_ != nullptr);
        IAM_LOGI("Pending open monitor started");
    } else if (!needTimer && hasTimer) {
        pendingOpenSubscription_.reset();
        IAM_LOGI("Pending open monitor stopped");
    }
}

void SoftBusConnectionManager::HandleCanConnectResult(const std::string &connectionName,
    const PhysicalDeviceKey &physicalDeviceKey, const std::string &networkId, ConnectionMode connectionMode,
    bool canConnect)
{
    if (!canConnect) {
        IAM_LOGE("coordinator rejected connect: %{public}s", connectionName.c_str());
        if (pendingOpens_.erase(connectionName) != 0) {
            ReportConnectionClosed(connectionName, ConnReasonCode::COORDINATOR_REJECTED);
        }
        return;
    }

    std::optional<ConnReason> reason = ConnReasonCode::OPEN_FAILED;
    ScopeGuard settleGuard([this, &connectionName, &reason]() {
        GetSoftBusCoordinatorAdapter().ReleaseResource(connectionName);
        if (reason.has_value()) {
            ReportConnectionClosed(connectionName, reason.value());
        }
    });

    if (pendingOpens_.erase(connectionName) == 0) {
        IAM_LOGI("open cancelled before coordinator result, release grant only: %{public}s", connectionName.c_str());
        reason.reset();
        return;
    }

    if (connections_.size() >= MAX_SOFTBUS_CONNECTIONS) {
        IAM_LOGE("max connections reached (%{public}zu), reject: %{public}s", connections_.size(),
            connectionName.c_str());
        reason = ConnReasonCode::MAX_CONNECTIONS_REACHED;
        return;
    }

    auto socketId = GetSoftBusAdapter().CreateClientSocket(connectionName, networkId);
    if (!socketId.has_value()) {
        IAM_LOGE("Create client socket failed");
        reason = ConnReasonCode::CREATE_SOCKET_FAILED;
        return;
    }

    auto connection = std::make_shared<SoftBusConnection>(socketId.value(), connectionName, physicalDeviceKey,
        networkId, connectionMode, weak_from_this());
    if (connection == nullptr) {
        IAM_LOGE("Failed to create connection object");
        GetSoftBusAdapter().ShutdownSocket(socketId.value());
        reason = ConnReasonCode::CREATE_SOCKET_FAILED;
        return;
    }
    connections_.push_back(connection);
    settleGuard.Cancel();

    IAM_LOGI("OpenConnection initiated: %{public}s, socketId=%{public}d", connectionName.c_str(), socketId.value());
}

void SoftBusConnectionManager::CloseConnection(const std::string &connectionName, const ConnReason &reason)
{
    if (pendingOpens_.erase(connectionName) > 0) {
        IAM_LOGI("pending open cancelled: %{public}s", connectionName.c_str());
        return;
    }

    auto entry = FindSocketByConnectionName(connectionName);
    if (entry == nullptr) {
        IAM_LOGE("Connection not found: %{public}s", connectionName.c_str());
        return;
    }

    RemoveSocket(entry->GetSocketId(), reason);

    IAM_LOGI("Connection closed: %{public}s", connectionName.c_str());
}

bool SoftBusConnectionManager::SendMessage(const std::string &connectionName, const std::vector<uint8_t> &rawMsg)
{
    auto connection = FindSocketByConnectionName(connectionName);
    if (connection == nullptr) {
        IAM_LOGE("Connection not found: %{public}s", connectionName.c_str());
        return false;
    }

    return connection->SendMessage(rawMsg);
}

void SoftBusConnectionManager::HandleBind(int32_t socketId, const std::string &peerNetworkId)
{
    IAM_LOGI("HandleBind: socketId=%{public}d, peer=%{public}s", socketId, GetMaskedString(peerNetworkId).c_str());

    auto entry = FindSocketBySocketId(socketId);
    if (entry != nullptr) {
        // outbound connection
        entry->HandleOutboundConnected();
        return;
    }

    // inbound connection
    ScopeGuard guard([socketId]() { GetSoftBusAdapter().ShutdownSocket(socketId); });
    if (connections_.size() >= MAX_SOFTBUS_CONNECTIONS) {
        IAM_LOGE("max connections reached (%{public}zu), reject inbound: socketId=%{public}d", connections_.size(),
            socketId);
        return;
    }
    auto udid = GetDeviceManagerAdapter().GetUdidByNetworkId(peerNetworkId);
    ENSURE_OR_RETURN(udid.has_value() && !udid.value().empty());

    PhysicalDeviceKey physicalDeviceKey = {
        .idType = DeviceIdType::UNIFIED_DEVICE_ID,
        .deviceId = udid.value(),
    };
    auto connection = std::make_shared<SoftBusConnection>(socketId, physicalDeviceKey, peerNetworkId, weak_from_this());
    ENSURE_OR_RETURN(connection != nullptr);
    connections_.push_back(connection);
    guard.Cancel();

    CheckNamingMonitor();

    IAM_LOGI("Inbound connection accepted: socketId=%{public}d", socketId);
}

void SoftBusConnectionManager::HandleError(int32_t socketId, int32_t errCode)
{
    const uint32_t UINT32_8 = 8;
    IAM_LOGE("HandleError: socketId=%{public}d, errCode=0x%{public}08x", socketId, errCode);

    auto entry = FindSocketBySocketId(socketId);
    if (entry == nullptr) {
        IAM_LOGE("Socket not found for error handling");
        return;
    }

    ConnReason reason;
    if (errCode == SOFTBUS_TRANS_PEER_SESSION_NOT_CREATED) {
        IAM_LOGW("peer service not registered, socketId=%{public}d", socketId);
        reason = ConnReasonCode::PEER_SERVICE_NOT_AVAILABLE;
    } else {
        std::stringstream ss;
        ss << ConnReasonCodeToString(ConnReasonCode::SOFTBUS_ERROR) << std::hex << std::setfill('0')
           << std::setw(UINT32_8) << errCode;
        reason = ConnReason(ConnReasonCode::SOFTBUS_ERROR, ss.str());
    }
    RemoveSocket(socketId, reason);
}

void SoftBusConnectionManager::HandleShutdown(int32_t socketId, int32_t reason)
{
    IAM_LOGI("HandleShutdown: socketId=%{public}d, reason=0x%{public}08x", socketId, reason);

    auto entry = FindSocketBySocketId(socketId);
    if (entry == nullptr) {
        RemoveSocket(socketId);
        return;
    }

    entry->MarkShutdownByPeer();
    RemoveSocket(socketId,
        ConnReason(ConnReasonCode::PEER_SHUTDOWN,
            std::string(ConnReasonCodeToString(ConnReasonCode::PEER_SHUTDOWN)) + std::to_string(reason)));
}

void SoftBusConnectionManager::HandleBytes(int32_t socketId, std::vector<uint8_t> &&message)
{
    IAM_LOGI("HandleBytes: socketId=%{public}d, len=%{public}zu", socketId, message.size());

    if (message.empty()) {
        IAM_LOGE("received empty data");
        return;
    }

    if (message.size() > MAX_MESSAGE_SIZE) {
        IAM_LOGE("dataLen exceeds limit: %{public}zu > %{public}zu", message.size(), MAX_MESSAGE_SIZE);
        return;
    }

    auto connection = FindSocketBySocketId(socketId);
    if (connection == nullptr) {
        IAM_LOGE("Connection not found for bytes handling");
        return;
    }

    if (connection->IsInbound() && connection->GetConnectionName().empty()) {
        Attributes attributes(message);
        std::string connectionName;
        if (attributes.GetStringValue(Attributes::ATTR_CDA_SA_CONNECTION_NAME, connectionName) &&
            !connectionName.empty()) {
            if (FindSocketByConnectionName(connectionName) != nullptr) {
                IAM_LOGE("connectionName already exists: %{public}s, reject inbound", connectionName.c_str());
                return;
            }
            if (!IsValidInboundConnectionName(connectionName, connection->GetPhysicalDeviceKey())) {
                IAM_LOGE("Invalid inbound connectionName: %{public}s", connectionName.c_str());
                return;
            }
            IAM_LOGI("Updated connectionName from message: %{public}s", connectionName.c_str());
            connection->HandleInboundConnected(connectionName);
            CheckNamingMonitor();
        }
    }

    ENSURE_OR_RETURN(!connection->GetConnectionName().empty());
    std::string connectionName = connection->GetConnectionName();

    // Post to Resident thread for callback processing
    NotifySubscribersOnResident(rawMessageSubscribers_, connectionName, std::move(message));
}

std::unique_ptr<Subscription> SoftBusConnectionManager::SubscribeRawMessage(OnRawMessage &&callback)
{
    ENSURE_OR_RETURN_VAL(callback != nullptr, nullptr);

    SubscribeId subscriptionId = GetMiscManager().GetNextGlobalId();
    rawMessageSubscribers_[subscriptionId] = std::move(callback);

    IAM_LOGD("raw message subscription added: 0x%{public}016" PRIX64 "", subscriptionId);

    return std::make_unique<Subscription>([weakSelf = weak_from_this(), subscriptionId]() {
        auto self = weakSelf.lock();
        ENSURE_OR_RETURN(self != nullptr);
        self->UnsubscribeRawMessage(subscriptionId);
    });
}

void SoftBusConnectionManager::UnsubscribeRawMessage(SubscribeId subscriptionId)
{
    if (rawMessageSubscribers_.erase(subscriptionId) > 0) {
        IAM_LOGD("raw message subscription removed: 0x%{public}016" PRIX64 "", subscriptionId);
    }
}

std::unique_ptr<Subscription> SoftBusConnectionManager::SubscribeConnectionStatus(OnConnectionStatusChange &&callback)
{
    ENSURE_OR_RETURN_VAL(callback != nullptr, nullptr);

    SubscribeId subscriptionId = GetMiscManager().GetNextGlobalId();
    connectionStatusSubscribers_[subscriptionId] = std::move(callback);

    IAM_LOGD("connection status subscription added: 0x%{public}016" PRIX64 "", subscriptionId);

    return std::make_unique<Subscription>([weakSelf = weak_from_this(), subscriptionId]() {
        auto self = weakSelf.lock();
        ENSURE_OR_RETURN(self != nullptr);
        self->UnsubscribeConnectionStatus(subscriptionId);
    });
}

void SoftBusConnectionManager::UnsubscribeConnectionStatus(SubscribeId subscriptionId)
{
    connectionStatusSubscribers_.erase(subscriptionId);
    IAM_LOGD("connection status subscription removed: 0x%{public}016" PRIX64 "", subscriptionId);
}

std::unique_ptr<Subscription> SoftBusConnectionManager::SubscribeIncomingConnection(OnIncomingConnection &&callback)
{
    ENSURE_OR_RETURN_VAL(callback != nullptr, nullptr);

    SubscribeId subscriptionId = GetMiscManager().GetNextGlobalId();
    incomingConnectionSubscribers_[subscriptionId] = std::move(callback);

    IAM_LOGD("incoming connection subscription added: 0x%{public}016" PRIX64 "", subscriptionId);

    return std::make_unique<Subscription>([weakSelf = weak_from_this(), subscriptionId]() {
        auto self = weakSelf.lock();
        ENSURE_OR_RETURN(self != nullptr);
        self->UnsubscribeIncomingConnection(subscriptionId);
    });
}

void SoftBusConnectionManager::UnsubscribeIncomingConnection(SubscribeId subscriptionId)
{
    incomingConnectionSubscribers_.erase(subscriptionId);
    IAM_LOGD("incoming connection subscription removed: 0x%{public}016" PRIX64 "", subscriptionId);
}

void SoftBusConnectionManager::NotifyIncomingConnection(const std::string &connectionName,
    const PhysicalDeviceKey &physicalDeviceKey)
{
    if (incomingConnectionSubscribers_.empty()) {
        return;
    }

    NotifySubscribersOnResident(incomingConnectionSubscribers_, connectionName, physicalDeviceKey);
}

std::shared_ptr<SoftBusConnection> SoftBusConnectionManager::FindSocketByConnectionName(
    const std::string &connectionName)
{
    auto it = std::find_if(connections_.begin(), connections_.end(),
        [&connectionName](const std::shared_ptr<SoftBusConnection> &socket) {
            return socket != nullptr && socket->GetConnectionName() == connectionName;
        });
    return it != connections_.end() ? *it : nullptr;
}

std::shared_ptr<SoftBusConnection> SoftBusConnectionManager::FindSocketBySocketId(int32_t socketId)
{
    auto it = std::find_if(connections_.begin(), connections_.end(),
        [&socketId](const std::shared_ptr<SoftBusConnection> &socket) {
            return socket != nullptr && socket->GetSocketId() == socketId;
        });
    return it != connections_.end() ? *it : nullptr;
}

void SoftBusConnectionManager::RemoveSocket(int32_t socketId, const ConnReason &reason)
{
    // Hold the removed connection past the erase: its destructor shuts the socket down and
    // notifies subscribers and the coordinator, which must not run while the connection table
    // itself is being mutated (same rule as Request destruction outside the deque::erase site).
    std::shared_ptr<SoftBusConnection> connection;
    auto it = std::find_if(connections_.begin(), connections_.end(),
        [&socketId](const std::shared_ptr<SoftBusConnection> &socket) {
            return socket != nullptr && socket->GetSocketId() == socketId;
        });
    if (it != connections_.end()) {
        if (*it != nullptr) {
            connection = *it;
            connection->SetReason(reason);
        }
        connections_.erase(it);
    }

    CheckNamingMonitor();
}

void SoftBusConnectionManager::CheckNamingMonitor()
{
    bool hasUnnamed = false;
    for (const auto &connection : connections_) {
        if (connection != nullptr && connection->IsInbound() && connection->GetConnectionName().empty()) {
            hasUnnamed = true;
            break;
        }
    }
    bool hasTimer = namingMonitorTimerSubscription_ != nullptr;

    if (hasUnnamed && !hasTimer) {
        namingMonitorTimerSubscription_ = RelativeTimer::GetInstance().RegisterPeriodic(
            [weakSelf = weak_from_this()]() {
                auto self = weakSelf.lock();
                ENSURE_OR_RETURN(self != nullptr);
                self->HandleNamingMonitorTimer();
            },
            INBOUND_NAMING_MONITOR_INTERVAL_MS);
        ENSURE_OR_RETURN(namingMonitorTimerSubscription_ != nullptr);
        IAM_LOGI("Inbound naming monitor started");
    } else if (!hasUnnamed && hasTimer) {
        StopNamingMonitor();
    }
}

void SoftBusConnectionManager::StopNamingMonitor()
{
    if (namingMonitorTimerSubscription_ != nullptr) {
        namingMonitorTimerSubscription_.reset();
        IAM_LOGI("Inbound naming monitor stopped");
    }
}

void SoftBusConnectionManager::HandleNamingMonitorTimer()
{
    auto now = GetTimeKeeper().GetSteadyTimeMs();
    ENSURE_OR_RETURN(now.has_value());

    // Collect first, then remove: RemoveSocket mutates connections_ (and may stop
    // this very periodic timer from within its own callback, which is safe but must
    // not happen while we are iterating connections_).
    std::vector<int32_t> expired;
    for (const auto &connection : connections_) {
        if (connection == nullptr || !connection->IsInbound() || !connection->GetConnectionName().empty()) {
            continue;
        }
        auto ageMsOpt = SafeSub(now.value(), connection->GetAcceptTimeMs());
        if (!ageMsOpt.has_value() || ageMsOpt.value() >= INBOUND_NAMING_TIMEOUT_MS) {
            IAM_LOGE("Inbound connection never named within timeout or clock anomaly, closing: socketId=%{public}d",
                connection->GetSocketId());
            expired.push_back(connection->GetSocketId());
        }
    }

    for (int32_t socketId : expired) {
        RemoveSocket(socketId, ConnReasonCode::INBOUND_NAMING_TIMEOUT);
    }
}

void SoftBusConnectionManager::HandleSoftBusServiceReady()
{
    IAM_LOGI("SoftBus service ready, start server socket");
    bool ret = StartServerSocket();
    if (!ret) {
        IAM_LOGE("StartServerSocket failed");
    }
}

void SoftBusConnectionManager::CloseAllSockets(const ConnReason &reason)
{
    for (auto &socket : connections_) {
        if (socket != nullptr) {
            socket->SetReason(reason);
        }
    }

    if (serverSocketId_.has_value()) {
        GetSoftBusAdapter().ShutdownSocket(serverSocketId_.value());
        serverSocketId_.reset();
    }
    StopNamingMonitor();
    connections_.clear();
}

void SoftBusConnectionManager::HandleSoftBusServiceUnavailable()
{
    IAM_LOGI("SoftBus service unavailable, closing sockets");

    CloseAllSockets(ConnReasonCode::SOFTBUS_DOWN);
}

void SoftBusConnectionManager::HandleDisconnectRequested(const std::string &networkId)
{
    IAM_LOGI("Disconnect requested by coordinator: networkId=%{public}s", GetMaskedString(networkId).c_str());

    auto connections = connections_;
    for (const auto &connection : connections) {
        if (connection == nullptr || connection->GetNetworkId() != networkId) {
            continue;
        }
        RemoveSocket(connection->GetSocketId(), ConnReasonCode::DISCONNECT_REQUESTED);
    }

    for (auto it = pendingOpens_.begin(); it != pendingOpens_.end();) {
        if (it->second.networkId != networkId) {
            ++it;
            continue;
        }
        std::string connectionName = it->first;
        it = pendingOpens_.erase(it);
        ReportConnectionClosed(connectionName, ConnReasonCode::DISCONNECT_REQUESTED);
        IAM_LOGI("Pending open revoked by disconnect request: %{public}s", connectionName.c_str());
    }
}

void SoftBusConnectionManager::ReportConnectionEstablished(const std::string &connectionName)
{
    if (connectionStatusSubscribers_.empty()) {
        return;
    }

    NotifySubscribersOnResident(connectionStatusSubscribers_, connectionName, ConnectionStatus::CONNECTED,
        ConnReasonCode::ESTABLISHED);
}

void SoftBusConnectionManager::ReportConnectionClosed(const std::string &connectionName, const ConnReason &reason)
{
    if (connectionStatusSubscribers_.empty()) {
        return;
    }

    NotifySubscribersOnResident(connectionStatusSubscribers_, connectionName, ConnectionStatus::DISCONNECTED, reason);
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
