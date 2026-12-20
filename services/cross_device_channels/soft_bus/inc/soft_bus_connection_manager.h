/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

#ifndef COMPANION_DEVICE_AUTH_SOFT_BUS_CONNECTION_MANAGER_H
#define COMPANION_DEVICE_AUTH_SOFT_BUS_CONNECTION_MANAGER_H

#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "cross_device_common.h"
#include "icross_device_channel.h"
#include "sa_status_listener.h"
#include "singleton_manager.h"
#include "socket.h"
#include "soft_bus_socket_adapter.h"
#include "subscription.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
class SoftBusConnection;

class SoftBusConnectionManager : public std::enable_shared_from_this<SoftBusConnectionManager>,
                                 public ISoftBusSocketCallback {
public:
    static std::shared_ptr<SoftBusConnectionManager> Create();
    ~SoftBusConnectionManager();

    bool Start();
    bool OpenConnection(const std::string &connectionName, ConnectionMode connectionMode,
        const PhysicalDeviceKey &physicalDeviceKey, const std::string &networkId);
    void CloseConnection(const std::string &connectionName, const ConnReason &reason);
    bool SendMessage(const std::string &connectionName, const std::vector<uint8_t> &rawMsg);
    void HandleBind(int32_t socketId, const std::string &peerNetworkId) override;
    void HandleBytes(int32_t socketId, std::vector<uint8_t> &&message) override;
    void HandleShutdown(int32_t socketId, int32_t reason) override;
    void HandleError(int32_t socketId, int32_t errCode) override;
    std::unique_ptr<Subscription> SubscribeRawMessage(OnRawMessage &&callback);
    std::unique_ptr<Subscription> SubscribeConnectionStatus(OnConnectionStatusChange &&callback);
    std::unique_ptr<Subscription> SubscribeIncomingConnection(OnIncomingConnection &&callback);
    void ReportConnectionEstablished(const std::string &connectionName);
    void ReportConnectionClosed(const std::string &connectionName, const ConnReason &reason);
    void NotifyIncomingConnection(const std::string &connectionName, const PhysicalDeviceKey &physicalDeviceKey);

private:
    SoftBusConnectionManager();
    bool Initialize();
    bool StartServerSocket();

    std::shared_ptr<SoftBusConnection> FindSocketByConnectionName(const std::string &connectionName);
    std::shared_ptr<SoftBusConnection> FindSocketBySocketId(int32_t socketId);
    void SweepTimedOutPendingOpens();
    void CheckPendingOpenMonitor();
    void HandleCanConnectResult(const std::string &connectionName, const PhysicalDeviceKey &physicalDeviceKey,
        const std::string &networkId, ConnectionMode connectionMode, bool canConnect);
    void RemoveSocket(int32_t socketId, const ConnReason &reason = ConnReason());
    void CloseAllSockets(const ConnReason &reason = ConnReason());
    void CheckNamingMonitor();
    void StopNamingMonitor();
    void HandleNamingMonitorTimer();
    void HandleSoftBusServiceReady();
    void HandleSoftBusServiceUnavailable();
    void HandleDisconnectRequested(const std::string &networkId);
    void UnsubscribeRawMessage(SubscribeId subscriptionId);
    void UnsubscribeConnectionStatus(SubscribeId subscriptionId);
    void UnsubscribeIncomingConnection(SubscribeId subscriptionId);

    struct PendingOpen {
        SteadyTimeMs requestTimeMs;
        std::string networkId;
    };

    std::optional<int32_t> serverSocketId_;
    std::vector<std::shared_ptr<SoftBusConnection>> connections_;
    std::unordered_map<std::string, PendingOpen> pendingOpens_;
    std::unique_ptr<Subscription> namingMonitorTimerSubscription_;
    std::unique_ptr<Subscription> pendingOpenSubscription_;
    std::unique_ptr<Subscription> disconnectRequestedSubscription_;
    std::map<SubscribeId, OnRawMessage> rawMessageSubscribers_;
    std::map<SubscribeId, OnConnectionStatusChange> connectionStatusSubscribers_;
    std::map<SubscribeId, OnIncomingConnection> incomingConnectionSubscribers_;
    std::unique_ptr<SaStatusListener> saStatusListener_;
    bool started_ { false };
};

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_SOFT_BUS_CONNECTION_MANAGER_H
