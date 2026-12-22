/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

#ifndef COMPANION_DEVICE_AUTH_SOFT_BUS_CONNECTION_H
#define COMPANION_DEVICE_AUTH_SOFT_BUS_CONNECTION_H

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "nocopyable.h"

#include "cross_device_common.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

class SoftBusConnectionManager;

class SoftBusConnection : public NoCopyable {
public:
    SoftBusConnection(int32_t socketId, const std::string &connectionName, const PhysicalDeviceKey &physicalDeviceKey,
        const std::string &networkId, ConnectionMode connectionMode, std::weak_ptr<SoftBusConnectionManager> manager);
    SoftBusConnection(int32_t socketId, const PhysicalDeviceKey &physicalDeviceKey, const std::string &networkId,
        std::weak_ptr<SoftBusConnectionManager> manager);
    ~SoftBusConnection();

    int32_t GetSocketId() const
    {
        return socketId_;
    }
    const std::string &GetConnectionName() const
    {
        return connectionName_;
    }
    const PhysicalDeviceKey &GetPhysicalDeviceKey() const
    {
        return physicalDeviceKey_;
    }
    const std::string &GetNetworkId() const
    {
        return networkId_;
    }
    bool IsConnected() const
    {
        return isConnected_;
    }
    bool IsInbound() const
    {
        return isInbound_;
    }
    // Steady-clock timestamp (ms) at which the inbound socket was accepted; used
    // to reap sockets that never deliver their first naming message.
    uint64_t GetAcceptTimeMs() const
    {
        return acceptTimeMs_;
    }

    void SetReason(const ConnReason &reason);
    void SetConnectionName(const std::string &connectionName);
    void HandleOutboundConnected();
    void HandleInboundConnected(const std::string &connectionName);
    void MarkShutdownByPeer();
    bool SendMessage(const std::vector<uint8_t> &data);

private:
    void NotifyConnectionEstablished();
    void NotifyConnectionClosed();
    void NotifyIncomingConnection();

    int32_t socketId_;
    std::string connectionName_;
    PhysicalDeviceKey physicalDeviceKey_;
    std::string networkId_;
    ConnectionMode connectionMode_ { ConnectionMode::BACKGROUND };
    bool isConnected_;
    bool isInbound_;
    bool isShutdownByPeer_;
    uint64_t acceptTimeMs_ { 0 };
    ConnReason reason_;
    std::weak_ptr<SoftBusConnectionManager> manager_;
};

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_SOFT_BUS_CONNECTION_H
