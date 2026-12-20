/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

#include "soft_bus_connection.h"

#include "iam_check.h"
#include "iam_logger.h"

#include "adapter_manager.h"
#include "soft_bus_adapter_manager.h"
#include "soft_bus_connection_manager.h"
#include "task_runner_manager.h"
#include "time_keeper.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_SOFT_BUS_CONNECTION

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

namespace {
constexpr int32_t INVALID_SOCKET_ID = -1;
} // namespace

SoftBusConnection::SoftBusConnection(int32_t socketId, const std::string &connectionName,
    const PhysicalDeviceKey &physicalDeviceKey, const std::string &networkId, ConnectionMode connectionMode,
    std::weak_ptr<SoftBusConnectionManager> manager)
    : socketId_(socketId),
      connectionName_(connectionName),
      physicalDeviceKey_(physicalDeviceKey),
      networkId_(networkId),
      connectionMode_(connectionMode),
      isConnected_(false),
      isInbound_(false),
      isShutdownByPeer_(false),
      reason_(),
      manager_(std::move(manager))
{
}

SoftBusConnection::SoftBusConnection(int32_t socketId, const PhysicalDeviceKey &physicalDeviceKey,
    const std::string &networkId, std::weak_ptr<SoftBusConnectionManager> manager)
    : socketId_(socketId),
      connectionName_(""),
      physicalDeviceKey_(physicalDeviceKey),
      networkId_(networkId),
      isConnected_(false),
      isInbound_(true),
      isShutdownByPeer_(false),
      reason_(),
      manager_(std::move(manager))
{
    acceptTimeMs_ = GetTimeKeeper().GetSteadyTimeMs().value_or(0);
}

SoftBusConnection::~SoftBusConnection()
{
    if (socketId_ > INVALID_SOCKET_ID) {
        if (!isShutdownByPeer_) {
            ::Shutdown(socketId_);
        }
        socketId_ = INVALID_SOCKET_ID;
    }
    NotifyConnectionClosed();

    if (connectionName_.empty()) {
        return;
    }
    GetSoftBusCoordinatorAdapter().RemoveConnection(connectionName_);
    if (!isInbound_) {
        GetSoftBusCoordinatorAdapter().ReleaseResource(connectionName_);
    }
}

void SoftBusConnection::SetReason(const ConnReason &reason)
{
    reason_ = reason;
}

void SoftBusConnection::SetConnectionName(const std::string &connectionName)
{
    connectionName_ = connectionName;
}

void SoftBusConnection::HandleOutboundConnected()
{
    if (isConnected_ == true) {
        return;
    }
    isConnected_ = true;
    GetSoftBusCoordinatorAdapter().AddConnection(connectionName_, networkId_, connectionMode_);
    NotifyConnectionEstablished();
}

void SoftBusConnection::HandleInboundConnected(const std::string &connectionName)
{
    if (isConnected_ == true) {
        return;
    }

    if (connectionName_.empty() && !connectionName.empty()) {
        connectionName_ = connectionName;
    }

    isConnected_ = true;
    GetSoftBusCoordinatorAdapter().AddConnection(connectionName_, networkId_, connectionMode_);
    NotifyIncomingConnection();
}

void SoftBusConnection::MarkShutdownByPeer()
{
    isShutdownByPeer_ = true;
}

bool SoftBusConnection::SendMessage(const std::vector<uint8_t> &data)
{
    if (!isConnected_) {
        IAM_LOGE("Connection not established: %{public}s", connectionName_.c_str());
        return false;
    }

    if (!GetSoftBusAdapter().SendBytes(socketId_, data)) {
        IAM_LOGE("SendBytes failed: %{public}s", connectionName_.c_str());
        return false;
    }

    return true;
}

void SoftBusConnection::NotifyConnectionEstablished()
{
    ENSURE_OR_RETURN(!connectionName_.empty());

    auto manager = manager_.lock();
    ENSURE_OR_RETURN(manager != nullptr);

    manager->ReportConnectionEstablished(connectionName_);
}

void SoftBusConnection::NotifyConnectionClosed()
{
    ENSURE_OR_RETURN(!connectionName_.empty());

    auto manager = manager_.lock();
    ENSURE_OR_RETURN(manager != nullptr);

    manager->ReportConnectionClosed(connectionName_, reason_);
}

void SoftBusConnection::NotifyIncomingConnection()
{
    ENSURE_OR_RETURN(isInbound_);
    ENSURE_OR_RETURN(!connectionName_.empty());

    auto manager = manager_.lock();
    ENSURE_OR_RETURN(manager != nullptr);

    manager->NotifyIncomingConnection(connectionName_, physicalDeviceKey_);
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
