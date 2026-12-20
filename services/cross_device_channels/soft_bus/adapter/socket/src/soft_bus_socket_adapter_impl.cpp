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

#include "soft_bus_socket_adapter_impl.h"

#include "iam_check.h"
#include "iam_logger.h"
#include "iam_para2str.h"

#include "cda_scope_guard.h"
#include "service_common.h"
#include "singleton_manager.h"
#include "socket.h"
#include "soft_bus_channel_common.h"
#include "soft_bus_qos.h"
#include "softbus_error_code.h"
#include "task_runner_manager.h"
#include "xcollie_helper.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_SOFT_BUS_ADAPTER_IMPL

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

namespace {
constexpr int32_t INVALID_SOCKET_ID = -1;
constexpr size_t SERVER_QOS = 4;
constexpr size_t CLIENT_QOS = 3;

std::weak_ptr<ISoftBusSocketCallback> g_callback;
std::mutex g_callbackMutex;

void SoftBusAdapterOnBind(int32_t socket, PeerSocketInfo info)
{
    std::string networkId(info.networkId ? info.networkId : "");
    IAM_LOGI("SoftBusAdapterOnBind enter, socket=%{public}d, networkId=%{public}s", socket,
        GET_MASKED_STR_CSTR(networkId));

    std::shared_ptr<ISoftBusSocketCallback> callback;
    {
        std::lock_guard<std::mutex> lock(g_callbackMutex);
        callback = g_callback.lock();
    }
    ENSURE_OR_RETURN(callback != nullptr);

    TaskRunnerManager::GetInstance().PostTaskOnResident(
        [callback, socket, networkId]() { callback->HandleBind(socket, networkId); });
}

void SoftBusAdapterOnBytes(int32_t socket, const void *data, uint32_t dataLen)
{
    ENSURE_OR_RETURN(data != nullptr);
    IAM_LOGI("SoftBusAdapterOnBytes enter, socket=%{public}d, dataLen=%{public}u", socket, dataLen);
    if (dataLen > MAX_MESSAGE_SIZE) {
        IAM_LOGE("dataLen exceeds limit: %{public}u > %{public}zu", dataLen, MAX_MESSAGE_SIZE);
        return;
    }
    std::vector<uint8_t> message(static_cast<const uint8_t *>(data), static_cast<const uint8_t *>(data) + dataLen);

    std::shared_ptr<ISoftBusSocketCallback> callback;
    {
        std::lock_guard<std::mutex> lock(g_callbackMutex);
        callback = g_callback.lock();
    }
    ENSURE_OR_RETURN(callback != nullptr);

    TaskRunnerManager::GetInstance().PostTaskOnResident([callback, socket, message = std::move(message)]() mutable {
        callback->HandleBytes(socket, std::move(message));
    });
}

void SoftBusAdapterOnShutdown(int32_t socket, ShutdownReason reason)
{
    IAM_LOGI("SoftBusAdapterOnShutdown enter, socket=%{public}d, reason=0x%{public}08x", socket,
        static_cast<int32_t>(reason));
    std::shared_ptr<ISoftBusSocketCallback> callback;
    {
        std::lock_guard<std::mutex> lock(g_callbackMutex);
        callback = g_callback.lock();
    }
    ENSURE_OR_RETURN(callback != nullptr);

    TaskRunnerManager::GetInstance().PostTaskOnResident(
        [callback, socket, reason]() { callback->HandleShutdown(socket, static_cast<int32_t>(reason)); });
}

void SoftBusAdapterOnError(int32_t socket, int32_t errorCode)
{
    IAM_LOGE("SoftBusAdapterOnError enter, socket=%{public}d, errorCode=0x%{public}08x", socket, errorCode);
    std::shared_ptr<ISoftBusSocketCallback> callback;
    {
        std::lock_guard<std::mutex> lock(g_callbackMutex);
        callback = g_callback.lock();
    }
    ENSURE_OR_RETURN(callback != nullptr);

    TaskRunnerManager::GetInstance().PostTaskOnResident(
        [callback, socket, errorCode]() { callback->HandleError(socket, errorCode); });
}

bool SoftBusAdapterOnNegotiate(int32_t socket, PeerSocketInfo info)
{
    IAM_LOGI("SoftBusAdapterOnNegotiate enter, socket=%{public}d", socket);
    (void)socket;
    if (info.pkgName == nullptr) {
        IAM_LOGE("SoftBusAdapterOnNegotiate pkgName is null");
        return false;
    }
    std::string peerPkgName(info.pkgName);
    return peerPkgName == PKG_NAME;
}

} // namespace

std::shared_ptr<SoftBusSocketAdapterImpl> SoftBusSocketAdapterImpl::Create()
{
    auto adapter = std::shared_ptr<SoftBusSocketAdapterImpl>(new (std::nothrow) SoftBusSocketAdapterImpl());
    ENSURE_OR_RETURN_VAL(adapter != nullptr, nullptr);
    return adapter;
}

void SoftBusSocketAdapterImpl::RegisterCallback(const std::weak_ptr<ISoftBusSocketCallback> &callback)
{
    std::lock_guard<std::mutex> lock(g_callbackMutex);
    g_callback = callback;
}

std::optional<SocketId> SoftBusSocketAdapterImpl::CreateServerSocket()
{
    SocketInfo info = {
        .name = const_cast<char *>(SERVER_SOCKET_NAME),
        .peerName = nullptr,
        .peerNetworkId = nullptr,
        .pkgName = const_cast<char *>(PKG_NAME),
        .dataType = DATA_TYPE_BYTES,
    };

    int32_t socketId = ::Socket(info);
    if (socketId <= INVALID_SOCKET_ID) {
        IAM_LOGE("Create server socket failed: %{public}d", socketId);
        return std::nullopt;
    }

    ScopeGuard guard([socketId]() { ::Shutdown(socketId); });

    QosTV serverQos[] = {
        { .qos = QOS_TYPE_MIN_BW, .value = SoftBusQos::MIN_BW },
        { .qos = QOS_TYPE_MAX_LATENCY, .value = SoftBusQos::MAX_LATENCY },
        { .qos = QOS_TYPE_MIN_LATENCY, .value = SoftBusQos::MIN_LATENCY },
        { .qos = QOS_TYPE_MAX_WAIT_TIMEOUT, .value = SoftBusQos::MAX_WAIT_TIMEOUT },
    };

    ISocketListener listener {};
    listener.OnBind = SoftBusAdapterOnBind;
    listener.OnBytes = SoftBusAdapterOnBytes;
    listener.OnShutdown = SoftBusAdapterOnShutdown;
    listener.OnError = SoftBusAdapterOnError;
    listener.OnNegotiate = SoftBusAdapterOnNegotiate;

    int32_t ret = ::Listen(socketId, serverQos, SERVER_QOS, &listener);
    if (ret != SOFTBUS_OK) {
        IAM_LOGE("Listen failed: %{public}d", ret);
        return std::nullopt;
    }

    guard.Cancel();

    IAM_LOGI("Server socket created and listening: %{public}d", socketId);
    return socketId;
}

std::optional<SocketId> SoftBusSocketAdapterImpl::CreateClientSocket(const std::string &connectionName,
    const std::string &networkId)
{
    std::string socketName = std::string(CLIENT_SOCKET_NAME_PREFIX) + "." + connectionName;

    SocketInfo info = {
        .name = const_cast<char *>(socketName.c_str()),
        .peerName = const_cast<char *>(SERVER_SOCKET_NAME),
        .peerNetworkId = const_cast<char *>(networkId.c_str()),
        .pkgName = const_cast<char *>(PKG_NAME),
        .dataType = DATA_TYPE_BYTES,
    };

    int32_t socketId = ::Socket(info);
    if (socketId <= INVALID_SOCKET_ID) {
        IAM_LOGE("Create client socket failed: %{public}d", socketId);
        return std::nullopt;
    }

    ScopeGuard guard([socketId]() { ::Shutdown(socketId); });

    QosTV clientQos[] = {
        { .qos = QOS_TYPE_MIN_BW, .value = SoftBusQos::MIN_BW },
        { .qos = QOS_TYPE_MAX_LATENCY, .value = SoftBusQos::MAX_LATENCY },
        { .qos = QOS_TYPE_MIN_LATENCY, .value = SoftBusQos::MIN_LATENCY },
    };

    ISocketListener listener {};
    listener.OnBind = SoftBusAdapterOnBind;
    listener.OnBytes = SoftBusAdapterOnBytes;
    listener.OnShutdown = SoftBusAdapterOnShutdown;
    listener.OnError = SoftBusAdapterOnError;
    listener.OnNegotiate = SoftBusAdapterOnNegotiate;

    int32_t ret = ::BindAsync(socketId, clientQos, CLIENT_QOS, &listener);
    if (ret != SOFTBUS_OK) {
        IAM_LOGE("BindAsync failed: %{public}d", ret);
        return std::nullopt;
    }

    guard.Cancel();

    IAM_LOGI("Client socket created: %{public}d", socketId);
    return socketId;
}

bool SoftBusSocketAdapterImpl::SendBytes(int32_t socketId, const std::vector<uint8_t> &data)
{
    int32_t ret = ::SendBytes(socketId, data.data(), data.size());
    if (ret != SOFTBUS_OK) {
        IAM_LOGE("SendBytes failed: %{public}d", ret);
        return false;
    }
    return true;
}

void SoftBusSocketAdapterImpl::ShutdownSocket(int32_t socketId)
{
    ::Shutdown(socketId);
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
