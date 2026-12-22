/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include "cross_device_common.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {
struct ConnReasonCodeTextEntry {
    ConnReasonCode reason;
    const char *text;
};

constexpr ConnReasonCodeTextEntry CONN_REASON_CODE_TABLE[] = {
    { ConnReasonCode::ESTABLISHING, "establishing" },
    { ConnReasonCode::ESTABLISHED, "established" },
    { ConnReasonCode::INCOMING_CONNECTION, "incoming_connection" },
    { ConnReasonCode::PEER_SERVICE_NOT_AVAILABLE, "peer_service_not_available" },
    { ConnReasonCode::COORDINATOR_REJECTED, "coordinator_rejected" },
    { ConnReasonCode::COORDINATOR_TIMEOUT, "coordinator_timeout" },
    { ConnReasonCode::DISCONNECT_REQUESTED, "disconnect_requested" },
    { ConnReasonCode::MAX_CONNECTIONS_REACHED, "max_connections_reached" },
    { ConnReasonCode::CREATE_SOCKET_FAILED, "create_socket_failed" },
    { ConnReasonCode::OPEN_FAILED, "open_failed" },
    { ConnReasonCode::SOFTBUS_ERROR, "softbus_error_0x" },
    { ConnReasonCode::PEER_SHUTDOWN, "shutdown_reason_" },
    { ConnReasonCode::INBOUND_NAMING_TIMEOUT, "inbound_naming_timeout" },
    { ConnReasonCode::SOFTBUS_DOWN, "softbus_down" },
    { ConnReasonCode::MANAGER_DESTROY, "destroy" },
    { ConnReasonCode::REQUEST_COMPLETED, "request_completed" },
    { ConnReasonCode::KEEP_ALIVE_REPLY_FAILED, "keep_alive_reply_failed" },
    { ConnReasonCode::DEVICE_DOWN, "device_down" },
    { ConnReasonCode::SEND_MSG_FAILED, "send_msg_failed" },
    { ConnReasonCode::MESSAGE_TIMEOUT, "message_timeout" },
    { ConnReasonCode::NOT_SET, "not_set" },
};
} // namespace

const char *ConnReasonCodeToString(ConnReasonCode reason)
{
    for (const auto &entry : CONN_REASON_CODE_TABLE) {
        if (entry.reason == reason) {
            return entry.text;
        }
    }
    return "";
}

ConnReasonCode ConnReasonCodeFromString(const std::string &text)
{
    for (const auto &entry : CONN_REASON_CODE_TABLE) {
        if (text == entry.text) {
            return entry.reason;
        }
    }
    return ConnReasonCode::PEER_REPORTED;
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
