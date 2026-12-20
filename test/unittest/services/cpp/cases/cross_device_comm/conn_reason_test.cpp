/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include <gtest/gtest.h>

#include "cross_device_common.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {

class ConnReasonTest : public testing::Test {};

// The canonical text of every CONN_REASON_CODE_TABLE entry pinned verbatim: these strings are
// the legacy log/event protocol shared with peers, so a table edit (typo, rewording) must break the
// golden instead of silently changing what peers parse and what logs render.
struct ReasonTextGolden {
    ConnReasonCode reason;
    const char *text;
};

const ReasonTextGolden REASON_TEXT_GOLDEN[] = {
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

/**
 * Scenario: ConnReasonCodeToString renders each table entry's canonical text verbatim
 * Expected: every entry round-trips through both directions of the table
 */
HWTEST_F(ConnReasonTest, Table_TextsMatchGoldenAndRoundTrip, TestSize.Level0)
{
    for (const auto &golden : REASON_TEXT_GOLDEN) {
        EXPECT_STREQ(ConnReasonCodeToString(golden.reason), golden.text) << golden.text;
        EXPECT_EQ(ConnReasonCodeFromString(golden.text), golden.reason) << golden.text;
    }
}

/**
 * Scenario: a reason without detail renders its canonical text; with detail the detail wins
 * Expected: ConnReason::ToString prefers the table text only when detail is empty
 */
HWTEST_F(ConnReasonTest, ToString_DetailOverridesCanonicalText, TestSize.Level0)
{
    ConnReason noDetail(ConnReasonCode::COORDINATOR_REJECTED);
    EXPECT_EQ(noDetail.ToString(), "coordinator_rejected");

    ConnReason withDetail(ConnReasonCode::COORDINATOR_REJECTED, "peer_text");
    EXPECT_EQ(withDetail.ToString(), "peer_text");
}

/**
 * Scenario: dynamic detail texts (softbus error code, peer shutdown code) keep the canonical prefixes
 * and parse back as PEER_REPORTED
 * Expected: composed details start with the table prefix, render verbatim, and never round-trip to
 * their own reason code
 */
HWTEST_F(ConnReasonTest, DynamicDetail_PrefixedByCanonicalTextAndParsesAsPeerReported, TestSize.Level0)
{
    // SoftBusConnectionManager::HandleError composes "softbus_error_0x" + 8-digit lowercase hex.
    const std::string softbusDetail = std::string(ConnReasonCodeToString(ConnReasonCode::SOFTBUS_ERROR)) + "00010001";
    ConnReason softbusReason(ConnReasonCode::SOFTBUS_ERROR, softbusDetail);
    EXPECT_EQ(softbusReason.ToString(), "softbus_error_0x00010001");
    EXPECT_EQ(ConnReasonCodeFromString(softbusDetail), ConnReasonCode::PEER_REPORTED);

    // SoftBusConnectionManager::HandleShutdown composes "shutdown_reason_" + decimal reason.
    const std::string shutdownDetail = std::string(ConnReasonCodeToString(ConnReasonCode::PEER_SHUTDOWN)) + "5";
    ConnReason shutdownReason(ConnReasonCode::PEER_SHUTDOWN, shutdownDetail);
    EXPECT_EQ(shutdownReason.ToString(), "shutdown_reason_5");
    EXPECT_EQ(ConnReasonCodeFromString(shutdownDetail), ConnReasonCode::PEER_REPORTED);
}

/**
 * Scenario: a text that matches no table entry resolves to PEER_REPORTED (the caller keeps the raw
 * text as detail)
 * Expected: unknown and empty texts both fall back to PEER_REPORTED
 */
HWTEST_F(ConnReasonTest, FromString_UnknownText_ResolvesPeerReported, TestSize.Level0)
{
    EXPECT_EQ(ConnReasonCodeFromString("not_a_canonical_reason"), ConnReasonCode::PEER_REPORTED);
    EXPECT_EQ(ConnReasonCodeFromString("coordinator_rejected_typo"), ConnReasonCode::PEER_REPORTED);
    EXPECT_EQ(ConnReasonCodeFromString(""), ConnReasonCode::PEER_REPORTED);
}

/**
 * Scenario: codes that intentionally have no canonical text render empty
 * Expected: NONE and PEER_REPORTED are not table entries, so ToString returns the empty string
 */
HWTEST_F(ConnReasonTest, ToString_CodesWithoutCanonicalText_RenderEmpty, TestSize.Level0)
{
    EXPECT_STREQ(ConnReasonCodeToString(ConnReasonCode::NONE), "");
    EXPECT_STREQ(ConnReasonCodeToString(ConnReasonCode::PEER_REPORTED), "");
}

} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
