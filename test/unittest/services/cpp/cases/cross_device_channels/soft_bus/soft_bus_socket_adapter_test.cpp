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

#include <memory>
#include <optional>
#include <string>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "iam_logger.h"

#include "mock_soft_bus_socket_adapter.h"

#include "adapter_manager.h"
#include "soft_bus_adapter_manager.h"
#include "soft_bus_socket_adapter.h"
#include "soft_bus_socket_adapter_impl.h"

#define LOG_TAG "CDA_SA"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
using namespace testing;
using namespace testing::ext;

namespace {
}

class SoftBusAdapterTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();

    void SetUp() override;
    void TearDown() override;
};

void SoftBusAdapterTest::SetUpTestCase()
{
}

void SoftBusAdapterTest::TearDownTestCase()
{
}

void SoftBusAdapterTest::SetUp()
{
    SoftBusAdapterManager::GetInstance().SetSoftBusAdapter(nullptr);
}

void SoftBusAdapterTest::TearDown()
{
    SoftBusAdapterManager::GetInstance().SetSoftBusAdapter(nullptr);
}

HWTEST_F(SoftBusAdapterTest, CreateDefaultAdapter, TestSize.Level0)
{
    auto adapter = SoftBusSocketAdapterImpl::Create();
    ASSERT_NE(adapter, nullptr);
}

HWTEST_F(SoftBusAdapterTest, RegisterToSingleton, TestSize.Level0)
{
    auto adapter = SoftBusSocketAdapterImpl::Create();
    SoftBusAdapterManager::GetInstance().SetSoftBusAdapter(adapter);

    ISoftBusSocketAdapter &retrieved = SoftBusAdapterManager::GetInstance().GetSoftBusAdapter();
    EXPECT_EQ(&retrieved, adapter.get());
}

HWTEST_F(SoftBusAdapterTest, CreateServerSocketWithNullCallback, TestSize.Level0)
{
    // Test CreateServerSocket functionality
    auto adapter = SoftBusSocketAdapterImpl::Create();
    SoftBusAdapterManager::GetInstance().SetSoftBusAdapter(adapter);

    class MockCallback : public ISoftBusSocketCallback {
    public:
        void HandleBind(int32_t socket, const std::string &networkId) override
        {
        }
        void HandleBytes(int32_t socket, std::vector<uint8_t> &&message) override
        {
            (void)socket;
            (void)message;
        }
        void HandleShutdown(int32_t socket, int32_t reason) override
        {
        }
        void HandleError(int32_t socket, int32_t errorCode) override
        {
        }
    };

    auto callback = std::make_shared<MockCallback>();
    auto &adapterRef = SoftBusAdapterManager::GetInstance().GetSoftBusAdapter();
    adapterRef.RegisterCallback(callback);

    auto result = adapterRef.CreateServerSocket();
    // In test environment with fake implementation, it should succeed
    EXPECT_TRUE(result.has_value());
}

HWTEST_F(SoftBusAdapterTest, CreateClientSocketWithEmptyNetworkId, TestSize.Level0)
{
    // Test CreateClientSocket with empty network ID
    auto adapter = SoftBusSocketAdapterImpl::Create();
    SoftBusAdapterManager::GetInstance().SetSoftBusAdapter(adapter);

    class MockCallback : public ISoftBusSocketCallback {
    public:
        void HandleBind(int32_t socket, const std::string &networkId) override
        {
        }
        void HandleBytes(int32_t socket, std::vector<uint8_t> &&message) override
        {
            (void)socket;
            (void)message;
        }
        void HandleShutdown(int32_t socket, int32_t reason) override
        {
        }
        void HandleError(int32_t socket, int32_t errorCode) override
        {
        }
    };

    auto callback = std::make_shared<MockCallback>();
    auto &adapterRef = SoftBusAdapterManager::GetInstance().GetSoftBusAdapter();
    adapterRef.RegisterCallback(callback);

    auto result = adapterRef.CreateClientSocket("test_connection", "");
    // In test environment with fake implementation, it should succeed even with empty network ID
    EXPECT_TRUE(result.has_value());
}

HWTEST_F(SoftBusAdapterTest, SendBytesWithInvalidSocket, TestSize.Level0)
{
    auto adapter = SoftBusSocketAdapterImpl::Create();

    std::vector<uint8_t> data = { 1, 2, 3, 4 };
    bool result = adapter->SendBytes(-1, data);
    EXPECT_FALSE(result);
}

HWTEST_F(SoftBusAdapterTest, MockAdapterInjection, TestSize.Level0)
{
    auto mockAdapter = std::make_shared<MockSoftBusAdapter>();
    SoftBusAdapterManager::GetInstance().SetSoftBusAdapter(mockAdapter);

    class MockCallback : public ISoftBusSocketCallback {
    public:
        void HandleBind(int32_t socket, const std::string &networkId) override
        {
        }
        void HandleBytes(int32_t socket, std::vector<uint8_t> &&message) override
        {
            (void)socket;
            (void)message;
        }
        void HandleShutdown(int32_t socket, int32_t reason) override
        {
        }
        void HandleError(int32_t socket, int32_t errorCode) override
        {
        }
    };

    auto callback = std::make_shared<MockCallback>();
    auto &adapter = SoftBusAdapterManager::GetInstance().GetSoftBusAdapter();

    // Set up expectations for mock calls
    EXPECT_CALL(*mockAdapter, CreateServerSocket()).WillOnce(Return(std::optional<int32_t>(12345)));
    EXPECT_CALL(*mockAdapter, SendBytes(_, _)).WillOnce(Return(true));

    adapter.RegisterCallback(callback);

    auto socketId = adapter.CreateServerSocket();
    EXPECT_TRUE(socketId.has_value());
    EXPECT_EQ(socketId.value(), 12345);

    std::vector<uint8_t> data = { 1, 2, 3 };
    bool result = adapter.SendBytes(socketId.value(), data);
    EXPECT_TRUE(result);
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
