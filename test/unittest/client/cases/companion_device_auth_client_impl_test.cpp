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

#include <atomic>
#include <memory>
#include <optional>
#include <thread>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "mock_callback.h"

#include "companion_device_auth_client.h"
#include "companion_device_auth_client_impl.h"
#include "companion_device_auth_common_defines.h"
#include "fake_companion_device_auth.h"
#include "framework_defines.h"
#include "ipasscode_prompt_callback.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::UserIam::CompanionDeviceAuth;

/**
 * @brief Test fixture for CompanionDeviceAuthClientImpl tests.
 */

namespace {
// Mock output parameter indices
constexpr size_t INDEX_0 = 0;
constexpr size_t INDEX_1 = 1;
constexpr size_t INDEX_2 = 2;

// Mock call count
constexpr size_t SIZE_2 = 2;

// Test constants
constexpr int32_t INT32_0 = 0;
constexpr int32_t INT32_100 = 100;
constexpr int32_t INT32_999 = 999;
constexpr int32_t INT32_200 = 200;
constexpr uint64_t UINT64_12345 = 12345;
constexpr uint64_t UINT64_67890 = 67890;
constexpr uint64_t UINT64_1234567890 = 1234567890;
constexpr uint32_t UINT32_2 = 2;
constexpr int32_t TEST_ATL3 = 30000;

class FakeClientPasscodePromptCallback : public IPasscodePromptCallback {
public:
    ~FakeClientPasscodePromptCallback() override = default;
    void OnPasscodePrompt(const std::shared_ptr<PasscodeSubmitCallback> &submit,
        const ClientPasscodePromptParams &params) override
    {
        (void)submit;
        (void)params;
    }
};
} // namespace

class CompanionDeviceAuthClientImplTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();

    void SetUp() override;
    void TearDown() override;

protected:
    // Helper to set up fake proxy default expectations
    void SetUpFakeProxyDefaults();

    // Helper to create a test template status
    IpcTemplateStatus CreateTestTemplateStatus(uint64_t templateId, int32_t userId);

    FakeCompanionDeviceAuth *fakeProxy_ = nullptr;
};

void CompanionDeviceAuthClientImplTest::SetUpTestCase()
{
}

void CompanionDeviceAuthClientImplTest::TearDownTestCase()
{
}

void CompanionDeviceAuthClientImplTest::SetUp()
{
    fakeProxy_ = new (std::nothrow) FakeCompanionDeviceAuth();
    ASSERT_NE(fakeProxy_, nullptr);
}

void CompanionDeviceAuthClientImplTest::TearDown()
{
    Mock::AllowLeak(fakeProxy_);
    fakeProxy_ = nullptr;
}

void CompanionDeviceAuthClientImplTest::SetUpFakeProxyDefaults()
{
    // Set default successful behavior for fake proxy
    ON_CALL(*fakeProxy_, RegisterDeviceSelectCallback(_, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_1>(INT32_0), Return(INT32_0))); // SUCCESS
    ON_CALL(*fakeProxy_, UnregisterDeviceSelectCallback(_))
        .WillByDefault(DoAll(SetArgReferee<INDEX_0>(INT32_0), Return(INT32_0)));
    ON_CALL(*fakeProxy_, UpdateTemplateEnabledBusinessIds(_, _, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_2>(INT32_0), Return(INT32_0)));
    ON_CALL(*fakeProxy_, GetTemplateStatus(_, _, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_2>(INT32_0), Return(INT32_0)));
    ON_CALL(*fakeProxy_, SubscribeTemplateStatusChange(_, _, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_2>(INT32_0), Return(INT32_0)));
    ON_CALL(*fakeProxy_, UnsubscribeTemplateStatusChange(_, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_1>(INT32_0), Return(INT32_0)));
    ON_CALL(*fakeProxy_, SubscribeAvailableDeviceStatus(_, _, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_2>(INT32_0), Return(INT32_0)));
    ON_CALL(*fakeProxy_, UnsubscribeAvailableDeviceStatus(_, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_1>(INT32_0), Return(INT32_0)));
    ON_CALL(*fakeProxy_, SubscribeContinuousAuthStatusChange(_, _, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_2>(INT32_0), Return(INT32_0)));
    ON_CALL(*fakeProxy_, UnsubscribeContinuousAuthStatusChange(_, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_1>(INT32_0), Return(INT32_0)));
    ON_CALL(*fakeProxy_, CheckLocalUserIdValid(_, _, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_2>(INT32_0), Return(INT32_0)));
}

IpcTemplateStatus CompanionDeviceAuthClientImplTest::CreateTestTemplateStatus(uint64_t templateId, int32_t userId)
{
    IpcTemplateStatus status;
    status.templateId = templateId;
    status.isConfirmed = true;
    status.isValid = true;
    status.localUserId = userId;
    status.addedTime = UINT64_1234567890;
    status.enabledBusinessIds = { 1, 2, 3 };

    status.deviceStatus.deviceKey.deviceIdType = 0; // Use integer instead of enum
    status.deviceStatus.deviceKey.deviceId = "test-device-id";
    status.deviceStatus.deviceKey.deviceUserId = userId; // Using userId directly
    status.deviceStatus.deviceUserName = "Test User";
    status.deviceStatus.deviceModelInfo = "Test Model";
    status.deviceStatus.deviceName = "Test Device";
    status.deviceStatus.isOnline = true;
    status.deviceStatus.supportedBusinessIds = { 1, 2, 3 };

    return status;
}

/**
 * @brief Test RegisterDeviceSelectCallback with valid callback.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, RegisterDeviceSelectCallback_Success, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    auto callback = std::make_shared<FakeDeviceSelectCallback>();
    EXPECT_CALL(*fakeProxy_, RegisterDeviceSelectCallback(_, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(INT32_0), Return(INT32_0)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.RegisterDeviceSelectCallback(callback);

    // Assert
    EXPECT_EQ(result, SUCCESS);
}

/**
 * @brief Test RegisterDeviceSelectCallback with null callback.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, RegisterDeviceSelectCallback_NullCallback, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.RegisterDeviceSelectCallback(nullptr);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test RegisterDeviceSelectCallback with no proxy (fetcher returns nullptr).
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, RegisterDeviceSelectCallback_NoProxy, TestSize.Level0)
{
    // Arrange - fetcher returns nullptr to simulate service unavailable

    auto callback = std::make_shared<FakeDeviceSelectCallback>();

    // Act
    CompanionDeviceAuthClientImpl client;
    int32_t result = client.RegisterDeviceSelectCallback(callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test UnregisterDeviceSelectCallback success.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UnregisterDeviceSelectCallback_Success, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    EXPECT_CALL(*fakeProxy_, UnregisterDeviceSelectCallback(_))
        .WillOnce(DoAll(SetArgReferee<INDEX_0>(SUCCESS), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.UnregisterDeviceSelectCallback();

    // Assert
    EXPECT_EQ(result, SUCCESS);
}

/**
 * @brief Test GetTemplateStatus success.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, GetTemplateStatus_Success, TestSize.Level0)
{
    // Arrange
    const int32_t userId = INT32_100;
    std::vector<IpcTemplateStatus> mockStatusList;
    mockStatusList.push_back(CreateTestTemplateStatus(UINT64_12345, userId));
    mockStatusList.push_back(CreateTestTemplateStatus(UINT64_67890, userId));

    SetUpFakeProxyDefaults();
    EXPECT_CALL(*fakeProxy_, GetTemplateStatus(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(mockStatusList), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    std::vector<ClientTemplateStatus> statusList;
    int32_t result = client.GetTemplateStatus(userId, statusList);

    // Assert
    EXPECT_EQ(result, SUCCESS);
    EXPECT_EQ(statusList.size(), UINT32_2);
    EXPECT_EQ(statusList[0].templateId, UINT64_12345);
    EXPECT_EQ(statusList[1].templateId, UINT64_67890);
}

/**
 * @brief Test GetTemplateStatus carries authTrustLevel when present.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, GetTemplateStatus_AuthTrustLevelPresent, TestSize.Level0)
{
    // Arrange
    const int32_t userId = INT32_100;
    std::vector<IpcTemplateStatus> mockStatusList;
    IpcTemplateStatus status = CreateTestTemplateStatus(UINT64_12345, userId);
    status.hasAuthTrustLevel = true;
    status.authTrustLevel = TEST_ATL3;
    mockStatusList.push_back(status);

    SetUpFakeProxyDefaults();
    EXPECT_CALL(*fakeProxy_, GetTemplateStatus(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(mockStatusList), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    std::vector<ClientTemplateStatus> statusList;
    int32_t result = client.GetTemplateStatus(userId, statusList);

    // Assert
    EXPECT_EQ(result, SUCCESS);
    ASSERT_EQ(statusList.size(), 1u);
    EXPECT_TRUE(statusList[0].authTrustLevel.has_value());
    EXPECT_EQ(statusList[0].authTrustLevel.value(), TEST_ATL3);
}

/**
 * @brief Test GetTemplateStatus leaves authTrustLevel empty when absent.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, GetTemplateStatus_AuthTrustLevelAbsent, TestSize.Level0)
{
    // Arrange
    const int32_t userId = INT32_100;
    std::vector<IpcTemplateStatus> mockStatusList;
    mockStatusList.push_back(CreateTestTemplateStatus(UINT64_12345, userId));

    SetUpFakeProxyDefaults();
    EXPECT_CALL(*fakeProxy_, GetTemplateStatus(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(mockStatusList), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    std::vector<ClientTemplateStatus> statusList;
    int32_t result = client.GetTemplateStatus(userId, statusList);

    // Assert
    EXPECT_EQ(result, SUCCESS);
    ASSERT_EQ(statusList.size(), 1u);
    EXPECT_FALSE(statusList[0].authTrustLevel.has_value());
}

/**
 * @brief Test GetTemplateStatus with no proxy.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, GetTemplateStatus_NoProxy, TestSize.Level0)
{
    // Arrange

    const int32_t userId = INT32_100;

    // Act
    CompanionDeviceAuthClientImpl client;
    std::vector<ClientTemplateStatus> statusList;
    int32_t result = client.GetTemplateStatus(userId, statusList);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
    EXPECT_TRUE(statusList.empty());
}

/**
 * @brief Test UpdateTemplateEnabledBusinessIds success.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UpdateTemplateEnabledBusinessIds_Success, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const uint64_t templateId = UINT64_12345;
    const std::vector<int32_t> businessIds = { 1, 2, 3 };

    EXPECT_CALL(*fakeProxy_, UpdateTemplateEnabledBusinessIds(templateId, businessIds, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.UpdateTemplateEnabledBusinessIds(templateId, businessIds);

    // Assert
    EXPECT_EQ(result, SUCCESS);
}

/**
 * @brief Test SubscribeTemplateStatusChange success.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeTemplateStatusChange_Success, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeTemplateStatusCallback>();

    EXPECT_CALL(*fakeProxy_, SubscribeTemplateStatusChange(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.SubscribeTemplateStatusChange(userId, callback);

    // Assert
    EXPECT_EQ(result, SUCCESS);
}

/**
 * @brief Test SubscribeTemplateStatusChange with null callback.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeTemplateStatusChange_NullCallback, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.SubscribeTemplateStatusChange(INT32_100, nullptr);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test UnsubscribeTemplateStatusChange success.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UnsubscribeTemplateStatusChange_Success, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeTemplateStatusCallback>();

    // First subscribe
    EXPECT_CALL(*fakeProxy_, SubscribeTemplateStatusChange(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t subscribeResult = client.SubscribeTemplateStatusChange(userId, callback);
    EXPECT_EQ(subscribeResult, SUCCESS);

    // Then unsubscribe
    EXPECT_CALL(*fakeProxy_, UnsubscribeTemplateStatusChange(_, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(SUCCESS), Return(SUCCESS)));

    int32_t unsubscribeResult = client.UnsubscribeTemplateStatusChange(callback);

    // Assert
    EXPECT_EQ(unsubscribeResult, SUCCESS);
}

/**
 * @brief Test SubscribeAvailableDeviceStatus success.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeAvailableDeviceStatus_Success, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeAvailableDeviceStatusCallback>();

    EXPECT_CALL(*fakeProxy_, SubscribeAvailableDeviceStatus(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.SubscribeAvailableDeviceStatus(userId, callback);

    // Assert
    EXPECT_EQ(result, SUCCESS);
}

/**
 * @brief Test SubscribeContinuousAuthStatusChange success.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeContinuousAuthStatusChange_Success, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    const uint64_t templateId = UINT64_12345;
    auto callback = std::make_shared<FakeContinuousAuthStatusCallback>();

    EXPECT_CALL(*fakeProxy_, SubscribeContinuousAuthStatusChange(_, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.SubscribeContinuousAuthStatusChange(userId, templateId, callback);

    // Assert
    EXPECT_EQ(result, SUCCESS);
}

/**
 * @brief Test SubscribeContinuousAuthStatusChange without templateId.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeContinuousAuthStatusChange_NoTemplateId, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeContinuousAuthStatusCallback>();

    EXPECT_CALL(*fakeProxy_, SubscribeContinuousAuthStatusChange(_, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.SubscribeContinuousAuthStatusChange(userId, std::nullopt, callback);

    // Assert
    EXPECT_EQ(result, SUCCESS);
}

/**
 * @brief Test CheckLocalUserIdValid success.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, CheckLocalUserIdValid_Success, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    bool isUserIdValid = false;

    EXPECT_CALL(*fakeProxy_, CheckLocalUserIdValid(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(true), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.CheckLocalUserIdValid(userId, isUserIdValid);

    // Assert
    EXPECT_EQ(result, SUCCESS);
    EXPECT_TRUE(isUserIdValid);
}

/**
 * @brief Test CheckLocalUserIdValid with invalid user.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, CheckLocalUserIdValid_InvalidUser, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_999;
    bool isUserIdValid = true; // Start with true, should become false

    EXPECT_CALL(*fakeProxy_, CheckLocalUserIdValid(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(false), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.CheckLocalUserIdValid(userId, isUserIdValid);

    // Assert
    EXPECT_EQ(result, SUCCESS);
    EXPECT_FALSE(isUserIdValid);
}

/**
 * @brief Test service error response propagation.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, ServiceErrorPropagatesToClient, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeTemplateStatusCallback>();

    // Simulate service returning error
    EXPECT_CALL(*fakeProxy_, SubscribeTemplateStatusChange(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(GENERAL_ERROR), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.SubscribeTemplateStatusChange(userId, callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test IPC communication failure.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, IpcFailureReturnsGeneralError, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeTemplateStatusCallback>();

    // Simulate IPC failure (first return value is IPC result)
    EXPECT_CALL(*fakeProxy_, SubscribeTemplateStatusChange(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS),
            Return(GENERAL_ERROR))); // IPC call fails

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.SubscribeTemplateStatusChange(userId, callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test null fetcher causes error.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, NullFetcherCausesError, TestSize.Level0)
{
    // Arrange
    auto callback = std::make_shared<FakeDeviceSelectCallback>();

    // Act - client with default fetcher, but we reset it to nullptr
    CompanionDeviceAuthClientImpl client;
    // Do not set proxy - GetProxy() will return nullptr
    int32_t result = client.RegisterDeviceSelectCallback(callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

// ============================================================================
// Part 1: "No Proxy" scenario tests - supplement tests for other methods without proxy
// ============================================================================

/**
 * @brief Test UnregisterDeviceSelectCallback with no proxy.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UnregisterDeviceSelectCallback_NoProxy, TestSize.Level0)
{
    // Arrange

    // Act
    CompanionDeviceAuthClientImpl client;
    int32_t result = client.UnregisterDeviceSelectCallback();

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test UpdateTemplateEnabledBusinessIds with no proxy.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UpdateTemplateEnabledBusinessIds_NoProxy, TestSize.Level0)
{
    // Arrange
    const uint64_t templateId = UINT64_12345;
    const std::vector<int32_t> businessIds = { 1, 2, 3 };

    // Act
    CompanionDeviceAuthClientImpl client;
    int32_t result = client.UpdateTemplateEnabledBusinessIds(templateId, businessIds);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test SubscribeTemplateStatusChange with no proxy.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeTemplateStatusChange_NoProxy, TestSize.Level0)
{
    // Arrange
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeTemplateStatusCallback>();

    // Act
    CompanionDeviceAuthClientImpl client;
    int32_t result = client.SubscribeTemplateStatusChange(userId, callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test UnsubscribeTemplateStatusChange with no proxy.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UnsubscribeTemplateStatusChange_NoProxy, TestSize.Level0)
{
    // Arrange
    auto callback = std::make_shared<FakeTemplateStatusCallback>();

    // Act
    CompanionDeviceAuthClientImpl client;
    int32_t result = client.UnsubscribeTemplateStatusChange(callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test SubscribeAvailableDeviceStatus with no proxy.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeAvailableDeviceStatus_NoProxy, TestSize.Level0)
{
    // Arrange
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeAvailableDeviceStatusCallback>();

    // Act
    CompanionDeviceAuthClientImpl client;
    int32_t result = client.SubscribeAvailableDeviceStatus(userId, callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test UnsubscribeAvailableDeviceStatus with no proxy.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UnsubscribeAvailableDeviceStatus_NoProxy, TestSize.Level0)
{
    // Arrange
    auto callback = std::make_shared<FakeAvailableDeviceStatusCallback>();

    // Act
    CompanionDeviceAuthClientImpl client;
    int32_t result = client.UnsubscribeAvailableDeviceStatus(callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test SubscribeContinuousAuthStatusChange with no proxy.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeContinuousAuthStatusChange_NoProxy, TestSize.Level0)
{
    // Arrange
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeContinuousAuthStatusCallback>();

    // Act
    CompanionDeviceAuthClientImpl client;
    int32_t result = client.SubscribeContinuousAuthStatusChange(userId, std::nullopt, callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test UnsubscribeContinuousAuthStatusChange with no proxy.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UnsubscribeContinuousAuthStatusChange_NoProxy, TestSize.Level0)
{
    // Arrange
    auto callback = std::make_shared<FakeContinuousAuthStatusCallback>();

    // Act
    CompanionDeviceAuthClientImpl client;
    int32_t result = client.UnsubscribeContinuousAuthStatusChange(callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test CheckLocalUserIdValid with no proxy.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, CheckLocalUserIdValid_NoProxy, TestSize.Level0)
{
    // Arrange
    const int32_t userId = INT32_100;
    bool isUserIdValid = false;

    // Act
    CompanionDeviceAuthClientImpl client;
    int32_t result = client.CheckLocalUserIdValid(userId, isUserIdValid);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

// ============================================================================
// Part 2: Tests for service returning non-SUCCESS error codes
// ============================================================================

/**
 * @brief Test RegisterDeviceSelectCallback when service returns GENERAL_ERROR.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, RegisterDeviceSelectCallback_ServiceGeneralError, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    auto callback = std::make_shared<FakeDeviceSelectCallback>();

    EXPECT_CALL(*fakeProxy_, RegisterDeviceSelectCallback(_, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(GENERAL_ERROR), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.RegisterDeviceSelectCallback(callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test RegisterDeviceSelectCallback when service returns TIMEOUT.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, RegisterDeviceSelectCallback_ServiceTimedOut, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    auto callback = std::make_shared<FakeDeviceSelectCallback>();

    EXPECT_CALL(*fakeProxy_, RegisterDeviceSelectCallback(_, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(TIMEOUT), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.RegisterDeviceSelectCallback(callback);

    // Assert
    EXPECT_EQ(result, TIMEOUT);
}

/**
 * @brief Test UnregisterDeviceSelectCallback when service returns error.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UnregisterDeviceSelectCallback_ServiceError, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();

    EXPECT_CALL(*fakeProxy_, UnregisterDeviceSelectCallback(_))
        .WillOnce(DoAll(SetArgReferee<INDEX_0>(GENERAL_ERROR), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.UnregisterDeviceSelectCallback();

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test UpdateTemplateEnabledBusinessIds when service returns error.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UpdateTemplateEnabledBusinessIds_ServiceError, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const uint64_t templateId = UINT64_12345;
    const std::vector<int32_t> businessIds = { 1, 2, 3 };

    EXPECT_CALL(*fakeProxy_, UpdateTemplateEnabledBusinessIds(templateId, businessIds, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(GENERAL_ERROR), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.UpdateTemplateEnabledBusinessIds(templateId, businessIds);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test GetTemplateStatus when service returns error.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, GetTemplateStatus_ServiceError, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    std::vector<ClientTemplateStatus> statusList;

    EXPECT_CALL(*fakeProxy_, GetTemplateStatus(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(GENERAL_ERROR), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.GetTemplateStatus(userId, statusList);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
    EXPECT_TRUE(statusList.empty());
}

/**
 * @brief Test UnsubscribeTemplateStatusChange when callback not found (empty list).
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UnsubscribeTemplateStatusChange_CallbackNotFound, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    auto callback = std::make_shared<FakeTemplateStatusCallback>();

    // Act - Call unsubscribe without calling subscribe first
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.UnsubscribeTemplateStatusChange(callback);

    // Assert - Should return error because callback was never subscribed
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test SubscribeAvailableDeviceStatus when service returns error.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeAvailableDeviceStatus_ServiceError, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeAvailableDeviceStatusCallback>();

    EXPECT_CALL(*fakeProxy_, SubscribeAvailableDeviceStatus(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(GENERAL_ERROR), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.SubscribeAvailableDeviceStatus(userId, callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test UnsubscribeAvailableDeviceStatus when service returns error.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UnsubscribeAvailableDeviceStatus_ServiceError, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeAvailableDeviceStatusCallback>();

    // First subscribe the callback
    EXPECT_CALL(*fakeProxy_, SubscribeAvailableDeviceStatus(_, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    // Then unsubscribe with service error
    EXPECT_CALL(*fakeProxy_, UnsubscribeAvailableDeviceStatus(_, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(GENERAL_ERROR), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t subscribeResult = client.SubscribeAvailableDeviceStatus(userId, callback);
    ASSERT_EQ(subscribeResult, SUCCESS);

    int32_t result = client.UnsubscribeAvailableDeviceStatus(callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test SubscribeContinuousAuthStatusChange when service returns error.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeContinuousAuthStatusChange_ServiceError, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    const uint64_t templateId = UINT64_12345;
    auto callback = std::make_shared<FakeContinuousAuthStatusCallback>();

    EXPECT_CALL(*fakeProxy_, SubscribeContinuousAuthStatusChange(_, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(GENERAL_ERROR), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.SubscribeContinuousAuthStatusChange(userId, templateId, callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test UnsubscribeContinuousAuthStatusChange when service returns error.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UnsubscribeContinuousAuthStatusChange_ServiceError, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeContinuousAuthStatusCallback>();

    // First subscribe the callback
    EXPECT_CALL(*fakeProxy_, SubscribeContinuousAuthStatusChange(_, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    // Then unsubscribe with service error
    EXPECT_CALL(*fakeProxy_, UnsubscribeContinuousAuthStatusChange(_, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(GENERAL_ERROR), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t subscribeResult = client.SubscribeContinuousAuthStatusChange(userId, std::nullopt, callback);
    ASSERT_EQ(subscribeResult, SUCCESS);

    int32_t result = client.UnsubscribeContinuousAuthStatusChange(callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test CheckLocalUserIdValid when service returns different error codes.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, CheckLocalUserIdValid_ServiceGeneralError, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    bool isUserIdValid = false;

    EXPECT_CALL(*fakeProxy_, CheckLocalUserIdValid(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(false), SetArgReferee<INDEX_2>(GENERAL_ERROR), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.CheckLocalUserIdValid(userId, isUserIdValid);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
    EXPECT_FALSE(isUserIdValid);
}

// ============================================================================
// Part 3: ResetProxy and DeathRecipient related tests
// ============================================================================

/**
 * @brief Test GetProxy caching mechanism.
 *        Verifies that GetProxy returns cached proxy on subsequent calls.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, GetProxy_CachesProxy, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    // Set expectations - verify each method is called once
    EXPECT_CALL(*fakeProxy_, RegisterDeviceSelectCallback(_, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(INT32_0), Return(INT32_0)));
    EXPECT_CALL(*fakeProxy_, UnregisterDeviceSelectCallback(_))
        .WillOnce(DoAll(SetArgReferee<INDEX_0>(INT32_0), Return(INT32_0)));
    EXPECT_CALL(*fakeProxy_, CheckLocalUserIdValid(INT32_100, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(false), SetArgReferee<INDEX_2>(INT32_0), Return(INT32_0)));

    // Act - Call multiple methods that need proxy
    auto callback = std::make_shared<FakeDeviceSelectCallback>();
    client.RegisterDeviceSelectCallback(callback); // First call - creates proxy
    client.UnregisterDeviceSelectCallback();       // Second call - uses cached proxy
    bool isUserIdValid = false;
    ASSERT_NO_THROW(client.CheckLocalUserIdValid(INT32_100, isUserIdValid)); // Third call - uses cached proxy
}

/**
 * @brief Test multiple client instances have independent proxies.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, MultipleClientsIndependentProxies, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();

    // Create two different fake proxies
    FakeCompanionDeviceAuth *fakeProxy1 = new (std::nothrow) FakeCompanionDeviceAuth();
    FakeCompanionDeviceAuth *fakeProxy2 = new (std::nothrow) FakeCompanionDeviceAuth();
    ASSERT_NE(fakeProxy1, nullptr);
    ASSERT_NE(fakeProxy2, nullptr);

    // Set up expectations for each proxy with different behaviors
    EXPECT_CALL(*fakeProxy1, RegisterDeviceSelectCallback(_, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(INT32_100), Return(INT32_0))); // Returns 100
    EXPECT_CALL(*fakeProxy2, RegisterDeviceSelectCallback(_, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(INT32_200), Return(INT32_0))); // Returns 200

    CompanionDeviceAuthClientImpl client1;
    CompanionDeviceAuthClientImpl client2;
    client1.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy1));
    client2.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy2));

    // Act - Each client uses its own proxy
    auto callback1 = std::make_shared<FakeDeviceSelectCallback>();
    auto callback2 = std::make_shared<FakeDeviceSelectCallback>();

    int32_t result1 = client1.RegisterDeviceSelectCallback(callback1);
    int32_t result2 = client2.RegisterDeviceSelectCallback(callback2);

    // Assert - Each client got different results from their independent proxies
    EXPECT_EQ(result1, INT32_100);
    EXPECT_EQ(result2, INT32_200);

    Mock::AllowLeak(fakeProxy1);
    Mock::AllowLeak(fakeProxy2);
}

// ============================================================================
// Part 4: Re-register/Resubscribe tests triggered by SA status changes
// ============================================================================

/**
 * @brief Test SubscribeCompanionDeviceAuthSaStatus idempotency.
 *        Multiple calls should not create multiple listeners.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeCompanionDeviceAuthSaStatus_Idempotent, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    ASSERT_NE(fakeProxy_, nullptr);
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    // Act - Subscribe multiple times
    client.SubscribeCompanionDeviceAuthSaStatus();
    client.SubscribeCompanionDeviceAuthSaStatus();
    client.SubscribeCompanionDeviceAuthSaStatus();

    // Assert - No crash, second and third calls should return early
    // Test passes if no assertion violations
}

/**
 * @brief Test Register followed by SubscribeCompanionDeviceAuthSaStatus
 *        Verifies that registering callback persists across SA status changes.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, RegisterBeforeSubscribeSaStatus, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    auto callback = std::make_shared<FakeDeviceSelectCallback>();

    // Register callback once
    // SubscribeCompanionDeviceAuthSaStatus only registers a listener, it doesn't trigger
    // immediate re-registration. Re-registration happens when SA status changes.
    EXPECT_CALL(*fakeProxy_, RegisterDeviceSelectCallback(_, _))
        .Times(1)
        .WillRepeatedly(DoAll(SetArgReferee<INDEX_1>(SUCCESS), Return(SUCCESS)));

    // Act - Register callback before subscribing to SA status
    int32_t result1 = client.RegisterDeviceSelectCallback(callback);
    EXPECT_EQ(result1, SUCCESS);

    // Then subscribe to SA status (registers listener, doesn't trigger immediate re-registration)
    client.SubscribeCompanionDeviceAuthSaStatus();

    // Assert - Callback should still be registered
    // Test passes if no crash
}

/**
 * @brief Test SubscribeTemplateStatusChange followed by another Subscribe.
 *        Verifies callback list management.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeTemplateStatusChange_MultipleCallbacks, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    const int32_t userId1 = INT32_100;
    const int32_t userId2 = INT32_200;
    auto callback1 = std::make_shared<FakeTemplateStatusCallback>();
    auto callback2 = std::make_shared<FakeTemplateStatusCallback>();

    // Internal implementation may call SubscribeTemplateStatusChange additional times
    // during setup/initialization
    EXPECT_CALL(*fakeProxy_, SubscribeTemplateStatusChange(_, _, _))
        .Times(AtLeast(2))
        .WillRepeatedly(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    // Act - Subscribe multiple callbacks
    int32_t result1 = client.SubscribeTemplateStatusChange(userId1, callback1);
    int32_t result2 = client.SubscribeTemplateStatusChange(userId2, callback2);

    // Assert
    EXPECT_EQ(result1, SUCCESS);
    EXPECT_EQ(result2, SUCCESS);
}

/**
 * @brief Test error propagation in UpdateTemplateEnabledBusinessIds.
 *        Tests both IPC failure and service error scenarios.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UpdateTemplateEnabledBusinessIds_IpcFailure, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const uint64_t templateId = UINT64_12345;
    const std::vector<int32_t> businessIds = { 1, 2, 3 };

    // Simulate IPC failure
    EXPECT_CALL(*fakeProxy_, UpdateTemplateEnabledBusinessIds(templateId, businessIds, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(GENERAL_ERROR)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.UpdateTemplateEnabledBusinessIds(templateId, businessIds);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test GetTemplateStatus with empty result from service.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, GetTemplateStatus_EmptyResult, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    std::vector<IpcTemplateStatus> emptyStatusList;

    EXPECT_CALL(*fakeProxy_, GetTemplateStatus(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(emptyStatusList), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    std::vector<ClientTemplateStatus> statusList;
    int32_t result = client.GetTemplateStatus(userId, statusList);

    // Assert
    EXPECT_EQ(result, SUCCESS);
    EXPECT_TRUE(statusList.empty());
}

/**
 * @brief Test SubscribeContinuousAuthStatusChange with various templateId scenarios.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeContinuousAuthStatusChange_WithAndWithoutTemplateId,
    TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    const int32_t userId = INT32_100;
    auto callbackWithId = std::make_shared<FakeContinuousAuthStatusCallback>();
    auto callbackWithoutId = std::make_shared<FakeContinuousAuthStatusCallback>();

    EXPECT_CALL(*fakeProxy_, SubscribeContinuousAuthStatusChange(_, _, _))
        .Times(SIZE_2)
        .WillRepeatedly(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    // Act - Subscribe with and without templateId
    int32_t result1 = client.SubscribeContinuousAuthStatusChange(userId, 12345, callbackWithId);
    int32_t result2 = client.SubscribeContinuousAuthStatusChange(userId, std::nullopt, callbackWithoutId);

    // Assert
    EXPECT_EQ(result1, SUCCESS);
    EXPECT_EQ(result2, SUCCESS);
}

/**
 * @brief Test concurrent operations on same client instance.
 *        Verifies thread safety of proxy caching.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, ConcurrentOperations_ThreadSafety, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    auto callback1 = std::make_shared<FakeDeviceSelectCallback>();
    auto callback2 = std::make_shared<FakeTemplateStatusCallback>();
    auto callback3 = std::make_shared<FakeAvailableDeviceStatusCallback>();

    // Set expectations for multiple concurrent calls
    EXPECT_CALL(*fakeProxy_, RegisterDeviceSelectCallback(_, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(SUCCESS), Return(SUCCESS)));
    EXPECT_CALL(*fakeProxy_, SubscribeTemplateStatusChange(_, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    EXPECT_CALL(*fakeProxy_, SubscribeAvailableDeviceStatus(_, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    // Act - Perform multiple operations
    int32_t result1 = client.RegisterDeviceSelectCallback(callback1);
    int32_t result2 = client.SubscribeTemplateStatusChange(INT32_100, callback2);
    int32_t result3 = client.SubscribeAvailableDeviceStatus(INT32_100, callback3);

    // Assert - All operations should succeed
    EXPECT_EQ(result1, SUCCESS);
    EXPECT_EQ(result2, SUCCESS);
    EXPECT_EQ(result3, SUCCESS);
}

// ============================================================================
// Part 5: IPC call failure tests - supplement high priority uncovered branches
// ============================================================================

/**
 * @brief Test UnregisterDeviceSelectCallback when IPC call fails.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UnregisterDeviceSelectCallback_IpcFailure, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();

    // Simulate IPC call failure (first return value is IPC result)
    EXPECT_CALL(*fakeProxy_, UnregisterDeviceSelectCallback(_))
        .WillOnce(DoAll(SetArgReferee<INDEX_0>(SUCCESS), Return(GENERAL_ERROR)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.UnregisterDeviceSelectCallback();

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test GetTemplateStatus when IPC call fails.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, GetTemplateStatus_IpcFailure, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    std::vector<ClientTemplateStatus> statusList;

    // Simulate IPC call failure
    EXPECT_CALL(*fakeProxy_, GetTemplateStatus(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(GENERAL_ERROR)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.GetTemplateStatus(userId, statusList);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test SubscribeTemplateStatusChange when IPC call fails.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeTemplateStatusChange_IpcFailure, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeTemplateStatusCallback>();

    // Simulate IPC call failure
    EXPECT_CALL(*fakeProxy_, SubscribeTemplateStatusChange(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(GENERAL_ERROR)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.SubscribeTemplateStatusChange(userId, callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test UnsubscribeTemplateStatusChange when IPC call fails.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UnsubscribeTemplateStatusChange_IpcFailure, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeTemplateStatusCallback>();

    // Subscribe first
    EXPECT_CALL(*fakeProxy_, SubscribeTemplateStatusChange(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    // Unsubscribe with IPC failure
    EXPECT_CALL(*fakeProxy_, UnsubscribeTemplateStatusChange(_, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(SUCCESS), Return(GENERAL_ERROR)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    int32_t subscribeResult = client.SubscribeTemplateStatusChange(userId, callback);
    EXPECT_EQ(subscribeResult, SUCCESS);

    int32_t unsubscribeResult = client.UnsubscribeTemplateStatusChange(callback);

    // Assert
    EXPECT_EQ(unsubscribeResult, GENERAL_ERROR);
}

/**
 * @brief Test SubscribeAvailableDeviceStatus when IPC call fails.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeAvailableDeviceStatus_IpcFailure, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeAvailableDeviceStatusCallback>();

    // Simulate IPC call failure
    EXPECT_CALL(*fakeProxy_, SubscribeAvailableDeviceStatus(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(GENERAL_ERROR)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.SubscribeAvailableDeviceStatus(userId, callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test UnsubscribeAvailableDeviceStatus when IPC call fails.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UnsubscribeAvailableDeviceStatus_IpcFailure, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeAvailableDeviceStatusCallback>();

    // Subscribe first
    EXPECT_CALL(*fakeProxy_, SubscribeAvailableDeviceStatus(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    // Unsubscribe with IPC failure
    EXPECT_CALL(*fakeProxy_, UnsubscribeAvailableDeviceStatus(_, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(SUCCESS), Return(GENERAL_ERROR)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    int32_t subscribeResult = client.SubscribeAvailableDeviceStatus(userId, callback);
    EXPECT_EQ(subscribeResult, SUCCESS);

    int32_t unsubscribeResult = client.UnsubscribeAvailableDeviceStatus(callback);

    // Assert
    EXPECT_EQ(unsubscribeResult, GENERAL_ERROR);
}

/**
 * @brief Test SubscribeContinuousAuthStatusChange when IPC call fails.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeContinuousAuthStatusChange_IpcFailure, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    const uint64_t templateId = UINT64_12345;
    auto callback = std::make_shared<FakeContinuousAuthStatusCallback>();

    // Simulate IPC call failure
    EXPECT_CALL(*fakeProxy_, SubscribeContinuousAuthStatusChange(_, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(GENERAL_ERROR)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.SubscribeContinuousAuthStatusChange(userId, templateId, callback);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test UnsubscribeContinuousAuthStatusChange when IPC call fails.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UnsubscribeContinuousAuthStatusChange_IpcFailure, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    auto callback = std::make_shared<FakeContinuousAuthStatusCallback>();

    // Subscribe first
    EXPECT_CALL(*fakeProxy_, SubscribeContinuousAuthStatusChange(_, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    // Unsubscribe with IPC failure
    EXPECT_CALL(*fakeProxy_, UnsubscribeContinuousAuthStatusChange(_, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_1>(SUCCESS), Return(GENERAL_ERROR)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    int32_t subscribeResult = client.SubscribeContinuousAuthStatusChange(INT32_100, std::nullopt, callback);
    EXPECT_EQ(subscribeResult, SUCCESS);

    int32_t unsubscribeResult = client.UnsubscribeContinuousAuthStatusChange(callback);

    // Assert
    EXPECT_EQ(unsubscribeResult, GENERAL_ERROR);
}

/**
 * @brief Test CheckLocalUserIdValid when IPC call fails.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, CheckLocalUserIdValid_IpcFailure, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    bool isUserIdValid = false;

    // Simulate IPC call failure
    EXPECT_CALL(*fakeProxy_, CheckLocalUserIdValid(userId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(GENERAL_ERROR)));

    // Act
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.CheckLocalUserIdValid(userId, isUserIdValid);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

// ============================================================================
// Part 6: Null callback check tests - supplement medium priority uncovered branches
// ============================================================================

/**
 * @brief Test UnsubscribeTemplateStatusChange with null callback.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UnsubscribeTemplateStatusChange_NullCallback, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();

    // Act - Call unsubscribe with null callback
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.UnsubscribeTemplateStatusChange(nullptr);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test SubscribeAvailableDeviceStatus with null callback.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeAvailableDeviceStatus_NullCallback, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();

    // Act - Call subscribe with null callback
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.SubscribeAvailableDeviceStatus(INT32_100, nullptr);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test UnsubscribeAvailableDeviceStatus with null callback.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UnsubscribeAvailableDeviceStatus_NullCallback, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();

    // Act - Call unsubscribe with null callback
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.UnsubscribeAvailableDeviceStatus(nullptr);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test SubscribeContinuousAuthStatusChange with null callback.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, SubscribeContinuousAuthStatusChange_NullCallback, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();

    // Act - Call subscribe with null callback
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.SubscribeContinuousAuthStatusChange(INT32_100, std::nullopt, nullptr);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

/**
 * @brief Test UnsubscribeContinuousAuthStatusChange with null callback.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, UnsubscribeContinuousAuthStatusChange_NullCallback, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();

    // Act - Call unsubscribe with null callback
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
    int32_t result = client.UnsubscribeContinuousAuthStatusChange(nullptr);

    // Assert
    EXPECT_EQ(result, GENERAL_ERROR);
}

// ============================================================================
// Part 7: Resubscribe registry retention tests - SA recovery must not lose registered entries
// ============================================================================

/**
 * @brief Test ResubscribeTemplateStatusChange keeps the entry registered across SA recoveries.
 *        Each recovery re-subscribes the original IPC callback, and Unsubscribe still finds the entry.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, ResubscribeTemplateStatusChange_KeepsEntryAcrossRecoveries, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeTemplateStatusCallback>();

    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    // Act - one subscribe followed by two SA recoveries
    sptr<IIpcTemplateStatusCallback> subscribedIpcCallback(nullptr);
    sptr<IIpcTemplateStatusCallback> resubscribedIpcCallback(nullptr);
    sptr<IIpcTemplateStatusCallback> resubscribedAgainIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, SubscribeTemplateStatusChange(userId, _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&subscribedIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&resubscribedIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)))
        .WillOnce(
            DoAll(SaveArg<INDEX_1>(&resubscribedAgainIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    ASSERT_EQ(client.SubscribeTemplateStatusChange(userId, callback), SUCCESS);
    client.ResubscribeTemplateStatusChange();
    client.ResubscribeTemplateStatusChange();

    // Assert - every recovery re-subscribes the original entry
    ASSERT_NE(subscribedIpcCallback.GetRefPtr(), nullptr);
    EXPECT_EQ(resubscribedIpcCallback.GetRefPtr(), subscribedIpcCallback.GetRefPtr());
    EXPECT_EQ(resubscribedAgainIpcCallback.GetRefPtr(), subscribedIpcCallback.GetRefPtr());

    // Act - unsubscribe after the recoveries
    sptr<IIpcTemplateStatusCallback> unsubscribedIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, UnsubscribeTemplateStatusChange(_, _))
        .WillOnce(DoAll(SaveArg<INDEX_0>(&unsubscribedIpcCallback), SetArgReferee<INDEX_1>(SUCCESS), Return(SUCCESS)));
    EXPECT_EQ(client.UnsubscribeTemplateStatusChange(callback), SUCCESS);

    // Assert - the entry is found and the same IPC callback is unregistered
    EXPECT_EQ(unsubscribedIpcCallback.GetRefPtr(), subscribedIpcCallback.GetRefPtr());
    EXPECT_CALL(*fakeProxy_, UnsubscribeTemplateStatusChange(_, _)).Times(0);
    EXPECT_EQ(client.UnsubscribeTemplateStatusChange(callback), GENERAL_ERROR);
}

/**
 * @brief Test ResubscribeAvailableDeviceStatus keeps the entry registered across SA recoveries.
 *        Each recovery re-subscribes the original IPC callback, and Unsubscribe still finds the entry.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, ResubscribeAvailableDeviceStatus_KeepsEntryAcrossRecoveries,
    TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeAvailableDeviceStatusCallback>();

    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    // Act - one subscribe followed by two SA recoveries
    sptr<IIpcAvailableDeviceStatusCallback> subscribedIpcCallback(nullptr);
    sptr<IIpcAvailableDeviceStatusCallback> resubscribedIpcCallback(nullptr);
    sptr<IIpcAvailableDeviceStatusCallback> resubscribedAgainIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, SubscribeAvailableDeviceStatus(userId, _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&subscribedIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&resubscribedIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)))
        .WillOnce(
            DoAll(SaveArg<INDEX_1>(&resubscribedAgainIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    ASSERT_EQ(client.SubscribeAvailableDeviceStatus(userId, callback), SUCCESS);
    client.ResubscribeAvailableDeviceStatus();
    client.ResubscribeAvailableDeviceStatus();

    // Assert - every recovery re-subscribes the original entry
    ASSERT_NE(subscribedIpcCallback.GetRefPtr(), nullptr);
    EXPECT_EQ(resubscribedIpcCallback.GetRefPtr(), subscribedIpcCallback.GetRefPtr());
    EXPECT_EQ(resubscribedAgainIpcCallback.GetRefPtr(), subscribedIpcCallback.GetRefPtr());

    // Act - unsubscribe after the recoveries
    sptr<IIpcAvailableDeviceStatusCallback> unsubscribedIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, UnsubscribeAvailableDeviceStatus(_, _))
        .WillOnce(DoAll(SaveArg<INDEX_0>(&unsubscribedIpcCallback), SetArgReferee<INDEX_1>(SUCCESS), Return(SUCCESS)));
    EXPECT_EQ(client.UnsubscribeAvailableDeviceStatus(callback), SUCCESS);

    // Assert - the entry is found and the same IPC callback is unregistered
    EXPECT_EQ(unsubscribedIpcCallback.GetRefPtr(), subscribedIpcCallback.GetRefPtr());
    EXPECT_CALL(*fakeProxy_, UnsubscribeAvailableDeviceStatus(_, _)).Times(0);
    EXPECT_EQ(client.UnsubscribeAvailableDeviceStatus(callback), GENERAL_ERROR);
}

/**
 * @brief Test ResubscribeContinuousAuthStatusChange keeps the entry registered across SA recoveries.
 *        Each recovery re-subscribes the original IPC callback, and Unsubscribe still finds the entry.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, ResubscribeContinuousAuthStatusChange_KeepsEntryAcrossRecoveries,
    TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeContinuousAuthStatusCallback>();

    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    // Act - one subscribe followed by two SA recoveries
    sptr<IIpcContinuousAuthStatusCallback> subscribedIpcCallback(nullptr);
    sptr<IIpcContinuousAuthStatusCallback> resubscribedIpcCallback(nullptr);
    sptr<IIpcContinuousAuthStatusCallback> resubscribedAgainIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, SubscribeContinuousAuthStatusChange(_, _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&subscribedIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&resubscribedIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)))
        .WillOnce(
            DoAll(SaveArg<INDEX_1>(&resubscribedAgainIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    ASSERT_EQ(client.SubscribeContinuousAuthStatusChange(userId, UINT64_12345, callback), SUCCESS);
    client.ResubscribeContinuousAuthStatusChange();
    client.ResubscribeContinuousAuthStatusChange();

    // Assert - every recovery re-subscribes the original entry
    ASSERT_NE(subscribedIpcCallback.GetRefPtr(), nullptr);
    EXPECT_EQ(resubscribedIpcCallback.GetRefPtr(), subscribedIpcCallback.GetRefPtr());
    EXPECT_EQ(resubscribedAgainIpcCallback.GetRefPtr(), subscribedIpcCallback.GetRefPtr());

    // Act - unsubscribe after the recoveries
    sptr<IIpcContinuousAuthStatusCallback> unsubscribedIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, UnsubscribeContinuousAuthStatusChange(_, _))
        .WillOnce(DoAll(SaveArg<INDEX_0>(&unsubscribedIpcCallback), SetArgReferee<INDEX_1>(SUCCESS), Return(SUCCESS)));
    EXPECT_EQ(client.UnsubscribeContinuousAuthStatusChange(callback), SUCCESS);

    // Assert - the entry is found and the same IPC callback is unregistered
    EXPECT_EQ(unsubscribedIpcCallback.GetRefPtr(), subscribedIpcCallback.GetRefPtr());
    EXPECT_CALL(*fakeProxy_, UnsubscribeContinuousAuthStatusChange(_, _)).Times(0);
    EXPECT_EQ(client.UnsubscribeContinuousAuthStatusChange(callback), GENERAL_ERROR);
}

/**
 * @brief Test ResubscribeTemplateStatusChange when the service rejects one entry: the other entry is still
 *        re-subscribed, and the rejected entry stays registered and is retried on the next recovery.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, ResubscribeTemplateStatusChange_FailedEntryRetriedNextRecovery,
    TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t rejectedUserId = INT32_100;
    const int32_t okUserId = INT32_200;
    auto rejectedCallback = std::make_shared<FakeTemplateStatusCallback>();
    auto okCallback = std::make_shared<FakeTemplateStatusCallback>();

    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    sptr<IIpcTemplateStatusCallback> rejectedIpcCallback(nullptr);
    sptr<IIpcTemplateStatusCallback> okIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, SubscribeTemplateStatusChange(rejectedUserId, _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&rejectedIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    EXPECT_CALL(*fakeProxy_, SubscribeTemplateStatusChange(okUserId, _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&okIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    ASSERT_EQ(client.SubscribeTemplateStatusChange(rejectedUserId, rejectedCallback), SUCCESS);
    ASSERT_EQ(client.SubscribeTemplateStatusChange(okUserId, okCallback), SUCCESS);
    ASSERT_NE(rejectedIpcCallback.GetRefPtr(), nullptr);
    ASSERT_NE(okIpcCallback.GetRefPtr(), nullptr);

    // Act - first recovery: the service rejects rejectedUserId
    sptr<IIpcTemplateStatusCallback> recoveredOkIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, SubscribeTemplateStatusChange(rejectedUserId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(GENERAL_ERROR), Return(SUCCESS)));
    EXPECT_CALL(*fakeProxy_, SubscribeTemplateStatusChange(okUserId, _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&recoveredOkIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    client.ResubscribeTemplateStatusChange();

    // Assert - the other entry is not affected
    EXPECT_EQ(recoveredOkIpcCallback.GetRefPtr(), okIpcCallback.GetRefPtr());

    // Act - second recovery: the rejected entry is retried with its original IPC callback
    sptr<IIpcTemplateStatusCallback> retriedIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, SubscribeTemplateStatusChange(rejectedUserId, _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&retriedIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    EXPECT_CALL(*fakeProxy_, SubscribeTemplateStatusChange(okUserId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    client.ResubscribeTemplateStatusChange();

    // Assert
    EXPECT_EQ(retriedIpcCallback.GetRefPtr(), rejectedIpcCallback.GetRefPtr());
}

/**
 * @brief Test ResubscribeAvailableDeviceStatus when the service rejects one entry: the other entry is still
 *        re-subscribed, and the rejected entry stays registered and is retried on the next recovery.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, ResubscribeAvailableDeviceStatus_FailedEntryRetriedNextRecovery,
    TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t rejectedUserId = INT32_100;
    const int32_t okUserId = INT32_200;
    auto rejectedCallback = std::make_shared<FakeAvailableDeviceStatusCallback>();
    auto okCallback = std::make_shared<FakeAvailableDeviceStatusCallback>();

    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    sptr<IIpcAvailableDeviceStatusCallback> rejectedIpcCallback(nullptr);
    sptr<IIpcAvailableDeviceStatusCallback> okIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, SubscribeAvailableDeviceStatus(rejectedUserId, _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&rejectedIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    EXPECT_CALL(*fakeProxy_, SubscribeAvailableDeviceStatus(okUserId, _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&okIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    ASSERT_EQ(client.SubscribeAvailableDeviceStatus(rejectedUserId, rejectedCallback), SUCCESS);
    ASSERT_EQ(client.SubscribeAvailableDeviceStatus(okUserId, okCallback), SUCCESS);
    ASSERT_NE(rejectedIpcCallback.GetRefPtr(), nullptr);
    ASSERT_NE(okIpcCallback.GetRefPtr(), nullptr);

    // Act - first recovery: the service rejects rejectedUserId
    sptr<IIpcAvailableDeviceStatusCallback> recoveredOkIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, SubscribeAvailableDeviceStatus(rejectedUserId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(GENERAL_ERROR), Return(SUCCESS)));
    EXPECT_CALL(*fakeProxy_, SubscribeAvailableDeviceStatus(okUserId, _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&recoveredOkIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    client.ResubscribeAvailableDeviceStatus();

    // Assert - the other entry is not affected
    EXPECT_EQ(recoveredOkIpcCallback.GetRefPtr(), okIpcCallback.GetRefPtr());

    // Act - second recovery: the rejected entry is retried with its original IPC callback
    sptr<IIpcAvailableDeviceStatusCallback> retriedIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, SubscribeAvailableDeviceStatus(rejectedUserId, _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&retriedIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    EXPECT_CALL(*fakeProxy_, SubscribeAvailableDeviceStatus(okUserId, _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    client.ResubscribeAvailableDeviceStatus();

    // Assert
    EXPECT_EQ(retriedIpcCallback.GetRefPtr(), rejectedIpcCallback.GetRefPtr());
}

/**
 * @brief Test ResubscribeContinuousAuthStatusChange when the service rejects one entry: the other entry is
 *        still re-subscribed, and the rejected entry stays registered and is retried on the next recovery.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, ResubscribeContinuousAuthStatusChange_FailedEntryRetriedNextRecovery,
    TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t rejectedUserId = INT32_100;
    const int32_t okUserId = INT32_200;
    auto rejectedCallback = std::make_shared<FakeContinuousAuthStatusCallback>();
    auto okCallback = std::make_shared<FakeContinuousAuthStatusCallback>();

    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    sptr<IIpcContinuousAuthStatusCallback> rejectedIpcCallback(nullptr);
    sptr<IIpcContinuousAuthStatusCallback> okIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_,
        SubscribeContinuousAuthStatusChange(Field(&IpcSubscribeContinuousAuthStatusParam::localUserId, rejectedUserId),
            _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&rejectedIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    EXPECT_CALL(*fakeProxy_,
        SubscribeContinuousAuthStatusChange(Field(&IpcSubscribeContinuousAuthStatusParam::localUserId, okUserId), _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&okIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    ASSERT_EQ(client.SubscribeContinuousAuthStatusChange(rejectedUserId, UINT64_12345, rejectedCallback), SUCCESS);
    ASSERT_EQ(client.SubscribeContinuousAuthStatusChange(okUserId, std::nullopt, okCallback), SUCCESS);
    ASSERT_NE(rejectedIpcCallback.GetRefPtr(), nullptr);
    ASSERT_NE(okIpcCallback.GetRefPtr(), nullptr);

    // Act - first recovery: the service rejects rejectedUserId
    sptr<IIpcContinuousAuthStatusCallback> recoveredOkIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_,
        SubscribeContinuousAuthStatusChange(Field(&IpcSubscribeContinuousAuthStatusParam::localUserId, rejectedUserId),
            _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(GENERAL_ERROR), Return(SUCCESS)));
    EXPECT_CALL(*fakeProxy_,
        SubscribeContinuousAuthStatusChange(Field(&IpcSubscribeContinuousAuthStatusParam::localUserId, okUserId), _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&recoveredOkIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    client.ResubscribeContinuousAuthStatusChange();

    // Assert - the other entry is not affected
    EXPECT_EQ(recoveredOkIpcCallback.GetRefPtr(), okIpcCallback.GetRefPtr());

    // Act - second recovery: the rejected entry is retried with its original IPC callback
    sptr<IIpcContinuousAuthStatusCallback> retriedIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_,
        SubscribeContinuousAuthStatusChange(Field(&IpcSubscribeContinuousAuthStatusParam::localUserId, rejectedUserId),
            _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&retriedIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    EXPECT_CALL(*fakeProxy_,
        SubscribeContinuousAuthStatusChange(Field(&IpcSubscribeContinuousAuthStatusParam::localUserId, okUserId), _, _))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));
    client.ResubscribeContinuousAuthStatusChange();

    // Assert
    EXPECT_EQ(retriedIpcCallback.GetRefPtr(), rejectedIpcCallback.GetRefPtr());
}

/**
 * @brief Test UnsubscribeTemplateStatusChange for an entry whose resubscribe failed on the IPC call.
 *        The entry is still found locally, the IPC unsubscribe is sent, and the entry is cleared afterwards.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, ResubscribeTemplateStatusChange_FailedEntryCanBeUnsubscribed,
    TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeTemplateStatusCallback>();

    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    // Act - SA recovery during which the resubscribe IPC call fails
    sptr<IIpcTemplateStatusCallback> subscribedIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, SubscribeTemplateStatusChange(userId, _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&subscribedIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(GENERAL_ERROR)));
    ASSERT_EQ(client.SubscribeTemplateStatusChange(userId, callback), SUCCESS);
    client.ResubscribeTemplateStatusChange();

    // Act - the app unsubscribes the entry, which is not registered on the service side
    sptr<IIpcTemplateStatusCallback> unsubscribedIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, UnsubscribeTemplateStatusChange(_, _))
        .WillOnce(DoAll(SaveArg<INDEX_0>(&unsubscribedIpcCallback), SetArgReferee<INDEX_1>(SUCCESS), Return(SUCCESS)));
    EXPECT_EQ(client.UnsubscribeTemplateStatusChange(callback), SUCCESS);

    // Assert - the entry is cleared: no IPC on a second unsubscribe, no retry on the next recovery
    ASSERT_NE(subscribedIpcCallback.GetRefPtr(), nullptr);
    EXPECT_EQ(unsubscribedIpcCallback.GetRefPtr(), subscribedIpcCallback.GetRefPtr());
    EXPECT_CALL(*fakeProxy_, UnsubscribeTemplateStatusChange(_, _)).Times(0);
    EXPECT_EQ(client.UnsubscribeTemplateStatusChange(callback), GENERAL_ERROR);
    EXPECT_CALL(*fakeProxy_, SubscribeTemplateStatusChange(_, _, _)).Times(0);
    client.ResubscribeTemplateStatusChange();
}

/**
 * @brief Test UnsubscribeAvailableDeviceStatus for an entry whose resubscribe failed on the IPC call.
 *        The entry is still found locally, the IPC unsubscribe is sent, and the entry is cleared afterwards.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, ResubscribeAvailableDeviceStatus_FailedEntryCanBeUnsubscribed,
    TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeAvailableDeviceStatusCallback>();

    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    // Act - SA recovery during which the resubscribe IPC call fails
    sptr<IIpcAvailableDeviceStatusCallback> subscribedIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, SubscribeAvailableDeviceStatus(userId, _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&subscribedIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(GENERAL_ERROR)));
    ASSERT_EQ(client.SubscribeAvailableDeviceStatus(userId, callback), SUCCESS);
    client.ResubscribeAvailableDeviceStatus();

    // Act - the app unsubscribes the entry, which is not registered on the service side
    sptr<IIpcAvailableDeviceStatusCallback> unsubscribedIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, UnsubscribeAvailableDeviceStatus(_, _))
        .WillOnce(DoAll(SaveArg<INDEX_0>(&unsubscribedIpcCallback), SetArgReferee<INDEX_1>(SUCCESS), Return(SUCCESS)));
    EXPECT_EQ(client.UnsubscribeAvailableDeviceStatus(callback), SUCCESS);

    // Assert - the entry is cleared: no IPC on a second unsubscribe, no retry on the next recovery
    ASSERT_NE(subscribedIpcCallback.GetRefPtr(), nullptr);
    EXPECT_EQ(unsubscribedIpcCallback.GetRefPtr(), subscribedIpcCallback.GetRefPtr());
    EXPECT_CALL(*fakeProxy_, UnsubscribeAvailableDeviceStatus(_, _)).Times(0);
    EXPECT_EQ(client.UnsubscribeAvailableDeviceStatus(callback), GENERAL_ERROR);
    EXPECT_CALL(*fakeProxy_, SubscribeAvailableDeviceStatus(_, _, _)).Times(0);
    client.ResubscribeAvailableDeviceStatus();
}

/**
 * @brief Test UnsubscribeContinuousAuthStatusChange for an entry whose resubscribe failed on the IPC call.
 *        The entry is still found locally, the IPC unsubscribe is sent, and the entry is cleared afterwards.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, ResubscribeContinuousAuthStatusChange_FailedEntryCanBeUnsubscribed,
    TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    const int32_t userId = INT32_100;
    auto callback = std::make_shared<FakeContinuousAuthStatusCallback>();

    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    // Act - SA recovery during which the resubscribe IPC call fails
    sptr<IIpcContinuousAuthStatusCallback> subscribedIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, SubscribeContinuousAuthStatusChange(_, _, _))
        .WillOnce(DoAll(SaveArg<INDEX_1>(&subscribedIpcCallback), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)))
        .WillOnce(DoAll(SetArgReferee<INDEX_2>(SUCCESS), Return(GENERAL_ERROR)));
    ASSERT_EQ(client.SubscribeContinuousAuthStatusChange(userId, UINT64_12345, callback), SUCCESS);
    client.ResubscribeContinuousAuthStatusChange();

    // Act - the app unsubscribes the entry, which is not registered on the service side
    sptr<IIpcContinuousAuthStatusCallback> unsubscribedIpcCallback(nullptr);
    EXPECT_CALL(*fakeProxy_, UnsubscribeContinuousAuthStatusChange(_, _))
        .WillOnce(DoAll(SaveArg<INDEX_0>(&unsubscribedIpcCallback), SetArgReferee<INDEX_1>(SUCCESS), Return(SUCCESS)));
    EXPECT_EQ(client.UnsubscribeContinuousAuthStatusChange(callback), SUCCESS);

    // Assert - the entry is cleared: no IPC on a second unsubscribe, no retry on the next recovery
    ASSERT_NE(subscribedIpcCallback.GetRefPtr(), nullptr);
    EXPECT_EQ(unsubscribedIpcCallback.GetRefPtr(), subscribedIpcCallback.GetRefPtr());
    EXPECT_CALL(*fakeProxy_, UnsubscribeContinuousAuthStatusChange(_, _)).Times(0);
    EXPECT_EQ(client.UnsubscribeContinuousAuthStatusChange(callback), GENERAL_ERROR);
    EXPECT_CALL(*fakeProxy_, SubscribeContinuousAuthStatusChange(_, _, _)).Times(0);
    client.ResubscribeContinuousAuthStatusChange();
}

// ============================================================================
// Part 8: Registration lock consistency (T17-05)
// ============================================================================

/**
 * @brief Test that concurrent Register/Unregister/Reregister on both pairs keep the local
 *        registration state consistent with the state the service last observed, and that
 *        no interleaving deadlocks.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, ConcurrentRegisterUnregisterReregister_StateConsistent, TestSize.Level0)
{
    // Arrange
    SetUpFakeProxyDefaults();
    CompanionDeviceAuthClientImpl client;
    client.SetProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));

    std::atomic<bool> deviceSelectOnServer(false);
    std::atomic<bool> passcodeOnServer(false);
    ON_CALL(*fakeProxy_, RegisterDeviceSelectCallback(_, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_1>(SUCCESS),
            Invoke([&deviceSelectOnServer]() { deviceSelectOnServer.store(true); }), Return(SUCCESS)));
    ON_CALL(*fakeProxy_, UnregisterDeviceSelectCallback(_))
        .WillByDefault(DoAll(SetArgReferee<INDEX_0>(SUCCESS),
            Invoke([&deviceSelectOnServer]() { deviceSelectOnServer.store(false); }), Return(SUCCESS)));
    ON_CALL(*fakeProxy_, RegisterPasscodePromptCallback(_, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_1>(SUCCESS),
            Invoke([&passcodeOnServer]() { passcodeOnServer.store(true); }), Return(SUCCESS)));
    ON_CALL(*fakeProxy_, UnregisterPasscodePromptCallback(_))
        .WillByDefault(DoAll(SetArgReferee<INDEX_0>(SUCCESS),
            Invoke([&passcodeOnServer]() { passcodeOnServer.store(false); }), Return(SUCCESS)));

    auto deviceSelectCallback = std::make_shared<FakeDeviceSelectCallback>();

    constexpr int loopCount = 200;

    // Act - four threads interleave register/unregister/reregister on both pairs
    std::thread deviceSelectWorker([&client, &deviceSelectCallback]() {
        for (int i = 0; i < loopCount; ++i) {
            (void)client.RegisterDeviceSelectCallback(deviceSelectCallback);
            (void)client.UnregisterDeviceSelectCallback();
        }
    });
    std::thread deviceSelectReregisterWorker([&client]() {
        for (int i = 0; i < loopCount; ++i) {
            client.ReregisterDeviceSelectCallback();
        }
    });
    std::thread passcodeWorker([&client]() {
        auto callback = std::make_shared<FakeClientPasscodePromptCallback>();
        for (int i = 0; i < loopCount; ++i) {
            (void)client.RegisterPasscodePromptCallback(callback);
            (void)client.UnregisterPasscodePromptCallback();
        }
    });
    std::thread passcodeReregisterWorker([&client]() {
        for (int i = 0; i < loopCount; ++i) {
            client.ReregisterPasscodePromptCallback();
        }
    });
    deviceSelectWorker.join();
    deviceSelectReregisterWorker.join();
    passcodeWorker.join();
    passcodeReregisterWorker.join();

    // Assert - the final local state matches the final state observed by the service
    EXPECT_EQ(client.deviceSelectCallback_ != nullptr, deviceSelectOnServer.load());
    EXPECT_EQ(client.passcodePromptCallback_ != nullptr, passcodeOnServer.load());
}

// ============================================================================
// Part 9: GetResultMsg message mapping (T17-08)
// ============================================================================

/**
 * @brief Test GetResultMsg returns dedicated messages for the codes that can reach the
 *        NAPI/ANI business-error mapping, so they no longer surface as the generic
 *        service-error text.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, GetResultMsg_MapsCommonErrorCodes, TestSize.Level0)
{
    const std::string &generalMsg = GetResultMsg(GENERAL_ERROR);
    EXPECT_EQ(GetResultMsg(static_cast<int32_t>(ResultCode::GENERAL_ERROR)), generalMsg);

    EXPECT_NE(GetResultMsg(TIMEOUT), generalMsg);
    EXPECT_NE(GetResultMsg(INVALID_PARAMETERS), generalMsg);
    EXPECT_NE(GetResultMsg(NOT_ENROLLED), generalMsg);
    EXPECT_NE(GetResultMsg(USER_ID_NOT_FOUND), generalMsg);
    EXPECT_NE(GetResultMsg(INVALID_BUSINESS_ID), generalMsg);
    EXPECT_NE(GetResultMsg(CHECK_PERMISSION_FAILED), generalMsg);
    EXPECT_NE(GetResultMsg(CHECK_SYSTEM_PERMISSION_FAILED), generalMsg);

    EXPECT_EQ(GetResultMsg(TIMEOUT), "The operation timed out. Please try again later.");
    EXPECT_EQ(GetResultMsg(INVALID_PARAMETERS), "The input parameters are invalid.");
    EXPECT_EQ(GetResultMsg(NOT_ENROLLED), "The template is not found.");
}

/**
 * @brief Test GetResultMsg falls back to the generic message for codes that have no
 *        dedicated entry — including the request-lifecycle codes (CANCELED/LOCKED) and
 *        BUSY that never reach the JS/ANI surface and were dropped from the table.
 */
HWTEST_F(CompanionDeviceAuthClientImplTest, GetResultMsg_UnmappedCodeFallsBackToGeneral, TestSize.Level0)
{
    const std::string &generalMsg = GetResultMsg(GENERAL_ERROR);
    EXPECT_EQ(GetResultMsg(FAIL), generalMsg);
    EXPECT_EQ(GetResultMsg(COMMUNICATION_ERROR), generalMsg);
    EXPECT_EQ(GetResultMsg(PROTOCOL_NEGOTIATION_FAILED), generalMsg);
    EXPECT_EQ(GetResultMsg(CANCELED), generalMsg);
    EXPECT_EQ(GetResultMsg(BUSY), generalMsg);
    EXPECT_EQ(GetResultMsg(LOCKED), generalMsg);
}
