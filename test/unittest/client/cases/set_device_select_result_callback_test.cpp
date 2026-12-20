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

#include <memory>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "set_device_select_result_callback.h"

#include "common_defines.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::UserIam::CompanionDeviceAuth;

namespace {
constexpr int32_t INT32_0 = 0;
constexpr int32_t INT32_11 = 11;
constexpr int32_t INT32_22 = 22;
} // namespace

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
/**
 * @brief Fake IIpcSetDeviceSelectResultCallback whose IPC result code is configurable.
 */
class FakeSetDeviceSelectResultCallback : public IIpcSetDeviceSelectResultCallback {
public:
    ~FakeSetDeviceSelectResultCallback() override = default;

    MOCK_METHOD(ErrCode, OnSetDeviceSelectResult, (const IpcDeviceSelectResult &deviceSelectResult), (override));

    sptr<IRemoteObject> AsObject() override
    {
        return nullptr;
    }
};
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

class SetDeviceSelectResultCallbackTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();

    void SetUp() override;
    void TearDown() override;
};

void SetDeviceSelectResultCallbackTest::SetUpTestCase()
{
}

void SetDeviceSelectResultCallbackTest::TearDownTestCase()
{
}

void SetDeviceSelectResultCallbackTest::SetUp()
{
}

void SetDeviceSelectResultCallbackTest::TearDown()
{
}

/**
 * @brief Test OnSetDeviceSelectResult returns SUCCESS when the IPC call returns ERR_OK,
 *        and forwards the converted device keys and selection context.
 */
HWTEST_F(SetDeviceSelectResultCallbackTest, OnSetDeviceSelectResult_IpcOk, TestSize.Level0)
{
    auto ipcCallback = new (std::nothrow) FakeSetDeviceSelectResultCallback();
    ASSERT_NE(ipcCallback, nullptr);

    ClientDeviceSelectResult result;
    ClientDeviceKey key;
    key.deviceIdType = INT32_11;
    key.deviceId = "device-id";
    key.deviceUserId = INT32_22;
    key.deviceSubProfileId = INT32_0;
    result.deviceKeys.push_back(key);
    result.selectionContext = std::vector<uint8_t> { 1, 2, 3 };

    IpcDeviceSelectResult forwarded;
    EXPECT_CALL(*ipcCallback, OnSetDeviceSelectResult(_)).WillOnce(DoAll(SaveArg<0>(&forwarded), Return(ERR_OK)));

    sptr<IIpcSetDeviceSelectResultCallback> ipcCallbackSptr(ipcCallback);
    SetDeviceSelectResultCallback callback(ipcCallbackSptr);
    int32_t ret = callback.OnSetDeviceSelectResult(result);

    EXPECT_EQ(ret, SUCCESS);
    ASSERT_EQ(forwarded.deviceKeys.size(), 1u);
    EXPECT_EQ(forwarded.deviceKeys[0].deviceIdType, INT32_11);
    EXPECT_EQ(forwarded.deviceKeys[0].deviceId, "device-id");
    EXPECT_EQ(forwarded.deviceKeys[0].deviceUserId, INT32_22);
    EXPECT_EQ(forwarded.deviceKeys[0].deviceSubProfileId, INT32_0);
    EXPECT_TRUE(forwarded.hasSelectionContext);
    ASSERT_EQ(forwarded.selectionContext.size(), 3u);
    EXPECT_EQ(forwarded.selectionContext[0], 1);
}

/**
 * @brief Test OnSetDeviceSelectResult maps a non-OK IPC result to GENERAL_ERROR.
 */
HWTEST_F(SetDeviceSelectResultCallbackTest, OnSetDeviceSelectResult_IpcInvalidValue, TestSize.Level0)
{
    auto ipcCallback = new (std::nothrow) FakeSetDeviceSelectResultCallback();
    ASSERT_NE(ipcCallback, nullptr);

    ClientDeviceSelectResult result;
    EXPECT_CALL(*ipcCallback, OnSetDeviceSelectResult(_)).WillOnce(Return(ERR_INVALID_VALUE));

    sptr<IIpcSetDeviceSelectResultCallback> ipcCallbackSptr(ipcCallback);
    SetDeviceSelectResultCallback callback(ipcCallbackSptr);
    int32_t ret = callback.OnSetDeviceSelectResult(result);

    EXPECT_EQ(ret, GENERAL_ERROR);
}

/**
 * @brief Test OnSetDeviceSelectResult without a selection context.
 */
HWTEST_F(SetDeviceSelectResultCallbackTest, OnSetDeviceSelectResult_NoSelectionContext, TestSize.Level0)
{
    auto ipcCallback = new (std::nothrow) FakeSetDeviceSelectResultCallback();
    ASSERT_NE(ipcCallback, nullptr);

    ClientDeviceSelectResult result;
    IpcDeviceSelectResult forwarded;
    forwarded.hasSelectionContext = true;
    forwarded.selectionContext = { 9 };
    EXPECT_CALL(*ipcCallback, OnSetDeviceSelectResult(_)).WillOnce(DoAll(SaveArg<0>(&forwarded), Return(ERR_OK)));

    sptr<IIpcSetDeviceSelectResultCallback> ipcCallbackSptr(ipcCallback);
    SetDeviceSelectResultCallback callback(ipcCallbackSptr);
    int32_t ret = callback.OnSetDeviceSelectResult(result);

    EXPECT_EQ(ret, SUCCESS);
    EXPECT_FALSE(forwarded.hasSelectionContext);
    EXPECT_TRUE(forwarded.selectionContext.empty());
}

/**
 * @brief Test OnSetDeviceSelectResult with a null inner callback.
 */
HWTEST_F(SetDeviceSelectResultCallbackTest, OnSetDeviceSelectResult_NullCallback, TestSize.Level0)
{
    ClientDeviceSelectResult result;

    sptr<IIpcSetDeviceSelectResultCallback> nullCallback(nullptr);
    SetDeviceSelectResultCallback callback(nullCallback);
    int32_t ret = callback.OnSetDeviceSelectResult(result);

    EXPECT_EQ(ret, GENERAL_ERROR);
}
