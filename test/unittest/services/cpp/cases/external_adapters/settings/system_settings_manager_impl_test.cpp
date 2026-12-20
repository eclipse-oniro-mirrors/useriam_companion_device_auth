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
#include <string>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "ipc_object_stub.h"

#include "datashare_helper.h"
#include "mock_guard.h"

#include "system_settings_manager_impl.h"
#include "task_runner_manager.h"

using namespace testing;
using namespace testing::ext;

using OHOS::DataShare::ResetDataShareFake;
using OHOS::DataShare::SetQueryFailure;
using OHOS::DataShare::SetSettingsValue;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {

constexpr int32_t USER_ID = 0;
const std::string DISPLAY_DEVICE_NAME_KEY = "settings.general.display_device_name";

class FakeRemoteObject : public IPCObjectStub {
public:
    FakeRemoteObject() : IPCObjectStub(u"FakeRemoteObject")
    {
    }
    ~FakeRemoteObject() override = default;
};

class SystemSettingsManagerImplTest : public testing::Test {
protected:
    void SetUp() override
    {
        ResetDataShareFake();
    }

    void TearDown() override
    {
        ResetDataShareFake();
        remote_ = nullptr;
    }

    // cdaService_ is held as a weak ref inside the manager; the strong ref must outlive it.
    std::shared_ptr<SystemSettingsManagerImpl> CreateManager()
    {
        remote_ = sptr<IRemoteObject>(new (std::nothrow) FakeRemoteObject());
        EXPECT_NE(remote_, nullptr);
        auto manager = SystemSettingsManagerImpl::Create(remote_);
        EXPECT_NE(manager, nullptr);
        return manager;
    }

    sptr<IRemoteObject> remote_;
};

HWTEST_F(SystemSettingsManagerImplTest, Create_001, TestSize.Level0)
{
    MockGuard guard;

    auto manager = CreateManager();
    EXPECT_NE(manager, nullptr);
}

HWTEST_F(SystemSettingsManagerImplTest, RefreshCache_001, TestSize.Level0)
{
    MockGuard guard;

    SetSettingsValue(USER_ID, DISPLAY_DEVICE_NAME_KEY, "old-value");
    auto manager = CreateManager();
    ASSERT_NE(manager, nullptr);

    // First registration refreshes the cache with the configured value.
    EXPECT_EQ(manager->GetSettingsValue(SettingKey::DisplayDeviceName), "old-value");

    // Query failure keeps the previously cached value instead of overwriting with empty.
    SetQueryFailure(USER_ID, DISPLAY_DEVICE_NAME_KEY, true);
    manager->OnSettingChanged(SettingKey::DisplayDeviceName);
    EXPECT_EQ(manager->GetSettingsValue(SettingKey::DisplayDeviceName), "old-value");
}

HWTEST_F(SystemSettingsManagerImplTest, RefreshCache_002, TestSize.Level0)
{
    MockGuard guard;

    SetSettingsValue(USER_ID, DISPLAY_DEVICE_NAME_KEY, "old-value");
    auto manager = CreateManager();
    ASSERT_NE(manager, nullptr);
    EXPECT_EQ(manager->GetSettingsValue(SettingKey::DisplayDeviceName), "old-value");

    // READY with a failed query keeps the old cache.
    SetQueryFailure(USER_ID, DISPLAY_DEVICE_NAME_KEY, true);
    manager->OnDataShareReady();
    EXPECT_EQ(manager->GetSettingsValue(SettingKey::DisplayDeviceName), "old-value");

    // READY with a recovering query refreshes registered keys.
    SetSettingsValue(USER_ID, DISPLAY_DEVICE_NAME_KEY, "new-value");
    SetQueryFailure(USER_ID, DISPLAY_DEVICE_NAME_KEY, false);
    manager->OnDataShareReady();
    TaskRunnerManager::GetInstance().ExecuteAll();
    EXPECT_EQ(manager->GetSettingsValue(SettingKey::DisplayDeviceName), "new-value");
}

HWTEST_F(SystemSettingsManagerImplTest, RefreshCache_003, TestSize.Level0)
{
    MockGuard guard;

    SetSettingsValue(USER_ID, DISPLAY_DEVICE_NAME_KEY, "old-value");
    auto manager = CreateManager();
    ASSERT_NE(manager, nullptr);
    EXPECT_EQ(manager->GetSettingsValue(SettingKey::DisplayDeviceName), "old-value");

    // A successful query reporting "not configured" (count == 0) legally overwrites the cache with empty.
    ResetDataShareFake();
    manager->OnSettingChanged(SettingKey::DisplayDeviceName);
    EXPECT_EQ(manager->GetSettingsValue(SettingKey::DisplayDeviceName), "");
}
} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
