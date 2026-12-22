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

#include "ani_device_select_callback.h"

#include "taihe/runtime.hpp"

#include "cda_scope_guard.h"
#include "iam_check.h"
#include "iam_logger.h"

#include "binding_helper.h"
#include "common_defines.h"
#include "companion_device_auth_ani_helper.h"

#define LOG_TAG "CDA_ANI"
#define LOG_FILE_ID LOG_FILE_ANI_DEVICE_SELECT_CALLBACK

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
AniDeviceSelectCallback::AniDeviceSelectCallback()
{
}

AniDeviceSelectCallback::~AniDeviceSelectCallback()
{
}

void AniDeviceSelectCallback::OnDeviceSelect(int32_t selectPurpose,
    const std::shared_ptr<SetDeviceSelectResultCallback> &callback)
{
    IAM_LOGI("start");
    ENSURE_OR_RETURN(callback != nullptr);
    ClientDeviceSelectResult result;
    ClientDeviceSelectResult emptyResult;
    ScopeGuard scopeGuard([&callback, &emptyResult]() { ReportDeviceSelectResult(callback, emptyResult); });

    auto deviceSelectCallback = GetCallback();
    if (deviceSelectCallback == nullptr || !deviceSelectCallback->has_value()) {
        IAM_LOGE("deviceSelectCallback is null or not set");
        return;
    }
    {
        // Invoked from a binder thread; attach to the ArkTS VM before calling into ArkTS.
        ::taihe::env_guard guard;
        ENSURE_OR_RETURN(guard.get_env() != nullptr);

        companionDeviceAuth::DeviceSelectResult deviceSelectResult = (**deviceSelectCallback)(selectPurpose);
        taihe::array<companionDeviceAuth::DeviceKey> deviceKeys = deviceSelectResult.deviceKeys;
        ENSURE_OR_RETURN(deviceKeys.size() <= MAX_ARRAY_LENGTH);
        result.deviceKeys = {};
        for (auto &deviceKey : deviceKeys) {
            std::optional<ClientDeviceKey> clientDeviceKey =
                CompanionDeviceAuthAniHelper::ConvertAniDeviceKey(deviceKey);
            if (!clientDeviceKey.has_value()) {
                IAM_LOGE("fail to convert device key");
                return;
            }
            result.deviceKeys.push_back(*clientDeviceKey);
        }

        if (deviceSelectResult.selectionContext.has_value()) {
            auto &selectionContext = deviceSelectResult.selectionContext.value();
            ENSURE_OR_RETURN(selectionContext.size() <= MAX_ARRAY_LENGTH);
            result.selectionContext = std::vector<uint8_t>(selectionContext.begin(), selectionContext.end());
        }
    }

    scopeGuard.Cancel();
    ReportDeviceSelectResult(callback, result);
}

void AniDeviceSelectCallback::SetCallback(taihe::optional<DeviceSelectCallback> callback)
{
    IAM_LOGI("start");
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    callback_ = std::make_shared<taihe::optional<DeviceSelectCallback>>(callback);
    ENSURE_OR_RETURN(callback_ != nullptr);
}

DeviceSelectCallbackPtr AniDeviceSelectCallback::GetCallback()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    return callback_;
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS