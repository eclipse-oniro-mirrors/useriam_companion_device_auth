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

#ifndef COMPANION_DEVICE_AUTH_BINDING_HELPER_H
#define COMPANION_DEVICE_AUTH_BINDING_HELPER_H

#include <memory>
#include <optional>
#include <string>

#include "framework_defines.h"
#include "set_device_select_result_callback.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

int32_t MapResultToApiError(int32_t error);
int32_t CheckSelfPermission(const std::string &permission);
void ReportDeviceSelectResult(const std::shared_ptr<SetDeviceSelectResultCallback> &setCallback,
    const ClientDeviceSelectResult &result);

inline std::optional<int32_t> ToOptionalSubProfileId(int32_t deviceSubProfileId)
{
    constexpr int32_t INVALID_SUB_PROFILE_ID = -1;
    if (deviceSubProfileId == INVALID_SUB_PROFILE_ID) {
        return std::nullopt;
    }
    return deviceSubProfileId;
}

inline std::optional<int32_t> ToOptionalAtl(const std::optional<int32_t> &authTrustLevel)
{
    if (!authTrustLevel.has_value() || !IsAuthTrustLevelValid(authTrustLevel.value())) {
        return std::nullopt;
    }
    return authTrustLevel;
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_BINDING_HELPER_H
