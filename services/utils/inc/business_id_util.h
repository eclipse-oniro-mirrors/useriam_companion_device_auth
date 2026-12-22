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

#ifndef COMPANION_DEVICE_AUTH_BUSINESS_ID_UTIL_H
#define COMPANION_DEVICE_AUTH_BUSINESS_ID_UTIL_H

#include <algorithm>
#include <vector>

#include "common_defines.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

constexpr size_t MAX_ENABLED_BUSINESS_IDS = 64;

bool IsBusinessEnabled(BusinessId businessId, const std::vector<BusinessId> &hostSupportedBusinessIds,
    const std::vector<BusinessId> &peerSupportedBusinessIds);

std::vector<BusinessId> FilterEnabledBusinessIds(const std::vector<BusinessId> &candidateIds,
    const std::vector<BusinessId> &hostSupportedBusinessIds, const std::vector<BusinessId> &peerSupportedBusinessIds);

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
#endif // COMPANION_DEVICE_AUTH_BUSINESS_ID_UTIL_H
