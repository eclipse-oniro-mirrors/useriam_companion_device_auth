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

#include "business_id_util.h"

#include <algorithm>

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
bool IsBusinessEnabled(BusinessId businessId, const std::vector<BusinessId> &hostSupportedBusinessIds,
    const std::vector<BusinessId> &peerSupportedBusinessIds)
{
    return std::find(hostSupportedBusinessIds.begin(), hostSupportedBusinessIds.end(), businessId) !=
        hostSupportedBusinessIds.end() &&
        std::find(peerSupportedBusinessIds.begin(), peerSupportedBusinessIds.end(), businessId) !=
        peerSupportedBusinessIds.end();
}

std::vector<BusinessId> FilterEnabledBusinessIds(const std::vector<BusinessId> &candidateIds,
    const std::vector<BusinessId> &hostSupportedBusinessIds, const std::vector<BusinessId> &peerSupportedBusinessIds)
{
    std::vector<BusinessId> validIds;
    validIds.reserve(candidateIds.size());
    for (const auto &businessId : candidateIds) {
        if (validIds.size() < MAX_ENABLED_BUSINESS_IDS &&
            IsBusinessEnabled(businessId, hostSupportedBusinessIds, peerSupportedBusinessIds)) {
            validIds.push_back(businessId);
        }
    }
    return validIds;
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
