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

#include "taihe/runtime.hpp"

#include "iam_check.h"
#include "iam_logger.h"

#include "binding_helper.h"
#include "companion_device_auth_ani_helper.h"
#include "continuous_auth_status_callback_wrapper.h"

#define LOG_TAG "CDA_ANI"
#define LOG_FILE_ID LOG_FILE_ANI_CONTINUOUS_AUTH_STATUS_CB_WRAPPER

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace TaiheUserAuth = ::ohos::userIAM::userAuth::userAuth;
using AniContinuousAuthStatusCallbackWrapper = ContinuousAuthStatusCallbackWrapper<
    ::taihe::callback<void(bool isAuthPassed, ::taihe::optional_view<TaiheUserAuth::AuthTrustLevel> authTrustLevel)>>;

template <>
void AniContinuousAuthStatusCallbackWrapper::OnContinuousAuthStatusChange(const bool isAuthPassed,
    const std::optional<int32_t> authTrustLevel)
{
    IAM_LOGI("start");
    // Invoked from a binder thread; attach to the ArkTS VM before calling into ArkTS.
    ::taihe::env_guard guard;
    ENSURE_OR_RETURN(guard.get_env() != nullptr);

    ::taihe::optional<TaiheUserAuth::AuthTrustLevel> optAuthTrustLevel = std::nullopt;
    if (authTrustLevel) {
        IAM_LOGI("authTrustLevel:%{public}d", *authTrustLevel);
        std::optional<int32_t> atl = ToOptionalAtl(authTrustLevel);
        if (!atl.has_value()) {
            IAM_LOGE("invalid atl, omit authTrustLevel");
        } else {
            optAuthTrustLevel = ::taihe::optional<TaiheUserAuth::AuthTrustLevel>(std::in_place,
                CompanionDeviceAuthAniHelper::ConvertAuthTrustLevel(atl.value()));
        }
    }
    this->GetCallback()(isAuthPassed, optAuthTrustLevel);

    IAM_LOGI("success");
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
