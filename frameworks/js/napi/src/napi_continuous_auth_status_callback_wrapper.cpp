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

#include "napi/native_node_api.h"

#include "iam_logger.h"

#include "binding_helper.h"
#include "companion_device_auth_napi_helper.h"
#include "continuous_auth_status_callback_wrapper.h"

#define LOG_TAG "CDA_NAPI"
#define LOG_FILE_ID LOG_FILE_NAPI_CONTINUOUS_AUTH_STATUS_CB_WRAPPER

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {
void DoCallback(const JsRefHolder &jsRefHolder, const bool isAuthPassed, const std::optional<int32_t> authTrustLevel)
{
    IAM_LOGI("start");
    NapiHandleScope handleScope(jsRefHolder.GetEnv());
    if (!handleScope.IsValid()) {
        IAM_LOGE("open handle scope fail");
        return;
    }

    napi_value argv[ARGS_TWO];
    size_t argc = ARGS_ONE;

    napi_status status = napi_get_boolean(jsRefHolder.GetEnv(), isAuthPassed, &argv[0]);
    if (status != napi_ok) {
        IAM_LOGE("napi_get_boolean fail, ret:%{public}d", status);
        return;
    }

    std::optional<int32_t> atl = ToOptionalAtl(authTrustLevel);
    if (atl.has_value()) {
        status = napi_create_int32(jsRefHolder.GetEnv(), atl.value(), &argv[1]);
        if (status != napi_ok) {
            IAM_LOGE("napi_create_int32 fail, ret:%{public}d", status);
            return;
        }
        argc = ARGS_TWO;
    }

    status = CompanionDeviceAuthNapiHelper::CallVoidNapiFunc(jsRefHolder.GetEnv(), jsRefHolder.GetRef(), argc, argv);
    if (status != napi_ok) {
        IAM_LOGE("CallVoidNapiFunc fail");
        return;
    }
    IAM_LOGI("success");
}
} // namespace

template <>
void ContinuousAuthStatusCallbackWrapper<JsRefHolder>::OnContinuousAuthStatusChange(const bool isAuthPassed,
    const std::optional<int32_t> authTrustLevel)
{
    auto task = [jsRefHolder = this->GetCallback(), isAuthPassed, authTrustLevel]() {
        DoCallback(jsRefHolder, isAuthPassed, authTrustLevel);
    };
    napi_status status = CompanionDeviceAuthNapiHelper::PostToJsLoop(this->GetCallback().GetEnv(), task,
        "ContinuousAuthStatusCallbackWrapper<JsRefHolder>::OnContinuousAuthStatusChange");
    if (status != napi_ok) {
        IAM_LOGE("PostToJsLoop fail, ret:%{public}d", status);
    }
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS