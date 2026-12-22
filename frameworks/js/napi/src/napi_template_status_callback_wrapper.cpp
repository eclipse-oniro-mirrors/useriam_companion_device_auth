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
#include "template_status_callback_wrapper.h"

#define LOG_TAG "CDA_NAPI"
#define LOG_FILE_ID LOG_FILE_NAPI_TEMPLATE_STATUS_CB_WRAPPER

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {
void DoCallback(const JsRefHolder &jsRefHolder, const std::vector<ClientTemplateStatus> &templateStatusList)
{
    IAM_LOGI("start");
    NapiHandleScope handleScope(jsRefHolder.GetEnv());
    if (!handleScope.IsValid()) {
        IAM_LOGE("open handle scope fail");
        return;
    }

    napi_value templateStatusListValue =
        CompanionDeviceAuthNapiHelper::ConvertTemplateStatusListToNapiValue(jsRefHolder.GetEnv(), templateStatusList);
    if (templateStatusListValue == nullptr) {
        IAM_LOGE("ConvertTemplateStatusListToNapiValue fail");
        return;
    }

    napi_status status = CompanionDeviceAuthNapiHelper::CallVoidNapiFunc(jsRefHolder.GetEnv(), jsRefHolder.GetRef(),
        ARGS_ONE, &templateStatusListValue);
    if (status != napi_ok) {
        IAM_LOGE("CallVoidNapiFunc fail");
        return;
    }
    IAM_LOGI("success");
}
} // namespace

template <>
void TemplateStatusCallbackWrapper<JsRefHolder>::OnTemplateStatusChange(
    const std::vector<ClientTemplateStatus> templateStatusList)
{
    auto task = [jsRefHolder = this->GetCallback(), templateStatusList]() {
        DoCallback(jsRefHolder, templateStatusList);
    };
    napi_status status = CompanionDeviceAuthNapiHelper::PostToJsLoop(this->GetCallback().GetEnv(), task,
        "TemplateStatusCallbackWrapper<JsRefHolder>::OnTemplateStatusChange");
    if (status != napi_ok) {
        IAM_LOGE("PostToJsLoop fail, ret:%{public}d", status);
    }
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS