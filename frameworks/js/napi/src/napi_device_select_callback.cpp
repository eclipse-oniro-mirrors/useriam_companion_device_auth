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

#include "napi_device_select_callback.h"

#include "napi/native_node_api.h"

#include "iam_check.h"
#include "iam_logger.h"

#include "binding_helper.h"
#include "cda_scope_guard.h"
#include "common_defines.h"
#include "companion_device_auth_napi_helper.h"

#define LOG_TAG "CDA_NAPI"
#define LOG_FILE_ID LOG_FILE_NAPI_DEVICE_SELECT_CALLBACK

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {
struct DeviceSelectCallbackHolder {
    std::shared_ptr<NapiDeviceSelectCallback> callback { nullptr };
    int32_t selectPurpose {};
    std::shared_ptr<SetDeviceSelectResultCallback> setCallback;
    napi_env env { nullptr };
};

void DeviceSelectCallback(std::shared_ptr<DeviceSelectCallbackHolder> deviceSelectCallbackHolder)
{
    IAM_LOGI("start");
    ClientDeviceSelectResult emptyResult {};
    ScopeGuard failGuard([&deviceSelectCallbackHolder, &emptyResult]() {
        ENSURE_OR_RETURN(deviceSelectCallbackHolder != nullptr);
        ENSURE_OR_RETURN(deviceSelectCallbackHolder->setCallback != nullptr);
        ReportDeviceSelectResult(deviceSelectCallbackHolder->setCallback, emptyResult);
    });

    if (deviceSelectCallbackHolder == nullptr || deviceSelectCallbackHolder->callback == nullptr) {
        IAM_LOGE("deviceSelectCallbackHolder is invalid");
        return;
    }
    NapiHandleScope handleScope(deviceSelectCallbackHolder->env);
    if (!handleScope.IsValid()) {
        IAM_LOGE("open handle scope fail");
        return;
    }

    ClientDeviceSelectResult result {};
    napi_value napiDeviceSelectResult = nullptr;
    napi_status status = deviceSelectCallbackHolder->callback->DoCallback(deviceSelectCallbackHolder->selectPurpose,
        &napiDeviceSelectResult);
    if (status != napi_ok) {
        IAM_LOGE("DoCallback fail, ret:%{public}d", status);
        return;
    }

    status = CompanionDeviceAuthNapiHelper::ConvertNapiValueToClientDeviceSelectResult(deviceSelectCallbackHolder->env,
        napiDeviceSelectResult, result);
    if (status != napi_ok) {
        IAM_LOGE("ConvertNapiValueToClientDeviceSelectResult fail, ret:%{public}d", status);
        return;
    }

    failGuard.Cancel();
    ENSURE_OR_RETURN(deviceSelectCallbackHolder->setCallback != nullptr);
    ReportDeviceSelectResult(deviceSelectCallbackHolder->setCallback, result);
    IAM_LOGI("end");
}
} // namespace

NapiDeviceSelectCallback::NapiDeviceSelectCallback(napi_env env) : env_(env)
{
    if (env_ == nullptr) {
        IAM_LOGE("NapiDeviceSelectCallback get null env");
    }
}

NapiDeviceSelectCallback::~NapiDeviceSelectCallback()
{
}

void NapiDeviceSelectCallback::SetCallback(const std::shared_ptr<JsRefHolder> &callback)
{
    IAM_LOGI("start");
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    callback_ = callback;
}

napi_status NapiDeviceSelectCallback::DoCallback(int32_t selectPurpose, napi_value *result)
{
    IAM_LOGI("start");
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    if (callback_ == nullptr) {
        IAM_LOGE("callback_ is null");
        return napi_generic_failure;
    }

    napi_value napiSelectPurpose = nullptr;
    napi_status status = napi_create_int32(env_, selectPurpose, &napiSelectPurpose);
    if (status != napi_ok) {
        IAM_LOGE("napi_create_int32 fail, ret:%{public}d", status);
        return status;
    }

    return CompanionDeviceAuthNapiHelper::CallNapiFuncWithResult(env_, callback_->GetRef(), ARGS_ONE,
        &napiSelectPurpose, result);
}

void NapiDeviceSelectCallback::OnDeviceSelect(int32_t selectPurpose,
    const std::shared_ptr<SetDeviceSelectResultCallback> &callback)
{
    IAM_LOGI("start, selectPurpose:%{public}d", selectPurpose);
    ENSURE_OR_RETURN(callback != nullptr);
    ClientDeviceSelectResult emptyResult {};
    ScopeGuard failGuard([&callback, &emptyResult]() { ReportDeviceSelectResult(callback, emptyResult); });
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    std::shared_ptr<DeviceSelectCallbackHolder> deviceSelectCallbackHolder =
        std::make_shared<DeviceSelectCallbackHolder>();
    ENSURE_OR_RETURN(deviceSelectCallbackHolder != nullptr);
    deviceSelectCallbackHolder->callback = shared_from_this();
    deviceSelectCallbackHolder->selectPurpose = selectPurpose;
    deviceSelectCallbackHolder->setCallback = callback;
    deviceSelectCallbackHolder->env = env_;
    auto task = [deviceSelectCallbackHolder]() { DeviceSelectCallback(deviceSelectCallbackHolder); };
    napi_status status = CompanionDeviceAuthNapiHelper::PostToJsLoop(env_, task,
        "CompanionDeviceAuthNapi::NapiDeviceSelectCallback::OnDeviceSelect");
    if (status != napi_ok) {
        IAM_LOGE("PostToJsLoop fail, ret:%{public}d", status);
        return;
    }
    failGuard.Cancel();
    IAM_LOGI("end");
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS