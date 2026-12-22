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

#include "companion_device_auth_client_impl.h"

#include <cinttypes>
#include <memory>

#include "system_ability_definition.h"

#include "iam_check.h"
#include "iam_logger.h"
#include "iam_para2str.h"

#include "cda_scope_guard.h"
#include "ipc_client_conversion.h"

#define LOG_TAG "CDA_SDK"
#define LOG_FILE_ID LOG_FILE_CDA_CLIENT_IMPL

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

namespace {
// Shared bookkeeping for the three status-subscription registries (template status, continuous
// auth status, available device status). The groups differ in stub type, wire format and log
// wording only; these helpers own the identical lock-and-registry steps so they cannot drift
// apart. IPC calls, return-code semantics and per-group logging stay with the callers.
template <typename Stub>
void TrackStatusCallback(std::recursive_mutex &mutex, std::vector<sptr<Stub>> &entries, const sptr<Stub> &wrapper)
{
    std::lock_guard<std::recursive_mutex> guard(mutex);
    entries.push_back(wrapper);
}

template <typename Stub, typename UserCallback>
sptr<Stub> FindStatusCallback(std::recursive_mutex &mutex, const std::vector<sptr<Stub>> &entries,
    const std::shared_ptr<UserCallback> &callback)
{
    std::lock_guard<std::recursive_mutex> guard(mutex);
    auto it = std::find_if(entries.begin(), entries.end(),
        [&callback](const auto &item) { return item && item->GetCallback() == callback; });
    if (it == entries.end()) {
        return nullptr;
    }
    return *it;
}

template <typename Stub>
void UntrackStatusCallback(std::recursive_mutex &mutex, std::vector<sptr<Stub>> &entries, const sptr<Stub> &ipcCallback)
{
    std::lock_guard<std::recursive_mutex> guard(mutex);
    auto it =
        std::find_if(entries.begin(), entries.end(), [&ipcCallback](const auto &item) { return item == ipcCallback; });
    if (it != entries.end()) {
        entries.erase(it);
    }
}

// Re-runs retry(entry) for every tracked wrapper. Entries stay registered whatever the result,
// so that Unsubscribe can still find them and the next SA status event retries the failed ones.
template <typename Stub, typename RetryFn>
void ResubscribeStatusCallbacks(std::recursive_mutex &mutex, const std::vector<sptr<Stub>> &entries, RetryFn retry)
{
    std::vector<sptr<Stub>> callbacksCopy;
    {
        std::lock_guard<std::recursive_mutex> guard(mutex);
        callbacksCopy = entries;
    }

    for (const auto &callback : callbacksCopy) {
        ENSURE_OR_CONTINUE(callback != nullptr);
        retry(callback);
    }
}
} // namespace

CompanionDeviceAuthClientImpl::CompanionDeviceAuthClientImpl()
{
}

#ifdef ENABLE_TEST
void CompanionDeviceAuthClientImpl::SetProxy(const sptr<ICompanionDeviceAuth> &proxy)
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    proxy_ = proxy;
}
#endif // ENABLE_TEST

int32_t CompanionDeviceAuthClientImpl::RegisterDeviceSelectCallback(
    const std::shared_ptr<IDeviceSelectCallback> &callback)
{
    IAM_LOGI("start");
    std::lock_guard<std::recursive_mutex> registerGuard(registerMutex_);
    if (!callback) {
        IAM_LOGE("callback is nullptr");
        return GENERAL_ERROR;
    }
    auto proxy = GetProxy();
    if (!proxy) {
        IAM_LOGE("proxy is nullptr");
        return GENERAL_ERROR;
    }

    sptr<IpcDeviceSelectCallbackService> wrapper(new (std::nothrow) IpcDeviceSelectCallbackService(callback));
    if (wrapper == nullptr) {
        IAM_LOGE("fail to create wrapper");
        return GENERAL_ERROR;
    }

    int32_t ret = GENERAL_ERROR;
    int32_t ipcRet = proxy->RegisterDeviceSelectCallback(wrapper, ret);
    if (ipcRet != SUCCESS) {
        IAM_LOGE("ipc call return fail, ret:%{public}d", ipcRet);
        return GENERAL_ERROR;
    }

    if (ret != SUCCESS) {
        IAM_LOGE("RegisterDeviceSelectCallback fail, ret:%{public}d", ret);
        return ret;
    }

    {
        std::lock_guard<std::recursive_mutex> guard(mutex_);
        deviceSelectCallback_ = callback;
    }
    return ret;
}

int32_t CompanionDeviceAuthClientImpl::UnregisterDeviceSelectCallback()
{
    IAM_LOGI("start");
    std::lock_guard<std::recursive_mutex> registerGuard(registerMutex_);
    auto proxy = GetProxy();
    if (!proxy) {
        IAM_LOGE("proxy is nullptr");
        return GENERAL_ERROR;
    }

    int32_t ret = GENERAL_ERROR;
    int32_t ipcRet = proxy->UnregisterDeviceSelectCallback(ret);
    if (ipcRet != SUCCESS) {
        IAM_LOGE("ipc call return fail, ret:%{public}d", ipcRet);
        return GENERAL_ERROR;
    }

    if (ret != SUCCESS) {
        IAM_LOGE("UnregisterDeviceSelectCallback fail, ret:%{public}d", ret);
    }

    {
        std::lock_guard<std::recursive_mutex> guard(mutex_);
        deviceSelectCallback_ = nullptr;
    }
    return ret;
}

int32_t CompanionDeviceAuthClientImpl::UpdateTemplateEnabledBusinessIds(uint64_t templateId,
    const std::vector<int32_t> &enabledBusinessIds)
{
    IAM_LOGI("start, templateId:%{public}s, enabledBusinessIds size:%{public}zu", GET_MASKED_NUM_CSTR(templateId),
        enabledBusinessIds.size());
    auto proxy = GetProxy();
    if (!proxy) {
        IAM_LOGE("proxy is nullptr");
        return GENERAL_ERROR;
    }

    int32_t ret = GENERAL_ERROR;
    int32_t ipcRet = proxy->UpdateTemplateEnabledBusinessIds(templateId, enabledBusinessIds, ret);
    if (ipcRet != SUCCESS) {
        IAM_LOGE("ipc call return fail, ret:%{public}d", ipcRet);
        return GENERAL_ERROR;
    }

    if (ret != SUCCESS) {
        IAM_LOGE("UpdateTemplateEnabledBusinessIds fail, ret:%{public}d", ret);
    }

    return ret;
}

int32_t CompanionDeviceAuthClientImpl::GetTemplateStatus(int32_t userId,
    std::vector<ClientTemplateStatus> &templateStatusList)
{
    IAM_LOGI("start, userId:%{public}d", userId);
    auto proxy = GetProxy();
    if (!proxy) {
        IAM_LOGE("proxy is nullptr");
        return GENERAL_ERROR;
    }

    int32_t ret = GENERAL_ERROR;
    std::vector<IpcTemplateStatus> ipcTemplateStatusList;
    int32_t ipcRet = proxy->GetTemplateStatus(userId, ipcTemplateStatusList, ret);
    if (ipcRet != SUCCESS) {
        IAM_LOGE("ipc call return fail, ret:%{public}d", ipcRet);
        return GENERAL_ERROR;
    }

    if (ret != SUCCESS) {
        IAM_LOGE("GetTemplateStatus fail, ret:%{public}d", ret);
        return ret;
    }

    IAM_LOGI("ipcTemplateStatusList size:%{public}zu", ipcTemplateStatusList.size());
    for (const auto &ipcTemplateStatus : ipcTemplateStatusList) {
        PrintIpcTemplateStatus(ipcTemplateStatus);

        templateStatusList.push_back(ToClientTemplateStatus(ipcTemplateStatus));
    }

    return ret;
}

int32_t CompanionDeviceAuthClientImpl::SubscribeTemplateStatusChangeInner(
    sptr<IpcTemplateStatusCallbackService> callback)
{
    if (!callback) {
        IAM_LOGE("callback is nullptr");
        return GENERAL_ERROR;
    }

    auto proxy = GetProxy();
    if (!proxy) {
        IAM_LOGE("proxy is nullptr");
        return GENERAL_ERROR;
    }

    int32_t ret = GENERAL_ERROR;
    int32_t ipcRet = proxy->SubscribeTemplateStatusChange(callback->GetLocalUserId(), callback, ret);
    if (ipcRet != SUCCESS) {
        IAM_LOGE("ipc call return fail, ret:%{public}d", ipcRet);
        return GENERAL_ERROR;
    }
    return ret;
}

int32_t CompanionDeviceAuthClientImpl::SubscribeTemplateStatusChange(int32_t userId,
    const std::shared_ptr<ITemplateStatusCallback> &callback)
{
    IAM_LOGI("start, userId:%{public}d", userId);
    if (!callback) {
        IAM_LOGE("callback is nullptr");
        return GENERAL_ERROR;
    }

    sptr<IpcTemplateStatusCallbackService> wrapper(
        new (std::nothrow) IpcTemplateStatusCallbackService(userId, callback));
    ENSURE_OR_RETURN_VAL(wrapper != nullptr, GENERAL_ERROR);
    int32_t ret = SubscribeTemplateStatusChangeInner(wrapper);
    if (ret != SUCCESS) {
        IAM_LOGE("SubscribeTemplateStatusChange fail, ret:%{public}d", ret);
        return ret;
    }

    TrackStatusCallback(mutex_, templateStatusCallbacks_, wrapper);
    return ret;
}

int32_t CompanionDeviceAuthClientImpl::UnsubscribeTemplateStatusChange(
    const std::shared_ptr<ITemplateStatusCallback> &callback)
{
    IAM_LOGI("start");
    if (!callback) {
        IAM_LOGE("callback is nullptr");
        return GENERAL_ERROR;
    }
    auto proxy = GetProxy();
    if (!proxy) {
        IAM_LOGE("proxy is nullptr");
        return GENERAL_ERROR;
    }

    auto ipcCallback = FindStatusCallback(mutex_, templateStatusCallbacks_, callback);
    if (ipcCallback == nullptr) {
        IAM_LOGE("callback not found");
        return GENERAL_ERROR;
    }

    int32_t ret = GENERAL_ERROR;
    int32_t ipcRet = proxy->UnsubscribeTemplateStatusChange(ipcCallback, ret);
    if (ipcRet != SUCCESS) {
        IAM_LOGE("ipc call return fail, ret:%{public}d", ipcRet);
        return GENERAL_ERROR;
    }

    if (ret != SUCCESS) {
        IAM_LOGE("UnsubscribeTemplateStatusChange fail, ret:%{public}d", ret);
        return ret;
    }

    UntrackStatusCallback(mutex_, templateStatusCallbacks_, ipcCallback);
    return ret;
}

int32_t CompanionDeviceAuthClientImpl::SubscribeAvailableDeviceStatusInner(
    sptr<IpcAvailableDeviceStatusCallbackService> callback)
{
    if (!callback) {
        IAM_LOGE("callback is nullptr");
        return GENERAL_ERROR;
    }

    auto proxy = GetProxy();
    if (!proxy) {
        IAM_LOGE("proxy is nullptr");
        return GENERAL_ERROR;
    }

    int32_t ret = GENERAL_ERROR;
    int32_t ipcRet = proxy->SubscribeAvailableDeviceStatus(callback->GetLocalUserId(), callback, ret);
    if (ipcRet != SUCCESS) {
        IAM_LOGE("ipc call return fail, ret:%{public}d", ipcRet);
        return GENERAL_ERROR;
    }
    return ret;
}

int32_t CompanionDeviceAuthClientImpl::SubscribeAvailableDeviceStatus(int32_t userId,
    const std::shared_ptr<IAvailableDeviceStatusCallback> &callback)
{
    IAM_LOGI("start, userId:%{public}d", userId);
    if (!callback) {
        IAM_LOGE("callback is nullptr");
        return GENERAL_ERROR;
    }

    sptr<IpcAvailableDeviceStatusCallbackService> wrapper(
        new (std::nothrow) IpcAvailableDeviceStatusCallbackService(userId, callback));
    ENSURE_OR_RETURN_VAL(wrapper != nullptr, GENERAL_ERROR);
    int32_t ret = SubscribeAvailableDeviceStatusInner(wrapper);
    if (ret != SUCCESS) {
        IAM_LOGE("SubscribeAvailableDeviceStatus fail, ret:%{public}d", ret);
        return ret;
    }

    TrackStatusCallback(mutex_, availableDeviceStatusCallbacks_, wrapper);
    return ret;
}

int32_t CompanionDeviceAuthClientImpl::UnsubscribeAvailableDeviceStatus(
    const std::shared_ptr<IAvailableDeviceStatusCallback> &callback)
{
    IAM_LOGI("start");
    if (!callback) {
        IAM_LOGE("callback is nullptr");
        return GENERAL_ERROR;
    }
    auto proxy = GetProxy();
    if (!proxy) {
        IAM_LOGE("proxy is nullptr");
        return GENERAL_ERROR;
    }

    auto ipcCallback = FindStatusCallback(mutex_, availableDeviceStatusCallbacks_, callback);
    if (ipcCallback == nullptr) {
        IAM_LOGE("callback not found");
        return GENERAL_ERROR;
    }
    int32_t ret = GENERAL_ERROR;
    int32_t ipcRet = proxy->UnsubscribeAvailableDeviceStatus(ipcCallback, ret);
    if (ipcRet != SUCCESS) {
        IAM_LOGE("ipc call return fail, ret:%{public}d", ipcRet);
        return GENERAL_ERROR;
    }

    if (ret != SUCCESS) {
        IAM_LOGE("UnsubscribeAvailableDeviceStatus fail, ret:%{public}d", ret);
        return ret;
    }

    UntrackStatusCallback(mutex_, availableDeviceStatusCallbacks_, ipcCallback);
    return ret;
}

int32_t CompanionDeviceAuthClientImpl::SubscribeContinuousAuthStatusChangeInner(
    sptr<IpcContinuousAuthStatusCallbackService> callback)
{
    if (!callback) {
        IAM_LOGE("callback is nullptr");
        return GENERAL_ERROR;
    }

    auto proxy = GetProxy();
    if (!proxy) {
        IAM_LOGE("proxy is nullptr");
        return GENERAL_ERROR;
    }

    auto templateId = callback->GetTemplateId();

    IAM_LOGI("start, userId:%{public}d, templateId:%{public}s", callback->GetLocalUserId(),
        GET_OPTIONAL_TRUNCATED_CSTR(templateId));

    IpcSubscribeContinuousAuthStatusParam param {};
    param.localUserId = callback->GetLocalUserId();
    param.hasTemplateId = templateId.has_value();
    if (templateId.has_value()) {
        param.templateId = templateId.value();
    }

    int32_t ret = GENERAL_ERROR;
    int32_t ipcRet = proxy->SubscribeContinuousAuthStatusChange(param, callback, ret);
    if (ipcRet != SUCCESS) {
        IAM_LOGE("ipc call return fail, ret:%{public}d", ipcRet);
        return GENERAL_ERROR;
    }
    return ret;
}

int32_t CompanionDeviceAuthClientImpl::SubscribeContinuousAuthStatusChange(int32_t userId,
    std::optional<uint64_t> templateId, const std::shared_ptr<IContinuousAuthStatusCallback> &callback)
{
    IAM_LOGI("start, userId:%{public}d, templateId:%{public}s", userId, GET_OPTIONAL_TRUNCATED_CSTR(templateId));
    if (!callback) {
        IAM_LOGE("callback is nullptr");
        return GENERAL_ERROR;
    }

    sptr<IpcContinuousAuthStatusCallbackService> wrapper(
        new (std::nothrow) IpcContinuousAuthStatusCallbackService(userId, templateId, callback));
    ENSURE_OR_RETURN_VAL(wrapper != nullptr, GENERAL_ERROR);
    int32_t ret = SubscribeContinuousAuthStatusChangeInner(wrapper);
    if (ret != SUCCESS) {
        IAM_LOGE("SubscribeContinuousAuthStatusChange fail, ret:%{public}d", ret);
        return ret;
    }

    TrackStatusCallback(mutex_, continuousAuthStatusCallbacks_, wrapper);
    return ret;
}

int32_t CompanionDeviceAuthClientImpl::UnsubscribeContinuousAuthStatusChange(
    const std::shared_ptr<IContinuousAuthStatusCallback> &callback)
{
    IAM_LOGI("start");
    if (!callback) {
        IAM_LOGE("callback is nullptr");
        return GENERAL_ERROR;
    }
    auto proxy = GetProxy();
    if (!proxy) {
        IAM_LOGE("proxy is nullptr");
        return GENERAL_ERROR;
    }
    auto ipcCallback = FindStatusCallback(mutex_, continuousAuthStatusCallbacks_, callback);
    if (ipcCallback == nullptr) {
        IAM_LOGE("callback not found");
        return GENERAL_ERROR;
    }
    int32_t ret = GENERAL_ERROR;
    int32_t ipcRet = proxy->UnsubscribeContinuousAuthStatusChange(ipcCallback, ret);
    if (ipcRet != SUCCESS) {
        IAM_LOGE("ipc call return fail, ret:%{public}d", ipcRet);
        return GENERAL_ERROR;
    }

    if (ret != SUCCESS) {
        IAM_LOGE("UnsubscribeContinuousAuthStatusChange fail, ret:%{public}d", ret);
        return ret;
    }

    UntrackStatusCallback(mutex_, continuousAuthStatusCallbacks_, ipcCallback);
    return ret;
}

int32_t CompanionDeviceAuthClientImpl::CheckLocalUserIdValid(int32_t userId, bool &isUserIdValid)
{
    IAM_LOGI("start, userId:%{public}d", userId);
    auto proxy = GetProxy();
    if (!proxy) {
        IAM_LOGE("proxy is nullptr");
        return GENERAL_ERROR;
    }
    int32_t ret = GENERAL_ERROR;
    int32_t ipcRet = proxy->CheckLocalUserIdValid(userId, isUserIdValid, ret);
    if (ipcRet != SUCCESS) {
        IAM_LOGE("ipc call return fail, ret:%{public}d", ipcRet);
        return GENERAL_ERROR;
    }

    if (ret != SUCCESS) {
        IAM_LOGE("CheckLocalUserIdValid fail, ret:%{public}d", ret);
    }

    return ret;
}

int32_t CompanionDeviceAuthClientImpl::RegisterPasscodePromptCallback(
    const std::shared_ptr<IPasscodePromptCallback> &callback)
{
    IAM_LOGI("start");
    std::lock_guard<std::recursive_mutex> registerGuard(registerMutex_);
    ENSURE_OR_RETURN_VAL(callback != nullptr, GENERAL_ERROR);
    auto proxy = GetProxy();
    ENSURE_OR_RETURN_VAL(proxy != nullptr, GENERAL_ERROR);

    sptr<IpcPasscodePromptCallbackService> wrapper(new (std::nothrow) IpcPasscodePromptCallbackService(callback));
    ENSURE_OR_RETURN_VAL(wrapper != nullptr, GENERAL_ERROR);

    int32_t ret = GENERAL_ERROR;
    int32_t ipcRet = proxy->RegisterPasscodePromptCallback(wrapper, ret);
    if (ipcRet != SUCCESS) {
        IAM_LOGE("ipc call return fail, ret:%{public}d", ipcRet);
        return GENERAL_ERROR;
    }

    if (ret != SUCCESS) {
        IAM_LOGE("RegisterPasscodePromptCallback fail, ret:%{public}d", ret);
        return ret;
    }

    {
        std::lock_guard<std::recursive_mutex> guard(mutex_);
        passcodePromptCallback_ = callback;
    }
    return ret;
}

int32_t CompanionDeviceAuthClientImpl::UnregisterPasscodePromptCallback()
{
    IAM_LOGI("start");
    std::lock_guard<std::recursive_mutex> registerGuard(registerMutex_);
    auto proxy = GetProxy();
    if (!proxy) {
        IAM_LOGE("proxy is nullptr");
        return GENERAL_ERROR;
    }

    int32_t ret = GENERAL_ERROR;
    int32_t ipcRet = proxy->UnregisterPasscodePromptCallback(ret);
    if (ipcRet != SUCCESS) {
        IAM_LOGE("ipc call return fail, ret:%{public}d", ipcRet);
        return GENERAL_ERROR;
    }

    if (ret != SUCCESS) {
        IAM_LOGE("UnregisterPasscodePromptCallback fail, ret:%{public}d", ret);
    }

    {
        std::lock_guard<std::recursive_mutex> guard(mutex_);
        passcodePromptCallback_ = nullptr;
    }
    return ret;
}

sptr<ICompanionDeviceAuth> CompanionDeviceAuthClientImpl::GetProxy()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    if (proxy_ != nullptr) {
        return proxy_;
    }

#ifdef ENABLE_TEST
    IAM_LOGE("proxy is nullptr in test mode, please use SetProxy() first");
    return proxy_;
#else
    proxy_ =
        IpcClientFetcher::GetProxy([this](const wptr<IRemoteObject> &remote) { ResetProxy(remote); }, deathRecipient_);

    return proxy_;
#endif // ENABLE_TEST
}

void CompanionDeviceAuthClientImpl::ReregisterDeviceSelectCallback()
{
    IAM_LOGI("start");
    std::lock_guard<std::recursive_mutex> registerGuard(registerMutex_);
    {
        std::lock_guard<std::recursive_mutex> guard(mutex_);
        if (deviceSelectCallback_ == nullptr) {
            return;
        }
    }
    RegisterDeviceSelectCallback(deviceSelectCallback_);
}

void CompanionDeviceAuthClientImpl::ReregisterPasscodePromptCallback()
{
    IAM_LOGI("start");

    std::lock_guard<std::recursive_mutex> registerGuard(registerMutex_);
    {
        std::lock_guard<std::recursive_mutex> guard(mutex_);
        if (passcodePromptCallback_ == nullptr) {
            return;
        }
    }
    IAM_LOGI("re-register passcode prompt callback");
    RegisterPasscodePromptCallback(passcodePromptCallback_);
}

void CompanionDeviceAuthClientImpl::ResubscribeTemplateStatusChange()
{
    IAM_LOGI("start");
    ResubscribeStatusCallbacks(mutex_, templateStatusCallbacks_, [this](const auto &callback) {
        int32_t ret = SubscribeTemplateStatusChangeInner(callback);
        if (ret != SUCCESS) {
            IAM_LOGE("ResubscribeTemplateStatusChange fail, userId:%{public}d, ret:%{public}d",
                callback->GetLocalUserId(), ret);
        }
    });
}

void CompanionDeviceAuthClientImpl::ResubscribeContinuousAuthStatusChange()
{
    IAM_LOGI("start");
    ResubscribeStatusCallbacks(mutex_, continuousAuthStatusCallbacks_, [this](const auto &callback) {
        int32_t ret = SubscribeContinuousAuthStatusChangeInner(callback);
        if (ret != SUCCESS) {
            IAM_LOGE("ResubscribeContinuousAuthStatusChange fail, userId:%{public}d, templateId:%{public}s, "
                     "ret:%{public}d",
                callback->GetLocalUserId(), GET_OPTIONAL_TRUNCATED_CSTR(callback->GetTemplateId()), ret);
        }
    });
}

void CompanionDeviceAuthClientImpl::ResubscribeAvailableDeviceStatus()
{
    IAM_LOGI("start");
    ResubscribeStatusCallbacks(mutex_, availableDeviceStatusCallbacks_, [this](const auto &callback) {
        int32_t ret = SubscribeAvailableDeviceStatusInner(callback);
        if (ret != SUCCESS) {
            IAM_LOGE("ResubscribeAvailableDeviceStatus fail, userId:%{public}d, ret:%{public}d",
                callback->GetLocalUserId(), ret);
        }
    });
}

void CompanionDeviceAuthClientImpl::SubscribeCompanionDeviceAuthSaStatus()
{
    IAM_LOGI("start");
    {
        std::lock_guard<std::recursive_mutex> guard(mutex_);
        if (companionDeviceAuthSaStatusListener_ != nullptr) {
            return;
        }
    }

    auto listener = SystemAbilityListener::Subscribe(
        "CompanionDeviceAuthService", SUBSYS_USERIAM_SYS_ABILITY_COMPANIONDEVICEAUTH,
        [this]() {
            ReregisterDeviceSelectCallback();
            ReregisterPasscodePromptCallback();
            ResubscribeTemplateStatusChange();
            ResubscribeContinuousAuthStatusChange();
            ResubscribeAvailableDeviceStatus();
        },
        []() {});
    ScopeGuard unsubscribeGuard([&listener]() {
        if (listener != nullptr) {
            SystemAbilityListener::UnSubscribe(SUBSYS_USERIAM_SYS_ABILITY_COMPANIONDEVICEAUTH, listener);
            listener = nullptr;
        }
    });
    {
        std::lock_guard<std::recursive_mutex> guard(mutex_);
        if (companionDeviceAuthSaStatusListener_ != nullptr) {
            return;
        }
        companionDeviceAuthSaStatusListener_ = listener;
        if (companionDeviceAuthSaStatusListener_ == nullptr) {
            IAM_LOGE("Subscribe CompanionDeviceAuthService fail");
            return;
        }
    }
    unsubscribeGuard.Cancel();
}

void CompanionDeviceAuthClientImpl::ResetProxy(const wptr<IRemoteObject> &remote)
{
    IAM_LOGI("start");
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    if (proxy_ == nullptr) {
        IAM_LOGE("proxy_ is null");
        return;
    }

    auto serviceRemote = proxy_->AsObject();
    if ((serviceRemote != nullptr) && (serviceRemote == remote.promote())) {
        IAM_LOGI("need reset");
        serviceRemote->RemoveDeathRecipient(deathRecipient_);
        proxy_ = nullptr;
        deathRecipient_ = nullptr;
    }
    IAM_LOGI("success");
}

CompanionDeviceAuthClientImpl::~CompanionDeviceAuthClientImpl()
{
    IAM_LOGI("start");
    // Unsubscribe from system ability status changes to prevent callback from being invoked
    // after the client is destroyed
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    if (companionDeviceAuthSaStatusListener_ != nullptr) {
        SystemAbilityListener::UnSubscribe(SUBSYS_USERIAM_SYS_ABILITY_COMPANIONDEVICEAUTH,
            companionDeviceAuthSaStatusListener_);
        companionDeviceAuthSaStatusListener_ = nullptr;
    }
}

CompanionDeviceAuthClient &CompanionDeviceAuthClient::GetInstance()
{
    static CompanionDeviceAuthClientImpl impl;
    impl.SubscribeCompanionDeviceAuthSaStatus();
    return impl;
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS