/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "companion_device_auth_service.h"

#include <cstdint>
#include <exception>
#include <memory>
#include <mutex>
#include <new>

#include "accesstoken_kit.h"
#include "ipc_skeleton.h"
#include "iremote_object.h"
#include "iservice_registry.h"
#include "refbase.h"
#include "system_ability.h"
#include "system_ability_definition.h"

#include "iam_check.h"
#include "iam_logger.h"
#include "iam_para2str.h"

#include "access_token_util.h"
#include "adapter_manager.h"
#include "base_service_core.h"
#include "base_service_initializer.h"
#include "cda_scope_guard.h"
#include "common_defines.h"
#include "companion_manager_impl.h"
#include "cross_device_comm_manager_impl.h"
#include "event_manager_adapter_impl.h"
#include "fwk_comm_manager.h"
#include "host_binding_manager_impl.h"
#include "misc_manager_impl.h"
#include "sa_manager_adapter_impl.h"
#include "security_command_adapter_impl.h"
#include "service_common.h"
#include "singleton_manager.h"
#include "subscription_manager.h"
#include "system_param_manager_impl.h"
#include "task_runner_manager.h"
#include "tokenid_kit.h"
#include "user_key_manager.h"
#include "xcollie_helper.h"

#include "driver_manager_adapter_impl.h"
#include "idm_adapter_impl.h"
#include "relative_timer.h"
#include "user_auth_adapter_impl.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_CDA_SERVICE

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

namespace {
[[maybe_unused]] sptr<CompanionDeviceAuthService> GetServiceInstance()
{
    static sptr<CompanionDeviceAuthService> instance = []() {
        auto ptr = sptr<CompanionDeviceAuthService>::MakeSptr(
            [](const wptr<IRemoteObject> &cdaService) -> std::shared_ptr<BaseServiceInitializer> {
                return BaseServiceInitializer::Create(cdaService);
            },
            [](const std::shared_ptr<SubscriptionManager> &subscriptionManager,
                const std::vector<BusinessId> &hostSupportedBusinessIds) -> std::shared_ptr<BaseServiceCore> {
                return BaseServiceCore::Create(subscriptionManager, hostSupportedBusinessIds);
            });
        ptr->SetWeakPtr(ptr);
        return ptr;
    }();
    return instance;
}

#ifndef ENABLE_TEST
[[maybe_unused]] const bool REGISTER_RESULT = SystemAbility::MakeAndRegisterAbility(GetServiceInstance().GetRefPtr());
#endif // ENABLE_TEST
} // namespace

CompanionDeviceAuthService::CompanionDeviceAuthService(BaseServiceInitializerCreator initializerCreator,
    BaseServiceCoreCreator coreCreator)
    : SystemAbility(SUBSYS_USERIAM_SYS_ABILITY_COMPANIONDEVICEAUTH, true),
      initializerCreator_(std::move(initializerCreator)),
      coreCreator_(std::move(coreCreator))
{
}

void CompanionDeviceAuthService::SetWeakPtr(const wptr<IRemoteObject> &weakSelf)
{
    weakSelf_ = weakSelf;
}

bool CompanionDeviceAuthService::CheckPermission(const std::string &permission, int32_t &resultCode)
{
    if (!AccessTokenUtil::CheckPermission(*this, permission)) {
        IAM_LOGE("check permission %{public}s failed", permission.c_str());
        resultCode = static_cast<int32_t>(ResultCode::CHECK_PERMISSION_FAILED);
        return false;
    }
    if (!AccessTokenUtil::CheckSystemPermission(*this)) {
        IAM_LOGE("check is system app permission failed");
        resultCode = static_cast<int32_t>(ResultCode::CHECK_SYSTEM_PERMISSION_FAILED);
        return false;
    }
    return true;
}

std::shared_ptr<BaseServiceCore> CompanionDeviceAuthService::GetCore()
{
    std::lock_guard<std::mutex> lock(mutex_);
    return core_;
}

// Shared dispatch skeleton for the IPC entry points: fetch core, run fn(core) synchronously on
// the resident thread, translate the timeout branch, and write back resultCode. Not-ready (core
// unset) reports ERR_INVALID_VALUE; the caller-side resultCode keeps its preset GENERAL_ERROR.
template <typename Fn>
ErrCode CompanionDeviceAuthService::DispatchToCore(int32_t &resultCode, const char *name, Fn &&fn)
{
    auto core = GetCore();
    ENSURE_OR_RETURN_VAL(core != nullptr, ERR_INVALID_VALUE);
    auto resultOpt = TaskRunnerManager::GetInstance().RunTaskOnResidentSync(
        [core, fn = std::forward<Fn>(fn)]() { return fn(core); });
    if (!resultOpt.has_value()) {
        IAM_LOGE("%{public}s timeout", name);
        resultCode = static_cast<int32_t>(ResultCode::TIMEOUT);
        return ERR_OK;
    }
    resultCode = static_cast<int32_t>(resultOpt.value());
    return ERR_OK;
}

void CompanionDeviceAuthService::OnStart()
{
    IAM_LOGI("Start");
    if (!TryMarkStarting()) {
        return;
    }

    ScopeGuard isStartingGuard([this]() {
        std::lock_guard<std::mutex> lock(mutex_);
        isStarting_ = false;
    });

    auto resultOpt = TaskRunnerManager::GetInstance().RunTaskOnResidentSync(
        [initializerCreator = initializerCreator_, coreCreator = coreCreator_, cdaService = weakSelf_]()
            -> std::pair<std::shared_ptr<BaseServiceInitializer>, std::shared_ptr<BaseServiceCore>> {
            ENSURE_OR_RETURN_VAL(initializerCreator != nullptr && coreCreator != nullptr,
                std::make_pair(nullptr, nullptr));
            auto baseServiceInitializer = initializerCreator(cdaService);
            ENSURE_OR_RETURN_VAL(baseServiceInitializer != nullptr, std::make_pair(nullptr, nullptr));

            auto core = coreCreator(baseServiceInitializer->GetSubscriptionManager(),
                baseServiceInitializer->GetHostSupportedBusinessIds());
            ENSURE_OR_RETURN_VAL(core != nullptr, std::make_pair(nullptr, nullptr));
            IAM_LOGI("created inner service");

            RelativeTimer::GetInstance().PostTask(
                []() { GetSystemParamManager().SetParam(CDA_IS_FUNCTION_READY_KEY, TRUE_STR); }, SET_PARAM_DELAY_MS);
            return std::make_pair(baseServiceInitializer, core);
        },
        ON_START_WAIT_FOREVER_SEC);
    if (!resultOpt.has_value()) {
        IAM_LOGE("failed to create service - timeout");
        return;
    }

    auto [baseServiceInitializer, core] = resultOpt.value();
    if (baseServiceInitializer == nullptr || core == nullptr) {
        IAM_LOGE("failed to create base service initializer or inner service");
        return;
    }

    if (!SaveAndPublishService(baseServiceInitializer, core)) {
        return;
    }
    IAM_LOGI("End");
}

bool CompanionDeviceAuthService::TryMarkStarting()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (baseServiceInitializer_ != nullptr || core_ != nullptr) {
        IAM_LOGE("base service initializer or inner service already created");
        return false;
    }
    if (isStarting_) {
        IAM_LOGE("on start is already in progress, skip concurrent start");
        return false;
    }
    isStarting_ = true;
    return true;
}

bool CompanionDeviceAuthService::SaveAndPublishService(
    const std::shared_ptr<BaseServiceInitializer> &baseServiceInitializer, const std::shared_ptr<BaseServiceCore> &core)
{
    {
        std::lock_guard<std::mutex> lock(mutex_);
        baseServiceInitializer_ = baseServiceInitializer;
        core_ = core;
    }
    auto sharedPtr = weakSelf_.promote();
    ENSURE_OR_RETURN_VAL(sharedPtr != nullptr, false);
    if (!Publish(sharedPtr)) {
        IAM_LOGE("fail to publish companion device auth service");
        std::lock_guard<std::mutex> lock(mutex_);
        core_.reset();
        baseServiceInitializer_.reset();
        return false;
    }
    return true;
}

void CompanionDeviceAuthService::OnStop()
{
    IAM_LOGE("OnStop called unexpectedly - this service should remain resident");
}

ErrCode CompanionDeviceAuthService::SubscribeAvailableDeviceStatus(int32_t localUserId,
    const sptr<IIpcAvailableDeviceStatusCallback> &deviceStatusCallback, int32_t &resultCode)
{
    IAM_LOGI("Start, localUserId:%{public}d", localUserId);
    resultCode = static_cast<int32_t>(ResultCode::GENERAL_ERROR);
    if (!CheckPermission(USE_USER_IDM_PERMISSION, resultCode)) {
        return ERR_OK;
    }
    auto callerInfo = AccessTokenUtil::GetCallerInfo(*this);
    return DispatchToCore(resultCode, "SubscribeAvailableDeviceStatus",
        [localUserId, callerInfo, deviceStatusCallback](const std::shared_ptr<BaseServiceCore> &core) {
            return core->SubscribeAvailableDeviceStatus(localUserId, callerInfo, deviceStatusCallback);
        });
}

ErrCode CompanionDeviceAuthService::UnsubscribeAvailableDeviceStatus(
    const sptr<IIpcAvailableDeviceStatusCallback> &deviceStatusCallback, int32_t &resultCode)
{
    IAM_LOGI("Start");
    resultCode = static_cast<int32_t>(ResultCode::GENERAL_ERROR);
    if (!CheckPermission(USE_USER_IDM_PERMISSION, resultCode)) {
        return ERR_OK;
    }
    return DispatchToCore(resultCode, "UnsubscribeAvailableDeviceStatus",
        [deviceStatusCallback](const std::shared_ptr<BaseServiceCore> &core) {
            return core->UnsubscribeAvailableDeviceStatus(deviceStatusCallback);
        });
}

ErrCode CompanionDeviceAuthService::SubscribeTemplateStatusChange(int32_t localUserId,
    const sptr<IIpcTemplateStatusCallback> &templateStatusCallback, int32_t &resultCode)
{
    IAM_LOGI("Start, localUserId:%{public}d", localUserId);
    resultCode = static_cast<int32_t>(ResultCode::GENERAL_ERROR);
    if (!CheckPermission(USE_USER_IDM_PERMISSION, resultCode)) {
        return ERR_OK;
    }
    auto callerInfo = AccessTokenUtil::GetCallerInfo(*this);
    return DispatchToCore(resultCode, "SubscribeTemplateStatusChange",
        [localUserId, callerInfo, templateStatusCallback](const std::shared_ptr<BaseServiceCore> &core) {
            return core->SubscribeTemplateStatusChange(localUserId, callerInfo, templateStatusCallback);
        });
}

ErrCode CompanionDeviceAuthService::UnsubscribeTemplateStatusChange(
    const sptr<IIpcTemplateStatusCallback> &templateStatusCallback, int32_t &resultCode)
{
    IAM_LOGI("Start");
    resultCode = static_cast<int32_t>(ResultCode::GENERAL_ERROR);
    if (!CheckPermission(USE_USER_IDM_PERMISSION, resultCode)) {
        return ERR_OK;
    }
    return DispatchToCore(resultCode, "UnsubscribeTemplateStatusChange",
        [templateStatusCallback](const std::shared_ptr<BaseServiceCore> &core) {
            return core->UnsubscribeTemplateStatusChange(templateStatusCallback);
        });
}

ErrCode CompanionDeviceAuthService::SubscribeContinuousAuthStatusChange(
    const IpcSubscribeContinuousAuthStatusParam &subscribeContinuousAuthStatusParam,
    const sptr<IIpcContinuousAuthStatusCallback> &continuousAuthStatusCallback, int32_t &resultCode)
{
    IAM_LOGI("Start, localUserId:%{public}d, hasTemplateId:%{public}d, templateId:%{public}s",
        subscribeContinuousAuthStatusParam.localUserId, subscribeContinuousAuthStatusParam.hasTemplateId,
        GET_MASKED_NUM_CSTR(subscribeContinuousAuthStatusParam.templateId));
    resultCode = static_cast<int32_t>(ResultCode::GENERAL_ERROR);
    if (!CheckPermission(USE_USER_IDM_PERMISSION, resultCode)) {
        return ERR_OK;
    }
    return DispatchToCore(resultCode, "SubscribeContinuousAuthStatusChange",
        [subscribeContinuousAuthStatusParam, continuousAuthStatusCallback](
            const std::shared_ptr<BaseServiceCore> &core) {
            return core->SubscribeContinuousAuthStatusChange(subscribeContinuousAuthStatusParam,
                continuousAuthStatusCallback);
        });
}

ErrCode CompanionDeviceAuthService::UnsubscribeContinuousAuthStatusChange(
    const sptr<IIpcContinuousAuthStatusCallback> &continuousAuthStatusCallback, int32_t &resultCode)
{
    IAM_LOGI("Start");
    resultCode = static_cast<int32_t>(ResultCode::GENERAL_ERROR);
    if (!CheckPermission(USE_USER_IDM_PERMISSION, resultCode)) {
        return ERR_OK;
    }
    return DispatchToCore(resultCode, "UnsubscribeContinuousAuthStatusChange",
        [continuousAuthStatusCallback](const std::shared_ptr<BaseServiceCore> &core) {
            return core->UnsubscribeContinuousAuthStatusChange(continuousAuthStatusCallback);
        });
}

ErrCode CompanionDeviceAuthService::UpdateTemplateEnabledBusinessIds(uint64_t templateId,
    const std::vector<int32_t> &enabledBusinessIds, int32_t &resultCode)
{
    IAM_LOGI("Start, templateId:%{public}s, enabledBusinessIds:%{public}s", GET_MASKED_NUM_CSTR(templateId),
        GetVectorString(enabledBusinessIds).c_str());
    resultCode = static_cast<int32_t>(ResultCode::GENERAL_ERROR);
    if (!CheckPermission(USE_USER_IDM_PERMISSION, resultCode)) {
        return ERR_OK;
    }
    return DispatchToCore(resultCode, "UpdateTemplateEnabledBusinessIds",
        [templateId, enabledBusinessIds](const std::shared_ptr<BaseServiceCore> &core) {
            return core->UpdateTemplateEnabledBusinessIds(templateId, enabledBusinessIds);
        });
}

ErrCode CompanionDeviceAuthService::GetTemplateStatus(int32_t localUserId,
    std::vector<IpcTemplateStatus> &templateStatusArray, int32_t &resultCode)
{
    IAM_LOGI("Start, localUserId:%{public}d", localUserId);
    resultCode = static_cast<int32_t>(ResultCode::GENERAL_ERROR);
    if (!CheckPermission(USE_USER_IDM_PERMISSION, resultCode)) {
        return ERR_OK;
    }
    auto core = GetCore();
    ENSURE_OR_RETURN_VAL(core != nullptr, ERR_INVALID_VALUE);
    // The array is returned through the future (not by reference capture) so a timed-out task can
    // never write into the caller's out parameter after this method has returned.
    auto resultPair = TaskRunnerManager::GetInstance().RunTaskOnResidentSync([core, localUserId]() {
        std::vector<IpcTemplateStatus> array;
        ResultCode result = core->GetTemplateStatus(localUserId, array);
        return std::make_pair(result, std::move(array));
    });
    if (!resultPair.has_value()) {
        IAM_LOGE("GetTemplateStatus timeout");
        resultCode = static_cast<int32_t>(ResultCode::TIMEOUT);
        return ERR_OK;
    }
    resultCode = static_cast<int32_t>(resultPair->first);
    templateStatusArray = std::move(resultPair->second);
    return ERR_OK;
}

ErrCode CompanionDeviceAuthService::RegisterDeviceSelectCallback(
    const sptr<IIpcDeviceSelectCallback> &deviceSelectCallback, int32_t &resultCode)
{
    IAM_LOGI("Start");
    resultCode = static_cast<int32_t>(ResultCode::GENERAL_ERROR);
    if (!CheckPermission(USE_USER_IDM_PERMISSION, resultCode)) {
        return ERR_OK;
    }
    uint32_t tokenId = AccessTokenUtil::GetAccessTokenId(*this);
    if (tokenId == 0) {
        IAM_LOGE("get access token id failed");
        return ERR_INVALID_VALUE;
    }
    return DispatchToCore(resultCode, "RegisterDeviceSelectCallback",
        [deviceSelectCallback, tokenId](const std::shared_ptr<BaseServiceCore> &core) {
            return core->RegisterDeviceSelectCallback(tokenId, deviceSelectCallback);
        });
}

ErrCode CompanionDeviceAuthService::UnregisterDeviceSelectCallback(int32_t &resultCode)
{
    IAM_LOGI("Start");
    resultCode = static_cast<int32_t>(ResultCode::GENERAL_ERROR);
    if (!CheckPermission(USE_USER_IDM_PERMISSION, resultCode)) {
        return ERR_OK;
    }
    uint32_t tokenId = AccessTokenUtil::GetAccessTokenId(*this);
    if (tokenId == 0) {
        IAM_LOGE("get access token id failed");
        return ERR_INVALID_VALUE;
    }
    return DispatchToCore(resultCode, "UnregisterDeviceSelectCallback",
        [tokenId](
            const std::shared_ptr<BaseServiceCore> &core) { return core->UnregisterDeviceSelectCallback(tokenId); });
}

ErrCode CompanionDeviceAuthService::RegisterPasscodePromptCallback(
    const sptr<IIpcPasscodePromptCallback> &passcodePromptCallback, int32_t &resultCode)
{
    IAM_LOGI("Start");
    resultCode = static_cast<int32_t>(ResultCode::GENERAL_ERROR);
    if (!CheckPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION, resultCode)) {
        return ERR_OK;
    }
    uint32_t tokenId = AccessTokenUtil::GetAccessTokenId(*this);
    if (tokenId == 0) {
        IAM_LOGE("get access token id failed");
        return ERR_INVALID_VALUE;
    }
    return DispatchToCore(resultCode, "RegisterPasscodePromptCallback",
        [passcodePromptCallback, tokenId](const std::shared_ptr<BaseServiceCore> &core) {
            return core->RegisterPasscodePromptCallback(tokenId, passcodePromptCallback);
        });
}

ErrCode CompanionDeviceAuthService::UnregisterPasscodePromptCallback(int32_t &resultCode)
{
    IAM_LOGI("Start");
    resultCode = static_cast<int32_t>(ResultCode::GENERAL_ERROR);
    if (!CheckPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION, resultCode)) {
        return ERR_OK;
    }
    uint32_t tokenId = AccessTokenUtil::GetAccessTokenId(*this);
    if (tokenId == 0) {
        IAM_LOGE("get access token id failed");
        return ERR_INVALID_VALUE;
    }
    return DispatchToCore(resultCode, "UnregisterPasscodePromptCallback",
        [tokenId](
            const std::shared_ptr<BaseServiceCore> &core) { return core->UnregisterPasscodePromptCallback(tokenId); });
}

ErrCode CompanionDeviceAuthService::CheckLocalUserIdValid(int32_t localUserId, bool &isUserIdValid, int32_t &resultCode)
{
    IAM_LOGI("Start, localUserId:%{public}d", localUserId);
    resultCode = static_cast<int32_t>(ResultCode::GENERAL_ERROR);
    if (!CheckPermission(USE_USER_IDM_PERMISSION, resultCode)) {
        return ERR_OK;
    }
    auto core = GetCore();
    ENSURE_OR_RETURN_VAL(core != nullptr, ERR_INVALID_VALUE);
    auto resultOpt = TaskRunnerManager::GetInstance().RunTaskOnResidentSync(
        [core, localUserId]() { return core->CheckLocalUserIdValid(localUserId); });
    if (!resultOpt.has_value()) {
        IAM_LOGE("CheckLocalUserIdValid timeout");
        resultCode = static_cast<int32_t>(ResultCode::TIMEOUT);
        return ERR_OK;
    }
    resultCode = static_cast<int32_t>(ResultCode::SUCCESS);
    isUserIdValid = resultOpt.value();
    IAM_LOGI("End");
    return ERR_OK;
}

int32_t CompanionDeviceAuthService::CallbackEnter(uint32_t code)
{
    IAM_LOGI("CallbackEnter, code:%{public}u", code);
    return 0;
}

int32_t CompanionDeviceAuthService::CallbackExit(uint32_t code, int32_t result)
{
    IAM_LOGI("CallbackExit, code:%{public}u, result:%{public}d", code, result);
    return 0;
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
