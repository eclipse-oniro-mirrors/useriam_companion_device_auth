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

#include "host_binding_manager_impl.h"

#include <algorithm>
#include <cinttypes>

#include "iam_check.h"
#include "iam_logger.h"
#include "iam_para2str.h"

#include "adapter_manager.h"
#include "host_binding.h"
#include "singleton_manager.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_HOST_BINDING_MANAGER_IMPL

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

std::shared_ptr<HostBindingManagerImpl> HostBindingManagerImpl::Create()
{
    auto manager = std::shared_ptr<HostBindingManagerImpl>(new (std::nothrow) HostBindingManagerImpl());
    ENSURE_OR_RETURN_VAL(manager != nullptr, nullptr);
    if (!manager->Initialize()) {
        IAM_LOGE("Initialize failed");
        return nullptr;
    }
    return manager;
}

bool HostBindingManagerImpl::Initialize()
{
    IAM_LOGI("begin");

    unlockedActiveUserKeySubscription_ = GetUserKeyManager().SubscribeUnlockedActiveUserKey(
        [weakSelf = weak_from_this()](const UserKey &userKey, UserKeyEventType eventType) {
            auto self = weakSelf.lock();
            ENSURE_OR_RETURN(self != nullptr);
            if (eventType == UserKeyEventType::USER_KEY_UPDATE) {
                self->OnActiveUserKeyChanged(userKey);
            }
        });
    ENSURE_OR_RETURN_VAL(unlockedActiveUserKeySubscription_ != nullptr, false);

    IAM_LOGI("success");
    return true;
}

void HostBindingManagerImpl::OnActiveUserKeyChanged(const UserKey &activeUserKey)
{
    if (activeUserKey == activeUserKey_) {
        IAM_LOGI("active user key unchanged");
        return;
    }

    IAM_LOGI("active user key changed from userId %{public}d subProfileId %{public}d to userId %{public}d "
             "subProfileId %{public}d",
        activeUserKey_.userId, activeUserKey_.subProfileId, activeUserKey.userId, activeUserKey.subProfileId);
    hostBindings_.clear();
    activeUserKey_ = activeUserKey;

    if (activeUserKey_.userId == INVALID_USER_ID) {
        return;
    }

    ReloadHostBindingsForSubProfile(activeUserKey_);
}

void HostBindingManagerImpl::ReloadHostBindingsForSubProfile(const UserKey &activeUserKey)
{
    CompanionGetPersistedHostBindingStatusInput input { activeUserKey };
    CompanionGetPersistedHostBindingStatusOutput output {};
    ResultCode ret = GetSecurityAgent().CompanionGetPersistedHostBindingStatus(input, output);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("failed to get persisted host binding status, ret %{public}d", ret);
        return;
    }

    for (const auto &persistedStatus : output.hostBindingStatusList) {
        auto hostBinding = HostBinding::Create(persistedStatus);
        if (hostBinding == nullptr) {
            IAM_LOGE("failed to create binding id %{public}s",
                GET_MASKED_NUM_STRING(persistedStatus.bindingId).c_str());
            continue;
        }

        ret = AddHostBindingInternal(hostBinding);
        if (ret != ResultCode::SUCCESS) {
            IAM_LOGE("failed to add binding id %{public}s, ret %{public}d",
                GET_MASKED_NUM_STRING(persistedStatus.bindingId).c_str(), ret);
        }
    }
    IAM_LOGI("reloaded %{public}zu bindings for user %{public}d, subProfileId=%{public}d", hostBindings_.size(),
        activeUserKey.userId, activeUserKey.subProfileId);
}

std::optional<HostBindingStatus> HostBindingManagerImpl::GetHostBindingStatus(BindingId bindingId)
{
    auto hostBinding = FindHostBindingById(bindingId);
    if (hostBinding == nullptr) {
        IAM_LOGI("binding id %{public}s not found", GET_MASKED_NUM_STRING(bindingId).c_str());
        return std::nullopt;
    }

    return hostBinding->GetStatus();
}

std::optional<HostBindingStatus> HostBindingManagerImpl::GetHostBindingStatus(const UserKey &companionUserKey,
    const DeviceKey &hostDeviceKey)
{
    auto hostBinding = FindHostBindingByDeviceUser(companionUserKey, hostDeviceKey);
    if (hostBinding == nullptr) {
        IAM_LOGI("binding not found for device-user combination, companionUserId %{public}d, hostDeviceKey %{public}s",
            companionUserKey.userId, hostDeviceKey.GetDesc().c_str());
        return std::nullopt;
    }

    return hostBinding->GetStatus();
}

std::vector<HostBindingStatus> HostBindingManagerImpl::GetAllHostBindingStatus()
{
    std::vector<HostBindingStatus> result;
    result.reserve(hostBindings_.size());

    for (const auto &hostBinding : hostBindings_) {
        if (hostBinding != nullptr) {
            result.push_back(hostBinding->GetStatus());
        }
    }

    IAM_LOGI("returning %{public}zu host binding statuses", result.size());
    return result;
}

ResultCode HostBindingManagerImpl::BeginAddHostBinding(const BeginAddHostBindingInput &input,
    BeginAddHostBindingOutput &output)
{
    IAM_LOGI("begin add host binding, request id 0x%{public}08X", input.requestId);

    ENSURE_OR_RETURN_VAL(input.companionUserKey.userId != INVALID_USER_ID, ResultCode::GENERAL_ERROR);
    ENSURE_OR_RETURN_VAL(input.companionUserKey == activeUserKey_, ResultCode::GENERAL_ERROR);

    CompanionBeginAddHostBindingInput secInput { .requestId = input.requestId,
        .secureProtocolId = input.secureProtocolId,
        .secMessage = input.secMessage };

    CompanionBeginAddHostBindingOutput secOutput {};
    ResultCode ret = GetSecurityAgent().CompanionBeginAddHostBinding(secInput, secOutput);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("security agent failed to begin add host binding, ret %{public}d", ret);
        return ret;
    }

    if (secOutput.secMessage.empty() || secOutput.hostBindingStatus.bindingId == 0) {
        IAM_LOGE("invalid add request output");
        return ResultCode::GENERAL_ERROR;
    }

    if (secOutput.replacedBindingId.has_value()) {
        uint32_t replacedId = secOutput.replacedBindingId.value();
        IAM_LOGI("replacing binding %{public}s", GET_MASKED_NUM_STRING(replacedId).c_str());
        ResultCode removeRet = RemoveHostBindingInternal(replacedId);
        if (removeRet != ResultCode::SUCCESS) {
            IAM_LOGE("failed to remove replaced binding %{public}s, ret %{public}d",
                GET_MASKED_NUM_STRING(replacedId).c_str(), removeRet);
        }
    }

    auto hostBinding = HostBinding::Create(secOutput.hostBindingStatus);
    if (hostBinding == nullptr) {
        IAM_LOGE("failed to create HostBinding for %{public}s",
            GET_MASKED_NUM_STRING(secOutput.hostBindingStatus.bindingId).c_str());
        return ResultCode::GENERAL_ERROR;
    }

    ret = AddHostBindingInternal(hostBinding);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("failed to add binding %{public}s, ret %{public}d",
            GET_MASKED_NUM_STRING(hostBinding->GetBindingId()).c_str(), ret);
        return ret;
    }

    output.secMessage.swap(secOutput.secMessage);
    output.bindingId = secOutput.hostBindingStatus.bindingId;

    IAM_LOGI("begin add host binding success, request id 0x%{public}08X, binding id %{public}s", input.requestId,
        GET_MASKED_NUM_STRING(output.bindingId).c_str());
    return ResultCode::SUCCESS;
}

ResultCode HostBindingManagerImpl::EndAddHostBinding(const EndAddHostBindingInput &input,
    CompanionEndAddHostBindingOutput &output)
{
    IAM_LOGI("end add host binding, request id 0x%{public}08X, result %{public}d", input.requestId, input.resultCode);

    CompanionEndAddHostBindingInput secInput { .requestId = input.requestId,
        .resultCode = input.resultCode,
        .secMessage = input.secMessage };
    CompanionEndAddHostBindingOutput secOutput {};
    // Rust end() only distributes tokens and never deletes the binding, so skip
    // RemoveHostBindingInternal here to keep C++ and Rust state consistent.
    // Binding cleanup is handled by RemoveHostBinding or BeginAddHostBinding replacement.
    ResultCode ret = GetSecurityAgent().CompanionEndAddHostBinding(secInput, secOutput);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("security agent failed to end add host binding, ret %{public}d", ret);
        return ret;
    }

    output = std::move(secOutput);

    if (input.resultCode != ResultCode::SUCCESS) {
        return input.resultCode;
    }
    SetHostBindingTokenValid(input.bindingId, true);

    // Token data received and stored in the binding by SecurityAgent
    if (!input.secMessage.empty()) {
        IAM_LOGI("end add host binding received token data, binding id %{public}s, token size %{public}zu",
            GET_MASKED_NUM_STRING(input.bindingId).c_str(), input.secMessage.size());
    }

    IAM_LOGI("end add host binding success, binding id %{public}s", GET_MASKED_NUM_STRING(input.bindingId).c_str());
    return ResultCode::SUCCESS;
}

ResultCode HostBindingManagerImpl::RemoveHostBinding(const UserKey &companionUserKey, const DeviceKey &hostDeviceKey)
{
    auto persistedId = FindPersistedHostBindingId(companionUserKey, hostDeviceKey);
    if (!persistedId.has_value()) {
        IAM_LOGE("binding not found for user %{public}d", companionUserKey.userId);
        return ResultCode::GENERAL_ERROR;
    }

    CompanionRemoveHostBindingInput input { *persistedId };
    ResultCode ret = GetSecurityAgent().CompanionRemoveHostBinding(input);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("security agent failed to remove host binding %{public}s, ret %{public}d",
            GET_MASKED_NUM_STRING(*persistedId).c_str(), ret);
        return ret;
    }

    RemoveHostBindingInternal(*persistedId);
    IAM_LOGI("remove host binding success, id %{public}s", GET_MASKED_NUM_STRING(*persistedId).c_str());
    return ResultCode::SUCCESS;
}

std::optional<BindingId> HostBindingManagerImpl::FindPersistedHostBindingId(const UserKey &companionUserKey,
    const DeviceKey &hostDeviceKey)
{
    CompanionGetPersistedHostBindingStatusInput input { companionUserKey };
    CompanionGetPersistedHostBindingStatusOutput output {};
    ResultCode ret = GetSecurityAgent().CompanionGetPersistedHostBindingStatus(input, output);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("failed to get persisted host binding status, ret %{public}d, user %{public}d", ret,
            companionUserKey.userId);
        return std::nullopt;
    }

    for (const auto &status : output.hostBindingStatusList) {
        if (status.hostDeviceKey == hostDeviceKey) {
            return status.bindingId;
        }
    }
    return std::nullopt;
}

std::shared_ptr<HostBinding> HostBindingManagerImpl::FindHostBindingById(BindingId bindingId)
{
    auto it = std::find_if(hostBindings_.begin(), hostBindings_.end(),
        [bindingId](const std::shared_ptr<HostBinding> &hostBinding) {
            return hostBinding != nullptr && hostBinding->GetBindingId() == bindingId;
        });

    return (it != hostBindings_.end()) ? *it : nullptr;
}

std::shared_ptr<HostBinding> HostBindingManagerImpl::FindHostBindingByDeviceUser(const UserKey &userKey,
    const DeviceKey &deviceKey)
{
    auto it = std::find_if(hostBindings_.begin(), hostBindings_.end(),
        [userKey, &deviceKey](const std::shared_ptr<HostBinding> &hostBinding) {
            ENSURE_OR_RETURN_VAL(hostBinding != nullptr, false);
            const auto &key = hostBinding->GetHostDeviceKey();
            return hostBinding->GetCompanionUserKey() == userKey && key == deviceKey;
        });

    return (it != hostBindings_.end()) ? *it : nullptr;
}

ResultCode HostBindingManagerImpl::AddHostBindingInternal(const std::shared_ptr<HostBinding> &hostBinding)
{
    ENSURE_OR_RETURN_VAL(hostBinding != nullptr, ResultCode::GENERAL_ERROR);

    BindingId bindingId = hostBinding->GetBindingId();
    const UserKey &userKey = hostBinding->GetCompanionUserKey();
    const DeviceKey &deviceKey = hostBinding->GetHostDeviceKey();

    if (FindHostBindingById(bindingId) != nullptr) {
        IAM_LOGE("binding id %{public}s already exists", GET_MASKED_NUM_STRING(bindingId).c_str());
        return ResultCode::GENERAL_ERROR;
    }

    auto duplicatedHostBinding = FindHostBindingByDeviceUser(userKey, deviceKey);
    if (duplicatedHostBinding != nullptr) {
        IAM_LOGI("user %{public}d already bound, replace %{public}s -> %{public}s", userKey.userId,
            GET_MASKED_NUM_STRING(duplicatedHostBinding->GetBindingId()).c_str(),
            GET_MASKED_NUM_STRING(bindingId).c_str());
        RemoveHostBindingInternal(duplicatedHostBinding->GetBindingId());
    }

    hostBindings_.push_back(hostBinding);

    IAM_LOGI("added binding id %{public}s, hostDeviceKey %{public}s, companion user %{public}d",
        GET_MASKED_NUM_STRING(bindingId).c_str(), deviceKey.GetDesc().c_str(), userKey.userId);
    return ResultCode::SUCCESS;
}

ResultCode HostBindingManagerImpl::RemoveHostBindingInternal(BindingId bindingId)
{
    auto it = std::find_if(hostBindings_.begin(), hostBindings_.end(),
        [bindingId](const std::shared_ptr<HostBinding> &hostBinding) {
            return hostBinding != nullptr && hostBinding->GetBindingId() == bindingId;
        });
    if (it == hostBindings_.end()) {
        IAM_LOGI("binding id %{public}s not found", GET_MASKED_NUM_STRING(bindingId).c_str());
        return ResultCode::GENERAL_ERROR;
    }

    hostBindings_.erase(it);

    IAM_LOGI("removed binding id %{public}s", GET_MASKED_NUM_STRING(bindingId).c_str());
    return ResultCode::SUCCESS;
}

bool HostBindingManagerImpl::SetHostBindingTokenValid(BindingId bindingId, bool isTokenValid)
{
    auto hostBinding = FindHostBindingById(bindingId);
    if (hostBinding == nullptr) {
        IAM_LOGE("binding not found for binding id %{public}s", GET_MASKED_NUM_STRING(bindingId).c_str());
        return false;
    }

    hostBinding->SetTokenValid(isTokenValid, "unknown");

    IAM_LOGI("set host binding token valid success, binding id %{public}s, isTokenValid %{public}d",
        GET_MASKED_NUM_STRING(bindingId).c_str(), isTokenValid);
    return true;
}

void HostBindingManagerImpl::StartObtainTokenRequests(const UserKey &activeUserKey, uint32_t lockStateAuthTypeValue,
    const std::vector<uint8_t> &fwkUnlockMessage)
{
    IAM_LOGI("start, userId=%{public}d, subProfileId=%{public}d", activeUserKey.userId, activeUserKey.subProfileId);

    if (activeUserKey_ != activeUserKey) {
        IAM_LOGI("userKey mismatch: requested userId %{public}d subProfileId %{public}d, "
                 "active userId %{public}d subProfileId %{public}d, skip",
            activeUserKey.userId, activeUserKey.subProfileId, activeUserKey_.userId, activeUserKey_.subProfileId);
        return;
    }

    auto localProfile = GetCrossDeviceCommManager().GetLocalDeviceProfile();
    if (!HasCapability(localProfile.companionCapabilities, Capability::OBTAIN_TOKEN)) {
        IAM_LOGI("obtain token capability not supported by local product, skip");
        return;
    }

    for (const auto &hostBinding : hostBindings_) {
        ENSURE_OR_CONTINUE(hostBinding != nullptr);

        if (hostBinding->IsBindingSignatureRequired()) {
            IAM_LOGI("binding %{public}s carries a binding signature key, obtain token not support",
                GET_MASKED_NUM_STRING(hostBinding->GetBindingId()).c_str());
            continue;
        }

        BindingId bindingId = hostBinding->GetBindingId();
        const DeviceKey &hostDeviceKey = hostBinding->GetHostDeviceKey();
        IAM_LOGI("binding %{public}s creating CompanionObtainTokenRequest for host device idType=%{public}d, "
                 "userId=%{public}d",
            GET_MASKED_NUM_STRING(bindingId).c_str(), static_cast<int32_t>(hostDeviceKey.idType),
            hostDeviceKey.deviceUserId);
        auto request = GetRequestFactory().CreateCompanionObtainTokenRequest(hostDeviceKey, lockStateAuthTypeValue,
            fwkUnlockMessage);
        ENSURE_OR_CONTINUE(request != nullptr);

        bool result = GetRequestManager().Start(request);
        if (!result) {
            IAM_LOGE("binding %{public}s failed to start CompanionObtainTokenRequest",
                GET_MASKED_NUM_STRING(bindingId).c_str());
            continue;
        }

        IAM_LOGI("binding %{public}s successfully started CompanionObtainTokenRequest",
            GET_MASKED_NUM_STRING(bindingId).c_str());
    }

    IAM_LOGI("end");
}

void HostBindingManagerImpl::RevokeTokens(UserId userId, const std::string &reason)
{
    IAM_LOGI("start, userId=%{public}d, reason=%{public}s", userId, reason.c_str());

    if (activeUserKey_.userId != userId) {
        IAM_LOGI("user id %{public}d mismatch with active user id %{public}d, skip", userId, activeUserKey_.userId);
        return;
    }

    IAM_LOGI("Found %{public}zu host bindings in total", hostBindings_.size());

    std::string actualReason = reason.empty() ? "property freeze" : reason;
    for (const auto &hostBinding : hostBindings_) {
        ENSURE_OR_CONTINUE(hostBinding != nullptr);
        hostBinding->SetTokenValid(false, actualReason);
    }

    IAM_LOGI("end");
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
