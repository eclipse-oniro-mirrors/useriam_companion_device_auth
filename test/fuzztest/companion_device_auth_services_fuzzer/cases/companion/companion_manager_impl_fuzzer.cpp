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

#include <cstdint>
#include <memory>
#include <vector>

#include "fuzzer/FuzzedDataProvider.h"

#include "companion_manager_impl.h"
#include "fuzz_constants.h"
#include "fuzz_data_generator.h"
#include "fuzz_registry.h"
#include "user_key_manager.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

using CompanionManagerImplFuzzFunction = void (*)(std::shared_ptr<CompanionManagerImpl> &manager,
    FuzzedDataProvider &fuzzData);

static void FuzzReload(std::shared_ptr<CompanionManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    uint8_t count = fuzzData.ConsumeIntegralInRange<uint8_t>(0, FUZZ_MAX_BUSINESS_IDS_COUNT);
    std::vector<PersistedCompanionStatus> companionList;
    for (uint8_t i = 0; i < count; ++i) {
        PersistedCompanionStatus status;
        status.templateId = fuzzData.ConsumeIntegral<TemplateId>();
        status.hostUserKey.userId = fuzzData.ConsumeIntegral<UserId>();
        status.companionDeviceKey = GenerateFuzzDeviceKey(fuzzData);
        status.isValid = fuzzData.ConsumeBool();
        companionList.push_back(status);
    }
    std::vector<TemplateId> activeUserTemplateIds; // Empty for fuzzer test
    manager->Reload(companionList, activeUserTemplateIds);
}

static void FuzzGetCompanionStatusByTemplate(std::shared_ptr<CompanionManagerImpl> &manager,
    FuzzedDataProvider &fuzzData)
{
    TemplateId templateId = fuzzData.ConsumeIntegral<TemplateId>();
    auto status = manager->GetCompanionStatus(templateId);
    (void)status;
}

static void FuzzGetCompanionStatusByUserAndDevice(std::shared_ptr<CompanionManagerImpl> &manager,
    FuzzedDataProvider &fuzzData)
{
    UserKey hostUserKey { fuzzData.ConsumeIntegral<UserId>(), INVALID_SUB_PROFILE_ID };
    DeviceKey companionDeviceKey = GenerateFuzzDeviceKey(fuzzData);
    auto status = manager->GetCompanionStatus(hostUserKey, companionDeviceKey);
    (void)status;
}

static void FuzzGetAllCompanionStatus(std::shared_ptr<CompanionManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    (void)fuzzData;
    auto allStatus = manager->GetAllCompanionStatus();
    (void)allStatus;
}

static void FuzzSubscribeCompanionDeviceStatusChange(std::shared_ptr<CompanionManagerImpl> &manager,
    FuzzedDataProvider &fuzzData)
{
    (void)fuzzData;
    OnCompanionDeviceStatusChange callback = [](const std::vector<CompanionStatus> &statusList) { (void)statusList; };
    auto subscription = manager->SubscribeCompanionDeviceStatusChange(std::move(callback));
    (void)subscription;
}

static void FuzzUpdateCompanionEnabledBusinessIds(std::shared_ptr<CompanionManagerImpl> &manager,
    FuzzedDataProvider &fuzzData)
{
    TemplateId templateId = fuzzData.ConsumeIntegral<TemplateId>();
    uint8_t count = fuzzData.ConsumeIntegralInRange<uint8_t>(0, FUZZ_MAX_BUSINESS_IDS_COUNT);
    std::vector<BusinessId> businessIds;
    for (uint8_t j = 0; j < count; ++j) {
        businessIds.push_back(static_cast<BusinessId>(fuzzData.ConsumeIntegral<int32_t>()));
    }
    ResultCode result = manager->UpdateCompanionEnabledBusinessIds(templateId, businessIds);
    (void)result;
}

static void FuzzSetCompanionTokenAuthAtl(std::shared_ptr<CompanionManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    TemplateId templateId = fuzzData.ConsumeIntegral<TemplateId>();
    if (fuzzData.ConsumeBool()) {
        Atl atl = fuzzData.ConsumeIntegral<Atl>();
        bool forAddCompanion = fuzzData.ConsumeBool();
        bool result = manager->SetCompanionTokenAuthAtl(templateId, atl, forAddCompanion);
        (void)result;
    } else {
        bool forAddCompanion = fuzzData.ConsumeBool();
        bool result = manager->SetCompanionTokenAuthAtl(templateId, std::nullopt, forAddCompanion);
        (void)result;
    }
}

static void FuzzStartIssueTokenRequests(std::shared_ptr<CompanionManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    uint8_t count = fuzzData.ConsumeIntegralInRange<uint8_t>(0, FUZZ_MAX_DEVICE_STATUS_COUNT);
    std::vector<TemplateId> templateIds;
    for (uint8_t j = 0; j < count; ++j) {
        templateIds.push_back(fuzzData.ConsumeIntegral<TemplateId>());
    }
    uint32_t lockStateAuthTypeValue = fuzzData.ConsumeIntegral<uint32_t>();
    uint32_t msgSize = fuzzData.ConsumeIntegralInRange<uint32_t>(0, FUZZ_MAX_FWK_MESSAGE_LENGTH);
    std::vector<uint8_t> fwkUnlockMessage = fuzzData.ConsumeBytes<uint8_t>(msgSize);
    manager->StartIssueTokenRequests(templateIds, lockStateAuthTypeValue, fwkUnlockMessage);
}

static void FuzzRevokeTokens(std::shared_ptr<CompanionManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    uint8_t count = fuzzData.ConsumeIntegralInRange<uint8_t>(0, FUZZ_MAX_DEVICE_STATUS_COUNT);
    for (uint8_t j = 0; j < count; ++j) {
        TemplateId templateId = fuzzData.ConsumeIntegral<TemplateId>();
        bool forAddCompanion = fuzzData.ConsumeBool();
        manager->SetCompanionTokenAuthAtl(templateId, std::nullopt, forAddCompanion);
    }
}

static void FuzzFindCompanionByTemplateId(std::shared_ptr<CompanionManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    TemplateId templateId = fuzzData.ConsumeIntegral<TemplateId>();
    auto companion = manager->FindCompanionByTemplateId(templateId);
    (void)companion;
}

static void FuzzFindCompanionByDeviceUser(std::shared_ptr<CompanionManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    UserKey userKey { fuzzData.ConsumeIntegral<UserId>(), INVALID_SUB_PROFILE_ID };
    DeviceKey deviceKey = GenerateFuzzDeviceKey(fuzzData);
    auto companion = manager->FindCompanionByDeviceUser(userKey, deviceKey);
    (void)companion;
}

static void FuzzBeginAddCompanion(std::shared_ptr<CompanionManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    HostBeginAddCompanionInput params;
    params.requestId = fuzzData.ConsumeIntegral<RequestId>();
    params.scheduleId = fuzzData.ConsumeIntegral<ScheduleId>();
    params.hostDeviceKey = GenerateFuzzDeviceKey(fuzzData);
    params.companionDeviceKey = GenerateFuzzDeviceKey(fuzzData);
    uint32_t fwkMessageSize = fuzzData.ConsumeIntegralInRange<uint32_t>(0, FUZZ_MAX_FWK_MESSAGE_LENGTH);
    params.fwkMessage = fuzzData.ConsumeBytes<uint8_t>(fwkMessageSize);
    params.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint8_t>());
    uint32_t replySize = fuzzData.ConsumeIntegralInRange<uint32_t>(0, FUZZ_MAX_MESSAGE_LENGTH);
    params.secMessage = fuzzData.ConsumeBytes<uint8_t>(replySize);
    std::vector<uint8_t> beginAddHostBindingReplySecMessage;
    std::vector<SelectedAlgorithms> selectedAlgorithmsList;
    manager->BeginAddCompanion(params, beginAddHostBindingReplySecMessage, selectedAlgorithmsList);
}

static void FuzzEndAddCompanion(std::shared_ptr<CompanionManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    HostEndAddCompanionInput input;
    input.requestId = fuzzData.ConsumeIntegral<RequestId>();
    input.companionStatus.templateId = fuzzData.ConsumeIntegral<TemplateId>();
    input.companionStatus.hostUserKey.userId = fuzzData.ConsumeIntegral<UserId>();
    input.companionStatus.companionDeviceKey = GenerateFuzzDeviceKey(fuzzData);
    input.companionStatus.isValid = fuzzData.ConsumeBool();
    input.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint8_t>());
    uint32_t supportedBusinessIdsSize = fuzzData.ConsumeIntegralInRange<uint32_t>(0, FUZZ_MAX_BUSINESS_IDS_COUNT);
    for (uint32_t i = 0; i < supportedBusinessIdsSize; ++i) {
        input.supportedBusinessIds.push_back(static_cast<BusinessId>(fuzzData.ConsumeIntegral<int32_t>()));
    }
    uint32_t replySize = fuzzData.ConsumeIntegralInRange<uint32_t>(0, FUZZ_MAX_MESSAGE_LENGTH);
    input.secMessage = fuzzData.ConsumeBytes<uint8_t>(replySize);
    HostEndAddCompanionOutput output;
    manager->EndAddCompanion(input, output);
}

static void FuzzRemoveCompanion(std::shared_ptr<CompanionManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    TemplateId templateId = fuzzData.ConsumeIntegral<TemplateId>();
    ConnectionMode connectionMode = fuzzData.ConsumeBool() ? ConnectionMode::FOREGROUND : ConnectionMode::BACKGROUND;
    manager->RemoveCompanion(templateId, true, connectionMode);
}

static void FuzzOnActiveUserKeyChanged(std::shared_ptr<CompanionManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    UserId userId = fuzzData.ConsumeIntegral<UserId>();
    int32_t subProfileId = fuzzData.ConsumeIntegral<int32_t>();
    manager->OnActiveUserKeyChanged(UserKey { userId, subProfileId });
}

static void FuzzInitialize(std::shared_ptr<CompanionManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    (void)fuzzData;
    manager->Initialize();
}

static void FuzzUnsubscribeCompanionDeviceStatusChange(std::shared_ptr<CompanionManagerImpl> &manager,
    FuzzedDataProvider &fuzzData)
{
    SubscribeId subscriptionId = fuzzData.ConsumeIntegral<SubscribeId>();
    manager->UnsubscribeCompanionDeviceStatusChange(subscriptionId);
}

static void FuzzNotifyCompanionStatusChange(std::shared_ptr<CompanionManagerImpl> &manager,
    FuzzedDataProvider &fuzzData)
{
    (void)fuzzData;
    manager->NotifyCompanionStatusChange();
}

static void FuzzHandleRemoveHostBindingComplete(std::shared_ptr<CompanionManagerImpl> &manager,
    FuzzedDataProvider &fuzzData)
{
    TemplateId templateId = fuzzData.ConsumeIntegral<TemplateId>();
    manager->HandleRemoveHostBindingComplete(templateId);
}

static void FuzzOnTemplateListChanged(std::shared_ptr<CompanionManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    UserId userId = fuzzData.ConsumeIntegral<UserId>();
    uint8_t count = fuzzData.ConsumeIntegralInRange<uint8_t>(0, FUZZ_MAX_DEVICE_STATUS_COUNT);
    std::vector<TemplateId> templateIds;
    for (uint8_t i = 0; i < count; ++i) {
        templateIds.push_back(fuzzData.ConsumeIntegral<TemplateId>());
    }
    manager->OnTemplateListChanged(userId, templateIds);
}

static void FuzzReloadSingleCompanion(std::shared_ptr<CompanionManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    PersistedCompanionStatus persistedStatus;
    persistedStatus.templateId = fuzzData.ConsumeIntegral<TemplateId>();
    persistedStatus.hostUserKey.userId = fuzzData.ConsumeIntegral<UserId>();
    persistedStatus.companionDeviceKey = GenerateFuzzDeviceKey(fuzzData);
    persistedStatus.isValid = fuzzData.ConsumeBool();

    uint8_t count = fuzzData.ConsumeIntegralInRange<uint8_t>(0, FUZZ_MAX_DEVICE_STATUS_COUNT);
    std::vector<TemplateId> activeUserTemplateIds;
    for (uint8_t i = 0; i < count; ++i) {
        activeUserTemplateIds.push_back(fuzzData.ConsumeIntegral<TemplateId>());
    }

    uint64_t nowMs = fuzzData.ConsumeIntegral<uint64_t>();
    manager->ReloadSingleCompanion(persistedStatus, activeUserTemplateIds, nowMs);
}

static void FuzzAddCompanionInternal(std::shared_ptr<CompanionManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    // Test AddCompanionInternal via BeginAddCompanion
    HostBeginAddCompanionInput params;
    params.requestId = fuzzData.ConsumeIntegral<RequestId>();
    params.scheduleId = fuzzData.ConsumeIntegral<ScheduleId>();
    params.hostDeviceKey = GenerateFuzzDeviceKey(fuzzData);
    params.companionDeviceKey = GenerateFuzzDeviceKey(fuzzData);
    uint32_t fwkMessageSize = fuzzData.ConsumeIntegralInRange<uint32_t>(0, FUZZ_MAX_FWK_MESSAGE_LENGTH);
    params.fwkMessage = fuzzData.ConsumeBytes<uint8_t>(fwkMessageSize);
    params.secureProtocolId = static_cast<SecureProtocolId>(fuzzData.ConsumeIntegral<uint8_t>());
    uint32_t replySize = fuzzData.ConsumeIntegralInRange<uint32_t>(0, FUZZ_MAX_MESSAGE_LENGTH);
    params.secMessage = fuzzData.ConsumeBytes<uint8_t>(replySize);
    std::vector<uint8_t> beginAddHostBindingReplySecMessage;
    std::vector<SelectedAlgorithms> selectedAlgorithmsList;

    manager->BeginAddCompanion(params, beginAddHostBindingReplySecMessage, selectedAlgorithmsList);
}

static void FuzzRemoveCompanionInternal(std::shared_ptr<CompanionManagerImpl> &manager, FuzzedDataProvider &fuzzData)
{
    // Test RemoveCompanionInternal via RemoveCompanion
    TemplateId templateId = fuzzData.ConsumeIntegral<TemplateId>();
    ConnectionMode connectionMode = fuzzData.ConsumeBool() ? ConnectionMode::FOREGROUND : ConnectionMode::BACKGROUND;
    manager->RemoveCompanion(templateId, true, connectionMode);
}

static const CompanionManagerImplFuzzFunction g_fuzzFuncs[] = {
    FuzzReload,
    FuzzGetCompanionStatusByTemplate,
    FuzzGetCompanionStatusByUserAndDevice,
    FuzzGetAllCompanionStatus,
    FuzzSubscribeCompanionDeviceStatusChange,
    FuzzUnsubscribeCompanionDeviceStatusChange,
    FuzzUpdateCompanionEnabledBusinessIds,
    FuzzSetCompanionTokenAuthAtl,
    FuzzStartIssueTokenRequests,
    FuzzRevokeTokens,
    FuzzFindCompanionByTemplateId,
    FuzzFindCompanionByDeviceUser,
    FuzzBeginAddCompanion,
    FuzzEndAddCompanion,
    FuzzRemoveCompanion,
    FuzzOnActiveUserKeyChanged,
    FuzzInitialize,
    FuzzNotifyCompanionStatusChange,
    FuzzHandleRemoveHostBindingComplete,
    FuzzOnTemplateListChanged,
    FuzzReloadSingleCompanion,
    FuzzAddCompanionInternal,
    FuzzRemoveCompanionInternal,
};

constexpr uint8_t NUM_FUZZ_OPERATIONS = sizeof(g_fuzzFuncs) / sizeof(CompanionManagerImplFuzzFunction);

void FuzzCompanionManagerImpl(FuzzedDataProvider &fuzzData)
{
    auto manager = std::make_shared<CompanionManagerImpl>();
    if (!manager) {
        return;
    }

    for (size_t i = 0; i < NUM_FUZZ_OPERATIONS; ++i) {
        if (fuzzData.remaining_bytes() < MINIMUM_REMAINING_BYTES) {
            break;
        }
        g_fuzzFuncs[i](manager, fuzzData);

        EnsureAllTaskExecuted();
    }

    constexpr uint32_t loopCount = BASE_LOOP_COUNT + NUM_FUZZ_OPERATIONS * LOOP_PER_OPERATION;
    for (uint32_t i = 0; i < loopCount; ++i) {
        if (!fuzzData.remaining_bytes()) {
            break;
        }
        uint8_t operation = fuzzData.ConsumeIntegralInRange<uint8_t>(0, NUM_FUZZ_OPERATIONS - 1);
        g_fuzzFuncs[operation](manager, fuzzData);
        EnsureAllTaskExecuted();
    }
}

FUZZ_REGISTER(FuzzCompanionManagerImpl)

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
