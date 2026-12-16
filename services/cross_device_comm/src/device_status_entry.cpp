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

#include "device_status_entry.h"

#include <cstdint>

#include "iam_check.h"
#include "iam_logger.h"
#include "iam_para2str.h"

#include "adapter_manager.h"
#include "enum_converter.h"
#include "task_runner_manager.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_DEVICE_STATUS_ENTRY

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

DeviceStatusEntry::DeviceStatusEntry(const PhysicalDeviceStatus &physicalStatus, std::function<void()> &&retrySync,
    std::vector<BusinessId> hostSupportBusinessIds)
    : physicalDeviceKey(physicalStatus.physicalDeviceKey),
      channelId(physicalStatus.channelId),
      deviceModelInfo(physicalStatus.deviceModelInfo),
      deviceUserName(),
      physicalDeviceName(physicalStatus.deviceName),
      syncDeviceName(),
      useSyncDeviceName(physicalStatus.useSyncDeviceName),
      selectedProtocolId(ProtocolId::INVALID),
      secureProtocolId(SecureProtocolId::INVALID),
      deviceType(physicalStatus.deviceType),
      capabilities(),
      isAuthMaintainActive(physicalStatus.isAuthMaintainActive),
      atlRevokeDelayMs(physicalStatus.atlRevokeDelayMs),
      physicalMaxAuthTrustLevel(physicalStatus.maxAuthTrustLevel),
      refreshToken(physicalStatus.refreshToken),
      reportUnsynced(physicalStatus.reportUnsynced),
      isSynced(false),
      isSyncInProgress(false),
      hostSupportBusinessIds_(std::move(hostSupportBusinessIds)),
      physicalCompanionBusinessIds_(physicalStatus.supportedBusinessIds),
      syncCompanionBusinessIds_()
{
    RecomputeEffectiveBusinessIds();

    constexpr uint32_t syncRetryBaseDelayMs = 16000;         // 16 seconds
    constexpr uint32_t syncRetryMaxDelayMs = 30 * 60 * 1000; // 30 minutes
    constexpr uint32_t syncRetryMaxCount = 10;
    BackoffRetryTimer::Config config { .name = "Sync(" + GET_MASKED_STR_STRING(physicalDeviceKey.deviceId) + ")",
        .baseDelayMs = syncRetryBaseDelayMs,
        .maxDelayMs = syncRetryMaxDelayMs,
        .maxRetryCount = syncRetryMaxCount };
    syncRetryTimer_ = std::make_unique<BackoffRetryTimer>(config, std::move(retrySync));
    ENSURE_OR_RETURN(syncRetryTimer_ != nullptr);
}

DeviceStatusEntry::DeviceStatusEntry(DeviceStatusEntry &&other) noexcept
    : physicalDeviceKey(std::move(other.physicalDeviceKey)),
      channelId(other.channelId),
      deviceUserKey(other.deviceUserKey),
      deviceModelInfo(std::move(other.deviceModelInfo)),
      deviceUserName(std::move(other.deviceUserName)),
      physicalDeviceName(std::move(other.physicalDeviceName)),
      syncDeviceName(std::move(other.syncDeviceName)),
      deviceSubProfileName(std::move(other.deviceSubProfileName)),
      useSyncDeviceName(other.useSyncDeviceName),
      selectedProtocolId(other.selectedProtocolId),
      freshBindingProtocolId(other.freshBindingProtocolId),
      secureProtocolId(other.secureProtocolId),
      deviceType(other.deviceType),
      capabilities(std::move(other.capabilities)),
      isAuthMaintainActive(other.isAuthMaintainActive),
      atlRevokeDelayMs(other.atlRevokeDelayMs),
      physicalMaxAuthTrustLevel(other.physicalMaxAuthTrustLevel),
      syncMaxAuthTrustLevel(other.syncMaxAuthTrustLevel),
      refreshToken(other.refreshToken),
      reportUnsynced(other.reportUnsynced),
      isSynced(other.isSynced),
      isSyncInProgress(other.isSyncInProgress),
      lastSyncTimeMs(other.lastSyncTimeMs),
      inProgressAttemptId(other.inProgressAttemptId),
      inProgressConnectionMode(other.inProgressConnectionMode),
      pendingResync(other.pendingResync),
      syncWaiters(std::move(other.syncWaiters)),
      hostSupportBusinessIds_(std::move(other.hostSupportBusinessIds_)),
      physicalCompanionBusinessIds_(std::move(other.physicalCompanionBusinessIds_)),
      syncCompanionBusinessIds_(std::move(other.syncCompanionBusinessIds_)),
      effectiveBusinessIds_(std::move(other.effectiveBusinessIds_)),
      syncRetryTimer_(std::move(other.syncRetryTimer_))
{
}

DeviceStatusEntry::~DeviceStatusEntry()
{
    if (syncWaiters.empty()) {
        return;
    }
    IAM_LOGW("unsettled sync waiters on entry destruction: device=%{public}s, count=%{public}zu",
        GET_MASKED_STR_CSTR(physicalDeviceKey.deviceId), syncWaiters.size());
    NotifySyncWaiters(ResultCode::GENERAL_ERROR);
}

void DeviceStatusEntry::OnSyncSuccess()
{
    if (syncRetryTimer_ != nullptr) {
        syncRetryTimer_->Reset();
    }
    auto syncTime = GetTimeKeeper().GetSteadyTimeMs();
    if (syncTime.has_value()) {
        lastSyncTimeMs = syncTime.value();
    }
}

void DeviceStatusEntry::OnSyncFailure()
{
    if (syncRetryTimer_ != nullptr) {
        syncRetryTimer_->OnFailure();
    }
}

void DeviceStatusEntry::ResetRetry()
{
    if (syncRetryTimer_ != nullptr) {
        syncRetryTimer_->ResetBackoff();
    }
}

void DeviceStatusEntry::OnSyncAbort()
{
    if (syncRetryTimer_ != nullptr) {
        syncRetryTimer_->Reset();
    }
}

void DeviceStatusEntry::NotifySyncWaiters(ResultCode resultCode)
{
    if (syncWaiters.empty()) {
        return;
    }
    IAM_LOGI("notify sync waiters: device=%{public}s, count=%{public}zu, resultCode=%{public}d",
        GET_MASKED_STR_CSTR(physicalDeviceKey.deviceId), syncWaiters.size(), static_cast<int32_t>(resultCode));
    OnDeviceSyncResult callback = TakeCombinedSyncWaiter();
    TaskRunnerManager::GetInstance().PostTaskOnResident([resultCode, callback = std::move(callback)]() {
        if (callback) {
            callback(resultCode);
        }
    });
}

OnDeviceSyncResult DeviceStatusEntry::TakeCombinedSyncWaiter()
{
    return [waiters = std::move(syncWaiters)](ResultCode resultCode) {
        for (auto &callback : waiters) {
            ENSURE_OR_CONTINUE(callback != nullptr);
            callback(resultCode);
        }
    };
}

std::string DeviceStatusEntry::GetDeviceName() const
{
    if (useSyncDeviceName && !syncDeviceName.empty()) {
        return syncDeviceName;
    }
    return physicalDeviceName;
}

DeviceKey DeviceStatusEntry::BuildDeviceKey() const
{
    DeviceKey deviceKey {};
    deviceKey.idType = physicalDeviceKey.idType;
    deviceKey.deviceId = physicalDeviceKey.deviceId;
    deviceKey.deviceUserId = deviceUserKey.userId;
    deviceKey.deviceSubProfileId = deviceUserKey.subProfileId;
    return deviceKey;
}

DeviceStatus DeviceStatusEntry::BuildDeviceStatus() const
{
    DeviceStatus status {};
    status.deviceKey.idType = physicalDeviceKey.idType;
    status.deviceKey.deviceId = physicalDeviceKey.deviceId;
    status.deviceKey.deviceUserId = deviceUserKey.userId;
    status.deviceKey.deviceSubProfileId = deviceUserKey.subProfileId;
    status.deviceSubProfileName = deviceSubProfileName;
    status.channelId = channelId;
    status.deviceName = GetDeviceName();
    status.deviceUserName = deviceUserName;
    status.deviceModelInfo = deviceModelInfo;
    status.selectedProtocolId = selectedProtocolId;
    status.freshBindingProtocolId = freshBindingProtocolId;
    status.secureProtocolId = secureProtocolId;
    status.capabilities = capabilities;
    status.supportedBusinessIds = effectiveBusinessIds_;
    status.isOnline = isSynced;
    status.isAuthMaintainActive = isAuthMaintainActive;
    status.deviceType = deviceType;
    status.atlRevokeDelayMs = atlRevokeDelayMs;
    status.maxAuthTrustLevel = syncMaxAuthTrustLevel.value_or(physicalMaxAuthTrustLevel);
    status.refreshToken = refreshToken;
    status.lastSyncTimeMs = lastSyncTimeMs;
    return status;
}

bool DeviceStatusEntry::SetPhysicalCompanionBusinessIds(std::vector<BusinessId> physicalCompanionBusinessIds)
{
    physicalCompanionBusinessIds_ = std::move(physicalCompanionBusinessIds);
    auto previousEffective = effectiveBusinessIds_;
    RecomputeEffectiveBusinessIds();
    return previousEffective != effectiveBusinessIds_;
}

bool DeviceStatusEntry::SetSyncCompanionBusinessIds(std::vector<BusinessId> syncCompanionBusinessIds)
{
    syncCompanionBusinessIds_ = std::move(syncCompanionBusinessIds);
    auto previousEffective = effectiveBusinessIds_;
    RecomputeEffectiveBusinessIds();
    return previousEffective != effectiveBusinessIds_;
}

const std::vector<BusinessId> &DeviceStatusEntry::GetSupportedBusinessIds() const
{
    return effectiveBusinessIds_;
}

void DeviceStatusEntry::RecomputeEffectiveBusinessIds()
{
    // Sync-sourced ids are authoritative when present; otherwise degrade to the physical-layer ids.
    const std::vector<BusinessId> &deviceSupportedBusinessIds =
        syncCompanionBusinessIds_.empty() ? physicalCompanionBusinessIds_ : syncCompanionBusinessIds_;
    effectiveBusinessIds_ = IntersectLists(hostSupportBusinessIds_, deviceSupportedBusinessIds);
    IAM_LOGI("recompute effective business ids: host=%{public}s, device=%{public}s, effective=%{public}s",
        GetVectorString(BusinessIdConverter::ToUnderlyingVec(hostSupportBusinessIds_)).c_str(),
        GetVectorString(BusinessIdConverter::ToUnderlyingVec(deviceSupportedBusinessIds)).c_str(),
        GetVectorString(BusinessIdConverter::ToUnderlyingVec(effectiveBusinessIds_)).c_str());
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
