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

#include "ipc_client_conversion.h"

#include <cinttypes>

#include "iam_logger.h"
#include "iam_para2str.h"

#define LOG_TAG "CDA_SDK"
#define LOG_FILE_ID LOG_FILE_IPC_CLIENT_CONVERSION

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
ClientDeviceKey ToClientDeviceKey(const IpcDeviceKey &deviceKey)
{
    ClientDeviceKey clientDeviceKey {};
    clientDeviceKey.deviceIdType = deviceKey.deviceIdType;
    clientDeviceKey.deviceId = deviceKey.deviceId;
    clientDeviceKey.deviceUserId = deviceKey.deviceUserId;
    clientDeviceKey.deviceSubProfileId = deviceKey.deviceSubProfileId;
    return clientDeviceKey;
}

ClientDeviceStatus ToClientDeviceStatus(const IpcDeviceStatus &deviceStatus)
{
    ClientDeviceStatus clientDeviceStatus {};
    clientDeviceStatus.deviceKey = ToClientDeviceKey(deviceStatus.deviceKey);
    clientDeviceStatus.deviceUserName = deviceStatus.deviceUserName;
    clientDeviceStatus.deviceModelInfo = deviceStatus.deviceModelInfo;
    clientDeviceStatus.deviceName = deviceStatus.deviceName;
    clientDeviceStatus.isOnline = deviceStatus.isOnline;
    clientDeviceStatus.supportedBusinessIds = deviceStatus.supportedBusinessIds;
    clientDeviceStatus.deviceSubProfileName = deviceStatus.deviceSubProfileName;
    clientDeviceStatus.maxAuthTrustLevel = deviceStatus.maxAuthTrustLevel;
    return clientDeviceStatus;
}

ClientTemplateStatus ToClientTemplateStatus(const IpcTemplateStatus &templateStatus)
{
    ClientTemplateStatus clientTemplateStatus {};
    clientTemplateStatus.templateId = templateStatus.templateId;
    clientTemplateStatus.isConfirmed = templateStatus.isConfirmed;
    clientTemplateStatus.isValid = templateStatus.isValid;
    clientTemplateStatus.localUserId = templateStatus.localUserId;
    clientTemplateStatus.addedTime = templateStatus.addedTime;
    clientTemplateStatus.enabledBusinessIds = templateStatus.enabledBusinessIds;
    clientTemplateStatus.deviceStatus = ToClientDeviceStatus(templateStatus.deviceStatus);
    clientTemplateStatus.authTrustLevel =
        templateStatus.hasAuthTrustLevel ? std::optional<int32_t>(templateStatus.authTrustLevel) : std::nullopt;
    return clientTemplateStatus;
}

IpcDeviceKey ToIpcDeviceKey(const ClientDeviceKey &deviceKey)
{
    IpcDeviceKey ipcDeviceKey;
    ipcDeviceKey.deviceIdType = deviceKey.deviceIdType;
    ipcDeviceKey.deviceId = deviceKey.deviceId;
    ipcDeviceKey.deviceUserId = deviceKey.deviceUserId;
    ipcDeviceKey.deviceSubProfileId = deviceKey.deviceSubProfileId;
    return ipcDeviceKey;
}

void PrintIpcTemplateStatus(const IpcTemplateStatus &ipcTemplateStatus)
{
    IAM_LOGI("templateId:%{public}s, confirmed:%{public}d, valid:%{public}d, localUserId:%{public}d, "
             "addedTime:%{public}" PRId64 ", enabledBusinessIds:%{public}s, "
             "key(idType:%{public}d, id:%{public}s, userId:%{public}d), "
             "userName:%{public}s, modelInfo:%{public}s, name:%{public}s, online:%{public}d, "
             "supportedBusinessIds:%{public}s, atl(valid:%{public}d, value:%{public}d)",
        GET_MASKED_NUM_CSTR(ipcTemplateStatus.templateId), ipcTemplateStatus.isConfirmed, ipcTemplateStatus.isValid,
        ipcTemplateStatus.localUserId, ipcTemplateStatus.addedTime,
        GetVectorString(ipcTemplateStatus.enabledBusinessIds).c_str(),
        ipcTemplateStatus.deviceStatus.deviceKey.deviceIdType,
        GetMaskedString(ipcTemplateStatus.deviceStatus.deviceKey.deviceId).c_str(),
        ipcTemplateStatus.deviceStatus.deviceKey.deviceUserId,
        GET_MASKED_STR_CSTR(ipcTemplateStatus.deviceStatus.deviceUserName),
        GET_MASKED_STR_CSTR(ipcTemplateStatus.deviceStatus.deviceModelInfo),
        GET_MASKED_STR_CSTR(ipcTemplateStatus.deviceStatus.deviceName), ipcTemplateStatus.deviceStatus.isOnline,
        GetVectorString(ipcTemplateStatus.deviceStatus.supportedBusinessIds).c_str(),
        ipcTemplateStatus.hasAuthTrustLevel, ipcTemplateStatus.authTrustLevel);
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
