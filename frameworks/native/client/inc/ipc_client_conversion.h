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

#ifndef IPC_CLIENT_CONVERSION_H
#define IPC_CLIENT_CONVERSION_H

#include "companion_device_auth_common_defines.h"
#include "companion_device_auth_types.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
ClientDeviceKey ToClientDeviceKey(const IpcDeviceKey &deviceKey);
ClientDeviceStatus ToClientDeviceStatus(const IpcDeviceStatus &deviceStatus);
ClientTemplateStatus ToClientTemplateStatus(const IpcTemplateStatus &templateStatus);
IpcDeviceKey ToIpcDeviceKey(const ClientDeviceKey &deviceKey);
void PrintIpcTemplateStatus(const IpcTemplateStatus &ipcTemplateStatus);
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
#endif // IPC_CLIENT_CONVERSION_H
