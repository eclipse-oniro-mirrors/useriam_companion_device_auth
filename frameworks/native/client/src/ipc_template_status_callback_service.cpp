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

#include "ipc_template_status_callback_service.h"

#include <cinttypes>
#include <memory>

#include "iam_check.h"
#include "iam_logger.h"
#include "iam_para2str.h"

#include "common_defines.h"
#include "companion_device_auth_common_defines.h"
#include "ipc_client_conversion.h"

#define LOG_TAG "CDA_SDK"
#define LOG_FILE_ID LOG_FILE_IPC_TEMPLATE_STATUS_CB_SERVICE

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
IpcTemplateStatusCallbackService::IpcTemplateStatusCallbackService(int32_t userId,
    const std::shared_ptr<ITemplateStatusCallback> &impl)
    : localUserId_(userId),
      callback_(impl)
{
}

int32_t IpcTemplateStatusCallbackService::OnTemplateStatusChange(
    const std::vector<IpcTemplateStatus> &templateStatusList)
{
    IAM_LOGI("start, size:%{public}zu", templateStatusList.size());
    ENSURE_OR_RETURN_VAL(callback_ != nullptr, GENERAL_ERROR);

    std::vector<ClientTemplateStatus> clientTemplateStatusList;
    for (const auto &templateStatus : templateStatusList) {
        PrintIpcTemplateStatus(templateStatus);
        clientTemplateStatusList.push_back(ToClientTemplateStatus(templateStatus));
    }

    callback_->OnTemplateStatusChange(clientTemplateStatusList);
    return SUCCESS;
}

int32_t IpcTemplateStatusCallbackService::GetLocalUserId()
{
    return localUserId_;
}

std::shared_ptr<ITemplateStatusCallback> IpcTemplateStatusCallbackService::GetCallback()
{
    return callback_;
}

int32_t IpcTemplateStatusCallbackService::CallbackEnter([[maybe_unused]] uint32_t code)
{
    IAM_LOGI("start, code:%{public}u", code);
    return SUCCESS;
}

int32_t IpcTemplateStatusCallbackService::CallbackExit([[maybe_unused]] uint32_t code, [[maybe_unused]] int32_t result)
{
    IAM_LOGI("leave, code:%{public}u, result:%{public}d", code, result);
    return SUCCESS;
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS