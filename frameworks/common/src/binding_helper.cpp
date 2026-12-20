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

#include "binding_helper.h"

#include "accesstoken_kit.h"
#include "iam_check.h"
#include "iam_logger.h"
#include "ipc_skeleton.h"
#include "tokenid_kit.h"

#define LOG_TAG "CDA_COMMON"
#define LOG_FILE_ID LOG_FILE_CDA_FWK_COMMON

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
int32_t MapResultToApiError(int32_t error)
{
    if (error == INVALID_BUSINESS_ID) {
        return FRAMEWORKS_INVALID_PARAMS;
    }
    if ((error == USER_ID_NOT_FOUND) || (error == NOT_ENROLLED)) {
        return FRAMEWORKS_NOT_FOUND;
    }
    if (error == CHECK_PERMISSION_FAILED) {
        return FRAMEWORKS_CHECK_PERMISSION_FAILED;
    }
    if (error == CHECK_SYSTEM_PERMISSION_FAILED) {
        return FRAMEWORKS_CHECK_SYSTEM_PERMISSION_FAILED;
    }
    if (error == INVALID_PARAMETERS) {
        return FRAMEWORKS_INVALID_PARAMS;
    }
    return FRAMEWORKS_GENERAL_ERROR;
}

int32_t CheckSelfPermission(const std::string &permission)
{
    using namespace OHOS::Security::AccessToken;
    uint64_t fullTokenId = OHOS::IPCSkeleton::GetSelfTokenID();
    AccessTokenID tokenId = fullTokenId & TOKEN_ID_LOW_MASK;

    if (AccessTokenKit::VerifyAccessToken(tokenId, permission) != RET_SUCCESS) {
        IAM_LOGE("check permission %{public}s failed", permission.c_str());
        return CHECK_PERMISSION_FAILED;
    }

    bool checkRet = TokenIdKit::IsSystemAppByFullTokenID(fullTokenId);
    ATokenTypeEnum callingType = AccessTokenKit::GetTokenTypeFlag(tokenId);
    if (!checkRet || callingType != OHOS::Security::AccessToken::TOKEN_HAP) {
        IAM_LOGE("the caller is not system application");
        return CHECK_SYSTEM_PERMISSION_FAILED;
    }
    return SUCCESS;
}

void ReportDeviceSelectResult(const std::shared_ptr<SetDeviceSelectResultCallback> &setCallback,
    const ClientDeviceSelectResult &result)
{
    ENSURE_OR_RETURN(setCallback != nullptr);
    int32_t ret = setCallback->OnSetDeviceSelectResult(result);
    if (ret != SUCCESS) {
        IAM_LOGE("OnSetDeviceSelectResult fail, ret:%{public}d", ret);
    }
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
