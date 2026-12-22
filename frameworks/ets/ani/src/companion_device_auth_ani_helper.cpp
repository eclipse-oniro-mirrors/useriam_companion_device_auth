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

#include "companion_device_auth_ani_helper.h"

#include <cinttypes>
#include <string>

#include "iam_check.h"
#include "iam_logger.h"

#include "binding_helper.h"
#include "framework_defines.h"

#include "taihe/runtime.hpp"

#define LOG_TAG "CDA_ANI"
#define LOG_FILE_ID LOG_FILE_CDA_ANI_HELPER

using namespace taihe;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace TaiheUserAuth = ::ohos::userIAM::userAuth::userAuth;

constexpr int32_t INVALID_SUB_PROFILE_ID = -1;

taihe::array<uint8_t> CompanionDeviceAuthAniHelper::ConvertTemplateId(uint64_t templateId)
{
    taihe::array<uint8_t> result(UINT64_BYTE_SIZE);
    for (size_t i = 0; i < UINT64_BYTE_SIZE; i++) {
        result[i] = static_cast<uint8_t>((templateId >> (i * UINT64_BYTE_SIZE)) & UINT8_BYTE_MASK);
    }
    return result;
}

std::optional<uint64_t> CompanionDeviceAuthAniHelper::ConvertAniTemplateId(taihe::array<uint8_t> templateId)
{
    if (templateId.size() != UINT64_BYTE_SIZE) {
        IAM_LOGE("templateId size is invalid: %{public}zu != %{public}zu", templateId.size(), UINT64_BYTE_SIZE);
        return std::nullopt;
    }

    uint64_t result = 0;
    for (size_t i = 0; i < UINT64_BYTE_SIZE; ++i) {
        result |= static_cast<uint64_t>(templateId[i]) << (i * UINT64_BYTE_SIZE);
    }
    return result;
}

companionDeviceAuth::DeviceStatus CompanionDeviceAuthAniHelper::ConvertDeviceStatus(
    ClientDeviceStatus clientDeviceStatus)
{
    companionDeviceAuth::DeviceKey deviceKey = ConvertDeviceKey(clientDeviceStatus.deviceKey);
    taihe::array<int32_t> supportedBusinessIds = ConvertInt32VectorToArray(clientDeviceStatus.supportedBusinessIds);
    taihe::optional<taihe::string> deviceSubProfileName = std::nullopt;
    if (!clientDeviceStatus.deviceSubProfileName.empty()) {
        deviceSubProfileName = taihe::optional<taihe::string>(std::in_place, clientDeviceStatus.deviceSubProfileName);
    }
    std::optional<int32_t> maxAuthTrustLevel = ToOptionalAtl(clientDeviceStatus.maxAuthTrustLevel);
    taihe::optional<TaiheUserAuth::AuthTrustLevel> maxAuthTrustLevelValue = std::nullopt;
    if (maxAuthTrustLevel.has_value()) {
        maxAuthTrustLevelValue = taihe::optional<TaiheUserAuth::AuthTrustLevel>(std::in_place,
            ConvertAuthTrustLevel(maxAuthTrustLevel.value()));
    }
    companionDeviceAuth::DeviceStatus result { deviceKey, clientDeviceStatus.deviceUserName,
        clientDeviceStatus.deviceModelInfo, clientDeviceStatus.deviceName, clientDeviceStatus.isOnline,
        supportedBusinessIds, deviceSubProfileName, maxAuthTrustLevelValue };
    return result;
}

taihe::array<companionDeviceAuth::DeviceStatus> CompanionDeviceAuthAniHelper::ConvertDeviceStatusList(
    const std::vector<ClientDeviceStatus> &deviceStatusList)
{
    std::vector<companionDeviceAuth::DeviceStatus> temp;
    for (size_t i = 0; i < deviceStatusList.size(); ++i) {
        temp.push_back(ConvertDeviceStatus(deviceStatusList[i]));
    }
    return taihe::array<companionDeviceAuth::DeviceStatus>(taihe::copy_data_t {}, temp.data(), temp.size());
}

companionDeviceAuth::TemplateStatus CompanionDeviceAuthAniHelper::ConvertTemplateStatus(
    ClientTemplateStatus clientTemplateStatus, ani_env *env)
{
    taihe::array<uint8_t> templateId = ConvertTemplateId(clientTemplateStatus.templateId);
    uintptr_t addedTime = ConvertAddedTime(clientTemplateStatus.addedTime, env);
    taihe::array<int32_t> enabledBusinessIds = ConvertInt32VectorToArray(clientTemplateStatus.enabledBusinessIds);
    companionDeviceAuth::DeviceStatus deviceStatus = ConvertDeviceStatus(clientTemplateStatus.deviceStatus);
    std::optional<int32_t> authTrustLevel = ToOptionalAtl(clientTemplateStatus.authTrustLevel);
    ::taihe::optional<TaiheUserAuth::AuthTrustLevel> authTrustLevelValue = std::nullopt;
    if (authTrustLevel.has_value()) {
        authTrustLevelValue = ::taihe::optional<TaiheUserAuth::AuthTrustLevel>(std::in_place,
            ConvertAuthTrustLevel(authTrustLevel.value()));
    }
    companionDeviceAuth::TemplateStatus result { templateId, clientTemplateStatus.isConfirmed,
        clientTemplateStatus.isValid, clientTemplateStatus.localUserId, addedTime, enabledBusinessIds, deviceStatus,
        authTrustLevelValue };
    return result;
}

taihe::array<companionDeviceAuth::TemplateStatus> CompanionDeviceAuthAniHelper::ConvertTemplateStatusList(
    const std::vector<ClientTemplateStatus> &templateStatusList, ani_env *env)
{
    std::vector<companionDeviceAuth::TemplateStatus> temp;
    for (size_t i = 0; i < templateStatusList.size(); ++i) {
        temp.push_back(ConvertTemplateStatus(templateStatusList[i], env));
    }
    return taihe::array<companionDeviceAuth::TemplateStatus>(taihe::copy_data_t {}, temp.data(), temp.size());
}

taihe::array<int32_t> CompanionDeviceAuthAniHelper::ConvertInt32VectorToArray(const std::vector<int32_t> &input)
{
    taihe::array<int32_t> result(input.size());
    for (size_t i = 0; i < input.size(); i++) {
        result[i] = input[i];
    }
    return result;
}

std::vector<int32_t> CompanionDeviceAuthAniHelper::ConvertArrayToInt32Vector(const taihe::array<int32_t> &input)
{
    return std::vector<int32_t>(input.begin(), input.end());
}

uintptr_t CompanionDeviceAuthAniHelper::ConvertAddedTime(int64_t addedTime, ani_env *env)
{
    uintptr_t result = {};
    ani_object dateObj;
    if (!WrapDate(addedTime, dateObj, env)) {
        return result;
    }
    result = reinterpret_cast<uintptr_t>(dateObj);
    return result;
}

companionDeviceAuth::DeviceKey CompanionDeviceAuthAniHelper::ConvertDeviceKey(ClientDeviceKey clientDeviceKey)
{
    std::optional<int32_t> deviceSubProfileId = ToOptionalSubProfileId(clientDeviceKey.deviceSubProfileId);
    taihe::optional<int32_t> deviceSubProfileIdValue = std::nullopt;
    if (deviceSubProfileId.has_value()) {
        deviceSubProfileIdValue = taihe::optional<int32_t>(std::in_place, deviceSubProfileId.value());
    }
    companionDeviceAuth::DeviceKey result { clientDeviceKey.deviceIdType, clientDeviceKey.deviceId,
        clientDeviceKey.deviceUserId, deviceSubProfileIdValue };
    return result;
}

std::optional<ClientDeviceKey> CompanionDeviceAuthAniHelper::ConvertAniDeviceKey(
    companionDeviceAuth::DeviceKey deviceKey)
{
    if (deviceKey.deviceId.empty()) {
        IAM_LOGE("get deviceId fail");
        return std::nullopt;
    }

    ClientDeviceKey result;
    result.deviceIdType = deviceKey.deviceIdType;
    result.deviceId = deviceKey.deviceId;
    result.deviceUserId = deviceKey.deviceUserId;
    if (deviceKey.deviceSubProfileId.has_value()) {
        result.deviceSubProfileId = deviceKey.deviceSubProfileId.value();
    } else {
        result.deviceSubProfileId = INVALID_SUB_PROFILE_ID;
    }
    return result;
}

bool CompanionDeviceAuthAniHelper::WrapDate(int64_t time, ani_object &outObj, ani_env *env)
{
    IAM_LOGI("start");
    if (env == nullptr || time < 0) {
        IAM_LOGE("env is nullptr or time:%{public}" PRId64 " is invalid value", time);
        return false;
    }
    ani_class cls;
    ani_status status;
    if (ANI_OK != (status = env->FindClass("std.core.Date", &cls))) {
        IAM_LOGE("fail to find class std.core.Date");
        return false;
    }
    ani_method ctor;
    if ((status = env->Class_FindMethod(cls, "<ctor>", ":", &ctor)) != ANI_OK) {
        IAM_LOGE("fail to find method <ctor>. :.");
        return false;
    }
    if ((status = env->Object_New(cls, ctor, &outObj)) != ANI_OK) {
        IAM_LOGE("Object_New fail");
        return false;
    }
    ani_long msObj = 0;
    if ((status = env->Object_CallMethodByName_Long(outObj, "setTime", "l:l", &msObj, time)) != ANI_OK) {
        IAM_LOGE("Object_CallMethodByName_Long fail");
        return false;
    }
    return true;
}

TaiheUserAuth::AuthTrustLevel CompanionDeviceAuthAniHelper::ConvertAuthTrustLevel(int32_t authTrustLevel)
{
    switch (authTrustLevel) {
        case ATL1:
            return TaiheUserAuth::AuthTrustLevel::key_t::ATL1;
        case ATL2:
            return TaiheUserAuth::AuthTrustLevel::key_t::ATL2;
        case ATL3:
            return TaiheUserAuth::AuthTrustLevel::key_t::ATL3;
        case ATL4:
            return TaiheUserAuth::AuthTrustLevel::key_t::ATL4;
        default:
            IAM_LOGE("fail to convert atl");
            return TaiheUserAuth::AuthTrustLevel::key_t::ATL1;
    }
}

void CompanionDeviceAuthAniHelper::ThrowBusinessError(int32_t error)
{
    std::string msgStr = GetResultMsg(error);
    error = MapResultToApiError(error);
    IAM_LOGI("ThrowBusinessError, errorCode: %{public}d, errmsg: %{public}s", error, msgStr.c_str());
    taihe::set_business_error(error, msgStr);
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
