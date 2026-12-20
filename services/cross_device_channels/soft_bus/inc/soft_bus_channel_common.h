/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

#ifndef COMPANION_DEVICE_AUTH_SOFT_BUS_CHANNEL_COMMON_H
#define COMPANION_DEVICE_AUTH_SOFT_BUS_CHANNEL_COMMON_H

#include <cstdint>
#include <map>
#include <memory>
#include <tuple>
#include <utility>

#include "iam_check.h"
#include "service_common.h"
#include "task_runner_manager.h"

#ifndef LOG_TAG
#define CDA_SOFT_BUS_CHANNEL_COMMON_DEFINED_LOG_TAG
#define LOG_TAG "CDA_SA"
#endif
#ifndef LOG_FILE_ID
#define CDA_SOFT_BUS_CHANNEL_COMMON_DEFINED_LOG_FILE_ID
#define LOG_FILE_ID LOG_FILE_SOFT_BUS_CHANNEL_COMMON
#endif

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

inline constexpr const char *PKG_NAME = "ohos.companiondeviceauth";
inline constexpr const char *SERVER_SOCKET_NAME = "ohos.companiondeviceauth.server";
inline constexpr const char *CLIENT_SOCKET_NAME_PREFIX = "ohos.companiondeviceauth.";
inline constexpr uint32_t PENDING_ARBITRATION_TIMEOUT_MS = 35000; // 35 seconds
constexpr Atl SOFT_BUS_CHANNEL_DEFAULT_AUTH_TRUST_LEVEL = ATL4;

template <typename Callback, typename... Args>
void NotifySubscribersOnResident(const std::map<SubscribeId, Callback> &subscribers, Args &&...args)
{
    using SubscriberTable = std::map<SubscribeId, Callback>;
    auto snapshot = std::make_shared<SubscriberTable>(subscribers);
    ENSURE_OR_RETURN(snapshot != nullptr);
    auto argsTuple = std::make_tuple(std::forward<Args>(args)...);
    TaskRunnerManager::GetInstance().PostTaskOnResident([snapshot, argsTuple]() mutable {
        for (const auto &subscriber : *snapshot) {
            if (subscriber.second != nullptr) {
                std::apply(subscriber.second, argsTuple);
            }
        }
    });
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#ifdef CDA_SOFT_BUS_CHANNEL_COMMON_DEFINED_LOG_FILE_ID
#undef LOG_FILE_ID
#endif
#ifdef CDA_SOFT_BUS_CHANNEL_COMMON_DEFINED_LOG_TAG
#undef LOG_TAG
#endif
#endif // COMPANION_DEVICE_AUTH_SOFT_BUS_CHANNEL_COMMON_H
