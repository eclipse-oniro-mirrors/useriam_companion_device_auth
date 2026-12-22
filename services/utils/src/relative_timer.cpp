/*
 * Copyright (c) 2022-2026 Huawei Device Co., Ltd.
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

#include "relative_timer.h"

#include <utility>

#include "iam_check.h"
#include "timer_event_loop.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_RELATIVE_TIMER

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

RelativeTimer &RelativeTimer::GetInstance()
{
    static RelativeTimer instance;
    return instance;
}

RelativeTimer::RelativeTimer() : eventLoop_(std::make_shared<TimerEventLoop>())
{
    ENSURE_OR_RETURN(eventLoop_ != nullptr);
    eventLoop_->Start();
}

RelativeTimer::~RelativeTimer()
{
    ENSURE_OR_RETURN(eventLoop_ != nullptr);
    eventLoop_->Stop();
}

std::unique_ptr<Subscription> RelativeTimer::Register(TimerCallback &&callback, uint32_t ms)
{
    ENSURE_OR_RETURN_VAL(eventLoop_ != nullptr, nullptr);
    return eventLoop_->Schedule(ms, TimerEventLoop::TimerMode::ONCE, std::move(callback));
}

std::unique_ptr<Subscription> RelativeTimer::RegisterPeriodic(TimerCallback &&callback, uint32_t ms)
{
    ENSURE_OR_RETURN_VAL(eventLoop_ != nullptr, nullptr);
    return eventLoop_->Schedule(ms, TimerEventLoop::TimerMode::PERIODIC, std::move(callback));
}

void RelativeTimer::PostTask(TimerCallback &&callback, uint32_t ms)
{
    ENSURE_OR_RETURN(eventLoop_ != nullptr);
    eventLoop_->Schedule(ms, TimerEventLoop::TimerMode::POST, std::move(callback));
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
