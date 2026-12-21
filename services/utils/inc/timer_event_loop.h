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

#ifndef COMPANION_DEVICE_AUTH_TIMER_EVENT_LOOP_H
#define COMPANION_DEVICE_AUTH_TIMER_EVENT_LOOP_H

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>

#include "nocopyable.h"
#include "subscription.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

class TimerEventLoop final : public std::enable_shared_from_this<TimerEventLoop>, public NoCopyable {
public:
    using TimePointMs = uint64_t; // Milliseconds since boot (CLOCK_BOOTTIME).
    using DurationMs = uint32_t;
    using TimerCallback = std::function<void()>;
    enum class TimerMode { POST, ONCE, PERIODIC };

    TimerEventLoop() = default;
#ifdef ENABLE_TEST
    using Clock = std::function<std::optional<TimePointMs>()>;
    explicit TimerEventLoop(Clock clock);
#endif
    ~TimerEventLoop() override;
    void Start();
    void Stop();
    std::unique_ptr<Subscription> Schedule(DurationMs delay, TimerMode mode, TimerCallback &&callback);

private:
    struct TimerKey {
        TimePointMs triggerTime = 0;
        uint64_t order = 0;

        bool operator<(const TimerKey &other) const
        {
            if (triggerTime != other.triggerTime) {
                return triggerTime < other.triggerTime;
            }
            return order < other.order;
        }
    };

    struct TimerTask {
        TimerKey key;
        TimerCallback callback;
        DurationMs period = 0; // Zero for non-periodic tasks.
        bool cancelled = false;
    };
    using TimerTaskMap = std::map<TimerKey, std::shared_ptr<TimerTask>>;

    TimePointMs ReadBootTimeMs(bool roundUp = false) const;
    std::unique_ptr<Subscription> CreateSubscription(const std::shared_ptr<TimerTask> &task);
    void ReschedulePeriodicTask(const std::shared_ptr<TimerTask> &task);
    void Cancel(const std::shared_ptr<TimerTask> &timerTask);
    void WakeUpLocked();
    void Run();
    std::shared_ptr<TimerTask> WaitForNextTask();
    void WaitForEvent(std::unique_lock<std::mutex> &lock);
    bool EnsureFdsOpen();
    // A zero deadline disables the timer without closing its file descriptor.
    bool UpdateTimerFd(TimePointMs triggerTime);

#ifdef ENABLE_TEST
    Clock clock_;
#endif
    std::thread worker_;
    int timerFd_ = -1;
    int wakeFd_ = -1;
    TimePointMs timerFdTriggerTime_ = 0; // Zero when inactive.
    std::mutex mutex_;
    TimerTaskMap timerTasks_;
    uint64_t nextOrder_ = 0;
    bool started_ = false;
    bool stopped_ = true;
    bool waiting_ = false;
};

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_TIMER_EVENT_LOOP_H
