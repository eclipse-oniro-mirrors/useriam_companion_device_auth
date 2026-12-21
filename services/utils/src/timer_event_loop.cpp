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

#include "timer_event_loop.h"

#include <cerrno>
#include <cstdlib>
#include <ctime>
#include <iterator>
#include <limits>
#include <mutex>
#include <optional>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/prctl.h>
#include <sys/timerfd.h>
#include <thread>
#include <unistd.h>
#include <utility>

#include "iam_check.h"
#include "iam_logger.h"
#include "iam_safe_arithmetic.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_TIMER_EVENT_LOOP

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {
using TimePointMs = TimerEventLoop::TimePointMs;
using DurationMs = TimerEventLoop::DurationMs;

constexpr uint64_t NS_PER_MS = 1000 * 1000;
constexpr uint64_t MS_PER_SEC = 1000;
constexpr uint64_t NS_PER_SEC = 1000 * 1000 * 1000;
constexpr int POLL_RETRY_INTERVAL_MS = 100;

std::optional<TimePointMs> GetNextTriggerTime(TimePointMs lastTriggerTime, DurationMs period, TimePointMs now)
{
    ENSURE_OR_RETURN_VAL(period != 0, std::nullopt);
    auto elapsed = SafeSub(now, lastTriggerTime);
    ENSURE_OR_RETURN_VAL(elapsed.has_value(), std::nullopt);
    const uint64_t remaining = period - (*elapsed % period);
    return SafeAdd(now, remaining);
}

std::optional<TimePointMs> ReadSystemBootTimeMs(bool roundUp)
{
    timespec ts {};
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) {
        IAM_LOGE("clock_gettime(CLOCK_BOOTTIME) failed, errno=%{public}d", errno);
        return std::nullopt;
    }
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || static_cast<uint64_t>(ts.tv_nsec) >= NS_PER_SEC) {
        IAM_LOGE("invalid CLOCK_BOOTTIME value");
        return std::nullopt;
    }
    const auto secondsMs = SafeMul(static_cast<uint64_t>(ts.tv_sec), MS_PER_SEC);
    if (!secondsMs.has_value()) {
        IAM_LOGE("boot time seconds to milliseconds overflow");
        return std::nullopt;
    }
    const uint64_t nanos = static_cast<uint64_t>(ts.tv_nsec);
    const uint64_t fractionMs = nanos / NS_PER_MS + (roundUp && nanos % NS_PER_MS != 0 ? 1 : 0);
    const auto now = SafeAdd(*secondsMs, fractionMs);
    if (!now.has_value()) {
        IAM_LOGE("boot time millisecond addition overflow");
    }
    return now;
}

void ReadFdEvent(int fd)
{
    uint64_t eventCount = 0;
    ssize_t bytesRead = 0;
    do {
        bytesRead = read(fd, &eventCount, sizeof(eventCount));
    } while (bytesRead < 0 && errno == EINTR);
    if (bytesRead < 0 && errno != EAGAIN) {
        IAM_LOGE("read event failed, errno=%{public}d", errno);
    }
}
} // namespace

#ifdef ENABLE_TEST
TimerEventLoop::TimerEventLoop(Clock clock) : clock_(std::move(clock))
{
}
#endif

TimerEventLoop::~TimerEventLoop()
{
    if (timerFd_ >= 0) {
        close(timerFd_);
    }
    if (wakeFd_ >= 0) {
        close(wakeFd_);
    }
}

void TimerEventLoop::Start()
{
    std::lock_guard<std::mutex> lock(mutex_);
    ENSURE_OR_RETURN(!started_);
    started_ = true;
    stopped_ = false;
    worker_ = std::thread([self = shared_from_this()] { self->Run(); });
}

void TimerEventLoop::Stop()
{
    std::thread worker;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        stopped_ = true;
        WakeUpLocked();
        worker = std::move(worker_);
    }
    if (!worker.joinable()) {
        return;
    }
    if (worker.get_id() == std::this_thread::get_id()) {
        worker.detach();
        return;
    }
    worker.join();
}

std::unique_ptr<Subscription> TimerEventLoop::Schedule(DurationMs delay, TimerMode mode, TimerCallback &&callback)
{
    if (mode == TimerMode::PERIODIC && delay == 0) {
        IAM_LOGE("periodic timer interval must be greater than 0 ms");
        return nullptr;
    }
    ENSURE_OR_RETURN_VAL(callback != nullptr, nullptr);
    const TimePointMs now = ReadBootTimeMs(delay != 0);
    const auto triggerTime = SafeAdd<TimePointMs>(now, delay);
    ENSURE_OR_RETURN_VAL(triggerTime.has_value(), nullptr);

    auto timerTask = std::make_shared<TimerTask>();
    ENSURE_OR_RETURN_VAL(timerTask != nullptr, nullptr);

    std::unique_ptr<Subscription> subscription;
    if (mode != TimerMode::POST) {
        subscription = CreateSubscription(timerTask);
        ENSURE_OR_RETURN_VAL(subscription != nullptr, nullptr);
    }

    timerTask->period = mode == TimerMode::PERIODIC ? delay : 0;
    timerTask->callback = std::move(callback);

    std::lock_guard<std::mutex> lock(mutex_);
    ENSURE_OR_RETURN_VAL(!stopped_, nullptr);
    const TimerKey key { *triggerTime, nextOrder_++ };
    timerTask->key = key;
    auto [it, inserted] = timerTasks_.try_emplace(key, std::move(timerTask));
    ENSURE_OR_RETURN_VAL(inserted, nullptr);
    if (it == timerTasks_.begin()) {
        WakeUpLocked();
    }
    return subscription;
}

std::unique_ptr<Subscription> TimerEventLoop::CreateSubscription(const std::shared_ptr<TimerTask> &task)
{
    ENSURE_OR_RETURN_VAL(task != nullptr, nullptr);
    auto subscription =
        std::make_unique<Subscription>([weakSelf = weak_from_this(), weakTask = std::weak_ptr<TimerTask>(task)] {
            auto loop = weakSelf.lock();
            auto pending = weakTask.lock();
            if (loop && pending) {
                loop->Cancel(pending);
            }
        });
    ENSURE_OR_RETURN_VAL(subscription != nullptr, nullptr);
    return subscription;
}

void TimerEventLoop::ReschedulePeriodicTask(const std::shared_ptr<TimerTask> &task)
{
    ENSURE_OR_RETURN(task != nullptr);
    std::lock_guard<std::mutex> lock(mutex_);
    if (stopped_ || task->cancelled) {
        return;
    }
    const auto triggerTime = GetNextTriggerTime(task->key.triggerTime, task->period, ReadBootTimeMs());
    ENSURE_OR_RETURN(triggerTime.has_value());
    task->key.triggerTime = *triggerTime;
    const bool inserted = timerTasks_.try_emplace(task->key, task).second;
    ENSURE_OR_RETURN(inserted);
}

void TimerEventLoop::Cancel(const std::shared_ptr<TimerTask> &timerTask)
{
    ENSURE_OR_RETURN(timerTask != nullptr);
    std::lock_guard<std::mutex> lock(mutex_);
    timerTask->cancelled = true;
    auto it = timerTasks_.find(timerTask->key);
    if (it == timerTasks_.end() || it->second != timerTask) {
        return;
    }
    bool earliest = it == timerTasks_.begin();
    timerTasks_.erase(it);
    if (earliest) {
        WakeUpLocked();
    }
}

void TimerEventLoop::Run()
{
    prctl(PR_SET_NAME, "cda_timer", 0, 0, 0);
    while (auto currentTask = WaitForNextTask()) {
        currentTask->callback();
        if (currentTask->period != 0) {
            ReschedulePeriodicTask(currentTask);
        }
    }
}

std::shared_ptr<TimerEventLoop::TimerTask> TimerEventLoop::WaitForNextTask()
{
    std::unique_lock<std::mutex> lock(mutex_);
    while (!stopped_) {
        auto it = timerTasks_.begin();
        if (it == timerTasks_.end() || it->first.triggerTime > ReadBootTimeMs()) {
            WaitForEvent(lock);
            continue;
        }

        auto currentTask = std::move(it->second);
        timerTasks_.erase(it);
        return currentTask;
    }

    // Release queued callbacks outside the lock because their captures can re-enter Cancel.
    TimerTaskMap discarded;
    timerTasks_.swap(discarded);
    lock.unlock();
    return nullptr;
}

void TimerEventLoop::WaitForEvent(std::unique_lock<std::mutex> &lock)
{
    const TimePointMs triggerTime = timerTasks_.empty() ? 0 : timerTasks_.begin()->first.triggerTime;
    const bool ready = EnsureFdsOpen() && UpdateTimerFd(triggerTime);
    int timeout = ready ? -1 : POLL_RETRY_INTERVAL_MS;
    waiting_ = true;
    lock.unlock();
    pollfd pollFds[] = { { wakeFd_, POLLIN, 0 }, { timerFd_, POLLIN, 0 } };
    int result = poll(pollFds, std::size(pollFds), timeout);
    if (result < 0 && errno != EINTR) {
        IAM_LOGE("poll failed, errno=%{public}d", errno);
    }
    for (const auto &pollFd : pollFds) {
        if (pollFd.revents & POLLIN) {
            ReadFdEvent(pollFd.fd);
            if (pollFd.fd == timerFd_) {
                timerFdTriggerTime_ = 0;
            }
        }
    }
    lock.lock();
    waiting_ = false;
}

void TimerEventLoop::WakeUpLocked()
{
    if (!waiting_ || wakeFd_ < 0) {
        return;
    }
    const uint64_t wakeCount = 1;
    ssize_t bytesWritten = 0;
    do {
        bytesWritten = write(wakeFd_, &wakeCount, sizeof(wakeCount));
    } while (bytesWritten < 0 && errno == EINTR);
    if (bytesWritten < 0 && errno != EAGAIN) {
        IAM_LOGE("notify event loop failed, errno=%{public}d", errno);
    }
}

bool TimerEventLoop::EnsureFdsOpen()
{
    if (wakeFd_ < 0) {
        wakeFd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    }
    if (timerFd_ < 0) {
        timerFd_ = timerfd_create(CLOCK_BOOTTIME, TFD_NONBLOCK | TFD_CLOEXEC);
    }
    if (wakeFd_ < 0 || timerFd_ < 0) {
        IAM_LOGE("create event fds failed, errno=%{public}d", errno);
        return false;
    }
    return true;
}

bool TimerEventLoop::UpdateTimerFd(TimePointMs triggerTime)
{
    if (triggerTime == timerFdTriggerTime_) {
        return true;
    }
    const uint64_t seconds = triggerTime / MS_PER_SEC;
    ENSURE_OR_RETURN_VAL(seconds <= static_cast<uint64_t>(std::numeric_limits<time_t>::max()), false);
    itimerspec spec {};
    spec.it_value.tv_sec = static_cast<time_t>(seconds);
    spec.it_value.tv_nsec = static_cast<long>((triggerTime % MS_PER_SEC) * NS_PER_MS);
    if (timerfd_settime(timerFd_, TFD_TIMER_ABSTIME, &spec, nullptr) != 0) {
        IAM_LOGE("timerfd_settime failed, errno=%{public}d", errno);
        return false;
    }
    timerFdTriggerTime_ = triggerTime;
    return true;
}

TimerEventLoop::TimePointMs TimerEventLoop::ReadBootTimeMs(bool roundUp) const
{
#ifdef ENABLE_TEST
    const auto now = clock_ ? clock_() : ReadSystemBootTimeMs(roundUp);
#else
    const auto now = ReadSystemBootTimeMs(roundUp);
#endif
    if (!now.has_value()) {
        IAM_LOGE("CLOCK_BOOTTIME unavailable");
        std::abort();
    }
    return *now;
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
