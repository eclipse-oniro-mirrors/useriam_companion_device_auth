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

#include <atomic>
#include <chrono>
#include <csignal>
#include <ctime>
#include <fstream>
#include <future>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <sys/eventfd.h>
#include <sys/prctl.h>
#include <sys/timerfd.h>
#include <thread>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include "cda_scope_guard.h"
#include "timer_event_loop.h"

using namespace testing::ext;
using namespace std::chrono_literals;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {
using TimePointMs = TimerEventLoop::TimePointMs;
using DurationMs = TimerEventLoop::DurationMs;

constexpr auto TIMEOUT = 3s;
constexpr uint64_t MS_PER_SECOND = 1000;
constexpr uint64_t NS_PER_MS = 1000 * 1000;
// Deadlines this long never fire within a test's lifetime.
constexpr DurationMs NEVER_FIRE_MS = 60000;
// A thread name holds at most 15 characters plus the terminating null.
constexpr std::size_t THREAD_NAME_BUFFER_SIZE = 16;

// The kernel exposes the clock of a timerfd as a "clockid:<value>" line under /proc/self/fdinfo.
std::optional<int> ReadTimerFdClockId(int timerFd)
{
    constexpr std::string_view key = "clockid:";
    std::ifstream stream("/proc/self/fdinfo/" + std::to_string(timerFd));
    std::string line;
    while (std::getline(stream, line)) {
        if (line.rfind(key, 0) == 0) {
            return std::stoi(line.substr(key.size()));
        }
    }
    return std::nullopt;
}
} // namespace

class TimerEventLoopTest : public testing::Test {
protected:
    using TimerMode = TimerEventLoop::TimerMode;

    static std::shared_ptr<TimerEventLoop> StartLoop(TimerEventLoop::Clock clock = {})
    {
        auto loop = std::make_shared<TimerEventLoop>(std::move(clock));
        if (loop == nullptr) {
            return nullptr;
        }
        loop->Start();
        return loop;
    }

    static bool MatchesTimerDelay(const itimerspec &spec, DurationMs delay)
    {
        const auto remaining =
            std::chrono::seconds(spec.it_value.tv_sec) + std::chrono::nanoseconds(spec.it_value.tv_nsec);
        if (delay == 0) {
            return remaining == 0ns;
        }
        // Allow for the wait budget and for rounding the registration time up to a millisecond.
        const auto expected = std::chrono::milliseconds(delay);
        return remaining > expected - TIMEOUT && remaining <= expected + 1ms;
    }

    static bool WaitForTimer(const std::shared_ptr<TimerEventLoop> &loop, DurationMs delay)
    {
        if (loop == nullptr) {
            return false;
        }
        const auto end = std::chrono::steady_clock::now() + TIMEOUT;
        do {
            {
                std::lock_guard<std::mutex> lock(loop->mutex_);
                itimerspec spec {};
                if (loop->waiting_ && timerfd_gettime(loop->timerFd_, &spec) == 0 && MatchesTimerDelay(spec, delay)) {
                    return true;
                }
            }
            std::this_thread::sleep_for(1ms);
        } while (std::chrono::steady_clock::now() < end);
        return false;
    }

    static void ProducePosts(const std::shared_ptr<TimerEventLoop> &loop, std::vector<int> &counts, int producer,
        int perProducer)
    {
        for (int post = 0; post < perProducer; ++post) {
            loop->Schedule(0, TimerMode::POST, [&counts, producer, post] { EXPECT_EQ(counts[producer]++, post); });
        }
    }

    std::atomic<uint64_t> suspendSeconds_ { 0 };

    std::optional<TimePointMs> Now()
    {
        timespec ts {};
        if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) {
            return std::nullopt;
        }
        return (static_cast<uint64_t>(ts.tv_sec) + suspendSeconds_.load()) * MS_PER_SECOND + ts.tv_nsec / NS_PER_MS;
    }
};

HWTEST_F(TimerEventLoopTest, PostsAreSerialAndNeverInline, TestSize.Level0)
{
    constexpr int callerStep = 1;
    constexpr int firstPostStep = 2;
    constexpr int secondPostStep = 3;
    std::promise<void> done;
    std::vector<int> order;
    auto caller = std::this_thread::get_id();
    auto loop = StartLoop();
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    loop->Schedule(0, TimerMode::POST, [&] {
        auto worker = std::this_thread::get_id();
        EXPECT_NE(worker, caller);
        char name[THREAD_NAME_BUFFER_SIZE] {};
        EXPECT_EQ(prctl(PR_GET_NAME, name, 0, 0, 0), 0);
        EXPECT_STREQ(name, "cda_timer");
        loop->Schedule(0, TimerMode::POST, [&, worker] {
            EXPECT_EQ(std::this_thread::get_id(), worker);
            order.push_back(firstPostStep);
        });
        loop->Schedule(0, TimerMode::POST, [&, worker] {
            EXPECT_EQ(std::this_thread::get_id(), worker);
            order.push_back(secondPostStep);
            done.set_value();
        });
        order.push_back(callerStep);
    });
    ASSERT_EQ(done.get_future().wait_for(TIMEOUT), std::future_status::ready);
    EXPECT_EQ(order, (std::vector<int> { callerStep, firstPostStep, secondPostStep }));
}

HWTEST_F(TimerEventLoopTest, OrdersByTimeMsThenRegistrationOrder, TestSize.Level0)
{
    constexpr DurationMs shorterDelay = 1;
    constexpr DurationMs longerDelay = 2;
    constexpr int firstRegistered = 1;
    constexpr int secondRegistered = 2;
    constexpr int thirdRegistered = 3;
    TimePointMs now = 0;
    std::vector<int> order;
    std::promise<void> done;
    auto loop = StartLoop([&now] { return now; });
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    loop->Schedule(0, TimerMode::POST, [&] {
        loop->Schedule(longerDelay, TimerMode::POST, [&] { order.push_back(firstRegistered); });
        loop->Schedule(shorterDelay, TimerMode::POST, [&] { order.push_back(secondRegistered); });
        loop->Schedule(longerDelay, TimerMode::POST, [&] { order.push_back(thirdRegistered); });
        now = longerDelay;
        loop->Schedule(0, TimerMode::POST, [&] { done.set_value(); });
    });
    ASSERT_EQ(done.get_future().wait_for(TIMEOUT), std::future_status::ready);
    EXPECT_EQ(order, (std::vector<int> { secondRegistered, firstRegistered, thirdRegistered }));
}

HWTEST_F(TimerEventLoopTest, DuplicateKeyRejectsNewTaskAndKeepsOriginal, TestSize.Level0)
{
    std::promise<void> done;
    std::unique_ptr<Subscription> first;
    auto loop = StartLoop([] { return 0; });
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    loop->Schedule(0, TimerMode::POST, [&] {
        const uint64_t order = loop->nextOrder_;
        first = loop->Schedule(0, TimerMode::ONCE, [&] { done.set_value(); });
        ASSERT_NE(first, nullptr);
        // Simulate order reuse at the same deadline while the worker owns this callback.
        loop->nextOrder_ = order;
        EXPECT_EQ(loop->Schedule(0, TimerMode::ONCE, [] { ADD_FAILURE(); }), nullptr);
    });
    ASSERT_EQ(done.get_future().wait_for(TIMEOUT), std::future_status::ready);
}

HWTEST_F(TimerEventLoopTest, KernelTimerUsesBootTimeAndAbsoluteDeadline, TestSize.Level0)
{
    TimerEventLoop loop;
    ASSERT_TRUE(loop.EnsureFdsOpen());
    const auto clockId = ReadTimerFdClockId(loop.timerFd_);
    ASSERT_TRUE(clockId.has_value());
    EXPECT_EQ(*clockId, CLOCK_BOOTTIME);

    const auto now = Now();
    ASSERT_TRUE(now.has_value());
    const auto deadline = *now + NEVER_FIRE_MS;
    ASSERT_TRUE(loop.UpdateTimerFd(deadline));
    itimerspec spec {};
    ASSERT_EQ(timerfd_gettime(loop.timerFd_, &spec), 0);
    const auto after = Now();
    ASSERT_TRUE(after.has_value());
    ASSERT_LT(*after, deadline);
    const auto remaining =
        static_cast<TimePointMs>(spec.it_value.tv_sec) * MS_PER_SECOND + spec.it_value.tv_nsec / NS_PER_MS;
    EXPECT_LE(remaining, NEVER_FIRE_MS);
    EXPECT_GE(remaining + 1, deadline - *after);
    EXPECT_EQ(spec.it_interval.tv_sec, 0);
    EXPECT_EQ(spec.it_interval.tv_nsec, 0);
}

HWTEST_F(TimerEventLoopTest, CancellingWaitingHeadRearmsThenDisarmsKernelTimer, TestSize.Level0)
{
    auto loop = StartLoop();
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    auto first = loop->Schedule(NEVER_FIRE_MS, TimerMode::ONCE, [] { ADD_FAILURE(); });
    auto second = loop->Schedule(2 * NEVER_FIRE_MS, TimerMode::ONCE, [] { ADD_FAILURE(); });
    ASSERT_NE(first, nullptr);
    ASSERT_NE(second, nullptr);
    ASSERT_TRUE(WaitForTimer(loop, NEVER_FIRE_MS));
    first.reset();
    ASSERT_TRUE(WaitForTimer(loop, 2 * NEVER_FIRE_MS));
    second.reset();
    EXPECT_TRUE(WaitForTimer(loop, 0));
}

HWTEST_F(TimerEventLoopTest, SetTimeFailureRetriesWithoutAnotherPost, TestSize.Level0)
{
    std::promise<void> done;
    // The worker's first queue check sees zero and must wait. Only a later read, reached through
    // the timed retry, observes expiry. Reads on the registering thread never do.
    std::atomic<unsigned int> workerReads { 0 };
    auto caller = std::this_thread::get_id();
    auto loop = std::make_shared<TimerEventLoop>([&] {
        const bool expired = std::this_thread::get_id() != caller && ++workerReads > 1;
        return expired ? NEVER_FIRE_MS : 0U;
    });
    ASSERT_NE(loop, nullptr);
    // A valid, idle eventfd makes timerfd_settime fail without waking poll or producing POLLNVAL.
    loop->timerFd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    ASSERT_GE(loop->timerFd_, 0);
    EXPECT_FALSE(loop->UpdateTimerFd(NEVER_FIRE_MS));
    EXPECT_EQ(loop->timerFdTriggerTime_, 0U);
    loop->Start();
    ScopeGuard stop([loop] { loop->Stop(); });
    loop->Schedule(NEVER_FIRE_MS, TimerMode::POST, [&] { done.set_value(); });
    EXPECT_EQ(done.get_future().wait_for(TIMEOUT), std::future_status::ready);
    EXPECT_GT(workerReads.load(), 1U);
}

HWTEST_F(TimerEventLoopTest, EarlierDeadlineInterruptsWaitAndCancellationRemovesHead, TestSize.Level0)
{
    constexpr DurationMs onceDelay = 40;
    constexpr DurationMs donePostDelay = 80;
    std::promise<void> done;
    std::atomic<int> calls { 0 };
    auto loop = StartLoop();
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    auto late = loop->Schedule(NEVER_FIRE_MS, TimerMode::ONCE, [] { ADD_FAILURE(); });
    ASSERT_NE(late, nullptr);
    ASSERT_TRUE(WaitForTimer(loop, NEVER_FIRE_MS));
    loop->Schedule(0, TimerMode::POST, [&] {
        auto cancelled = loop->Schedule(0, TimerMode::ONCE, [] { ADD_FAILURE(); });
        ASSERT_NE(cancelled, nullptr);
        cancelled.reset();
    });
    auto start = std::chrono::steady_clock::now();
    auto once = loop->Schedule(onceDelay, TimerMode::ONCE, [&] {
        EXPECT_GE(std::chrono::steady_clock::now() - start, std::chrono::milliseconds(onceDelay));
        ++calls;
    });
    ASSERT_NE(once, nullptr);
    loop->Schedule(donePostDelay, TimerMode::POST, [&] { done.set_value(); });
    ASSERT_EQ(done.get_future().wait_for(TIMEOUT), std::future_status::ready);
    EXPECT_EQ(calls, 1);
}

HWTEST_F(TimerEventLoopTest, ResumeSkipsMissedTicksAndAllowsCrossCancellation, TestSize.Level0)
{
    constexpr DurationMs period = 10000;
    constexpr DurationMs cancelledDelay = 15000;
    constexpr DurationMs resumeOnceDelay = 20000;
    constexpr uint64_t suspendSeconds = 105;
    std::promise<void> done;
    int calls = 0;
    std::unique_ptr<Subscription> periodic;
    std::unique_ptr<Subscription> cancelled;
    std::unique_ptr<Subscription> once;
    auto loop = StartLoop([this] { return Now(); });
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    loop->Schedule(0, TimerMode::POST, [&] {
        periodic = loop->Schedule(period, TimerMode::PERIODIC, [&] {
            ++calls;
            cancelled.reset();
        });
        cancelled = loop->Schedule(cancelledDelay, TimerMode::ONCE, [] { ADD_FAILURE(); });
        once = loop->Schedule(resumeOnceDelay, TimerMode::ONCE, [&] {
            loop->Schedule(0, TimerMode::POST, [&] {
                periodic.reset();
                done.set_value();
            });
        });
        suspendSeconds_ = suspendSeconds;
    });
    ASSERT_EQ(done.get_future().wait_for(TIMEOUT), std::future_status::ready);
    EXPECT_EQ(calls, 1);
}

#ifdef GTEST_HAS_DEATH_TEST
HWTEST_F(TimerEventLoopTest, MissingBootTimeAborts, TestSize.Level0)
{
    TimerEventLoop loop([] { return std::nullopt; });
    EXPECT_EXIT(loop.Schedule(0, TimerMode::POST, [] {}), testing::KilledBySignal(SIGABRT), "");
    EXPECT_EXIT(loop.Schedule(1, TimerMode::ONCE, [] {}), testing::KilledBySignal(SIGABRT), "");
}
#endif

HWTEST_F(TimerEventLoopTest, EmptyCallbacksAreRejectedBeforeReadingClock, TestSize.Level0)
{
    auto loop = StartLoop([] {
        ADD_FAILURE() << "Invalid registrations must not read the clock";
        return 0U;
    });
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    EXPECT_EQ(loop->Schedule(0, TimerMode::POST, {}), nullptr);
    EXPECT_EQ(loop->Schedule(1, TimerMode::ONCE, {}), nullptr);
    EXPECT_EQ(loop->Schedule(1, TimerMode::PERIODIC, {}), nullptr);
}

HWTEST_F(TimerEventLoopTest, ZeroBootTimeIsValid, TestSize.Level0)
{
    std::promise<void> done;
    auto loop = StartLoop([] { return 0; });
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    auto once = loop->Schedule(0, TimerMode::ONCE, [&] { done.set_value(); });
    ASSERT_NE(once, nullptr);
    ASSERT_EQ(done.get_future().wait_for(TIMEOUT), std::future_status::ready);
}

HWTEST_F(TimerEventLoopTest, RejectsOverflowingDeadlines, TestSize.Level0)
{
    auto loop = StartLoop([] { return UINT64_MAX; });
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    EXPECT_EQ(loop->Schedule(1, TimerMode::ONCE, [] { ADD_FAILURE(); }), nullptr);
    EXPECT_EQ(loop->Schedule(1, TimerMode::PERIODIC, [] { ADD_FAILURE(); }), nullptr);
}

HWTEST_F(TimerEventLoopTest, PeriodicTimerStopsWhenNextDeadlineOverflows, TestSize.Level0)
{
    constexpr DurationMs period = 10;
    TimePointMs now = UINT64_MAX - period;
    int calls = 0;
    std::promise<void> done;
    std::unique_ptr<Subscription> periodic;
    auto loop = StartLoop([&now] { return now; });
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    loop->Schedule(0, TimerMode::POST, [&] {
        periodic = loop->Schedule(period, TimerMode::PERIODIC, [&] { ++calls; });
        now = UINT64_MAX;
        loop->Schedule(0, TimerMode::POST, [&] { done.set_value(); });
    });
    ASSERT_EQ(done.get_future().wait_for(TIMEOUT), std::future_status::ready);
    EXPECT_EQ(calls, 1);
}

HWTEST_F(TimerEventLoopTest, ResumeKeepsOriginalPeriodicDeadline, TestSize.Level0)
{
    constexpr DurationMs period = 10000;
    // Simulate a suspension longer than a 32-bit millisecond duration.
    constexpr TimePointMs resumeTime = 5'000'005'000;
    constexpr DurationMs untilNextTick = 5000;
    constexpr TimePointMs nextTick = resumeTime + untilNextTick;
    std::promise<void> done;
    std::atomic<TimePointMs> now { 0 };
    std::vector<TimePointMs> ticks;
    std::unique_ptr<Subscription> periodic;
    auto loop = StartLoop([&now] { return now.load(); });
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    loop->Schedule(0, TimerMode::POST, [&] {
        periodic = loop->Schedule(period, TimerMode::PERIODIC, [&] { ticks.push_back(now.load()); });
        // Advance from just before the original boundary to the boundary, then to a drifted deadline.
        now = resumeTime;
        loop->Schedule(0, TimerMode::POST, [&] { now = nextTick - 1; });
        loop->Schedule(untilNextTick - 1, TimerMode::POST, [&] { now = nextTick; });
        loop->Schedule(untilNextTick, TimerMode::POST, [&] { now = resumeTime + period; });
        loop->Schedule(period, TimerMode::POST, [&] {
            periodic.reset();
            done.set_value();
        });
    });
    ASSERT_EQ(done.get_future().wait_for(TIMEOUT), std::future_status::ready);
    EXPECT_EQ(ticks, (std::vector<TimePointMs> { resumeTime, nextTick }));
}

HWTEST_F(TimerEventLoopTest, PeriodicCallbackSkipsTicksElapsedDuringSuspend, TestSize.Level0)
{
    constexpr DurationMs period = 10000;
    constexpr DurationMs checkpoint = 40000;
    constexpr uint64_t firstTickSeconds = 10;
    constexpr uint64_t callbackEndSeconds = 45;
    std::promise<void> done;
    int calls = 0;
    std::unique_ptr<Subscription> periodic;
    auto loop = StartLoop([this] { return Now(); });
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    loop->Schedule(0, TimerMode::POST, [&] {
        periodic = loop->Schedule(period, TimerMode::PERIODIC, [&] {
            if (++calls == 1) {
                suspendSeconds_ = callbackEndSeconds;
            }
        });
        loop->Schedule(checkpoint, TimerMode::POST, [&] {
            periodic.reset();
            done.set_value();
        });
        suspendSeconds_ = firstTickSeconds;
    });
    ASSERT_EQ(done.get_future().wait_for(TIMEOUT), std::future_status::ready);
    EXPECT_EQ(calls, 1);
}

HWTEST_F(TimerEventLoopTest, PeriodicCallbackCanCancelItself, TestSize.Level0)
{
    constexpr DurationMs selfCancelPeriod = 10;
    constexpr int selfCancelOnCall = 2;
    constexpr DurationMs donePostDelay = 40;
    std::promise<void> done;
    std::unique_ptr<Subscription> periodic;
    int calls = 0;
    auto loop = StartLoop();
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    auto onTick = [&calls, &periodic, &loop, &done] {
        if (++calls == selfCancelOnCall) {
            periodic.reset();
            loop->Schedule(donePostDelay, TimerMode::POST, [&done] { done.set_value(); });
        }
    };
    loop->Schedule(0, TimerMode::POST,
        [&periodic, &loop, onTick] { periodic = loop->Schedule(selfCancelPeriod, TimerMode::PERIODIC, onTick); });
    ASSERT_EQ(done.get_future().wait_for(TIMEOUT), std::future_status::ready);
    EXPECT_EQ(calls, selfCancelOnCall);
}

HWTEST_F(TimerEventLoopTest, CancelDuringPeriodicCallbackPreventsRequeue, TestSize.Level0)
{
    constexpr DurationMs period = 10;
    std::promise<void> entered;
    std::promise<void> resume;
    std::promise<void> drained;
    std::atomic<int> calls { 0 };
    auto loop = StartLoop();
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    auto periodic = loop->Schedule(period, TimerMode::PERIODIC, [&, ready = resume.get_future().share()] {
        if (++calls == 1) {
            entered.set_value();
            EXPECT_EQ(ready.wait_for(TIMEOUT), std::future_status::ready);
        }
    });
    ASSERT_NE(periodic, nullptr);
    ASSERT_EQ(entered.get_future().wait_for(TIMEOUT), std::future_status::ready);
    periodic.reset();
    // The worker processes this marker after completing the periodic reschedule step.
    loop->Schedule(0, TimerMode::POST, [&] {
        std::lock_guard<std::mutex> lock(loop->mutex_);
        EXPECT_TRUE(loop->timerTasks_.empty());
        drained.set_value();
    });
    resume.set_value();
    ASSERT_EQ(drained.get_future().wait_for(TIMEOUT), std::future_status::ready);
    EXPECT_EQ(calls, 1);
}

HWTEST_F(TimerEventLoopTest, ConcurrentPostsRunExactlyOnce, TestSize.Level0)
{
    constexpr int producers = 4;
    constexpr int perProducer = 250;
    std::promise<void> done;
    std::vector<int> counts(producers);
    auto loop = StartLoop();
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    std::vector<std::thread> threads;
    for (int i = 0; i < producers; ++i) {
        threads.emplace_back([loop, &counts, i] { ProducePosts(loop, counts, i, perProducer); });
    }
    for (auto &thread : threads) {
        thread.join();
    }
    loop->Schedule(0, TimerMode::POST, [&] { done.set_value(); });
    ASSERT_EQ(done.get_future().wait_for(TIMEOUT), std::future_status::ready);
    EXPECT_EQ(counts, std::vector<int>(producers, perProducer));
}

HWTEST_F(TimerEventLoopTest, EqualPeriodsKeepIndependentDeadlines, TestSize.Level0)
{
    constexpr DurationMs period = 10;
    constexpr DurationMs offset = 3;
    TimePointMs now = 0;
    std::promise<void> done;
    std::vector<TimePointMs> firstTicks;
    std::vector<TimePointMs> secondTicks;
    std::unique_ptr<Subscription> first;
    std::unique_ptr<Subscription> second;
    auto loop = StartLoop([&now] { return now; });
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    loop->Schedule(0, TimerMode::POST, [&] {
        first = loop->Schedule(period, TimerMode::PERIODIC, [&] { firstTicks.push_back(now); });
        now = offset;
        second = loop->Schedule(period, TimerMode::PERIODIC, [&] { secondTicks.push_back(now); });
        // At each deadline, advance the clock after the earlier registrations have run.
        loop->Schedule(period - offset, TimerMode::POST, [&] { now = period + offset; });
        loop->Schedule(period, TimerMode::POST, [&] { now = 2 * period; });
        loop->Schedule(2 * period - offset, TimerMode::POST, [&] { now = 2 * period + offset; });
        loop->Schedule(2 * period, TimerMode::POST, [&] {
            first.reset();
            second.reset();
            done.set_value();
        });
        now = period;
    });
    ASSERT_EQ(done.get_future().wait_for(TIMEOUT), std::future_status::ready);
    EXPECT_EQ(firstTicks, (std::vector<TimePointMs> { period, 2 * period }));
    EXPECT_EQ(secondTicks, (std::vector<TimePointMs> { period + offset, 2 * period + offset }));
}

HWTEST_F(TimerEventLoopTest, CallbackDestructionCanCancelAnotherTimer, TestSize.Level0)
{
    std::promise<void> done;
    auto loop = StartLoop();
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    std::shared_ptr<Subscription> pending = loop->Schedule(NEVER_FIRE_MS, TimerMode::ONCE, [] { ADD_FAILURE(); });
    ASSERT_NE(pending, nullptr);
    std::weak_ptr<Subscription> weak = pending;
    loop->Schedule(0, TimerMode::POST, [owner = std::move(pending)] { (void)owner; });
    loop->Schedule(0, TimerMode::POST, [&] { done.set_value(); });
    ASSERT_EQ(done.get_future().wait_for(TIMEOUT), std::future_status::ready);
    EXPECT_TRUE(weak.expired());
}

HWTEST_F(TimerEventLoopTest, StopReleasesQueuedCallbackCaptures, TestSize.Level0)
{
    auto loop = StartLoop();
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    std::shared_ptr<Subscription> pending = loop->Schedule(UINT32_MAX, TimerMode::ONCE, [] { ADD_FAILURE(); });
    ASSERT_NE(pending, nullptr);
    std::weak_ptr<Subscription> weak = pending;
    loop->Schedule(NEVER_FIRE_MS, TimerMode::POST, [owner = std::move(pending)] {
        (void)owner;
        ADD_FAILURE();
    });
    EXPECT_FALSE(weak.expired());
    loop->Stop();
    stop.Cancel();
    EXPECT_TRUE(weak.expired());
}

HWTEST_F(TimerEventLoopTest, ImmediatePostsRunBeforeDelayedRegistration, TestSize.Level0)
{
    constexpr DurationMs delay = 5;
    constexpr int firstPostStep = 1;
    constexpr int secondPostStep = 2;
    constexpr int delayedStep = 3;
    std::promise<void> done;
    std::vector<int> order;
    std::unique_ptr<Subscription> pending;
    auto loop = StartLoop();
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    loop->Schedule(0, TimerMode::POST, [&] {
        loop->Schedule(0, TimerMode::POST, [&] { order.push_back(firstPostStep); });
        loop->Schedule(0, TimerMode::POST, [&] { order.push_back(secondPostStep); });
        pending = loop->Schedule(delay, TimerMode::ONCE, [&] {
            order.push_back(delayedStep);
            done.set_value();
        });
        EXPECT_NE(pending, nullptr);
    });
    ASSERT_EQ(done.get_future().wait_for(TIMEOUT), std::future_status::ready);
    EXPECT_EQ(order, (std::vector<int> { firstPostStep, secondPostStep, delayedStep }));
}

HWTEST_F(TimerEventLoopTest, RejectsRegistrationBeforeStartAndAfterStop, TestSize.Level0)
{
    auto loop = std::make_shared<TimerEventLoop>();
    ASSERT_NE(loop, nullptr);
    EXPECT_EQ(loop->Schedule(1, TimerMode::ONCE, [] { ADD_FAILURE(); }), nullptr);
    loop->Start();
    loop->Stop();
    EXPECT_EQ(loop->Schedule(1, TimerMode::PERIODIC, [] { ADD_FAILURE(); }), nullptr);
}

HWTEST_F(TimerEventLoopTest, SecondStartKeepsTheWorker, TestSize.Level0)
{
    auto loop = StartLoop();
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    const auto worker = loop->worker_.get_id();
    loop->Start();
    EXPECT_EQ(loop->worker_.get_id(), worker);
}

HWTEST_F(TimerEventLoopTest, StopIsSafeToCallConcurrently, TestSize.Level0)
{
    constexpr int stopCallers = 4;
    auto loop = StartLoop();
    ASSERT_NE(loop, nullptr);
    ScopeGuard stop([loop] { loop->Stop(); });
    std::promise<void> start;
    auto ready = start.get_future().share();
    std::vector<std::thread> threads;
    for (int i = 0; i < stopCallers; ++i) {
        threads.emplace_back([loop, ready] {
            ready.wait();
            loop->Stop();
        });
    }
    start.set_value();
    for (auto &thread : threads) {
        thread.join();
    }
    EXPECT_FALSE(loop->worker_.joinable());
}

HWTEST_F(TimerEventLoopTest, CallbackCanStopLoopAfterOwnerRelease, TestSize.Level0)
{
    auto done = std::make_shared<std::promise<void>>();
    ASSERT_NE(done, nullptr);
    auto finished = done->get_future();
    // The clock is owned by the loop, so its final release signals loop destruction.
    auto onDestroy = std::make_shared<ScopeGuard>([done] { done->set_value(); });
    ASSERT_NE(onDestroy, nullptr);
    auto loop = StartLoop([guard = std::move(onDestroy)] {
        (void)guard;
        return 0;
    });
    ASSERT_NE(loop, nullptr);
    std::weak_ptr<TimerEventLoop> weak = loop;
    std::promise<void> released;
    loop->Schedule(0, TimerMode::POST, [weak, ready = released.get_future().share()] {
        ready.wait();
        auto owner = weak.lock();
        ASSERT_NE(owner, nullptr);
        owner->Stop();
    });
    loop.reset();
    released.set_value();
    ASSERT_EQ(finished.wait_for(TIMEOUT), std::future_status::ready);
    EXPECT_TRUE(weak.expired());
}

HWTEST_F(TimerEventLoopTest, SubscriptionMayOutliveStoppedLoop, TestSize.Level0)
{
    std::unique_ptr<Subscription> pending;
    {
        auto loop = StartLoop();
        ASSERT_NE(loop, nullptr);
        ScopeGuard stop([loop] { loop->Stop(); });
        EXPECT_EQ(loop->Schedule(0, TimerMode::PERIODIC, [] {}), nullptr);
        pending = loop->Schedule(UINT32_MAX, TimerMode::ONCE, [] { ADD_FAILURE(); });
        ASSERT_NE(pending, nullptr);
    }
    pending.reset();
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
