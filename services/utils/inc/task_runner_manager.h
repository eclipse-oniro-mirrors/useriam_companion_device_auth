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

#ifndef COMPANION_DEVICE_AUTH_TASK_RUNNER_MANAGER_H
#define COMPANION_DEVICE_AUTH_TASK_RUNNER_MANAGER_H

#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include "nocopyable.h"
#include "task_runner.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

const std::string RESIDENT_TASK_RUNNER_NAME = "ResidentRunner";

constexpr size_t MAX_TMP_RUNNERS_PER_OWNER = 3;
constexpr size_t MAX_TMP_RUNNERS = 12;

constexpr uint32_t DEFAULT_RESIDENT_SYNC_TIMEOUT_SEC = 2;

template <typename T>
struct ResidentSyncResult {
    using type = std::optional<T>;
};

template <>
struct ResidentSyncResult<void> {
    using type = bool; // void callable has no value to carry; success/failure only
};

class TaskRunnerManager : public NoCopyable {
public:
    static TaskRunnerManager &GetInstance();

private:
    TaskRunnerManager();
    ~TaskRunnerManager() = default;

public:
    virtual bool RunningOnResidentThread() const;
    void SetRunningOnResidentThread(bool value);
    void CheckRunningOnResidentThread(const char *caller);

    virtual bool CreateTaskRunner(const std::string &name, const std::string &owner,
        TaskBlockPolicy policy = TaskBlockPolicy::FATAL);
    virtual void DestroyTaskRunner(const std::string &name);
    virtual void DeleteTaskRunner(const std::string &name);
    virtual std::shared_ptr<TaskRunner> GetTaskRunner(const std::string &name);
    virtual void PostTask(const std::string &name, std::function<void()> &&task);
    virtual bool PostTaskOnResident(std::function<void()> &&task);
    virtual bool PostOneShotTask(const std::string &owner, TaskBlockPolicy policy, std::function<void()> &&task);

    template <typename Func>
    typename ResidentSyncResult<typename std::invoke_result<Func>::type>::type RunTaskOnResidentSync(Func &&func,
        uint32_t timeoutSec = DEFAULT_RESIDENT_SYNC_TIMEOUT_SEC)
    {
        using Ret = typename std::invoke_result<Func>::type;
        if constexpr (std::is_void_v<Ret>) {
            std::function<void()> task = std::forward<Func>(func);
            if (task == nullptr) {
                return false;
            }
            return RunOnResidentSyncInner(std::move(task), timeoutSec);
        } else {
            std::function<Ret()> task = std::forward<Func>(func);
            if (task == nullptr) {
                return std::nullopt;
            }
            auto resultBox = std::make_shared<std::optional<Ret>>(std::nullopt);
            if (resultBox == nullptr) {
                return std::nullopt;
            }
            if (!RunOnResidentSyncInner([task = std::move(task), resultBox]() mutable { *resultBox = task(); },
                    timeoutSec)) {
                return std::nullopt;
            }
            return *resultBox;
        }
    }

#ifdef ENABLE_TEST
    virtual void ExecuteAll();
    virtual void EnsureAllTaskExecuted();

    // Resident-thread contract observability, implemented only by the test/fake flavor. While
    // strict mode is armed, RunningOnResidentThread() is true only on the arming thread and
    // CheckRunningOnResidentThread() records every miss; tests assert the count (0 = no thread
    // violation). Arming is process-global: arm, act, take the count, then disarm.
    static void ArmResidentThreadCheck();
    static void DisarmResidentThreadCheck();
    static uint32_t TakeResidentThreadCheckViolations();
    static std::string PeekFirstResidentThreadCheckViolation();
#endif // ENABLE_TEST

private:
    // Internal seam behind RunTaskOnResidentSync; test/fake overrides this virtual.
    virtual bool RunOnResidentSyncInner(std::function<void()> &&task, uint32_t timeoutSec);

    bool PostTaskToRunner(const std::string &name, std::function<void()> &&task);

    std::recursive_mutex mutex_;
    std::map<std::string, std::shared_ptr<TaskRunner>> taskRunnerMap_;
};

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#define CHECK_RUNNING_ON_RESIDENT_THREAD()                                                               \
    ::OHOS::UserIam::CompanionDeviceAuth::TaskRunnerManager::GetInstance().CheckRunningOnResidentThread( \
        __PRETTY_FUNCTION__)

#endif // COMPANION_DEVICE_AUTH_TASK_RUNNER_MANAGER_H
