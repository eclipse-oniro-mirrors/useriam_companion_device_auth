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

// Keep the file name under services/fake/, but provide a functional TaskRunnerManager

#include "task_runner_manager.h"

#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

namespace {
auto g_pendingTasks = std::make_shared<std::map<uint64_t, TaskRunner::Task>>();
auto g_nextTaskId = std::make_shared<std::atomic<uint64_t>>(0);

// Resident-thread contract observability (audit T01-12). Lenient mode (default) keeps the
// legacy "everything is resident" behavior so existing cases are untouched. While a test has
// armed strict mode, RunningOnResidentThread() is true only on the arming thread and every
// failing CheckRunningOnResidentThread() call is recorded for assertions.
std::recursive_mutex g_checkMutex;
bool g_strictCheck = false;
std::thread::id g_residentThreadId;
uint32_t g_violationCount = 0;
std::string g_firstViolationCaller;
} // namespace

TaskRunnerManager &TaskRunnerManager::GetInstance()
{
    static TaskRunnerManager instance;
    return instance;
}

TaskRunnerManager::TaskRunnerManager() = default;

bool TaskRunnerManager::RunningOnResidentThread() const
{
    std::lock_guard<std::recursive_mutex> lock(g_checkMutex);
    if (!g_strictCheck) {
        return true;
    }
    return std::this_thread::get_id() == g_residentThreadId;
}

void TaskRunnerManager::SetRunningOnResidentThread(bool value)
{
    (void)value;
}

void TaskRunnerManager::ArmResidentThreadCheck()
{
    std::lock_guard<std::recursive_mutex> lock(g_checkMutex);
    g_strictCheck = true;
    g_residentThreadId = std::this_thread::get_id();
    g_violationCount = 0;
    g_firstViolationCaller.clear();
}

void TaskRunnerManager::DisarmResidentThreadCheck()
{
    std::lock_guard<std::recursive_mutex> lock(g_checkMutex);
    g_strictCheck = false;
}

uint32_t TaskRunnerManager::TakeResidentThreadCheckViolations()
{
    std::lock_guard<std::recursive_mutex> lock(g_checkMutex);
    uint32_t count = g_violationCount;
    g_violationCount = 0;
    return count;
}

std::string TaskRunnerManager::PeekFirstResidentThreadCheckViolation()
{
    std::lock_guard<std::recursive_mutex> lock(g_checkMutex);
    return g_firstViolationCaller;
}

// The fake is a deterministic queue for UT/FUZZ: posted tasks wait in g_pendingTasks until
// ExecuteAll/EnsureAllTaskExecuted drains them, sync callables run inline. It never rejects
// work — admission caps and watchdog policy are resource defenses of the real implementation
// (excluded from test builds) and must not be mirrored here: a rejecting fake would make test
// outcomes depend on runner state leaked by earlier cases.
bool TaskRunnerManager::CreateTaskRunner(const std::string &name, const std::string &owner, TaskBlockPolicy policy)
{
    (void)name;
    (void)owner;
    (void)policy;
    return true;
}

void TaskRunnerManager::DestroyTaskRunner(const std::string &name)
{
    (void)name;
}

void TaskRunnerManager::DeleteTaskRunner(const std::string &name)
{
    (void)name;
}

std::shared_ptr<TaskRunner> TaskRunnerManager::GetTaskRunner(const std::string &name)
{
    (void)name;
    return nullptr;
}

void TaskRunnerManager::PostTask(const std::string &name, std::function<void()> &&task)
{
    (void)name;
    uint64_t taskId = (*g_nextTaskId)++;
    (*g_pendingTasks)[taskId] = std::move(task);
}

bool TaskRunnerManager::PostTaskOnResident(std::function<void()> &&task)
{
    uint64_t taskId = (*g_nextTaskId)++;
    (*g_pendingTasks)[taskId] = std::move(task);
    return true;
}

bool TaskRunnerManager::RunOnResidentSyncInner(std::function<void()> &&task, uint32_t timeoutSec)
{
    (void)timeoutSec;
    task();
    return true;
}

bool TaskRunnerManager::PostOneShotTask(const std::string &owner, TaskBlockPolicy policy, std::function<void()> &&task)
{
    (void)owner;
    (void)policy;
    uint64_t taskId = (*g_nextTaskId)++;
    (*g_pendingTasks)[taskId] = std::move(task);
    return true;
}

void TaskRunnerManager::CheckRunningOnResidentThread(const char *caller)
{
    std::lock_guard<std::recursive_mutex> lock(g_checkMutex);
    if (!g_strictCheck) {
        return;
    }
    if (std::this_thread::get_id() != g_residentThreadId) {
        ++g_violationCount;
        if (g_firstViolationCaller.empty() && caller != nullptr) {
            g_firstViolationCaller = caller;
        }
    }
}

void TaskRunnerManager::ExecuteAll()
{
    auto tasks = std::move(*g_pendingTasks);
    g_pendingTasks->clear();
    for (auto &entry : tasks) {
        if (entry.second) {
            entry.second();
        }
    }
}

void TaskRunnerManager::EnsureAllTaskExecuted()
{
    const int maxAttempts = 100;
    for (int i = 0; i < maxAttempts; ++i) {
        ExecuteAll();
        if (g_pendingTasks->empty()) {
            return;
        }
    }
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
