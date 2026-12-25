## 项目概述

**伴随设备身份校验**（`@ohos/companion_device_auth`）是 OpenHarmony 的用户身份校验执行器，通过伴随设备（手表、耳机、PC）对用户进行身份校验。它作为 `SystemAbility` 注册在 `useriam` 子系统中，与统一用户身份校验框架（`user_auth_framework`）集成。

两种角色运行同一套代码：
- **主机（Host）**：被校验的设备（手机通过手表近距离解锁）
- **伴随（Companion）**：执行校验的设备（手表确认佩戴者身份）

行为按设备持有主机绑定还是伴随注册区分。

## 知识索引（改动前按场景先读）

| 场景 | 先读 |
| --- | --- |
| 新增/修改对外 API | `interface/` → `frameworks/native/client/` → `frameworks/native/ipc/idl/` → `services/service_entry/`（四层贯通） |
| 改请求生命周期/超时/取消 | 下方「请求与订阅生命周期」 |
| 跨线程调用/阻塞操作 | 下方「线程模型」 |
| 定位跨设备交互 | `services/cross_device_interaction/<type>/` + `services/cross_device_comm/` + `services/cross_device_channels/` |
| 改跨设备消息格式 | 下方「跨设备消息兼容」 |
| 改算法/协议/能力协商 | 下方「协商」 |
| 改安全消息多节结果的汇总 | 下方「跨 processor 分节的汇总规则」 |
| 安全/加密/存储 | `services/security_agent/`（C++）→ `services/external_adapters/security_command_adapter/`（Rust） |

## 构建与测试

GN/Ninja 组件，用 `oh-build` 构建、`oh-test` 跑测试。

| 目标 | GN 路径 |
| --- | --- |
| 服务 | `//base/useriam/companion_device_auth/services:companion_device_auth_service_group` |
| 客户端库 | `//base/useriam/companion_device_auth/frameworks/native/client:companion_device_auth_client` |
| JS/NAPI | `//base/useriam/companion_device_auth/frameworks/js/napi:companiondeviceauth` |
| ETS/ANI | `//base/useriam/companion_device_auth/frameworks/ets/ani:companion_device_auth_ani` |
| C++ 单测 | `//base/useriam/companion_device_auth/test/unittest:companion_device_auth_unittest` |
| Rust 单测 | `rust_companion_device_auth_services_test` |
| 模糊测试 | `//base/useriam/companion_device_auth/test/fuzztest:companion_device_auth_fuzztest` |

`companion_device_auth.gni` 的特性标志控制条件编译：`companion_device_auth_has_soft_bus_channel`（SoftBus 跨设备通道）、`companion_device_auth_has_account_os_account`（用 OS 账户管理器而非常量用户 ID）、`companion_device_auth_has_ext`（ext 部件存在时由它提供服务共享库）、`companion_device_auth_enable_auth_state_maintain_simulation`（`isAuthMaintainActive` 取系统参数的模拟值，默认开）、`companion_device_auth_enable_multiple_os_account_sub_profiles`（多子配置文件，默认关）、`companion_device_auth_enable_companion_v2`（V2 协议，默认关）、`companion_device_auth_enable_coverage`（测试覆盖率插桩）。

测试基础设施：`test/unittest/services/cpp/common/inc/` 放 mock 头；`test/fake/` 替换定时器、SoftBus、系统参数依赖；测试以 `-Dprivate=public -Dprotected=public` 编译。**单测不真写文件**：文件 IO 一律经 `IFileStorageAdapter`，用 `MockGuard::GetFileStorageAdapter()` 断言调用（它记录每次入参、返回值可配置）；适配器的真实现只测参数校验这类不碰文件的边界。

### 验证取证（必做）

- 能执行：实际跑最小编译/测试，把 `status`/`command`/`message` 写入 `build_result.json` / `test_result.json`。
- 环境不可用：写 `status: skipped` + 具体原因；**禁止** `not_run`，**禁止**谎报 `passed: true`。
- 理解/定位类：答案里给出「最小验证方式 + 通过判据」。

## 架构

```
interface/           → 公共 API 头文件（inner_api）
common/              → 公共头与实现（日志、检查宏、ScopeGuard）
frameworks/
  native/client/     → C++ 客户端库（IPC 代理）
  native/ipc/        → IDL 生成的代理/存根
  js/napi/           → JS/NAPI 绑定
  ets/ani/           → ArkUI Native Interface 绑定
services/            → 核心服务实现
  service_entry/     → CompanionDeviceAuthService（SystemAbility 入口）
  singleton/         → 单例管理器（所有 manager 的统一获取入口）
  cross_device_comm/ → 跨设备通信基础设施（通道、路由、设备状态）
  cross_device_channels/ → 跨设备通道实现（SoftBus 及其适配器）
  common/            → 服务内公共定义（错误码、线消息号、公共结构）
  cross_device_interaction/ → 业务请求处理器（按交互类型划分）
  companion/         → 伴随设备注册管理
  host_binding/      → 主机设备绑定管理
  fwk_comm/          → UserIAM 框架集成（执行器注册）
  security_agent/    → 安全层（与 Rust 通过 cxx 桥接）
  request/           → 请求生命周期管理
  external_adapters/ → 平台适配层（SoftBus、账户、身份校验器、文件存储等）
  utils/             → 工具类（定时器、任务运行器等）
  misc/              → 杂项属性/参数
  event_bus/         → 事件总线
```

### 关键模式

**IPC**：`frameworks/native/ipc/idl/` 中的 IDL 文件生成代理/存根类。服务端继承 `CompanionDeviceAuthStub`；客户端使用 `CompanionDeviceAuthProxy`。

**单例管理器**（`services/singleton/`）：所有管理器通过集中的 `SingletonManager` 访问，提供类型化的 getter。这避免了直接使用全局状态并支持测试模拟。

**单例形态**：进程级单例一律手写 Meyers 形态——`static X &GetInstance();` 声明在头文件，定义放在每个 flavor 唯一的实现 .cpp（产线与 test/fake 互斥替换）；构造/析构私有、可默认就 in-class `= default`，继承 `NoCopyable` 禁拷贝。**禁止把 GetInstance 定义内联进头文件**：函数局部 static 属 vague linkage，服务 .so 的 version script 全 local、无 interposition，头内联会让每个包含它的 DSO 各持一份实例，so 边界静默分裂状态（线程身份判断、Set 注入、事件循环都会错乱）；外联锚定让跨 DSO 误用在链接期报错。自定义生命周期的单例在 .cpp 实现构造和析构。例如 RelativeTimer 在构造时创建并启动 TimerEventLoop，在析构时调用 Stop()。工作线程持有事件循环的强引用，保证回调内停止时 Run() 能完成清理。

**文件存储**：业务代码不直接调用 `open/write/unlink/rename` 等文件接口，统一经 `AdapterManager` 的 `IFileStorageAdapter`（`services/external_adapters/file_storage/`）。`SaveFile(dir, fileName, data)` 建目录、写临时文件、`fdatasync` 后 `rename` 原子落盘；`DeleteFile(dir, fileName)` 对已不存在的文件返回成功。文件名是单个路径段，适配器拒绝空名、`.`、`..` 和带分隔符的名字；业务上的命名规则（如图标文件名）留在调用方。图标存储对调用方只暴露按主机用户收发的 `SaveIcon` / `DeleteIcon`，目标用户到完整路径的转换在 `companion_icon_store.cpp` 内部完成，`BuildIconDirectory` 不对外。新增适配器要同时接入 `AdapterManager`、`base_service_initializer` 的初始化表、单测 `MockGuard`、模块测试守卫和 fuzzer 的 adapter 初始化——漏掉注入的地方，代码走到未初始化的适配器会直接 abort。

**请求模式**（`services/cross_device_interaction/`）：每种交互类型（add_companion、token_auth、delegate_auth 等）都有各自的子目录，包含：
- `*Message` 类 — 序列化/反序列化
- `Host*Request` / `Companion*Request` — 各角色的请求处理器
- `*Handler` 类 — 入站消息处理器（同步/异步）

**消息路由**：`cross_device_comm/` 提供通道抽象。`MessageRouter` 将入站消息分发到已注册的处理器。`ConnectionManager` 和 `DeviceStatusManager` 处理传输层生命周期。

**线程模型**：常驻线程上的单线程事件循环。所有 adapter/singleton 访问必须在常驻线程上进行。IPC 回调使用 `PostTask` 委派到常驻线程。阻塞操作在临时线程上运行，然后通过 `PostTask` 返回。

**安全代理**：通过 cxx 桥接到 C++ 的 Rust 实现。处理加密操作和安全命令处理。位于 `services/security_agent/`，Rust 源码在 `services/external_adapters/security_command_adapter/`。

**执行器集成**：`fwk_comm/` 使用 `AllInOneExecutor` 模式将伴随设备校验注册为 UserIAM 框架的执行器，支持注册/校验/删除操作。

**链路汇聚点（跨设备链路还原时勿漏）**
- `services/singleton/inc/singleton_manager.h` — `SingletonManager`，所有 manager 的统一获取入口。
- `services/singleton/inc/cross_device_interaction/incoming_message_handler_registry.h` — `IncomingMessageHandlerRegistry`，所有入站 handler 的集中注册表。

**专家经验（改动前必读）**：线程边界（adapter/singleton 仅常驻线程访问，跨线程用 `PostTask`）与请求/订阅生命周期（`Destroy()` 先释放 `Subscription`，cleanup 只做本地 erase）是本仓最易踩坑的两处，详见下方「线程模型」「请求与订阅生命周期」。

## 代码风格

### 命名

- **协议/能力字段带属主前缀**：本端列表按角色命名（`hostProtocols`/`companionProtocols`、`hostCapabilities`/`companionCapabilities`）；协议列表字段再按用途加限定后缀（proof 列表 `companionProofProtocolIdList`、完整支持集 `companionSupportedProtocolIdList`、Rust 录入回包收敛列表 `companion_reply_protocol_list`），不用无限定的 `companionProtocolList`；对端宣告、身份校验回包同样带属主前缀（如 `HostEndCompanionCheckOutput.companionCapabilityList`）。**绑定持久化值加 `enrolled_` 前缀**（`enrolledProtocolId`/`enrolledCapabilityList`，两侧 DB 结构与 FFI 镜像一致）；协商单值用 `negotiated`/`selected` 既有命名。泛型校验参数（`validate_protocol_list(protocol_list)` 等）不加前缀。

- **Rust trait 动词按 IO 语义分档**：`read_`/`write_`/`delete_` 仅限真文件 IO 操作（StorageIo 及 DB manager 的文件/blob 行），内存态一律 `get_`/`set_`/`update_`/`remove_`（`set`=upsert、`update`=must-exist、`remove`/`get` 不存在回 NotFound）；`add_`/`store_`/`is_`/`has_` 不限方向。Parcel/Attribute 的 `read_u32`/`write_u64` 等编解码原语豁免。属主/角色信息由 trait 名与类型名承载，方法名不重复（如 `CompanionDeviceDbManager::get_token`，不写 `get_device_token`）。模块名已带记录名的 helper（`companion_device_db_helper`、`host_binding_db_helper`）同理，函数名不带记录名词（`companion_device_db_helper::check_capability`、`host_binding_db_helper::add`）。记录名词要么写全要么不写：局部、参数、成员、常量写 `companion_device`/`host_binding`（常量用记录名 `Companion`/`HostBinding`，如 `MAX_COMPANION_NUM`/`MAX_HOST_BINDING_NUM`），不写截断形式（`device`、`binding`、`*_device_info`）。C++ 同理：指 `HostBinding` 对象的参数、局部、成员写 `hostBinding`（多条 `hostBindings_`），方法名里的记录名词写全（`AddHostBindingInternal`、`FindHostBindingById`）；主机端记录是 `Companion`/`CompanionStatus`，不叫 binding。

### 消息与命令命名

唯一事实源是设计文档 `CompanionDeviceAuthDesign.md`「词表与命名规约」章（流程名词表、TA 命令矩阵、参数规范）。名字由流程名词机械生成，不另造同义词：

- **流程名词**：AddCompanion、RemoveHostBinding、SyncDeviceStatus、RequestResync、DelegateAuth、IssueToken、TokenAuth、RevokeToken、ObtainToken、BindingSignature。同一条流程在线消息、C++ 类、TA 命令、Rust 目录与类型里用同一个名词。框架回调与 `Fwk*` 类型跟框架术语（enroll、auth），其余标识符不用 enroll、bind、status_sync、token_issue 这类别名。
- **C++**：线消息 `MessageType::<线消息名>`；编解码结构体 `<线消息名去角色前缀>Request/Reply`；首消息处理器 `<角色><线消息名去角色前缀>Handler`；跨多条消息的流程对象 `<角色><流程名词>Request`，目录名是流程名词的蛇形。
- **TA 命令**：`<角色><步骤><流程名词>`，步骤只有 Pre、Begin、End、Process、Cancel；只动本地记录的命令用 `<角色><动词><本端记录名>`（主机端记录是 Companion，伴端是 HostBinding）；请求上下文命令 `CancelRequest`：无角色与流程前缀，按 requestId 释放任何流程的 TA 请求上下文；幂等，上下文已不存在时回成功。工件生产型命令用 `<角色>Get<工件名>`（例：HostGetInitKeyNegotiation、HostGetBindingSignature）。框架交互命令不分角色、不带角色前缀，跟框架回调名（`OnRegisterFinish`、`GetExecutorInfo`、`SyncUserKeys`）。C++ `ISecurityAgent` 的方法名等于命令名，输入输出结构体是命令名加 `Input`/`Output`，FFI 再加 `Ffi`，FFI util 函数名是 `Encode<命令>Input`/`Decode<命令>Output`。步骤语义：Pre 预备轮（发起方构造预备请求、响应方处理并回包），Begin 主轮开始（响应方要等外部事件才结束），End 主轮结束（发起方消费主回包收尾），Process 响应方一次调用内处理主请求并回包；ObtainToken 在伴端无 Pre（预备请求由伴端 SA 自构，第一个 TA 命令是消费预备回包的 `CompanionBeginObtainToken`）。
- **Rust 镜像 C++**：目录、文件名、流程对象名与 C++ 同名同序；TA 载荷类型 `Sec<线消息名>Request/Reply`；通用加密信封 `SecCommonRequest/Reply` 保留，解密明文类型按 `<线消息名驼峰>Plain` 命名、定义在各线消息文件；`RequestParam` 变体名和命令处理函数名等于命令名。
- **TA 载荷**：命令结构体层（`ISecurityAgent` 的命令输入/输出结构体、manager 接口复用别名与 FFI）的 TA 载荷字段统一写裸 `secMessage`——每个命令结构体至多一个载荷字段，方向由 `Input`/`Output` 后缀表达；跨步骤携带（请求类成员/参数、manager 出参等跨线消息载体）写 `<线消息名驼峰><Request/Reply>SecMessage`（如 `initKeyNegotiationReplySecMessage`、`preObtainTokenReplySecMessage`）（线消息属性键仍沿用 `ATTR_CDA_SA_EXTRA_INFO`）。整条线消息用 `<线消息名驼峰>Request/Reply`。出参不加 `out` 前缀（TA 命令出参叫 `output`，其余出参用名词）。
- **框架消息**：框架 Unfreeze 解锁消息（`HostPreIssueToken`、`CompanionBeginObtainToken`、`HostRefreshToken` 及触发链）C++/FFI 统一 `fwkUnlockMessage`、Rust `fwk_unlock_message`；其余框架请求/结果消息 C++ 输入 `fwkMessage`、输出 `fwkResultMessage`，Rust/FFI `fwk_message`。
- **参数**：同一概念全仓一个名字，所属结构体已明确作用时字段不加前缀；见词表「参数规范」。FFI 结构体字段是 Rust 字段的驼峰镜像，改一头必须同步另一头和 C 头。
- **冻结**：线消息名与编号、属性键名与编号、`CommandId` 编号、FFI 结构体布局、公共 API、`LOG_FILE_*` 日志 ID 不改名，只改标识符。

### 内存与指针安全

- **所有分配必须进行空指针检查**：`std::make_shared`/`std::make_unique`/`new (std::nothrow)` 的结果必须创建后立即用 `ENSURE_OR_RETURN_VAL` 检查
- **成员变量和参数不用裸指针**：成员变量用 `std::shared_ptr`，函数参数用 `const std::shared_ptr<T>&`
- **异步回调用 `weak_from_this()`**：生命周期超出当前作用域的 lambda 禁止捕获 `this` 或 `shared_from_this()`，改用 `weak_from_this()` 再 `lock()` 并检查空
- **例外**：`ScopeGuard` 一类栈绑定对象可裸 `this`，与所在函数同生命周期
- **防御性空指针检查**：每个函数入口检查自己的指针参数（不依赖调用者）；成员变量在每个方法开头检查一次即可，同一方法内不重复。已有的判空不因「构造上不可达」删除——容器元素上的判空是多一层保险，不是清理项
- **空回调在入口拒掉**：收 `std::function` 并存起来或投递出去的函数（`Subscribe*`、`Register*`、`PostTask*`、`RunTaskOnResidentSync` 等）入口 `ENSURE_OR_RETURN_VAL(callback != nullptr, …)`，调用点照常判空——按 `-fno-exceptions` 编译，调用空 `std::function` 就是进程 abort。有意支持空值的入口例外（`DeviceStatusManager::SubscribeDeviceStatus` 允许只提同步需求、不传回调），它靠通知处判空。单测链入的 `TaskRunnerManager`、`RelativeTimer` 是 `test/fake/self` 的替换实现，这类判空要进单测就放在头文件模板里
- **`ENSURE_*` 宏的条件不直接放函数或方法调用**：先把返回值存成局部变量再判，如 `bool getDeviceNameRet = attributes.GetStringValue(...); ENSURE_OR_RETURN_VAL(getDeviceNameRet, false);`

### 线程模型（仅 services/）

所有 `adapter` 和 `singleton` 访问必须在**常驻线程**上运行。IPC/框架线程和临时线程通过 `PostTask` 委派。

```cpp
// 同步：IPC 线程需要返回值
ResultCode code = GENERAL_ERROR;
std::promise<void> done;
auto future = done.get_future();
if (!TaskRunnerManager::GetInstance().PostTask([&]() {
    code = GetManager().DoWork();
    done.set_value();
})) { return GENERAL_ERROR; }
auto status = future.wait_for(std::chrono::milliseconds(500));

// 异步：即发即弃，回调在常驻线程执行
TaskRunnerManager::GetInstance().PostTask([cb = std::move(callback)]() mutable {
    auto result = GetManager().DoWork();
    cb(result);
});

// 阻塞操作：临时线程跑完回常驻线程（REPORT = 外部依赖挂起只上报不杀进程）
TaskRunnerManager::GetInstance().PostOneShotTask("name", "ownerBundleName", TaskBlockPolicy::REPORT,
    [...]() {
        int result = BlockingCall();
        TaskRunnerManager::GetInstance().PostTaskOnResident([result]() {
            GetManager().HandleResult(result);
        });
    });
```

- `TaskRunnerManager::GetInstance().RunningOnResidentThread()` 在当前处于常驻线程时返回 true。
- `PostTaskOnResident` 就是给非常驻线程用的，从 IPC/临时线程调它是正确用法。
- **服务单线程模型**：服务方法在常驻线程串行执行，成员变量无需互斥锁。单方法内的 TOCTOU（检查后使用）是安全的，不要标记为竞态。

### 请求与订阅生命周期

`RequestManagerImpl::Remove` 由 `BaseRequest::Destroy` 经 `PostTaskOnResident` 延迟触发；常驻线程 `deque::erase` 时若该 `shared_ptr<IRequest>` 是最后一个引用，析构函数**同步在 erase 现场执行**。此时若析构链上的 `Subscription` cleanup 同步干了复杂活（典型：`UnsubscribeDeviceStatus → ReconcileDevices` 改 `deviceStatusMap_`），就会破坏正被 erase 的堆，表现为 jemalloc `may double free`。为此两条硬规则：

1. **每个 Request 在自己的 `Destroy()` 里释放所有 Subscription 成员**——调基类 `Destroy()` 前 `xxxSubscription_.reset()`。`Destroy()` 必先于析构执行（`Remove` 从 `Destroy` 内 PostTask），从而把 cleanup 移出 erase 现场。各层各管各的：`OutboundRequest`/`InboundRequest::Destroy` 释放本层 subscription，派生类释放自己的；`BaseRequest::Destroy` 释放 `timeoutSubscription_`（经 `StopTimeout`）和上提到基类的 `deviceStatusSubscription_`，派生类不用再管这两个。`Destroy()` 为虚函数（`base_request.h` `virtual void Destroy()`），派生类覆写带 `override`、实现末尾调用基类版本；`Complete*` 里的非限定 `Destroy()` 经虚派发解析到最派生版本。
2. **Subscription 的 cleanup lambda 只做本地 erase**（从所属 manager 容器移除/取消定时器后结束）。周边副作用（`ReconcileDevices`、`NotifySubscribers`、observer 增删、外部 sysparam 解注册等）必须用 `PostTaskOnResident` 延迟，并捕获**所属 manager** 的 `weak_from_this()`（不是 Request 的），manager 比单个 Request 长命故 late-safe。合规模板：`SystemSettingsManagerImpl::SubscribeSettingsChange`、`DeviceStatusManager::UnsubscribeDeviceStatus`。
3. **容器清理现场不同步通知订阅者**：`clear()` / `erase()` 会就地析构元素，析构链里若同步走到订阅者通知，快照就在容器变更中途拍下（工具链 C++ 标准库的 `vector::clear()` 尾到头析构、`end()` 循环后才更新，遍历会读到已析构的槽位）。通知入口一律 `PostTaskOnResident` 延后投递（模板：`Companion::NotifySubscribers()`），快照在任务执行时才拍。

### 模板入 IDM 兜底定时器（companion.cpp）

绑定创建时 `addedToIdm=false` 启动 30s 兜底定时器；超时处理 `HandleTemplateAddToIdmTimeout` 必须先同步查 IDM 真值（`IIdmAdapter::RefreshAndGetUserTemplates`，查询后连 `templateCache_` 与订阅通知一起补——补的就是丢掉的那条 IDM 事件）：模板在→标记自愈；确认缺席→走既有删除流程；查询失败（通道/权限坏）→放行，不重挂、不删除：失败即放弃本轮补查，绑定保留，等后续 IDM 通知纠正；SA 重启或切用户后 `CompanionManagerImpl::Reload` 一律按 `addedToIdm=true` 重建、不重挂兜底定时器，也不重查 IDM，之后同样只靠后续 IDM 通知。**未知真值绝不删绑定**——删除走 `RemoveCompanion(removeHostBinding=true)` 会通知对端同删，不可逆，且事件通道故障是环境问题不该由绑定承担。

## 跨设备消息兼容

跨设备消息就是各 `*Message` 的 Encode/Decode，内容装在 `Attributes` KV 里。这些消息一旦上线，对端可能还是旧版本 SA，所以新主机×新伴随、新×旧、旧×新、旧×旧四种组合都要能跑通。

1. **新字段一律可选**：Decode 用 `HasAttribute` 判断，字段缺了不能 decode 失败；Encode 只能新增 key，不能改已有 key 的含义（这条只限同一条消息——`AttributeKey` 按消息隔离，别的消息里用同一个 key 表达同样的意思没问题）。
2. **新字段缺省时走旧行为**：旧对端不发这个字段，本端要按旧逻辑跑完，不能报错退出。例外是明确不考虑旧端的字段（比如 enroll 回包的 capability），缺了就当失败。
3. **`ATTR_CDA_SA_PROTOCOL_ID` 缺省就是 `VERSION_1`**，不能改。新版本主机一定会带这个字段，缺省值代表"还没带协商字段的老对端能用的协议"。线上如果显式收到 INVALID(0)，按"协商了本端不支持的协议"报错。
4. **本地 DB 不做兼容**：只有一种记录格式，新字段无条件读写，不写版本判断、不做旧格式回退、不做迁移。blob 头的 `CURRENT_VERSION` 恒为 0，只用来标格式和查损坏。格式变了就让旧数据作废——清掉重新绑定，不为旧数据写代码。
5. **Rust 安全 blob 的编解码也按第 1、2 条审**：`security_command_adapter` 里的编解码结构解不出来，链路就断了。
6. **可选字段只在缺席时用旧格式默认值**：`Attribute::has` 判存在位；字段**在场但长度错误**必须向上传播解码错误，禁止 `unwrap_or`/`ok()` 把解码失败吞成旧值。旧格式 helper（四类算法列表/单值）返回 `Result`，缺席才回退 legacy 值；绑定签名选定值缺席为 `None`、显式 0 为 `Some(0)`，区别随后交给协商检查。
7. **支持列表只能加值不能删值**：上线过的取值不能从支持列表里删。录入时保存的参数必须与后续交互保持一致；删值会导致存量绑定无法同步，也无法重新绑定。确实要删时，必须同时提供数据迁移或强制重新绑定。
8. **同步回包的 proof 列表必须内外同源**：明文外层 `companionProofProtocolIdList` 和加密内层列表必须由发送方用同一份数据构造；完整支持集（`companionSupportedProtocolIdList`）是另一个字段，不在此列——主机 offer 被收敛成 `[VERSION_1]` 时它与 proof 列表不同（见「协议」节）。两层取同一份“主机 offer ∩ 本端 `companionProtocols`”（信任主机发送的 offer），都不能"内层照抄对端的 offer"。
9. **同步出错不能伪装成没绑定**：伴随有绑定但生成 proof 失败，要通过 `result` 返回错误，不能降成 `SUCCESS + 空 proof`；安全层返回成功也不行，服务层必须检查 proof 非空。只有真的没有绑定，才能返回成功加空 proof。主机对已匹配凭证收到 `SUCCESS + 空 proof` 的处置见规则 10（一律作废）。
10. **作废凭证只有两个来源，且任何作废只允许命中对端当前用户一个凭证行**（挑战/错误回包不带身份，绝不按物理设备扫——对端未上线其余用户的凭证不受任何同步结果影响）：已定位绑定的复验轮里，`HostEndCompanionCheck` 返回任何非 SUCCESS（proof 不过、secureProtocolId 非法、参数对不上）都 `SetTemplateInvalid`，参数分歧的 20011/20014 用专属 reason，其余用通用 reason。作废只影响凭证，不影响本轮——`EndCompanionCheck` 返回 void，作废后本轮 sync 照样算成功。空 proof 作废在 `EndCompanionCheck` 里先于安全层调用发生（"bound peer must always prove itself, **V1 and V2 alike**; silence invalidates"——对端有绑定必产 proof，空 proof 即绑定漂移，V1 与 V2 同罪，本轮仍按发现成功收尾）。第二个来源是对端确定性拒绝——已匹配身份的绑定收到 SUCCESS+空 proof，或签名同步回包带 NOT_ENROLLED/BINDING_SIGNATURE_VERIFY_FAILED（作废身份恒取回包携带的对端用户身份：本地有该用户模板即作废，回包未携带身份或本地无模板则不作废，不与轮签名断言身份比对）；仅对端真实回包触发，传输失败（TIMEOUT）不作废。伴端侧的确定性拒绝由 sync handler 主动给出：断言身份==本端活跃用户且该用户无绑定 → NOT_ENROLLED（错误回包携带该用户身份），断言身份≠活跃用户仍按 discovery 降级（其余用户的绑定状态不可知，不拒绝）；绑定在场的失败回包一律携带本端活跃用户身份（含 BINDING_SIGNATURE_VERIFY_FAILED）。挑战轮回 NOT_ENROLLED **不直接作废**——回包无身份无法定位用户，只把本轮按 discovery 重发（每轮限一次），由重发回包携带的对端当前用户身份按上面两条单用户结算。挑战消息未被伴端处理（TYPE_NOT_SUPPORT：旧伴端 SA 无该消息 handler，router 裸错误回包透传或显式无分发标记）**不作废也不失败**——降级为本轮不受保护 V1 同步（offer 维持收敛值、不带签名），凭证保留、由回包路径兜底（已匹配身份的绑定收到 SUCCESS+空 proof 仍作废；身份对不上则凭证残留至重绑，期间每轮多一跳挑战 RTT，接受）。降级使伪造「未处理」回包不再直接作废凭证：健康 V2 对端会以 proof 参数分歧回错误码，本轮失败但凭证存活。
11. **发现和绑定复验分开**：同步请求发布本端完整的支持列表（例外见「协议」节的同步 offer 收敛）；收到回包后按当前主机用户和回包里的伴随用户找到绑定，再校验绑定时保存的参数。不能用缓存用户去裁剪发现请求。发现里的 secureProtocolId 表示新绑定将用的值；secureProtocolId 不落盘，既有绑定的安全封装使用入口传参值（FFI 输入，来自 deviceStatus/localProfile），Rust 边界仍按支持集校验。接受轮学到的用户编号只用于发现展示和重绑路由，不给任何信任；作废判定跟发现缓存热不热没关系。
12. **一个设备可以有多个 processor、多个 SK**：这是设计要求。一个对端设备可含多个 processor，enroll 时每个 processor 独立做 KA、写独立的 SK 行。安全消息按 processor 分节，一条消息可以载多节。host 侧 enroll/delegate/issue/obtain/sync 都要遍历 `read_processor_info` 逐节 decode，每一节都得解开，空表报错；不要用 device 行保存的参数把设备当成单个 processor，从而跳过这个循环。该多节义务只在 host 侧：companion 恒单 processor（见「跨 processor 分节的汇总规则」的角色不对称），请求级结构持单节会话，0x0301 回包只编一节。
13. **改消息的 UT 必须有一条"不带新字段的旧格式 decode"用例**，模板见 `add_companion_message_test.cpp` 的空 attribute case。
14. **已上线的字段不删**：Encode 不停止写任何已随版本发布的字段，哪怕本端早已恒发空值、Decode 已不再读它。旧对端的 Decode 仍按必填解，缺字段就拒掉整条消息（例：解绑通知的 `ATTR_CDA_SA_EXTRA_INFO`，新主机不发则旧伴端不删绑定）。放宽只做在解码侧，编码侧照发。
15. **对端通告的三个名字不做 UTF-8 校验**：`deviceName`、`deviceUserName`、`deviceSubProfileName` 只校验存储宽度（超过 FFI 载体宽度才报错），非法 UTF-8 存成空串（Rust 侧 `to_string_or_empty()`）。名字格式不受本端控制，在这里卡死只会让主机录入在最后一步必败，而伴端在 Begin 步已经落库。本端自己产生的字符串（`deviceModelInfo`、图标文件名、`deviceId`）不在此列，照旧严格校验。

## 协商

算法、协议、能力三件事做法相同：两端在加密通道里互传支持列表，各自跟本端支持集求交集。有优先序的按顺序取第一个命中的，没有优先序的只要交集非空。对端列表里本端不认识的值被交集自然滤掉，**不要对整个列表做成员校验**——那会挡住对端扩容后的逐步对齐。

校验分两档：录入（enroll）时对双方列表求交集、按优先顺序选值，并核对两端回显；已有绑定在同步（sync）时复验绑定时保存的参数。对端加密内层必须包含这些参数；能力列表必须完整包含保存的所有能力。缺少任何一项都按参数分歧失败，不允许只取交集后继续。

集合来源决定怎么分组：协议和能力来自 C++ FFI（两端各持一份列表），算法来自 Rust 自己（一份常量）。

### 优先序

顺序只在三处有意义，其余一律按集合比较（`IntersectLists` 只保证去重，不保证顺序）：

- `LocalDeviceProfile.hostProtocols` —— host 侧协议优先序（恒含 VERSION_2 + VERSION_1，不受任何开关影响；`companionProtocols` 是 companion 支持集，V2 由 `companion_device_auth_enable_companion_v2` 门控）
- 本端能力列表 —— 能力优先序
- `SUPPORTED_KA/KDF/AEAD/MAC_ALGORITHMS` —— 算法各角色的优先序（两端共用一张表：成员是支持集，顺序是优先序）
- `SUPPORTED_BINDING_SIGNATURE_ALGORITHMS` —— 绑定签名表，**顺序恒稳定：新算法只追加、不前插、不删除**（区别于四角色"新成员按优先序插入"）。本轴 host 重算未锚定对端支持集，前插会使新主机×旧伴随 enroll 全败；追加的算法在双端全量宣告下不会被选中，仅当 host 列表将来支持策略裁剪时生效。需改变生效算法时，先落地"加密回包重述伴随支持集"（照抄四角色 `*AlgoSupportList` 机制）再演进

**已上线成员的相对顺序不能改**，改了正常升级就会互通失败；新成员按优先序插入，位置由它的优先级决定（绑定签名表例外：恒稳定，只追加）。宣告出去的列表本身只包含能接受的值——防"被逼选弱值"靠的是列表内容，重新比对防的是实现或偏好表跑偏。

### 算法

host 用明文的 `SecInitKeyNegotiationRequest` 发全部支持的算法；companion 按 `SUPPORTED_*` 顺序逐角色选第一个交集值，任一角色没有交集就返回 20015。绑定签名是第 5 个角色、选定方恒为 companion：host 列表空（V1 流程）选 `None`（未协商），否则按共享优先序表从 host 列表选第一个命中值，选定值随 0x0301 回包明文携带（请求列表/回包选定值复用同一 key，与四角色同款）。Rust 侧 `SelectedAlgorithms.binding_signature_algorithm` 为 `Option<u16>`，wire 上属性缺席 ↔ `None`。host fail-fast 采纳：enabled → 选定值必须是 `Some(非 0)` 且 ∈ 本端列表（缺席解码为 `None`、显式线 0 解码为 `Some(0)`，均拒绝——后者被 membership 校验拦下且日志可区分，防剥离明文回包静默降级为无签名绑定）；disabled → 选定值必须为 `None`。FFI/DB 边界保持 u16、0=未启用。

之后有三处比对，缺一不可：companion 在加密的 `SecBeginAddHostBindingRequest` 里核对 host 回显的算法集合与明文收到的一致（绑定签名轴为 echo 比对：算法 ID == 本端 0x0301 选定值）；host 收到选中值后核对它等于重算的期望值，也等于本分节明文里的选中值（0x0302 加密回包按 `selected_algorithms` 全五字段重述；绑定签名期望值 = `select(共享表序, 本端列表)` 独立重算，不锚定对端支持集——代价即上文的"顺序恒稳定"约束）。最后这条不能删——MAC 在 enroll 期不参与加解密，也不参与密钥派生，它是明文 MAC 被中途改掉的唯一防线；绑定签名轴同理，host 重算是"剥离明文 host 列表逼 companion 选弱值"的唯一防线。

算法只在录入时协商一次并保存，同步阶段不再协商。`secure_protocol_id` 只管消息格式、分节和同步复验，不含算法含义。不设打包的 crypto suite 版本号，算法演进靠逐参数机制。算法协商的线格式不兼容未支持四角色协商的旧对端，旧端初次绑定需双方同版本；存量绑定不受影响（算法在录入时定，之后读 SK 保存值）。

### 协议

host 在同步时由 `HostSyncDeviceStatusRequest::ComputeFreshBindingProtocolId` 按本端 `hostProtocols` 顺序选出双方都支持的第一个协议，录入时从 device status 读 `freshBindingProtocolId` 并明文宣告；`SecBeginAddHostBindingRequest` 加密内层下发的也是**该选定值**（不是完整优先序）——companion 的重算锚定它被告知的同一个值，录入回包按 `companionProtocols ∩ 该列表` 收窄。两端都要重新计算并比对：companion 根据 host 内层列表（= 该选定值）和本端支持列表重算，结果必须等于本端已选中的协议；host 根据 companion 宣告的支持列表和本端优先顺序重算，结果必须等于绑定时保存的协议。任一端结果不一致都返回 20011。

**同步 offer 收敛（旧对端兼容）**：offer 宽度在 sync 出门前按本端凭据一次决定（`FilterCompanionStatus` 逐档收窄）——无有效绑定发全量 `hostProtocols`；仅有效 V1 绑定收敛 `{VERSION_1}` 直发，**不跑挑战轮**（V1-only 无签名可取，身份分流两支同归 V1 收敛，不支持 V2 的设备零额外 RTT）；含有效 V2 绑定才跑挑战轮解析对端身份：匹配 V2 凭据 → 全量+签名，匹配 V1 凭据 → `{VERSION_1}`，不匹配任何本端凭据（含失效凭证）→ 全量发现，旧对端拒绝挑战（GENERAL_ERROR/TYPE_NOT_SUPPORT）→ `{VERSION_1}` 降级。原因：存量伴端把原始 offer 直接喂 Rust，Rust 按本端支持集（仅 V1）整表校验，offer 含未知值 → Rust 拒绝 → 伴端裸 return 出空回包 → 新 host 解码失败、同步硬失败（每轮报错、isSynced 永不置位）——V1 收敛是对该代对端的互通生存条件，不是纵深防御；无本端绑定的伴端不做 proof（回 SUCCESS+空 proof），全量安全，host 对该形态的作废是正确漂移修复。V1 收敛不钉死发现/重绑版本：candidate（freshBindingProtocolId）恒按完整 `hostProtocols` 与回包完整支持集计算，与 offer 宽度无关。推论：V1 绑定升 V2 必须先解绑。

**旧主机 × 新伴端**：旧主机的 Rust 对协议列表做整表校验——录入回包的内层列表必须等于它自己的 `[VERSION_1]`，同步 proof 内层列表的每一项都必须是它认识的值。共三处处理：

1. **录入回包**：`companionProtocols ∩ SecBeginAddHostBindingRequest 加密内层的 host 协议列表`（= 本轮选定值；`companion_add_companion_request.rs`）。内层列表**缺席或长度错误一律回退 `[VERSION_1]`**（旧主机）——Rust `get_u16_vec` 的 `Err` 不区分缺席与损坏，`unwrap_or` 一并吞掉，UT 的 malformed 用例显式 pin 了该回退；这是规则 6 在此字段的受控例外，误伤后果只是把新主机当旧主机（回包收敛 `[VERSION_1]`，录入因回包与明文轮选中值不一致而失败），不产生错误绑定。该列表只用于本次录入，不落库。
2. **同步 proof 列表**：取本轮主机 offer 与本端支持集的交集——`IntersectLists(syncRequest.hostProtocolIdList, localProfile.companionProtocols)`（`ProcessCompanionCheck`，局部变量 `companionProofProtocolIdList`）。**信任主机发送的 offer**，不按本地绑定版本推断——主机每轮 offer 只由它自己的凭据版本决定（有效 V2 凭据发全量加签名、有效 V1 凭据发 `[VERSION_1]`），与伴端的绑定状态无关；两端版本是同一次录入的两份拷贝，主机会验 proof 的轮里 offer 反映的版本恒等于本端绑定版本。旧主机 offer 恒为 `[VERSION_1]`，交集即 `{VERSION_1}`；本端不认识的 offer 值被交集滤掉，不会进 Rust。主机发全量 offer 时（无有效凭据的发现轮，本端可能残留绑定）proof 为完整集，此时主机不验 proof。交集门禁先于出 proof：`NegotiateSyncParameters` 已保证交集非空且 enrolled ∈ 交集。已接受的代价：proof 内容依赖请求里一个未签名的明文字段。新主机只校验 enrolled ∈ 内层，接受 `{VERSION_1}`。
3. **完整支持集独立字段**：回包新增可选字段 `ATTR_CDA_SA_COMPANION_SUPPORTED_PROTOCOL_ID_LIST=200038`（`SyncDeviceStatusReply.companionSupportedProtocolIdList`），恒为本端完整 `companionProtocols`，与绑定无关。主机的 `freshBindingProtocolId` 从它算；字段缺席时 decode 把 proof 列表收敛为 `{VERSION_1}`、支持集兜底为同一份（v2 及以上对端必须携带该字段）——proof 可能是对端对本轮 offer 的原样回声（不合规实现），不能当宽度信号。

回包外层 `companionProofProtocolIdList` 与 proof 内层是同一份（规则 8 不变），两者可以不同于完整支持集。**主机与伴端必须同版本发布**：不认识新字段的主机读不到完整支持集，会把 V1 绑定的 fresh 算成 1。

### 能力

host 本地持本端能力列表参与求交，不在 `SecBeginAddHostBindingRequest` 加密内层下发；companion 在 `SecBeginAddHostBindingReply` 回本端能力列表。host 按本端列表顺序求交后落库（`intersect_lists_in_reference_order`），超出本端列表的值直接裁掉不报错，空交集也合法（落空列表）。host 还要求各 processor 分节算出的结果一致，不一致 → 20014。companion 不落库（`HostBinding` 没有 capability 列）。

- **录入时固定能力列表**：落库的列表同时通过 `HostEndAddCompanionOutput.enrolledCapabilityList` 返回给 C++ 建 Companion 内存镜像，镜像从创建起就和 DB 一致。
- **保存后不再更新**：能力列表在录入时确定，之后不更新；**同步始终不写能力 DB**，要增加能力只能重新绑定（再次经过用户同意）。同步时，对端加密内层必须完整包含绑定时保存的能力；多宣告的能力不生效，实际仍使用保存的列表。缺少任何已保存能力都返回 20014 并作废凭证；已保存列表非空而对端宣告为空，也属于缺项。已保存列表为空时，空宣告合法。
- **两端用同一份数据判断**：Rust `companion_device_db_helper::check_capability` 读 DB 里的持久化列表，必须明确包含所查能力，列表为空就拒绝；C++ `IsCapabilitySupported` 读内存镜像，同样要求明确包含，列表为空返回 false。设备状态更新始终保留内存中保存的列表，不采信同步通告，也不重读 DB。`HasCapability` 中"空集表示全支持"只用于 localProfile 配置来源，不能用来判断设备能力。
- **录入按本轮身份校验内层冻结**：冻结值 = 本轮 `SecBeginAddHostBindingReply` 各分节宣告与本端列表求交，不做「上次同步宣告 vs 本轮宣告」的历史比对，不设宣告缓存。理由：两侧同源（都是对端 localProfile 的投影），检查在伪造方向零贡献（样本只能让录入失败、不能让错误绑定通过）；存量绑定的漂移防线是同步复验（内层须完整包含 enrolled 能力 → 20014 + 作废），不依赖缓存。录入遇 20014（跨分节能力结果分歧）按错误结束当前请求，不触发 `ResyncDevice`，也不自行循环重录（录入不消费同步缓存，重同步对下一次录入无贡献）。对端在发现与录入之间变更能力会直接按新能力冻结——这是接受的行为（重录本就带用户同意），不是缺陷。
- **能力不含 TOKEN_AUTH 时 enroll 只预置不激活**：enroll 仍生成并下发 token（旧 companion 不容忍空 token 节，照发保跨版本兼容）；协商后的能力列表不含 TokenAuth（含空列表）时，host 收到回包后按录入回传的 `enrolledCapabilityList` 成员判断跳过 token ATL 激活，token 存而不可用。enroll 发 token 只是预发，不是授权点，使用与补发/刷新由 issue_token/refresh/token_auth 既有 capability 门禁把关。
- "该设备当前没有可用的伴随校验能力"用空的能力列表表示，是否可用由界面/框架层决定，本层不拦截。
- **新能力值只能随新协议版本启用**：旧主机的 Rust 对 proof 内层的能力列表同样整表校验（只认 1/2/3），而手表对能力列表没有任何收敛，三处（录入回包、同步外层、proof 内层）都发完整列表。当前新旧能力值相同（都是 1/2/3），所以无需处理。将来新增能力值时：V1 协议的绑定，proof 内层只发 V1 能力集；外层能力列表照协议的办法，把 proof 所用列表与完整列表拆成两个字段。前提是 V1 协议的绑定不会录入 V1 集合之外的能力——新主机复验要求内层覆盖录入能力，缺一项就 20014 并作废。

### maxAtl（设备最高校验信任等级）

- **档位语义**：`DeviceStatus.maxAuthTrustLevel` 是**录入前的展示数**，为合并视图 `syncMaxAuthTrustLevel.value_or(physicalMaxAuthTrustLevel)`，对外结构体只透出这一个字段（equality 也只比对它）。两个来源字段都在 `DeviceStatusEntry` 上、不进 `DeviceStatus`：`physicalMaxAuthTrustLevel` 来自渠道层状态（兜底）；`syncMaxAuthTrustLevel` 来自最近一次成功 sync 回包外层通告 `ATTR_CDA_SA_COMPANION_MAX_ATL=200035`——伴端 v2 构建（`companion_device_auth_enable_companion_v2`）通告 ATL2，V1-only 构建不带该字段（wire 可选，旧对端 decode 成功），缺席即回退 physical。链路：回包 decode → `SyncDeviceStatus.maxAuthTrustLevel` → `ApplySyncResult` 缓存进 entry → `BuildDeviceStatus` 导出合并值。
- **绑定后的展示值实时由 processor 类型与 ESL 推导**：录入时 Rust enroll 逐 processor 取 `get_atl(processor_type.acl(), esl)` 的最大值（ACL 是 processor 类型的内在属性，`Default` 对应 ACL3，不从对端宣告的 esl 推导），经 `HostEndAddCompanionOutputFfi.max_atl` 透出，`CompanionManagerImpl` 用它初始化镜像。Rust 不在 `companion_device_db` 主表持久化 `max_auth_trust_level`；`1002` 恢复状态时读取该模板的 processor capability 表，用同一算法现算后填入 FFI，再经 `DecodePersistedCompanionStatus` → `CompanionStatus::FromPersisted` 重建镜像。框架下发的 token ATL 单独走 `token_auth_atl`（`ffi_output.token_auth_atl`），只用于 token 行。
- **C++ 协商值一律不落盘**：`BuildPersistedCompanionStatus` 不填 `maxAuthTrustLevel`；`PersistedCompanionStatus.maxAuthTrustLevel` 仅 `1002` 读回方向使用（重启镜像重建），Rust enroll 不读该 FFI 输入。
- **Rust 无通告/决策概念**：加密内层 `AttrMaxAtl=300014`、`COMPANION_MAX_ATL` 常量、三源决策表、`physicalMaxAtl`/`syncAnnouncedMaxAtl`/`enrolledMaxAtl` FFI 面、`inner_max_atl` 跨节收集——全部不存在，勿引入。
- 无任何安全门禁读展示档位（token 门禁走 100089 链路的 `tokenAuthAtl`）；镜像对外的档位覆盖语义见 `companion.cpp`（`HandleDeviceStatusUpdate` 恒用镜像值）。
- **与原生 atl（`AttrAuthTrustLevel=100089`）的关系**：100089 的语义是「本次录入授予凭证/token 的档位」（policy，框架验签录入请求携带、随 `SecTokenPayload` 加密下发、伴端存 tokenAuthAtl 门禁 token 操作）；maxAtl 是「设备能力上限」（capability，伴端自报）。方向相反，理论上授权 ≤ 能力，代码不做该比对，也不需要做。
- **ATL0 未设置语义**：枚举含 `ATL0`（=0，未设置），未设置默认 ATL0，不再有全局 `COMPANION_MAX_AUTH_TRUST_LEVEL`。IDL `IpcDeviceStatus` 直传 int 不带 has 位；`ClientDeviceStatus` 同为裸 `int32_t`，0=ATL0=未设置；JS/ANI 对外校验 0/非法值视为缺省（optional 字段）。FFI 读回非法值落 ATL0，不做迁移。

### token 补取与撤销

- **补取 ATL 以安全层为准**：`HostProcessObtainToken` 完成全部分节解密后，各节 token ATL 必须**全节相等**（不取最大值——各节值逐节解自对端，取最大会让内存门禁高于个别 token 行；与协议/能力列表的跨节一致性同款），分节不等或无分节（空能力表）即拒绝本轮；再与外层（明文请求携带的 atl）比对，合法值分歧即拒绝本轮——旧 token 与内存 ATL 均保留（编码/落库都在比对之后），一致才编码、落库并回填内层值，C++ 内存 `SetCompanionTokenAuthAtl` 用回填值。
- **SetAtl(nullopt) 即禁用并销毁安全层凭证**：`SetCompanionTokenAuthAtl(nullopt)`（先禁用内存 token、清定时器并按变化通知）在禁用分支**无条件**按模板清理安全层**全部 processor** 的 token 行——不依赖镜像有无值，录入预置未激活的 token（能力不含 TOKEN_AUTH）同样被清理；Rust 侧幂等（已定位模板下没有 token 即为成功，重复请求重新核对并清剩余行，未知模板/读取失败按真实错误报）。伴端显式撤销（REVOKE_TOKEN 消息）与内部超时/离线/摘下、freeze、无效 ATL 等禁用路径走同一入口；清理失败仅记日志不上抛（SetAtl 无返回值，回包恒 SUCCESS），泄露行由后续禁用路径或解绑清理兜底。

### 跨 processor 分节的汇总规则

**角色不对称**：host 支持多 processor，companion 不支持。host 侧对对端多节消息逐节遍历（每节独立 KA、会话密钥、SK 行，空表报错，见规则 12）；companion 侧 enroll 三轮（0x0301/0x0302/0x0303）的请求结构恒持单节会话（单 key_pair/session_key/SK），0x0301 回包只编一节，0x0302/0x0303 按入口 `secure_protocol_id` 映射的 processor_type 单节编解码。伴端引入多节结构、host 丢掉遍历都属于角色越界。

同一条流程的多节结果怎么并成一个值逐流程规定，下面两条并存、不要互相看齐：

- **委托校验取 ATL 最大的一节**：`HostEndDelegateAuth` 回包各节的 (auth_type, atl) 按 ATL 取最大的一节，只要它不低于请求的 ATL 就通过（`check_strongest_delegate_reply`），不要求各节相等——委托结果是一次性断言、不落 per-processor 的行，取最大就是「任一 processor 满足」。
- **补取 token 必须全节相等**：见「token 补取与撤销」——每个 processor 有独立 token 行，取最大会让内存门禁高于个别 token 行。

### sync 校验

- **外层只检查结构，结论以加密内层为准**：`ValidateReplyParameters` 要求协议表非空、且与本端 offer 有交集；`companionSupportedProtocolIdList` 在场时还要求它非空、并覆盖 `companionProofProtocolIdList`。不满足就是本轮 `PROTOCOL_NEGOTIATION_FAILED`，**不作废凭证**。这条在所有路径上都生效，并排在安全层之前。这是有意为之：外层不做身份校验，被篡改也只会让本轮失败（isSynced=false、停止重试），不会作废凭证。
- 协议：绑定时保存的 `protocolId` 必须出现在加密内层列表里，否则返回 20011 并作废凭证。
- 能力：加密内层必须完整包含绑定时保存的能力列表，否则返回 20014 并作废凭证；校验通过时，实际生效的仍是保存的列表，host 当前 profile 不参与同步。
- 各 processor 分节解出的协议、能力列表必须集合相等，不一致按 20011 / 20014 报，Rust 侧作废。
- 外层协议协商没交集只会让同步停下，和已校验过的绑定参数有分歧是两回事，不作废凭证。

### 同步版本决策（candidate / selected）

- 伴随回包带两份协议列表（`companion_sync_device_status_handler.cpp`）：`companionProofProtocolIdList` 是本轮 proof 所用的列表，与加密内层同一份——取本轮主机 offer 与 `companionProtocols` 的交集（主机发 `[VERSION_1]` 时为 `{VERSION_1}`，发全量时为完整集，见「协议」节）；`companionSupportedProtocolIdList` 恒为完整 `companionProtocols`，不被 offer 裁剪、不被 enrolled 塌缩。绑定版本既不决定 proof 列表，也不进版本决策。eventCollector 上报（`SetPeerSupportedProtocolIdList`）取完整支持集，不取 proof 列表；`SyncDeviceStatus` 不携带协议列表。
- host `freshBindingProtocolId = first(完整 hostProtocols ∩ 回包完整支持集)`（`ComputeFreshBindingProtocolId`）：完整支持集取 `companionSupportedProtocolIdList`（字段缺席时 decode 已把 proof 收敛为 `{VERSION_1}`，supported 即其拷贝）；**禁用本轮 offer（`hostProtocolIdList_`）计算**——V1 凭据轮 offer 被砍成 [1]，用它算出的不是完整支持集。交集空按 20011 处理，不回退历史值。
- `selectedProtocolId` 状态驱动（`HandleSyncDeviceStatusReply`）：有效绑定且本轮复验通过 → 本地 enrolled；无有效绑定（无行/墓碑/本轮作废）→ candidate。作废轮以发现视图收尾，不在请求内部补发现轮——一次同步即含完整发现信息。
- 能力与状态配套：绑定视图用录入能力（`CompanionManager` 内存镜像），发现视图用广告能力；`DeviceStatusEntry` 无独立的发现能力字段，单字段 `capabilities` 每轮被同步结论覆盖（复验通过为已校验集合，否则为对端广告集合）；candidate 与广告能力不得进入身份校验授权链路。
- 为何：版本决策权单点在主机同步时刻——伴随残留不能钉死新绑定版本（删绑重配按当前能力上限），存量活绑定永不自动升级（selected 恒＝enrolled）。
- 重绑消费发现视图：add companion 从 device status 读 `freshBindingProtocolId`（不发轮也正确——V1 绑定时代每轮同步已按完整列表算出 candidate），不读钉 enrolled 的 `selectedProtocolId`，故删绑→同窗口立即重配即按当前能力上限绑定，无需标脏机制（add companion 不调 `EnsureDeviceSynced`，版本正确性也不依赖它）。

### 边界校验

Rust 按独立安全模块对待，FFI 是信任边界：SA 传进来的 protocol/capability/algorithm 列表、selected、enrolled_protocol_id，以及既有绑定流程的 secure_protocol_id，都必须在边界按 Rust 自己声明的支持集校验，不能因为 C++ 交集层已经过滤过就免检。secureProtocolId 不落盘（DB 无该字段）：各流程的消息编解码格式由入口传参（FFI 输入）决定，Rust 侧入口仍先过 `validate_secure_protocol_id`。

校验只检查**值是否在本端支持列表中**，不在就拒绝，**不要求它等于绑定时保存的协议值**——按相等检查会在协议扩容后拒绝仍在正常交互的存量绑定。异常 DB 行（保存值是 0 或超出枚举范围）统一返回 20013。`device_id_type` 在 FFI 边界过 `is_valid_device_id_type`，必须是 `UNIFIED_DEVICE_ID(1)` 或不小于 `VENDOR_BEGIN(10000)` 的值，与 C++ `common_defines.h` 保持一致。本端执行器 ACL 用 `LOCAL_EXECUTOR_MAX_ACL`，别在流程里散写 `Acl3`。

扩协议时 C++ `hostProtocols`/`companionProtocols` 和 Rust `SUPPORTED_PROTOCOL_VERSIONS` 一起扩；扩能力时 C++ 列表和 Rust 枚举一起扩。

### 实现约束

- **密码操作必须走 `message_crypto` 的分发函数**，不要在流程代码里直调原语或 engine 的具体算法方法：KA 走 `generate_key_pair`/`key_agreement`，对称走 `derive_session_key`/`encrypt_sec_message`/`decrypt_sec_message`/`compute_mac`，非法 id 在碰到 engine 之前就 fail-closed。分发层按意图命名（算法 id 是参数），实现层按算法命名（`encrypt_sec_message_aes256_gcm` 等，私有）。绑定签名轴同款收敛在 `jobs/binding_signature_crypto`（`check_pub_key`/`generate_key_pair`/`host_binding_sign`/`verify_binding_signature`/`pub_key_len`/`pri_key_len`）；**密钥格式校验是 engine 能力**（`p256_check_pub_key`），enroll 流程代码不得内联长度/前缀检查，DB 读侧按 `pub_key_len`/`pri_key_len` 分配，不得写死长度。
- **算法相关的都放 `common/algorithm.rs`**：`CryptoAlgorithms`/`SelectedAlgorithms` 以及选择、校验函数都在这里，别散到 db_manager 或 constants。
- **SK 行只存分发会读的算法**：`CompanionDeviceSk`/`HostBindingSk` 平铺 `kdf_algorithm`/`aead_algorithm`/`mac_algorithm` 三个具名字段（`validate_sk_algorithms` 按同序校验），读路径经两个 `get_session_key` 供 KDF/AEAD/MAC 分发。ka 不落 SK 行——分发不读，自描述走协商期 `key_negotiation_param` 与 enroll 日志/FFI 输出；绑定签名算法不落 SK 行——运行时以 key 行 `alg_id` 为准（`CompanionDeviceSignPriKey`/`HostBindingSignaturePubKey`，0=未启用 V1 绑定）。协商期仍整捆用 `SelectedAlgorithms`（五角色一个 struct，勿拆平铺参数按位置传），落库点在 enroll 构造处按具名字段拆三值。
- **FFI 头是手工镜像的**：`companion_device_auth_ffi.h` 和 Rust 的 `#[repr(C)]` 结构必须同步改。
- **日志打 ID 统一走 ID 类型**（`common/identifiers.rs`）：`TemplateId`/`BindingId`（`#[repr(transparent)]`，载体宽度对齐 C 头 FFI 字段——TemplateId 载 u64（`uint64_t templateId`）、BindingId 载 u32（`int32_t bindingId`，4 字节 reinterpret），两类型都能直接作 `#[repr(C)]` FFI 字段）。两类型 `Display`/`Debug` 恒为低 16 位 `0xXXXXxxxx` 掩码（与 C++ `GetMaskedString(uint16_t)` 口径一致）——日志里 `{}`/`{:?}` 直接打即是掩码形态；取原始值用于 parcel/attribute/文件名/wire 编解码用 `.0`（文件名等非日志用途必须全量值，掩码会撞名）。禁止手写 `as u16`、`{:04x}`/`{:x}`/`{:016x}` 打 ID。businessId 等非敏感枚举值照常明文 `%d`/`{:?}`，不走掩码。
- **密钥内存清理与生命周期管理**：长期凭证（SK 行、token 行及其在途副本、绑定签名私钥）和解密明文放 `SecretBox32`（32 字节定长，装箱）或 `SecretVec`（变长）（析构 volatile 清零、无 `Debug`、不可 `Copy`），`KeyPair.pri_key` 同样是 `SecretVec`；共享秘密由引擎以 `SecretVec` 交出（`CryptoEngine::x25519_ecdh` 返回值，SK 出生即受保护），`message_crypto::key_agreement` 转成 `SecretBox32` 返回；`Parcel` 析构清零（含 spare capacity），文件镜像的读写缓冲不必另选类型；新增的密钥字段不得用裸 `Vec<u8>`/定长数组承载。副本链要闭合：`Attribute` 析构清零全部 value、`Debug` 只输出长度，带凭证的明文序列化用 `to_secret_bytes()` 而不是 `to_bytes()`（`to_bytes()` 不预留容量，扩容时会把密钥留在旧分配里；`to_secret_bytes()` 先按编码长度预留）。密钥类型不提供 `PartialEq`（仅测试构建有，且该比较不是常量时间的），生产代码不得对密钥做 `==`（Deref 成 `[u8]` 后仍能比，靠约定）。Ed25519 私钥不出 `MiscManager`（只用 `sign_with_local_pri_key`/`get_local_pub_key`）；伴端收到的 token 不进请求状态，经 `SecTokenPayload::into_host_binding_token` 校验后以局部 `HostBindingToken` 直接落库；OpenSSL `BigNum` 承载私钥标量时用 `new_secure()`（rust-openssl 析构走 `BN_free`，普通 BN 不清零）；C++ 侧 passcode 及其密文缓冲用 `SecureVector`。不做专门处理：会话密钥、challenge、salt、密文副本，以及 UserAuth authToken（来自 user_auth 框架的会话凭证；含 C++ 侧 delegate-auth authToken 链上的裸 `std::vector` 副本，已确认不清零）——其中落在 `Attribute` 里的随其析构一并清零。
- **Rust TA 落盘只经 `StorageIo::write`**（`DefaultStorageIo`）：同目录 `.tmp`、创建即 0600、`O_NOFOLLOW`，写完 `sync_all` 再 `rename`，失败清掉 `.tmp`，与 C++ `SaveFile` 同款、同样不加目录 fsync。不要直接 `fs::write`——裸写是先截断再写，掉电或崩溃会留下半个文件，主库、SK、token、签名私钥都走这条路。

### 扩展算法或协议的检查项

- 新增算法必须同时补齐角色枚举、引擎实现和分发分支，只加枚举不算支持。密钥交换算法还要实现对应的密钥对生成函数；密钥派生长度等算法差异在分发分支处理。
- 共享秘密超过 32B 时，在 `key_agreement` 分支压到 32B（不用迁移），或者升级 DB 格式并作废重新绑定；实现时必须明确选择。
- **扩展协议支持列表并发布前，确认现网已没有协议能力低于新基线的对端，或者明确接受这些旧绑定作废**（旧对端会被 Rust 的子集校验拒绝，表现为 SUCCESS + 空 proof）。
- 新增协议的回归测试必须覆盖：支持列表包含旧对端不认识的 ID 时，双方仍能用原有的共同参数成功复验。不要把误作废凭证写成预期行为。
- 多 processor 改动注意三点：per-processor 的 AttributeKey 映射、delegate 的 `auth_token` blob 分节、protocol 与 processor 不再一一对应。
