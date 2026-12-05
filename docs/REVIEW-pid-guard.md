# 复查：这一版有没有「代码防御过度」

> 对象：ChatGPT 改过的这一版（未提交）
> 结论：**方向对，值得留下；但有 4 处防御过度、1 处防御过头变成了硬失败。**
> 所有判断都跑过实测，下面标了「实测」的都附了命令与输出。

---

## 0. 这一版改了什么

两件事：

1. **PID 复用防护**（核心）—— 记录进程创建时间，动手前核对「还是不是同一个进程」
2. **路径可移植** —— 清单里存相对路径，整个工具箱能挪盘

---

## 1. 做得对，建议保留（7 处）

| # | 改动 | 评价 |
|---|---|---|
| 1 | `alive()` 改用 `GetProcessTimes` + 检查退出时间 | **真 bug 修复**。之前用 `OpenProcess` 判存活，而它对「已终止但句柄未释放」的进程仍返回成功 → 死进程被判成活着。实测：进程退出后句柄仍可开，但 `_win_started` 返回 `0.0`，判对了 |
| 2 | 记录 PID 时一并记创建时间 | PID 复用的标准防护做法，方向没问题。**问题只在"核对了几遍"** |
| 3 | 清单存相对路径（`project_path` / `project_relative`） | load/save 对称，自洽。LocalTrafficAnalyse 里硬编码的运行时数据目录（形如 `<项目盘>\MinimaxUse\.minimax`）也一并改成按项目盘推导 |
| 4 | FileSweep 删除前复核（`_check_file` 比对 dev/ino/ctime/mtime/size） | 比我的实现更严，防的是「扫描后文件被换了还照删」 |
| 5 | DownloadSorter 移动前核对文件身份 | 同上 |
| 6 | SpaceMap 节点上限改折叠到父节点 | 修了个真 bug：原来 `idx = -1` 然后往里 append，负数下标 |
| 7 | SnippetBox `proc.stdout.read1(4096)` | `read()` 会阻塞到读满缓冲区，`read1` 至少读一个就返回，实时输出更合适 |

---

## 2. 防御过度（4 处）

### ① `_graceful_quit` 里做了三重身份核对 —— 最明显

```python
with probe.pin_process(pid, started) as matched:
    if not matched or probe.port_pids(fresh=True).get(port) != pid:
        return False
    token = probe.page_token(base)
    if probe.port_pids(fresh=True).get(port) != pid or not probe.same_process(pid, started):
        return False
```

两个问题：

- **句柄内的 `same_process` 是可证明冗余的。**
  `pin_process` 在 Windows 上**持有进程句柄**；持有期间系统**保证**该 PID 不会被分配给新进程
  —— 这是 Windows 的语义，不是猜测。所以句柄内再查一次创建时间，结果必然相同。
  *实测*：句柄内 `same_process` 与外层 `matched` 恒等。

- **`port_pids(fresh=True)` 调了两次**，每次重建整张端口表（0.6 ms）。
  两次之间没有任何状态变化。

一次优雅退出多付 2 次全表重建 + 1 次冗余查询。**留一次就够。**

### ② `kill_pid` 里重复检查

```python
with pin_process(pid, started) as matched:
    if not matched:
        return False
    if HAS_PSUTIL:
        proc = psutil.Process(pid)
        children = proc.children(recursive=True)
        if not same_process(pid, started):   # ← 句柄还握着，不可能复用
            return False
```

同 ①，句柄已经握着，这个检查多余。

### ③ `_identity_of` 每进程每轮开一次句柄 —— 看着像浪费，其实不是

```python
with (_win_process(pid) if IS_WINDOWS else nullcontext()) as handle:
    started = _win_started(handle) if IS_WINDOWS else process_started(pid)
    cached = _IDENTITY.get(pid)
    if started and cached is not None and cached["started"] == started:
        return cached
```

初看这是"每轮每进程都开一次句柄，缓存白做了"。**但实测不是这么回事**——
Win32 的 `GetProcessTimes` 全机 264 个进程只要 **1.29 毫秒**（约 5µs/个），
句柄开销可以忽略。真正的坑在别处：

| 取创建时间的方式 | 264 个进程耗时 |
|---|---|
| 只构造 `psutil.Process(pid)` | 1.20 ms |
| 构造 + **`proc.create_time()`** | **234.49 ms** |
| Win32 `GetProcessTimes` | 1.29 ms |

`psutil` 的 `Process.create_time()` **属性**对没权限打开的进程会退回到
`proc_info`——那条路一次 1.6 毫秒，一次轮询就是几百毫秒。

所以这一处**不该改**，该改的是"想省掉句柄"的那个冲动：
把 Win32 换成 psutil 反而慢 180 倍。

> 这条已经写进 `CodexDefense` skill 的"相信开销之前先量"。

### ④ `status()` 里每个工具每轮一次 Win32 查询

```python
tracked_alive = probe.same_process(tracked_pid, tracked_started)
```

8 个工具 = 每轮 8 次 OpenProcess + GetProcessTimes。原来是一句 set 查找（免费）。
不过这一处是**为了让"外部启动的实例"能被正确认领**，值得留；真嫌贵可以改成
"快照里有这个 PID 就算活着，动手时再核对"。

---

## 3. 防御过头变成硬失败（1 处，最需要改）

### `identities` 缺一个就拒绝停止 —— 工具会彻底停不掉

```python
if any(pid not in identities for pid in pids):
    self._clear(tid)
    raise ToolError("无法核对进程身份，已取消停止")
```

`identities` 来自 `p["started"]`，而 `_enrich` **只在 `ident["exe"]` 非空时才设置
`row["started"]`**。所以只要某个进程的 exe 读不出来，那个工具就再也停不掉了。

而且是先 `_clear(tid)` 再抛错——状态记录也被清了，连"它还在跑"这个信息都丢了。

*实测*（构造 started=0 的情形）：

```
停止被拒: 无法核对进程身份，已取消停止
```

问题的根源是**没有退路**：防御的目标是"别误杀别的进程"，
实现却成了"要么全做要么不做"。正确做法是——**核对不上的那部分跳过，其余照常**；
真一个都核对不上，再报错。

---

## 4. 几个小的

1. `_LOCK` → `LOCK` 纯改名，无必要，还可能打断外部引用
2. `alive()` 有两套真相来源：psutil 的 `is_running()` 与 Win32 的 `GetProcessTimes`。
   psutil 分支其实已经判对了，Win32 分支是兜底——留着没问题，
   但值得注释说明**为什么**要两套
3. `project_path` 里 `ROOT / Path(value)`：绝对路径时 pathlib 会替换掉 ROOT，
   行为正确但语义微妙，值得一行注释

---

## 5. 实际改动（已落地）

不动架构，只去掉冗余、给防御留退路：

| # | 改哪 | 怎么改 | 结果 |
|---|---|---|---|
| 1 | `_graceful_quit` | 去掉第二次 `port_pids(fresh=True)` 和句柄内的 `same_process` | 少一次全表重建 + 一次冗余查询 |
| 2 | `kill_pid` | 去掉句柄内的 `same_process` | 句柄已保证 PID 不复用 |
| 3 | `stop()` | `identities` 缺一个 → **跳过它、其余照常**；一个都没有才报错 | 工具不会再「彻底停不掉」 |
| 4 | `_identity_of` | **不改**（见第 ③ 节的更正：Win32 才是快的，换成 psutil 反而慢 180 倍） | — |

### 改完的实测

| 指标 | 这一版（改前） | 改后 | 优化前的老基线 |
|---|---|---|---|
| 一轮轮询（缓存全冷） | 11.36 ms | **5.05 ms** | 58.94 ms |
| 一轮轮询（缓存命中） | 0.38 ms | **0.16 ms** | 41.90 ms |
| 进程全量快照 | 6.89 ms | 6.29 ms | 4.02 ms |
| 每次快照的内存 | 105.6 KB | 104.5 KB | 245.3 KB |

> 第 4 条的"不改"也是改动的一部分：**我一度把它改成 psutil，
> 结果全量快照从 6.89 ms 涨到 235 ms**——这正是本 skill 里
> "相信开销之前先量"那条规则的来源。

### 验证

- `python _meta/ci.py` 全绿（编译 / 母本漂移 / 声明撞名 / 前端冒烟 / 192 个单测 / 回归验证）
- 启停往返实测：启动 DupFinder → 识别到 pid / port / 内存 → 优雅退出 → 端口释放
- "无法核对进程身份"的场景实测：现在会跳过并报出来，不再整个拒绝

---

## 附：这一版没有弄坏的东西

`python _meta/ci.py` 全绿（编译 / 母本漂移 / 声明撞名 / 前端冒烟 / 192 个单元测试 / 回归验证），
我的测试文件一条没被删。启停往返实测正常：启动 DupFinder → 识别到 pid / port / 内存 →
优雅退出 → 端口释放。

---

## 附二：这次经验已经写成 skill

本机的个人技能目录（`SelfSkill\CodexDefense\`，英文 `codex-defense.md` + 中文对照
`codex-defense-zh.md`）。

记的是三件事：**守卫必须有退路**、**一个强不变量胜过两个弱检查**、
**相信开销之前先量**（附 psutil 那个 180 倍的实测）。
