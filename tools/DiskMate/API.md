# DiskMate 接口契约 v1

合并自 FileSweep（清扫）、SpaceMap（空间图）、DupFinder（重复文件）、DownloadSorter（下载归档）。
四个源工具的 `/api/scan`、`/api/status`、`/api/reveal`、`/api/pick-folder`、`/api/quit` 同名，
合并后**一律加命名空间前缀**，原有路径不再单独存在。

- 基址：`http://127.0.0.1:8950`
- 鉴权：请求头 `X-Auth-Token`（由 `core/_kit.py` 校验，前端用 `web/webkit.js` 的 `api()` 自动带上）
- 成功响应：`{"ok": true, "data": <payload>}`；失败：`{"ok": false, "error": "<说明>"}`
  （这一层由 `_kit.py` 的 `_ok` / `_fail` 统一包，前端 `webkit.js` 已解包）

## 通用

| 方法 | 路径 | 入参 | 返回 |
|---|---|---|---|
| GET | `/api/status` | — | 见下 |
| POST | `/api/pick-folder` | `{title?}` | `{path}` |
| POST | `/api/reveal` | `{path}` | `{path}` |
| POST | `/api/quit` | — | `{message}` |

`/api/status`：

```json
{
  "name": "DiskMate 磁盘管家",
  "version": "1.0",
  "hostname": "...", "platform": "...", "python": "3.x",
  "pid": 1234, "uptime": 60, "port": 8950, "url": "http://127.0.0.1:8950/",
  "home": "C:\\Users\\...",
  "modules": {
    "sweep": {"state": "idle", "cleanState": "idle"},
    "map":   {"state": "idle", "root": ""},
    "dup":   {"state": "idle", "quarantine": {...}},
    "sort":  {"watch": "C:\\Users\\...\\Downloads"}
  }
}
```

## 清扫 sweep（源：FileSweep）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/sweep/categories` | 扫描前告诉用户会去哪些目录翻。返回 `{id,name,kind,hint,readonly,paths[]}[]` |
| POST | `/api/sweep/scan` | `{mode:"feature"\|"full", root?, options?}` |
| GET | `/api/sweep/scan` | 扫描快照，查询参数 `limit`（默认 3000，上限 30000） |
| POST | `/api/sweep/scan/cancel` | 取消扫描 |
| GET | `/api/sweep/clean` | 清理任务快照 `{state,index,total,current,error,result}` |
| POST | `/api/sweep/clean` | `{confirm:true, scanId, paths[]}`，路径必须在本次扫描结果内 |
| GET | `/api/sweep/export` | 查询参数 `format=json\|csv`，直接下载文件（不是 JSON 包） |
| POST | `/api/sweep/deep` | `{scanId}`，对本次扫描的候选做深度复核（逐个文件判三档） |
| GET | `/api/sweep/deep` | 深度复核快照 `{state,index,total,current,error,counts,elapsed,scanId}` |
| POST | `/api/sweep/deep/cancel` | 取消深度复核 |

`/api/sweep/scan` 的 `mode` 只有 `feature` 与 `full` 两种。「文件夹扫描」不是第三种模式，
它是 `mode=full` 加上 `options.minSize=0`、`options.maxDepth=0`——同一个遍历，只把体积门槛关掉。

深度复核跑完会把结论写回本次扫描结果，每个条目多两个字段：

| 字段 | 取值 | 含义 |
|---|---|---|
| `tier` | `safe` / `risky` / `keep` | 可以放心删 / 有风险 / 不该删 |
| `reason` | 一句话 | 凭什么这么判（扫描后变没变、有没有被占用、在不在资料目录、是不是程序文件） |

`keep`（不该删）的条目在界面上不给勾选，清理接口也会直接拒绝。

## 空间 map（源：SpaceMap）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/map/drives` | `{path,type,total,free,used}[]` |
| POST | `/api/map/scan` | `{root?, options?}` |
| GET | `/api/map/scan` | 扫描快照 |
| POST | `/api/map/scan/cancel` | 取消扫描 |
| GET | `/api/map/tree` | 查询参数 `id`（节点下标，默认 0）、`limit`（默认 80，上限 300） |
| GET | `/api/map/top` | 查询参数 `limit`（默认 100，上限 300），返回大文件列表 `{id,path,size}[]` |

## 重复 dup（源：DupFinder）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/dup/excludes` | `{default:[...]}` 默认排除名单 |
| GET | `/api/dup/quarantine` | 隔离区批次列表 `{batches:[...], stats:{...}}` |
| POST | `/api/dup/scan` | `{root, options?}`，`root` 必填 |
| GET | `/api/dup/scan` | 扫描快照（含分组结果） |
| POST | `/api/dup/scan/cancel` | 取消扫描 |
| POST | `/api/dup/quarantine` | `{confirm:true, paths[]}`，只允许挪走本次扫描结果里的路径 |
| POST | `/api/dup/quarantine/undo` | `{batch}` |
| POST | `/api/dup/quarantine/clear` | `{batch, confirm:true}` |

## 归档 sort（源：DownloadSorter）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/sort/config` | 当前规则配置 |
| POST | `/api/sort/config` | 保存规则配置 |
| POST | `/api/sort/plan` | 试算，返回将要发生的移动 |
| POST | `/api/sort/apply` | `{paths[]}` 真正执行 |
| GET | `/api/sort/history` | 历史批次 |
| POST | `/api/sort/undo` | `{run}` 撤销某次归档 |

## 不变的硬规矩

1. **清扫**：清理接口必须 `confirm=true`，且路径要在本次扫描结果里（`scanId` 要对得上）。
2. **重复文件**：隔离接口必须 `confirm=true`，且路径要在本次扫描结果里。
3. **归档**：只移动不覆盖，撤销批次号与执行时的批次号必须一致。
4. 破坏性测试的沙箱一律在仓库根的 `test/` 下面，不得写到别处。
