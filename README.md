# DiskMate · 磁盘管家

四个磁盘/文件向的工具合并成一个：**空间图**、**清扫**、**重复文件**、**下载归档**。

合并前它们是四个进程、四个端口、四个标签页，各自扫各自的盘。现在是一个进程、一个端口，
界面上四个标签页——省三个常驻进程，省三个浏览器标签页，扫描逻辑一行没改。

| 标签 | 干什么 | 原工具 |
|---|---|---|
| 空间图 | 树形图看磁盘占用，点方块逐层下钻 | SpaceMap |
| 清扫 | 扫描缓存/临时文件，确认后进回收站 | FileSweep |
| 重复文件 | 三级比对找内容相同的文件，移入隔离区可撤销 | DupFinder |
| 下载归档 | 按类型整理下载夹，只移动不覆盖，可撤销 | DownloadSorter |

## 跑起来

```bat
python diskmate.py                  # 起服务并打开页面
python diskmate.py --no-browser     # 只起服务
python diskmate.py --port 8951      # 换端口
```

或者双击 `start.bat`。零依赖，纯标准库，Python 3.10+ 即可。

单独把这个目录拷到别处也能跑——它不依赖仓库里的任何东西。

## 接口

所有接口在 `http://127.0.0.1:8950`，请求头带 `X-Auth-Token`。
四个源工具各有 `/api/scan`、`/api/status` 等同名接口，合并后一律加命名空间前缀：

```
通用      GET  /api/status
          POST /api/pick-folder        POST /api/reveal        POST /api/quit

清扫      GET  /api/sweep/categories
          POST /api/sweep/scan         GET  /api/sweep/scan
          POST /api/sweep/scan/cancel  GET  /api/sweep/clean
          POST /api/sweep/clean        GET  /api/sweep/export

空间图    GET  /api/map/drives
          POST /api/map/scan           GET  /api/map/scan
          POST /api/map/scan/cancel    GET  /api/map/tree      GET  /api/map/top

重复文件  GET  /api/dup/excludes      GET  /api/dup/quarantine
          POST /api/dup/scan           GET  /api/dup/scan
          POST /api/dup/scan/cancel    POST /api/dup/quarantine
          POST /api/dup/quarantine/undo POST /api/dup/quarantine/clear

下载归档  GET  /api/sort/config        POST /api/sort/config
          POST /api/sort/plan          POST /api/sort/apply
          GET  /api/sort/history       POST /api/sort/undo
```

完整契约见 [API.md](API.md)。

## 安全底线

合并之后这三条一条都没放松：

1. **清扫**：清理接口必须带 `confirm=true`，且每个路径都要在**本次扫描结果**里、
   `scanId` 对得上。删的一律进回收站，不是直接抹掉。
2. **重复文件**：隔离接口必须带 `confirm=true`，且路径要在**本次扫描结果**里。
   隔离区能撤销，也能彻底删除（彻底删除同样要确认）。
3. **下载归档**：只移动不覆盖，同名自动改名；撤销按批次号回退。

另外，工具自身目录和 SomeTools 根目录在清扫时是**锁死**的（`core/sweep/rules.py`），
不会把自己或兄弟工具当成垃圾清掉。

## 数据文件

| 文件 | 内容 |
|---|---|
| `sorter.json` | 下载归档的规则与归档记录 |
| `quarantine/` | 重复文件的隔离区与批次记录 |

其余结果都在内存里，进程退出即散。

## 代码结构

```
core/
  server.py       统一路由（命名空间前缀）
  common.py       温和扫描的公共设施（后台 I/O 优先级）
  sweep/          清扫：rules.py / scanner.py / cleaner.py
  map/            空间图：scanner.py
  dup/            重复文件：scanner.py / quarantine.py
  sort/           下载归档：config.py / ops.py
  _kit.py         服务外壳（由 _meta/kit.py 分发，别单独改）
web/              界面（原生 HTML/CSS/JS，无构建步骤）
tests/            pytest
```

## 测试

```bat
python -m pytest tests -q
python -m compileall -q .
```

破坏性测试的沙箱在仓库根的 `test/` 下面，用完自动清掉。
