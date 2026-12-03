# tools/ 索引

这个目录是工具箱的「货架」。`SomeTools` 根目录只放控制台，所有被管理的工具都在这里，**一个工具一个子目录，各自是一个独立仓库**。

所以 `someTools` 的根仓库里 `tools/` 是被 gitignore 的——新机器拉下来只有控制台外壳，需要按下面的表格把工具装回来。

## 清单

| 工具 | 目录 | 入口 | 端口 | 依赖 | 运行时数据 |
|---|---|---|---|---|---|
| 本地流量分析 | `LocalTrafficAnalyse/` | `.venv/Scripts/python.exe run_desktop.py --port 8765` | 8765 | Python 3.13 + scapy/psutil（自带 `.venv`） | `config/config.json`、`config/ipapi.key` |
| WatchProgress | `WatchProgress/` | `dist/WatchProgress.exe` | — | .NET（`dist/` 里是已编译产物） | 系统 `LocalApplicationData` |
| 文件清扫 | `FileSweep/` | `python sweep.py` | 8890 | 纯标准库 | 无（结果在内存） |
| 空间地图 | `SpaceMap/` | `python spacemap.py` | 8900 | 纯标准库 | `config.json`（可选，覆写 FileSweep 地址） |
| 环境体检 | `DevDoctor/` | `python doctor.py` | 8910 | 纯标准库 | `config.json`（项目目录） |
| 命令面板 | `SnippetBox/` | `python snippetbox.py` | 8920 | 纯标准库 | `snippets.json`（命令卡片） |
| 下载归档 | `DownloadSorter/` | `python sorter.py` | 8930 | 纯标准库 | `sorter.json`（规则与归档记录） |
| 重复文件查找 | `DupFinder/` | `python dupfinder.py` | 8940 | 纯标准库 | `quarantine/`（隔离区与批次记录） |

> 8765 是本地流量分析自己的默认端口，不在 89xx 工具段里——改它要连带改它的配置和防火墙规则，所以保持原样。

## 装回来

每个目录都是独立仓库，逐个克隆或拷贝即可，不需要额外步骤：

```bat
cd F:\Project\SomeTools\tools
git clone <仓库地址> FileSweep
```

`LocalTrafficAnalyse` 和 `WatchProgress` 是收纳进来的既有项目，不算工具箱原生组件，控制台里会标「外部」。

自带 `.venv` 的工具（目前只有 `LocalTrafficAnalyse`）拷过来就能用；`WatchProgress` 需要 `dist/WatchProgress.exe` 存在。

## 统一的约定

新增工具时请遵守这几条，控制台才能正确接管：

1. **只绑 `127.0.0.1`**，端口从 89xx 段里挑一个没被占的
2. **令牌鉴权**：页面注入 `X-Auth-Token`，所有 `/api` 请求校验；同时校验 `Host` / `Origin`
3. **提供 `GET /api/status`**（健康检查）和 **`POST /api/quit`**（优雅退出），控制台靠这两条判断存活和停止
4. **入口接受 `--port` / `--no-browser`**
5. 页面里写 `<meta name="app-token" content="...">`，控制台的停止逻辑要从这里取令牌

安全层的实现见 `_meta/kit.py`：各工具 `core/_kit.py` 是它的分发副本，改动请改母本再同步，别在工具里单独改。

```bat
python _meta\sync_kit.py --check     # 检查各工具副本是否与母本一致
python _meta\sync_kit.py             # 把母本同步到所有工具
```
