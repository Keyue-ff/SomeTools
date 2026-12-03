"""配置中心回归验证：快照 → 对比 → 还原。

跑法：python _meta/verify_vault.py
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import vault                                  # noqa: E402
from core.manifest import Manifest                     # noqa: E402

failures: list[str] = []


def check(label: str, passed: bool, detail: str = "") -> None:
    print(("  [OK] " if passed else "  [!!] ") + label + (f"  -- {detail}" if detail else ""))
    if not passed:
        failures.append(label)


class FakeTool(dict):
    """假装是一个工具条目：既能当字典用，也能拿到属性。"""

    def __init__(self, tid: str, name: str, folder: Path):
        super().__init__(id=tid, name=name, dir=str(folder), origin="builtin")


class FakeManifest:
    def __init__(self, tools: list[FakeTool]):
        self.tools = tools


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="vault-test-"))
    tool_dir = tmp / "FakeTool"
    tool_dir.mkdir(parents=True)
    cfg = tool_dir / "config.json"
    cfg.write_text(json.dumps({"hello": "旧值", "keep": 1}, ensure_ascii=False, indent=2), encoding="utf-8")

    manifest = FakeManifest([FakeTool("fake-tool", "假工具", tool_dir)])

    # 把 vault 的落盘目录指到临时目录，别污染真仓库
    vault.VAULT_DIR = tmp / "vault"
    vault.INDEX_PATH = vault.VAULT_DIR / "index.json"

    try:
        print("\n--- 采集 ---")
        files = vault.collect(manifest)
        check("采集到配置文件", len(files) == 1 and files[0]["name"] == "config.json",
              json.dumps(files, ensure_ascii=False))

        print("\n--- 快照 ---")
        snap1 = vault.snapshot(manifest)
        check("快照已建立", snap1["count"] >= 1, f"{snap1['count']} 个文件")
        check("快照文件落盘", (vault.VAULT_DIR / snap1["file"]).is_file())
        check("快照历史能列出来", len(vault.snapshots()) == 1)

        # 改一下配置，再来一份快照
        cfg.write_text(json.dumps({"hello": "新值", "keep": 1, "added": True},
                                  ensure_ascii=False, indent=2), encoding="utf-8")
        time.sleep(1.1)          # 快照 id 带秒级时间戳，隔开一点
        snap2 = vault.snapshot(manifest)
        check("第二份快照已建立", snap2["id"] != snap1["id"])

        print("\n--- 对比 ---")
        result = vault.diff(snap1["id"], snap2["id"])
        changed = [r for r in result["rows"] if r["status"] == "changed"]
        check("检出变更文件", len(changed) == 1, f"counts={result['counts']}")
        diff_text = "\n".join(changed[0].get("diff") or []) if changed else ""
        check("差异里出现了旧值", "旧值" in diff_text)
        check("差异里出现了新值", "新值" in diff_text)
        check("差异里有新增字段", "added" in diff_text)

        print("\n--- 还原 ---")
        cfg.write_text(json.dumps({"hello": "被改坏了"}, ensure_ascii=False), encoding="utf-8")
        out = vault.restore(snap1["id"], "fake-tool/config.json", manifest)
        back = json.loads(cfg.read_text(encoding="utf-8"))
        check("文件已还原成快照里的内容", back.get("hello") == "旧值", json.dumps(back, ensure_ascii=False))
        check("还原前留了 .bak 备份", bool(out.get("backup")) and Path(out["backup"]).is_file(),
              out.get("backup") or "")
        check("备份内容是还原前的那份",
              json.loads(Path(out["backup"]).read_text(encoding="utf-8")).get("hello") == "被改坏了")

        print("\n--- 越权还原要被挡住 ---")
        try:
            vault.restore(snap1["id"], "../../evil.json", manifest)
            blocked = False
        except vault.VaultError:
            blocked = True
        check("越权路径被拒绝", blocked)

        try:
            vault.restore("no-such-snapshot", "fake-tool/config.json", manifest)
            blocked = False
        except vault.VaultError:
            blocked = True
        check("不存在的快照被拒绝", blocked)

        print("\n--- 坏内容不还原 ---")
        bad = vault.VAULT_DIR / "bad.zip"
        import zipfile
        with zipfile.ZipFile(bad, "w") as zf:
            zf.writestr("fake-tool/config.json", "{ 不是合法 JSON")
        rows = vault._read_index()
        rows.append({"id": "bad", "file": "bad.zip", "createdAt": time.time(),
                     "createdText": "坏快照", "size": bad.stat().st_size, "count": 1,
                     "entries": [{"arc": "fake-tool/config.json", "tool": "fake-tool",
                                  "toolName": "假工具", "name": "config.json",
                                  "size": 10, "sha256": "x"}]})
        vault._write_index(rows)
        try:
            vault.restore("bad", "fake-tool/config.json", manifest)
            blocked = False
        except vault.VaultError:
            blocked = True
        check("内容不是合法 JSON 时拒绝还原", blocked)
        check("拒绝后原文件没被动", json.loads(cfg.read_text(encoding="utf-8")).get("hello") == "旧值")

    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print()
    if failures:
        print(f"[FAIL] {len(failures)} 项未通过：" + " / ".join(failures))
        return 1
    print("[PASS] 配置中心全部通过：采集 / 快照 / 对比 / 还原 / 越权与坏内容拦截")
    return 0


if __name__ == "__main__":
    sys.exit(main())
