"""命令运行期间应能看到已经刷新的输出。"""

import sys
import time
from threading import Event

from core import runner, store


def test_进程还在运行时短输出就可见(monkeypatch, sandbox):
    已收尾 = Event()
    monkeypatch.setattr(store, "remember", lambda *_: 已收尾.set())
    任务 = runner.RunJob()
    脚本 = (
        "import time\n"
        "from pathlib import Path\n"
        "print('ready', flush=True)\n"
        "while not Path('release').exists():\n"
        "    time.sleep(0.02)\n"
    )
    任务.start({"id": "early-output", "name": "短输出", "cwd": str(sandbox),
                 "cmd": [sys.executable, "-u", "-c", 脚本], "timeout": 8}, {})
    try:
        截止 = time.monotonic() + 4
        while not 任务.snapshot()["output"] and time.monotonic() < 截止:
            time.sleep(0.02)
        快照 = 任务.snapshot()
        assert 快照["running"] and 快照["output"].strip() == "ready"
    finally:
        (sandbox / "release").touch()
        if 任务.proc:
            任务.proc.wait(timeout=4)
            assert 已收尾.wait(timeout=4)
