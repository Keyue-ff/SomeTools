"""共用配置：让 pytest 在各工具的目录里直接跑。

测试脚手架在工具箱仓库的 `_meta/tests/harness.py`——
工具是各自独立的仓库，所以这里把它的路径补进 sys.path。

**破坏性测试的沙箱一律在 `F:/Project/SomeTools/test/` 下面**，
用完自动清掉，绝不碰真实数据。

工具仓库单独克隆下来跑测试时，脚手架不在——那就退回 pytest 自己的临时目录，
照样是「用完就清」，只是不落在 test/ 下面而已。
"""

from __future__ import annotations

import contextlib
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

# <root>/tools/<Tool>/tests/conftest.py  ->  <root>/_meta/tests
_HARNESS = Path(__file__).resolve().parents[3] / "_meta" / "tests"

if _HARNESS.is_dir():
    if str(_HARNESS) not in sys.path:
        sys.path.insert(0, str(_HARNESS))
    from harness import sandbox as _sandbox  # noqa: E402
else:

    @contextlib.contextmanager
    def _sandbox(name: str = ""):
        folder = Path(tempfile.mkdtemp(prefix=f"{name or 'sandbox'}-"))
        try:
            yield folder
        finally:
            shutil.rmtree(folder, ignore_errors=True)


@pytest.fixture
def sandbox(request):
    """开一个临时目录，用完清掉。目录名取用例名。"""
    with _sandbox(request.node.name) as folder:
        yield folder
