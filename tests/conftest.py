"""控制台自己的测试。

脚手架在 `_meta/tests/harness.py`；沙箱（会删 / 改 / 写的测试用）
一律在 `F:/Project/SomeTools/test/` 下面。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# <root>/tests/conftest.py  ->  <root>/_meta/tests
_HARNESS = Path(__file__).resolve().parents[1] / "_meta" / "tests"
if _HARNESS.is_dir() and str(_HARNESS) not in sys.path:
    sys.path.insert(0, str(_HARNESS))

from harness import sandbox as _sandbox  # noqa: E402


@pytest.fixture
def sandbox(request):
    """在 test/ 下面开一个临时目录，用完清掉。目录名取用例名。"""
    with _sandbox(request.node.name) as folder:
        yield folder
