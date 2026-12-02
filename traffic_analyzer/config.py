"""本地配置持久化。

防护策略、代理出口、各项开关之前只存在内存里，程序一重启就全部归零 ——
对"代理开着就自动截断"这种核心场景来说是致命的。这里把配置落到本地文件。

设计要点：

- **原子写入**：先写临时文件再 ``os.replace``，避免写一半断电导致配置损坏；
- **失败不阻断**：磁盘只读、权限不足时静默降级为"仅内存"，不影响抓包；
- **只存本地**：配置里不含任何密钥，ipapi.is 的 key 单独放在
  ``config/ipapi.key``（见 attribution.py）。
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"
CONFIG_PATH = CONFIG_DIR / "config.json"
#: 观测数据缓存目录（归属查询结果、关联组、DNS 解析历史）
CACHE_DIR = BASE_DIR / "cache"


class ConfigStore:
    """线程安全的本地配置存储。"""

    def __init__(self, path: Path | None = None) -> None:
        self._path = Path(path) if path is not None else CONFIG_PATH
        self._lock = threading.RLock()
        self._data: dict[str, Any] = {}
        self.load()

    @property
    def path(self) -> Path:
        return self._path

    # -- 读写 ---------------------------------------------------------------
    def load(self) -> dict[str, Any]:
        """从磁盘载入配置；文件不存在或损坏时返回空表。"""
        try:
            if self._path.is_file():
                data = json.loads(self._path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    with self._lock:
                        self._data = data
                    return dict(data)
        except (OSError, json.JSONDecodeError, ValueError):
            pass
        with self._lock:
            self._data = {}
        return {}

    def save(self) -> bool:
        """原子写盘；失败返回 False（调用方应继续用内存态）。"""
        with self._lock:
            payload = dict(self._data)
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            temp = self._path.with_name(self._path.name + ".tmp")
            temp.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            os.replace(temp, self._path)
            return True
        except OSError:
            return False

    # -- 访问 ---------------------------------------------------------------
    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return self._data.get(key, default)

    def set(self, key: str, value: Any, *, persist: bool = True) -> bool:
        """写入一个配置项。persist=False 时只改内存（用于"仅本次生效"）。"""
        with self._lock:
            self._data[key] = value
        return self.save() if persist else True

    def update(self, mapping: dict[str, Any], *, persist: bool = True) -> bool:
        with self._lock:
            self._data.update(mapping)
        return self.save() if persist else True

    def remove(self, key: str, *, persist: bool = True) -> bool:
        with self._lock:
            self._data.pop(key, None)
        return self.save() if persist else True

    def all(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._data)

    def clear(self, *, persist: bool = True) -> bool:
        with self._lock:
            self._data = {}
        return self.save() if persist else True
