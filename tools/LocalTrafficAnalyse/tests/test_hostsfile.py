"""域名级阻断（hosts 文件）测试。

全部在 ``tmp_path`` 下构造临时 hosts 文件，**绝不碰真实的系统 hosts**，
不需要管理员权限，也不发起任何网络请求。
"""

from __future__ import annotations

import ipaddress
from pathlib import Path

import pytest

from traffic_analyzer import hostsfile
from traffic_analyzer.hostsfile import (
    BLOCK_END,
    BLOCK_START,
    DEFAULT_HOSTS_PATH,
    HostsBlocker,
    HostsEntry,
    HostsError,
)

#: 区块外的原始内容：CRLF 换行 + 中文注释 + 别的工具写的条目
ORIGINAL_TEXT = (
    "# 用户自己写的注释\r\n"
    "127.0.0.1\tlocalhost\r\n"
    "192.168.1.10 my-nas.local # 中文注释\r\n"
    "\r\n"
    "# 其它工具写的条目\r\n"
    "0.0.0.0 tracker.example.org\r\n"
)


def make_hosts(tmp_path: Path, text: str = ORIGINAL_TEXT, encoding: str = "utf-8") -> Path:
    """在临时目录里造一个 hosts 文件。"""
    path = tmp_path / "hosts"
    path.write_bytes(text.encode(encoding))
    return path


def blocker_for(tmp_path: Path, dry_run: bool = False) -> HostsBlocker:
    return HostsBlocker(path=tmp_path / "hosts", dry_run=dry_run)


# ---------------------------------------------------------------------------
# 基础读写
# ---------------------------------------------------------------------------


def test_missing_file_exists_is_false(tmp_path: Path) -> None:
    blocker = HostsBlocker(path=tmp_path / "hosts")
    assert blocker.exists() is False
    assert blocker.read_entries() == []
    assert blocker.list() == []


def test_block_then_read_entries(tmp_path: Path) -> None:
    path = make_hosts(tmp_path)
    blocker = blocker_for(tmp_path)
    result = blocker.block(["ads.example.com", "Track.Example.NET"])
    assert result["ok"] is True
    assert sorted(result["changed"]) == ["ads.example.com", "track.example.net"]
    assert result["removed"] == []
    assert result["dry_run"] is False

    entries = blocker.read_entries()
    assert [entry.domain for entry in entries] == ["ads.example.com", "track.example.net"]
    assert all(entry.address == "0.0.0.0" for entry in entries)
    assert all(entry.added_at > 0 for entry in entries)

    listed = blocker.list()
    assert listed[0]["domain"] == "ads.example.com"
    assert set(listed[0].keys()) == {"domain", "address", "added_at", "note"}
    assert path.is_file()


def test_entries_are_dict_serialisable(tmp_path: Path) -> None:
    blocker = blocker_for(tmp_path)
    blocker.block(["ads.example.com"], note="手动添加")
    entry = blocker.read_entries()[0]
    assert isinstance(entry, HostsEntry)
    assert entry.to_dict() == {
        "domain": "ads.example.com",
        "address": "0.0.0.0",
        "added_at": entry.added_at,
        "note": "手动添加",
    }


def test_note_and_added_at_survive_roundtrip(tmp_path: Path) -> None:
    blocker = blocker_for(tmp_path)
    blocker.block(["ads.example.com"], note="来自分析器")
    entry = blocker.read_entries()[0]
    assert entry.note == "来自分析器"
    assert entry.added_at > 0


# ---------------------------------------------------------------------------
# 只碰受管区块
# ---------------------------------------------------------------------------


def test_outside_lines_are_byte_identical(tmp_path: Path) -> None:
    path = make_hosts(tmp_path)
    original = path.read_bytes()
    blocker = blocker_for(tmp_path)
    blocker.block(["ads.example.com"])

    data = path.read_bytes()
    assert data.startswith(original)  # 区块外的内容逐字节不变
    text = data.decode("utf-8")
    assert "# 用户自己写的注释\r\n" in text
    assert "192.168.1.10 my-nas.local # 中文注释\r\n" in text
    assert "0.0.0.0 tracker.example.org\r\n" in text
    assert BLOCK_START in text and BLOCK_END in text


def test_foreign_entries_inside_block_are_preserved(tmp_path: Path) -> None:
    text = (
        f"{BLOCK_START}\r\n"
        "0.0.0.0 keep.example.com\r\n"
        "这条不是条目\r\n"
        f"{BLOCK_END}\r\n"
    )
    path = make_hosts(tmp_path, text)
    blocker = blocker_for(tmp_path)
    blocker.block(["ads.example.com"])

    data = path.read_bytes().decode("utf-8")
    assert "0.0.0.0 keep.example.com" in data
    assert "这条不是条目" in data
    assert "0.0.0.0 ads.example.com" in data


def test_duplicate_block_does_not_duplicate_lines(tmp_path: Path) -> None:
    path = make_hosts(tmp_path)
    blocker = blocker_for(tmp_path)
    blocker.block(["ads.example.com"])
    blocker.block(["ads.example.com"])

    data = path.read_bytes().decode("utf-8")
    assert data.count("0.0.0.0 ads.example.com") == 1
    assert len(blocker.read_entries()) == 1


def test_repeat_block_updates_address_and_note(tmp_path: Path) -> None:
    path = make_hosts(tmp_path)
    blocker = blocker_for(tmp_path)
    blocker.block(["ads.example.com"])
    result = blocker.block(["ads.example.com"], address="127.0.0.1", note="改口径")

    assert result["changed"] == ["ads.example.com"]
    data = path.read_bytes().decode("utf-8")
    assert data.count("ads.example.com") == 1
    assert "127.0.0.1 ads.example.com" in data
    entry = blocker.read_entries()[0]
    assert entry.address == "127.0.0.1"
    assert entry.note == "改口径"


def test_block_creates_file_when_missing(tmp_path: Path) -> None:
    path = tmp_path / "hosts"
    blocker = HostsBlocker(path=path)
    result = blocker.block(["ads.example.com"])
    assert result["ok"] is True
    assert path.is_file()
    assert BLOCK_START in path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 解除与清空
# ---------------------------------------------------------------------------


def test_unblock_removes_entry(tmp_path: Path) -> None:
    path = make_hosts(tmp_path)
    blocker = blocker_for(tmp_path)
    blocker.block(["ads.example.com", "track.example.net"])
    result = blocker.unblock(["ads.example.com"])

    assert result["ok"] is True
    assert result["removed"] == ["ads.example.com"]
    assert result["changed"] == []
    data = path.read_bytes().decode("utf-8")
    assert "ads.example.com" not in data
    assert "track.example.net" in data
    assert [entry.domain for entry in blocker.read_entries()] == ["track.example.net"]


def test_unblock_unknown_domain_is_safe(tmp_path: Path) -> None:
    path = make_hosts(tmp_path)
    blocker = blocker_for(tmp_path)
    blocker.block(["ads.example.com"])
    before = path.read_bytes()

    result = blocker.unblock(["never-blocked.example.com"])
    assert result["ok"] is True
    assert result["removed"] == []
    assert path.read_bytes() == before


def test_clear_empties_block_but_keeps_outside(tmp_path: Path) -> None:
    path = make_hosts(tmp_path)
    original = path.read_bytes()
    blocker = blocker_for(tmp_path)
    blocker.block(["ads.example.com", "track.example.net"])
    result = blocker.clear()

    assert result["ok"] is True
    assert sorted(result["removed"]) == ["ads.example.com", "track.example.net"]
    assert blocker.read_entries() == []
    data = path.read_bytes()
    assert data.startswith(original)
    assert BLOCK_START in data.decode("utf-8")
    assert BLOCK_END in data.decode("utf-8")


# ---------------------------------------------------------------------------
# 演练模式
# ---------------------------------------------------------------------------


def test_dry_run_does_not_touch_disk(tmp_path: Path) -> None:
    path = make_hosts(tmp_path)
    before = path.read_bytes()
    blocker = blocker_for(tmp_path, dry_run=True)
    result = blocker.block(["ads.example.com"])

    assert result["ok"] is True
    assert result["dry_run"] is True
    assert result["changed"] == ["ads.example.com"]
    assert path.read_bytes() == before
    assert blocker.read_entries() == []


def test_dry_run_unblock_and_clear_do_not_touch_disk(tmp_path: Path) -> None:
    path = make_hosts(tmp_path)
    blocker = blocker_for(tmp_path)
    blocker.block(["ads.example.com"])
    before = path.read_bytes()

    dry = blocker_for(tmp_path, dry_run=True)
    assert dry.unblock(["ads.example.com"])["removed"] == ["ads.example.com"]
    assert dry.clear()["removed"] == ["ads.example.com"]
    assert path.read_bytes() == before


# ---------------------------------------------------------------------------
# 校验
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        "localhost",            # 裸主机名
        "*.example.com",        # 通配符
        "192.168.1.1",          # IP 字面量
        "a" * 250 + ".example.com",  # 超长（>253）
        "example.com/path",    # 含路径分隔符
        "",                    # 空
        "-bad.example.com",     # 标签以 - 开头
        "bad-.example.com",     # 标签以 - 结尾
        "under_score.example.com",
    ],
)
def test_invalid_domains_are_rejected(tmp_path: Path, bad: str) -> None:
    blocker = blocker_for(tmp_path)
    with pytest.raises(HostsError) as excinfo:
        blocker.block([bad])
    assert str(bad) in str(excinfo.value)


def test_invalid_address_is_rejected(tmp_path: Path) -> None:
    blocker = blocker_for(tmp_path)
    with pytest.raises(HostsError):
        blocker.block(["ads.example.com"], address="not-an-ip")
    with pytest.raises(HostsError):
        blocker.block(["ads.example.com"], address="0.0.0.0/0")


def test_invalid_domain_in_list_names_the_offender(tmp_path: Path) -> None:
    blocker = blocker_for(tmp_path)
    with pytest.raises(HostsError) as excinfo:
        blocker.block(["good.example.com", "localhost"])
    assert "localhost" in str(excinfo.value)


def test_valid_address_forms_are_accepted(tmp_path: Path) -> None:
    blocker = blocker_for(tmp_path)
    blocker.block(["ads.example.com"], address="127.0.0.1")
    assert blocker.read_entries()[0].address == "127.0.0.1"
    blocker.block(["ads2.example.com"], address="::1")
    assert blocker.read_entries()[1].address == str(ipaddress.ip_address("::1"))


# ---------------------------------------------------------------------------
# 备份
# ---------------------------------------------------------------------------


def test_backup_created_with_original_content(tmp_path: Path) -> None:
    path = make_hosts(tmp_path)
    original = path.read_bytes()
    blocker = blocker_for(tmp_path)
    blocker.block(["ads.example.com"])

    backup = tmp_path / "hosts.lta.bak"
    assert backup.is_file()
    assert backup.read_bytes() == original


def test_existing_backup_is_not_overwritten(tmp_path: Path) -> None:
    path = make_hosts(tmp_path)
    backup = tmp_path / "hosts.lta.bak"
    backup.write_bytes(b"# sentinel\n")
    blocker = blocker_for(tmp_path)
    blocker.block(["ads.example.com"])

    assert backup.read_bytes() == b"# sentinel\n"


def test_no_backup_when_file_did_not_exist(tmp_path: Path) -> None:
    blocker = HostsBlocker(path=tmp_path / "hosts")
    blocker.block(["ads.example.com"])
    assert not (tmp_path / "hosts.lta.bak").exists()


# ---------------------------------------------------------------------------
# 编码与换行
# ---------------------------------------------------------------------------


def test_crlf_is_preserved(tmp_path: Path) -> None:
    path = make_hosts(tmp_path)
    blocker = blocker_for(tmp_path)
    blocker.block(["ads.example.com"])

    data = path.read_bytes()
    assert b"\r\n" in data
    # 去掉所有 CRLF 之后不应该剩下裸的 LF
    assert b"\n" not in data.replace(b"\r\n", b"")


def test_lf_is_preserved(tmp_path: Path) -> None:
    text = "# 我的条目\n0.0.0.0 keep.example.com\n"
    path = make_hosts(tmp_path, text)
    blocker = blocker_for(tmp_path)
    blocker.block(["ads.example.com"])

    data = path.read_bytes()
    assert b"\r\n" not in data
    assert b"0.0.0.0 ads.example.com" in data
    assert data.endswith(b"# <<< LocalTrafficAnalyse managed block <<<\n")


def test_utf8_bom_is_preserved(tmp_path: Path) -> None:
    path = tmp_path / "hosts"
    path.write_bytes(b"\xef\xbb\xbf" + "# 中文注释\r\n".encode("utf-8"))
    blocker = HostsBlocker(path=path)
    blocker.block(["ads.example.com"])

    data = path.read_bytes()
    assert data.startswith(b"\xef\xbb\xbf")
    assert blocker.read_entries()[0].domain == "ads.example.com"


def test_utf8_bom_survives_second_write(tmp_path: Path) -> None:
    path = tmp_path / "hosts"
    path.write_bytes(b"\xef\xbb\xbf" + "# 中文注释\r\n".encode("utf-8"))
    blocker = HostsBlocker(path=path)
    blocker.block(["ads.example.com"])
    blocker.block(["track.example.net"])

    data = path.read_bytes()
    assert data.startswith(b"\xef\xbb\xbf")
    # 1 行原有注释 + 区块标记 2 行 + 2 条记录 = 5 个 CRLF
    assert data.decode("utf-8-sig").count("\r\n") == 5


# ---------------------------------------------------------------------------
# 状态与原子性
# ---------------------------------------------------------------------------


def test_status_fields(tmp_path: Path) -> None:
    path = make_hosts(tmp_path)
    blocker = blocker_for(tmp_path)
    blocker.block(["ads.example.com"])

    status = blocker.status()
    assert set(status.keys()) == {
        "path", "exists", "admin", "dry_run", "count", "entries", "writable", "detail",
    }
    assert status["path"] == str(path)
    assert status["exists"] is True
    assert isinstance(status["admin"], bool)
    assert status["dry_run"] is False
    assert status["count"] == 1
    assert status["entries"][0]["domain"] == "ads.example.com"
    assert isinstance(status["writable"], bool)
    assert status["detail"]


def test_status_of_missing_file(tmp_path: Path) -> None:
    blocker = HostsBlocker(path=tmp_path / "hosts")
    status = blocker.status()
    assert status["exists"] is False
    assert status["count"] == 0
    assert status["entries"] == []


def test_atomic_write_leaves_readable_text(tmp_path: Path) -> None:
    path = make_hosts(tmp_path)
    blocker = blocker_for(tmp_path)
    blocker.block(["ads.example.com", "track.example.net"])

    text = path.read_text(encoding="utf-8")
    assert text.count(BLOCK_START) == 1
    assert text.count(BLOCK_END) == 1
    assert text.index(BLOCK_START) < text.index(BLOCK_END)
    assert len(blocker.read_entries()) == 2
    # 同目录里不应残留临时文件
    assert sorted(p.name for p in tmp_path.iterdir()) == ["hosts", "hosts.lta.bak"]


def test_default_path_constant() -> None:
    assert DEFAULT_HOSTS_PATH == Path(r"C:\Windows\System32\drivers\etc\hosts")
    assert BLOCK_START.startswith("# >>>")
    assert BLOCK_END.startswith("# <<<")


# ---------------------------------------------------------------------------
# 权限与失败保护（不碰真实 hosts）
# ---------------------------------------------------------------------------


def test_block_without_admin_raises(tmp_path: Path, monkeypatch) -> None:
    """模拟"系统 hosts 且没有管理员权限"，必须报错且不落盘。"""
    path = make_hosts(tmp_path)
    before = path.read_bytes()
    blocker = blocker_for(tmp_path)
    monkeypatch.setattr(blocker, "_needs_admin", lambda: True)
    monkeypatch.setattr(blocker, "is_admin", lambda: False)

    with pytest.raises(HostsError) as excinfo:
        blocker.block(["ads.example.com"])
    assert "需要管理员权限" in str(excinfo.value)
    assert path.read_bytes() == before


def test_dry_run_without_admin_does_not_raise(tmp_path: Path, monkeypatch) -> None:
    blocker = blocker_for(tmp_path, dry_run=True)
    monkeypatch.setattr(blocker, "_needs_admin", lambda: True)
    monkeypatch.setattr(blocker, "is_admin", lambda: False)
    result = blocker.block(["ads.example.com"])
    assert result["ok"] is True
    assert result["dry_run"] is True


def test_failed_write_leaves_original_intact(tmp_path: Path, monkeypatch) -> None:
    """写盘失败必须抛 HostsError，且原文件一个字节都不能变。"""
    path = make_hosts(tmp_path)
    before = path.read_bytes()
    blocker = blocker_for(tmp_path)

    def boom(src: str, dst: str) -> None:
        raise OSError("模拟磁盘故障")

    monkeypatch.setattr(hostsfile.os, "replace", boom)
    with pytest.raises(HostsError):
        blocker.block(["ads.example.com"])

    assert path.read_bytes() == before
    # 临时文件应当被清理掉，不能在目录里留垃圾
    assert sorted(p.name for p in tmp_path.iterdir()) == ["hosts", "hosts.lta.bak"]
