"""端口页取证实测：设置搜索框 -> 选中首行 -> 截图。"""
import ctypes
import time
from ctypes import wintypes

user32 = ctypes.WinDLL("user32", use_last_error=True)
try:
    ctypes.WinDLL("shcore").SetProcessDpiAwareness(2)
except Exception:
    pass

WM_SETTEXT = 0x000C
EnumProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
user32.EnumChildWindows.argtypes = [wintypes.HWND, EnumProc, wintypes.LPARAM]
user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, ctypes.c_wchar_p]
user32.SendMessageW.restype = ctypes.c_ssize_t


def find_window():
    found = []

    def cb(hwnd, _):
        if user32.IsWindowVisible(hwnd):
            n = user32.GetWindowTextLengthW(hwnd)
            if n:
                b = ctypes.create_unicode_buffer(n + 1)
                user32.GetWindowTextW(hwnd, b, n + 1)
                if "轻量进程管理" in b.value:
                    found.append(hwnd)
        return True

    user32.EnumWindows(EnumProc(cb), 0)
    return found[0] if found else None


def children(hwnd):
    out = []

    def cb(h, _):
        buf = ctypes.create_unicode_buffer(256)
        user32.GetClassNameW(h, buf, 256)
        r = wintypes.RECT()
        user32.GetWindowRect(h, ctypes.byref(r))
        out.append((h, buf.value, r))
        return True

    user32.EnumChildWindows(hwnd, EnumProc(cb), 0)
    return out


def main():
    hwnd = find_window()
    if not hwnd:
        print("窗口未找到")
        return 1
    user32.SetForegroundWindow(hwnd)
    time.sleep(0.5)

    kids = children(hwnd)
    edits = [(h, c, r) for h, c, r in kids if "EDIT" in c.upper()]
    print(f"子窗口 {len(kids)} 个，其中 EDIT {len(edits)} 个")
    if not edits:
        return 1

    # 搜索框是最宽的那个 EDIT
    target = max(edits, key=lambda t: t[2].right - t[2].left)
    print("搜索框 class:", target[1])
    user32.SendMessageW(target[0], WM_SETTEXT, 0, "4173")
    time.sleep(1.2)

    # 点表格首行（真实鼠标事件）
    wr = wintypes.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(wr))
    x = wr.left + 400
    y = wr.top + int((48 + 32 + 14) * 1.5)
    user32.SetCursorPos(x, y)
    time.sleep(0.2)
    user32.mouse_event(0x0002, 0, 0, 0, 0)
    time.sleep(0.08)
    user32.mouse_event(0x0004, 0, 0, 0, 0)
    time.sleep(1.0)

    print("ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
