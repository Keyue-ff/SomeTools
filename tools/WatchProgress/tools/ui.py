"""UI 自动化辅助（开发验证用）：定位窗口、按逻辑像素点击、发送按键、截图。

用法：
    python tools/ui.py click 80 85      # 在窗口内逻辑坐标 (80,85) 处点击
    python tools/ui.py key f12
    python tools/ui.py shot out.png
"""
import ctypes
import sys
import time
from ctypes import wintypes

from PIL import ImageGrab

user32 = ctypes.WinDLL("user32", use_last_error=True)

try:
    ctypes.WinDLL("shcore").SetProcessDpiAwareness(2)
except Exception:
    try:
        user32.SetProcessDPIAware()
    except Exception:
        pass

TITLE_PART = "轻量进程管理"

EnumProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.IsWindowVisible.argtypes = [wintypes.HWND]
user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
user32.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
user32.ClientToScreen.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.POINT)]
user32.ScreenToClient.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.POINT)]
try:
    user32.GetDpiForWindow.argtypes = [wintypes.HWND]
    user32.GetDpiForWindow.restype = wintypes.UINT
except Exception:
    pass


def find_window():
    found = []

    def cb(hwnd, _):
        if not user32.IsWindowVisible(hwnd):
            return True
        n = user32.GetWindowTextLengthW(hwnd)
        if n == 0:
            return True
        buf = ctypes.create_unicode_buffer(n + 1)
        user32.GetWindowTextW(hwnd, buf, n + 1)
        if TITLE_PART in buf.value:
            found.append(hwnd)
        return True

    user32.EnumWindows(EnumProc(cb), 0)
    return found[0] if found else None


def dpi_scale(hwnd):
    try:
        return user32.GetDpiForWindow(hwnd) / 96.0
    except Exception:
        return 1.0


def activate(hwnd):
    user32.ShowWindow(hwnd, 9)
    user32.SetForegroundWindow(hwnd)
    time.sleep(0.4)


def click(hwnd, lx, ly):
    """向窗口直接投递鼠标消息（不依赖光标位置与前台状态）。"""
    s = dpi_scale(hwnd)
    x, y = int(lx * s), int(ly * s)
    lp = (y << 16) | (x & 0xFFFF)
    user32.PostMessageW(hwnd, 0x0200, 0, lp)          # WM_MOUSEMOVE
    time.sleep(0.05)
    user32.PostMessageW(hwnd, 0x0201, 1, lp)          # WM_LBUTTONDOWN
    time.sleep(0.05)
    user32.PostMessageW(hwnd, 0x0202, 0, lp)          # WM_LBUTTONUP
    time.sleep(0.6)
    print(f"posted click logical({lx},{ly}) phys({x},{y})")


def send_key(hwnd, name):
    vk = {"f12": 0x7B, "f5": 0x74, "esc": 0x1B, "delete": 0x2E}.get(name.lower())
    if vk is None:
        print("unknown key")
        return
    wintypes_dummy = None
    user32.PostMessageW(hwnd, 0x0100, vk, 0)          # WM_KEYDOWN
    time.sleep(0.05)
    user32.PostMessageW(hwnd, 0x0101, vk, 0xC0000001)  # WM_KEYUP
    time.sleep(0.3)
    print(f"key {name} sent")


SWP_NOSIZE = 0x0001
SWP_NOMOVE = 0x0002
SWP_NOACTIVATE = 0x0010
HWND_TOPMOST = -1
HWND_NOTOPMOST = -2


def shot(out):
    hwnd = find_window()
    if not hwnd:
        print("window not found")
        return 1
    user32.ShowWindow(hwnd, 9)
    user32.SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE)
    user32.SetForegroundWindow(hwnd)
    time.sleep(0.8)
    r = wintypes.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(r))
    im = ImageGrab.grab(bbox=(r.left, r.top, r.right, r.bottom), all_screens=True)
    im.save(out)
    user32.SetWindowPos(hwnd, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE)
    print(f"saved {out} size={im.size}")
    return 0


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "shot"
    hwnd = find_window()
    if not hwnd:
        print("window not found")
        return 1

    if cmd == "click":
        activate(hwnd)
        click(hwnd, float(sys.argv[2]), float(sys.argv[3]))
    elif cmd == "key":
        activate(hwnd)
        send_key(hwnd, sys.argv[2])
    elif cmd == "shot":
        return shot(sys.argv[2] if len(sys.argv) > 2 else "shot.png")
    return 0


if __name__ == "__main__":
    sys.exit(main())
