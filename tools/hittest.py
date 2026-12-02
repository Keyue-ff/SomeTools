"""验证无边框窗口的拖动 / 缩放：命中区 + 真实缩放动作。"""
import ctypes
import time
from ctypes import wintypes

user32 = ctypes.WinDLL("user32", use_last_error=True)

try:
    ctypes.WinDLL("shcore").SetProcessDpiAwareness(2)
except Exception:
    pass

WM_NCHITTEST = 0x0084
WM_LBUTTONDOWN, WM_MOUSEMOVE, WM_LBUTTONUP = 0x0201, 0x0200, 0x0202
GWL_STYLE = -16
WS_THICKFRAME = 0x00040000

NAMES = {1: "HTCLIENT", 2: "HTCAPTION", 10: "HTLEFT", 11: "HTRIGHT", 12: "HTTOP",
         13: "HTTOPLEFT", 14: "HTTOPRIGHT", 15: "HTBOTTOM", 16: "HTBOTTOMLEFT", 17: "HTBOTTOMRIGHT"}

EnumProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
for fn, args in [
    ("GetWindowTextLengthW", [wintypes.HWND]),
    ("GetWindowTextW", [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]),
    ("GetWindowRect", [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]),
    ("GetClientRect", [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]),
    ("ClientToScreen", [wintypes.HWND, ctypes.POINTER(wintypes.POINT)]),
]:
    getattr(user32, fn).argtypes = args

user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
user32.SendMessageW.restype = ctypes.c_ssize_t
user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
user32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
user32.GetWindowLongW.restype = ctypes.c_long
user32.GetDpiForWindow.argtypes = [wintypes.HWND]
user32.GetDpiForWindow.restype = wintypes.UINT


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
        if "轻量进程管理" in buf.value:
            found.append(hwnd)
        return True

    user32.EnumWindows(EnumProc(cb), 0)
    return found[0] if found else None


def main():
    hwnd = find_window()
    if not hwnd:
        print("窗口未找到")
        return 1

    style = user32.GetWindowLongW(hwnd, GWL_STYLE) & 0xFFFFFFFF
    thick = bool(style & WS_THICKFRAME)

    wr, cr = wintypes.RECT(), wintypes.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(wr))
    user32.GetClientRect(hwnd, ctypes.byref(cr))
    ww, wh = wr.right - wr.left, wr.bottom - wr.top
    cw, ch = cr.right - cr.left, cr.bottom - cr.top

    print(f"窗口 {ww}x{wh}   客户区 {cw}x{ch}   无边框缝隙={'是' if (ww == cw and wh == ch) else '否'}")
    print(f"WS_THICKFRAME = {'有（会有透明边框）' if thick else '无（自绘缩放）'}")

    s = user32.GetDpiForWindow(hwnd) / 96.0
    b = int(6 * s)

    def to_screen(cx, cy):
        pt = wintypes.POINT(cx, cy)
        user32.ClientToScreen(hwnd, ctypes.byref(pt))
        return pt.x, pt.y

    def hit(sx, sy):
        return user32.SendMessageW(hwnd, WM_NCHITTEST, 0, ((sy & 0xFFFF) << 16) | (sx & 0xFFFF))

    print("\n--- 拖动命中区 ---")
    ty = b + int(14 * s)
    checks = [
        ("标题栏空白(左)", to_screen(160, ty), "HTCAPTION"),
        ("标题栏空白(右)", to_screen(cw - 560, ty), "HTCAPTION"),
        ("搜索框内", to_screen(cw // 2, ty), "HTCLIENT"),
        ("内容区", to_screen(cw // 2, ch // 2), "HTCLIENT"),
    ]
    ok = True
    for label, (sx, sy), expect in checks:
        name = NAMES.get(hit(sx, sy), "?")
        mark = "" if name == expect else f"  <-- 期望 {expect}"
        if mark:
            ok = False
        print(f"  {label:<14} -> {name}{mark}")

    # --- 真实缩放：右边缘向外拖 80px ---
    print("\n--- 实际缩放（右边缘向外拖 80px）---")
    sx, sy = to_screen(cw - 3, ch // 2)
    user32.SetCursorPos(sx, sy)
    time.sleep(0.15)
    user32.PostMessageW(hwnd, WM_LBUTTONDOWN, 1, ((sy & 0xFFFF) << 16) | (sx & 0xFFFF))
    time.sleep(0.2)

    user32.SetCursorPos(sx + 80, sy)
    time.sleep(0.1)
    user32.PostMessageW(hwnd, WM_MOUSEMOVE, 1, ((sy & 0xFFFF) << 16) | ((sx + 80) & 0xFFFF))
    time.sleep(0.35)

    user32.PostMessageW(hwnd, WM_LBUTTONUP, 0, 0)
    time.sleep(0.35)

    wr2 = wintypes.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(wr2))
    w2 = wr2.right - wr2.left
    grew = w2 - ww
    print(f"  宽度 {ww} -> {w2}  变化 {grew:+d} px  {'OK' if grew > 20 else '未生效'}")

    print("\n结论：" + ("拖动与缩放均正常" if (ok and grew > 20 and not thick) else "仍有问题"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
