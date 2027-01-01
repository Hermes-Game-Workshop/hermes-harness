"""Run once as the standard Windows user. Exit codes only, never print private paths."""
import ctypes
import json
import os
import sys
from ctypes import wintypes
from pathlib import Path

app = Path(__file__).resolve().parent
kernel = ctypes.WinDLL("kernel32", use_last_error=True)
open_handle = kernel.CreateFileW
open_handle.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
open_handle.restype = wintypes.HANDLE
kernel.CloseHandle.argtypes = [wintypes.HANDLE]


def denied(path, access):
    # OPEN_EXISTING with directory support. Never read, truncate or write a byte.
    handle = open_handle(str(path), access, 7, None, 3, 0x02000000, None)
    if handle == ctypes.c_void_p(-1).value:
        return ctypes.get_last_error() == 5
    kernel.CloseHandle(handle)
    return False


def run():
    # No child can start before the parent binds the job and disables the account.
    import win32api
    import win32security
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), 8)
    sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    if ctypes.windll.shell32.IsUserAnAdmin():
        return 23
    identity = win32security.ConvertSidToStringSid(sid)
    groups = win32security.GetTokenInformation(token, win32security.TokenGroups)
    # Local pipe only. The parent matches the actual token's groups to the inventory
    # while this process is idle. No directory access or tool use before release.
    print(json.dumps(dict(identity=identity, groups=[
        win32security.ConvertSidToStringSid(member) for member, _ in groups
    ])), flush=True)
    request = json.loads(sys.stdin.buffer.readline(65536).decode("utf-8-sig"))
    if not request["targets"] or not request["identity"]:
        return 21
    if identity != request["identity"]:
        return 22
    for path in request["targets"]:
        if not denied(path, 1) or not denied(path, 2):
            return 24
    for path in [app.parent, app, app.parent / "hermes", app.parent / "python",
                 *app.iterdir(), Path(sys.executable)]:
        for access in (2, 0x10000, 0x40000, 0x80000):
            if not denied(path, access):
                return 25
        if path.is_dir() and not denied(path, 0x40):
            return 25
    sys.path[:0] = [str(app), str(app.parent / "hermes")]
    import gate
    gate.proof()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(run())
    except Exception:
        sys.exit(26)
