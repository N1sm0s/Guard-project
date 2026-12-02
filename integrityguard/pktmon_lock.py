"""Named mutex that serializes Pktmon sessions between the app and the lab capture script.

Holder of the mutex owns the one Pktmon session. The name is session-local ("Local\\...") so the
elevated lab script and the app, running in the same user session, see the same mutex.
Off Windows the lock is a no-op: Pktmon exists only on Windows.
"""
from __future__ import annotations

import ctypes
import sys

MUTEX_NAME = "Local\\IntegrityGuardPktmon"
_WAIT_OBJECT_0 = 0x00000000
_WAIT_ABANDONED = 0x00000080


class PktmonLock:
    def __init__(self, name: str = MUTEX_NAME) -> None:
        self._name = name
        self._handle = None
        self._kernel32 = None

    def acquire(self, timeout_ms: int = 0) -> bool:
        if sys.platform != "win32":
            return True
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
        kernel32.WaitForSingleObject.restype = ctypes.c_uint32
        kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        kernel32.ReleaseMutex.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel32.CreateMutexW(None, False, self._name)
        if not handle:
            raise OSError(ctypes.get_last_error(), "CreateMutexW failed")
        result = kernel32.WaitForSingleObject(handle, int(timeout_ms))
        if result in (_WAIT_OBJECT_0, _WAIT_ABANDONED):
            self._handle, self._kernel32 = handle, kernel32
            return True
        kernel32.CloseHandle(handle)
        return False

    def release(self) -> None:
        if self._handle is None:
            return
        self._kernel32.ReleaseMutex(self._handle)
        self._kernel32.CloseHandle(self._handle)
        self._handle = None

    def __enter__(self) -> "PktmonLock":
        if not self.acquire(0):
            raise RuntimeError("Pktmon lock is held by another process")
        return self

    def __exit__(self, *exc) -> None:
        self.release()
