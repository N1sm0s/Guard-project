"""Named mutex shared by the app and the lab script: whoever holds it owns the Pktmon session."""
from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

import uuid

from integrityguard import pktmon_capture
from integrityguard.pktmon_lock import PktmonLock

# Each test uses its own mutex name. The real Local\IntegrityGuardPktmon can be held by a live
# capture (the lab run), which must not make these tests fail: they test the lock, not the machine state.
TEST_MUTEX = f"Local\\IntegrityGuardPktmonTest-{uuid.uuid4().hex}"

HOLDER = (
    "import sys, time\n"
    "from integrityguard.pktmon_lock import PktmonLock\n"
    "lock = PktmonLock(name=sys.argv[1])\n"
    "assert lock.acquire(0)\n"
    "print('READY', flush=True)\n"
    "time.sleep(30)\n"
)


def _stop_holder(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=10)
    proc.stdout.close()


@unittest.skipUnless(sys.platform == "win32", "named mutex is Windows-only")
class PktmonLockTests(unittest.TestCase):
    def _start_holder(self) -> subprocess.Popen:
        proc = subprocess.Popen([sys.executable, "-c", HOLDER, TEST_MUTEX], stdout=subprocess.PIPE, text=True,
                                cwd=str(Path(__file__).resolve().parents[1]))
        self.addCleanup(_stop_holder, proc)
        self.assertEqual(proc.stdout.readline().strip(), "READY")
        return proc

    def test_second_process_cannot_take_held_lock(self):
        holder = self._start_holder()
        self.assertFalse(PktmonLock(name=TEST_MUTEX).acquire(0))
        holder.kill()
        holder.wait(timeout=10)

    def test_lock_is_available_again_after_holder_exits(self):
        holder = self._start_holder()
        holder.kill()
        holder.wait(timeout=10)
        lock = PktmonLock(name=TEST_MUTEX)
        self.assertTrue(lock.acquire(5000))  # abandoned mutex is taken over, not treated as busy
        lock.release()

    def test_capture_reports_pktmon_in_use_while_lock_is_held(self):
        holder = self._start_holder()
        self.addCleanup(lambda: holder.kill())
        with mock.patch.object(pktmon_capture, "PktmonLock", lambda: PktmonLock(name=TEST_MUTEX)):
            result = pktmon_capture.capture_header_segment(duration_seconds=1)
        self.assertEqual(result["status"], "pktmon_in_use")
        self.assertIn("блокировк", result["reason"])
        holder.kill()
        holder.wait(timeout=10)


class PktmonLockNonWindowsTests(unittest.TestCase):
    def test_acquire_is_a_no_op_off_windows(self):
        with mock.patch("integrityguard.pktmon_lock.sys.platform", "linux"):
            lock = PktmonLock()
            self.assertTrue(lock.acquire(0))
            lock.release()


if __name__ == "__main__":
    unittest.main()
