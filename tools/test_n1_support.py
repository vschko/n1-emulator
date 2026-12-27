# Copyright (c) 2026 Vladislav Shevchenko

"""Shared prerequisites for the opt-in N1 integration tests."""

import os
from pathlib import Path
import unittest

from n1_paths import ROOT


QEMU = os.getenv("N1_TEST_QEMU")
if QEMU:
    QEMU = str(Path(QEMU).expanduser().resolve())


@unittest.skipUnless(QEMU, "set N1_TEST_QEMU to the local N1 QEMU binary")
class FirmwareTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not Path(QEMU).is_file() or not os.access(QEMU, os.X_OK):
            raise RuntimeError(f"N1_TEST_QEMU is not an executable file: {QEMU}")
        for name in ("aciw-segments.json", "aciw-segments.bin", "rkos.flat"):
            if not (ROOT / "artifacts" / name).is_file():
                raise RuntimeError(f"Missing artifacts/{name}. Prepare the firmware "
                                   "as described in README.md before running live tests.")
