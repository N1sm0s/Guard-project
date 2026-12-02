"""Regression: gui.py used QDialog in the labeling flow without importing it (NameError at runtime)."""
from __future__ import annotations

import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


class GuiNameTests(unittest.TestCase):
    def test_gui_module_binds_qdialog_used_by_labeling_flow(self):
        from PySide6.QtWidgets import QDialog

        from integrityguard import gui

        self.assertIs(getattr(gui, "QDialog", None), QDialog)
