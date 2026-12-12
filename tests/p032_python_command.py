#!/usr/bin/env python3

import shutil
import sys

from pytrace import PyReportTest


class TestCase(PyReportTest):
    def __init__(self):
        PyReportTest.__init__(self, 'py-main-namespace', {'work': 1},
                              marker='RESULT 42')

    def prepare(self):
        shutil.copyfile(self.exearg, 'script.py')
        return ''

    def setup(self):
        PyReportTest.setup(self)
        self.exearg = sys.executable + ' script.py'
