#!/usr/bin/env python3

import os
import shutil
import sys

from pytrace import PyReportTest


class TestCase(PyReportTest):
    def __init__(self):
        PyReportTest.__init__(self, 'py-multiprocessing',
                              {'worker': 2, 'child': 2, 'leaf': 10},
                              marker='RESULT 30', tasks={'child': 2})

    def prepare(self):
        os.mkdir('package')
        open('package/__init__.py', 'w').close()
        shutil.copyfile(self.exearg, 'package/workload.py')
        return ''

    def setup(self):
        PyReportTest.setup(self)
        self.exearg = sys.executable + ' -m package.workload spawn'
