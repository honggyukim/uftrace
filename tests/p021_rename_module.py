#!/usr/bin/env python3

from pytrace import PyReportTest

class TestCase(PyReportTest):
    def __init__(self):
        PyReportTest.__init__(self,
                              'py-rename-module', {'outer': 1, 'inside': 1, 'outside': 0},
                              marker="RESULT 2",
                              options='-F outer')
