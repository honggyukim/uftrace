#!/usr/bin/env python3

from pytrace import PyReportTest

class TestCase(PyReportTest):
    def __init__(self):
        PyReportTest.__init__(self,
                              'py-exit-status', {'before_exit': 1},
                              marker="RESULT 42")
