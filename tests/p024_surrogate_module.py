#!/usr/bin/env python3

from pytrace import PyReportTest

class TestCase(PyReportTest):
    def __init__(self):
        PyReportTest.__init__(self,
                              'py-surrogate', {'\\ud800.work': 1},
                              marker="RESULT 42")
