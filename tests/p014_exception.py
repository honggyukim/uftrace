#!/usr/bin/env python3

from pytrace import PyReportTest

class TestCase(PyReportTest):
    def __init__(self):
        PyReportTest.__init__(self,
                              'py-exception', {'native': 1, 'fail': 5, 'leaf': 10},
                              marker="RESULT 30")
