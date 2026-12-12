#!/usr/bin/env python3

from pytrace import PyReportTest

class TestCase(PyReportTest):
    def __init__(self):
        PyReportTest.__init__(self,
                              'py-async', {'cleanup': 1, 'worker': 32},
                              marker="RESULT 496")
