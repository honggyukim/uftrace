#!/usr/bin/env python3

from pytrace import PyReportTest

class TestCase(PyReportTest):
    def __init__(self):
        PyReportTest.__init__(self,
                              'py-hot-calls', {'hot': 20000},
                              marker="RESULT 200010000",
                              options='-F hot')
