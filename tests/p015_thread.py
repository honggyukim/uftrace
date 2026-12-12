#!/usr/bin/env python3

from pytrace import PyReportTest

class TestCase(PyReportTest):
    def __init__(self):
        PyReportTest.__init__(self,
                              'py-thread', {'worker': 4, 'leaf': 20},
                              marker="RESULT 60",
                              tasks={'worker': 4})
