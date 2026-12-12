#!/usr/bin/env python3

from pytrace import PyReportTest

class TestCase(PyReportTest):
    def __init__(self):
        PyReportTest.__init__(self,
                              'py-multiprocessing', {'worker': 2, 'child': 2, 'leaf': 10},
                              marker="RESULT 30",
                              args='spawn',
                              tasks={'child': 2})
