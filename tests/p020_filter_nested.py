#!/usr/bin/env python3

from pytrace import PyReportTest

class TestCase(PyReportTest):
    def __init__(self):
        PyReportTest.__init__(self,
                              'py-filter-nested', {'included': 1, 'excluded': 0, 'leaf': 1},
                              marker="RESULT 2",
                              options='-F included -N excluded')
