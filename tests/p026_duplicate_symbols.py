#!/usr/bin/env python3

from pytrace import PyReportTest

class TestCase(PyReportTest):
    def __init__(self):
        PyReportTest.__init__(self,
                              'py-duplicate', {'work': 2},
                              marker="RESULT 3",
                              locations={
                                  "work": "s-py-duplicate.py:2,s-py-duplicate.py:7"
                              })
