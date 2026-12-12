#!/usr/bin/env python3

from pytrace import PyReportTest


class TestCase(PyReportTest):
    def __init__(self):
        PyReportTest.__init__(self, 'py-surrogate-file', {'work': 1},
                              marker='RESULT 42',
                              locations={'work': r'bad\udcff.py:1'})
