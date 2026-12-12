#!/usr/bin/env python3

from pytrace import PyReportTest


class TestCase(PyReportTest):
    def __init__(self):
        PyReportTest.__init__(self, 'py-killed',
                              {'child_work': 10, 'parent_work': 1},
                              marker='RESULT 42', args='spawn',
                              tasks={'child_work': 2}, record_rc=2)
