#!/usr/bin/env python3

from p035_symbol_write_failure import TestCase as WriteFailureTest


class TestCase(WriteFailureTest):
    def __init__(self):
        WriteFailureTest.__init__(self, 'dbg', 'debug')
