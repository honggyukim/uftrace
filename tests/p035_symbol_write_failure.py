#!/usr/bin/env python3

from runtest import PyTestBase


class TestCase(PyTestBase):
    def __init__(self, suffix='sym', kind='symbol'):
        PyTestBase.__init__(self, 'py-write-failure', 'RESULT OK\nwarning')
        self.suffix = suffix
        self.kind = kind

    def setup(self):
        self.subcmd = 'record'
        self.option = '-d trace'
        self.exearg += ' ' + self.suffix

    def runcmd(self):
        return PyTestBase.runcmd(self) + ' 2>&1'

    def sort(self, output, ignored=False):
        if output == self.result:
            return output
        lines = [line for line in output.splitlines() if line == 'RESULT OK']
        warnings = ['failed to %s Python %s file' % (verb, self.kind)
                    for verb in ('write', 'close')]
        if any(warning in output for warning in warnings):
            lines.append('warning')
        return '\n'.join(lines)
