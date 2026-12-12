#!/usr/bin/env python3

import re
from pathlib import Path

from pytrace import PyReportTest


class TestCase(PyReportTest):
    def __init__(self, method='fork'):
        PyReportTest.__init__(self, 'py-growth', {},
                              marker='RESULT 7500', args=method,
                              options="-F 'ar_dynamic_.*'")
        self.result = '7500 symbols\n7500 addresses\n7500 calls\n3 tasks'

    def sort(self, output, ignored=False):
        if output == self.result:
            return output
        errors = PyReportTest.sort(self, output, ignored)
        if errors:
            return errors

        expected = {'ar_dynamic_%d_%d_' % (n, i) + 'x' * 180
                    for n in range(3) for i in range(2500)}
        symbols = {}
        debug = {}
        try:
            sym = Path('trace/python.fake.sym').read_text()
            dbg = Path('trace/python.fake.dbg').read_text()
            if min(len(sym), len(dbg)) <= 1024 * 1024:
                return 'shared tables did not grow'
            if '\0' in sym or '\0' in dbg:
                return 'NUL bytes in shared tables'
            for line in sym.splitlines():
                row = line.split()
                if len(row) == 3:
                    name = row[2].rsplit('.', 1)[-1]
                    if name in expected:
                        symbols[name] = int(row[0], 16)
            for line in dbg.splitlines():
                row = line.split()
                if len(row) == 3 and row[0] == 'F:':
                    name = row[2].rsplit('.', 1)[-1]
                    if name in expected:
                        debug[name] = int(row[1], 16)
        except (OSError, ValueError) as error:
            return str(error)
        if symbols.keys() != expected or symbols != debug:
            return 'incomplete symbols or debug information'
        calls = {}
        tids = set()
        for line in output.splitlines():
            match = re.match(r'^\s*[\d.]+\s+\S+\s+[\d.]+\s+\S+\s+'
                             r'(\d+)\s+(\S+)\s*$', line)
            if match:
                name = match[2].rsplit('.', 1)[-1]
                if name in expected:
                    calls[name] = calls.get(name, 0) + int(match[1])
            match = re.search(r'\[\s*(\d+)\].*\bar_dynamic_', line)
            if match:
                tids.add(match[1])
        if calls != dict.fromkeys(expected, 1):
            return 'incorrect dynamic function call counts'
        return '%d symbols\n%d addresses\n%d calls\n%d tasks' % (
            len(symbols), len(set(symbols.values())), len(calls), len(tids))
