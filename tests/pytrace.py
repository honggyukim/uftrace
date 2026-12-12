# Helpers for Python tests with nondeterministic task ordering.

import re

from runtest import PyTestBase


class PyReportTest(PyTestBase):
    def __init__(self, name, counts, marker, options='', args='', tasks=None,
                 locations=None, record_rc=0):
        self.counts = counts
        self.marker = marker
        self.locations = locations or {}
        self.record_rc = record_rc
        self.tasks = tasks or {}
        self.options = options
        self.args = args
        # Include zero counts to check that excluded functions are absent.
        result = ['%d %s' % (n, name) for name, n in sorted(counts.items())]
        result += ['%d tasks %s' % (n, name)
                   for name, n in sorted(self.tasks.items())]
        result += ['%s %s' % (name, loc)
                   for name, loc in sorted(self.locations.items())]
        PyTestBase.__init__(self, name, '\n'.join(result))

    def setup(self):
        self.subcmd = 'record'
        self.option = '--nest-libcall -d trace ' + self.options
        self.exearg += ' ' + self.args

    def runcmd(self):
        cmd = PyTestBase.runcmd(self)
        uftrace = self.uftrace_cmd
        # Decode the same trace both ways. Merge stderr to catch loss warnings.
        return ('%s 2>&1; test $? -eq %d && '
                '%s report --no-pager -d trace 2>&1 && '
                '%s replay --no-pager --srcline -d trace 2>&1' %
                (cmd, self.record_rc, uftrace, uftrace))

    def sort(self, output, ignored=False):
        # The expected text is already normalized.
        if output == self.result:
            return output
        match = re.search(r'^.*(?:unpaired cygprof|\bLOST\b|lost '
                          r'(?:records|events)|spawn setup failed|'
                          r'failed to open Python shared table|Traceback ).*$',
                          output, re.I | re.M)
        if match:
            return 'trace error: ' + match[0]

        counts = dict.fromkeys(self.counts, 0)
        tids = {name: set() for name in self.tasks}

        def selected(name, names):
            # Spawn workers use __mp_main__. Other names are unqualified.
            if name in names:
                return name
            return name.rsplit('.', 1)[-1]

        for line in output.splitlines():
            match = re.match(r'^\s*[\d.]+\s+\S+\s+[\d.]+\s+\S+\s+'
                             r'(\d+)\s+(\S+)\s*$', line)
            if match:
                name = selected(match[2], counts)
                if name in counts:
                    counts[name] += int(match[1])
            match = re.search(r'\[\s*(\d+)\]\s*\|\s*([^ ()]+)\(', line)
            if match:
                name = selected(match[2], tids)
                if name in tids:
                    tids[name].add(match[1])

        result = ['%d %s' % (n, name) for name, n in sorted(counts.items())]
        result += ['%d tasks %s' % (len(ids), name)
                   for name, ids in sorted(tids.items())]
        for name in sorted(self.locations):
            found = []
            for line in output.splitlines():
                if re.search(r'\b' + re.escape(name) + r'\(', line):
                    match = re.search(r'/([^/ ]+):(\d+) \*/', line)
                    if match:
                        found.append('%s:%s' % match.groups())
            result.append('%s %s' % (name, ','.join(found)))
        if re.findall(r'^RESULT .+$', output, re.M) != [self.marker]:
            result.append('wrong application result')
        return '\n'.join(result)
