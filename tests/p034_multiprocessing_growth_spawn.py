#!/usr/bin/env python3

from p033_multiprocessing_growth_fork import TestCase as GrowthTest


class TestCase(GrowthTest):
    def __init__(self):
        GrowthTest.__init__(self, 'spawn')
