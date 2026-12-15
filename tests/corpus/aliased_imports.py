# Labelled corpus: every line that must be reported ends with "expect: <RULE>".
# Lines without a marker must produce nothing. test_corpus.py checks both ways.
import hashlib as hl
import os as operating_system
import pickle as pkl
import subprocess as sp
import yaml as y
from builtins import eval as ev
from hashlib import md5
from os import popen as run_shell
from os import system
from pickle import loads
from tempfile import mktemp


def aliased(cmd, data, q):
    sp.run(cmd, shell=True)  # expect: AG-102
    operating_system.system(cmd)  # expect: AG-102
    system(cmd)  # expect: AG-102
    run_shell(cmd)  # expect: AG-102
    loads(data)  # expect: AG-103
    pkl.loads(data)  # expect: AG-103
    md5(data)  # expect: AG-104
    hl.md5(data)  # expect: AG-104
    y.load(data)  # expect: AG-103
    mktemp()  # expect: AG-106
    ev(q)  # expect: AG-105
