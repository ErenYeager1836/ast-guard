# Calls that share a name with a dangerous API but are not it. None of these
# may be reported. Before import resolution, the bare-name matches flagged
# re.compile and json.loads imported by name.
import json
import subprocess
from json import loads
from re import compile

import yaml

PATTERN = compile(r"\d+")


def safe(data, args, digest_input):
    loads(data)
    json.loads(data)
    yaml.safe_load(data)
    subprocess.run(args, check=True)
    subprocess.run(["ls", "-l"], shell=False)
    import hashlib
    hashlib.md5(digest_input, usedforsecurity=False)
    hashlib.sha256(digest_input)
    import ast
    ast.literal_eval(data)
