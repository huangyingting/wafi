#!/usr/bin/env python3
"""Reads infra/machines.toml for the shell scripts (docs/development/machines.md).

    inventory.py get <dotted.key> [default]   a value: a string or number as
                                              is, a list one item per line,
                                              a table as JSON
    inventory.py class <class>                a class merged over [defaults],
                                              as JSON
"""
import json
import pathlib
import sys
import tomllib

PATH = pathlib.Path(__file__).resolve().parent.parent / "machines.toml"


def load():
    with open(PATH, "rb") as f:
        return tomllib.load(f)


def lookup(inv, key):
    node = inv
    for part in key.split("."):
        if not isinstance(node, dict) or part not in node:
            raise KeyError(key)
        node = node[part]
    return node


def show(value):
    if isinstance(value, list):
        for item in value:
            print(item)
    elif isinstance(value, dict):
        print(json.dumps(value))
    elif isinstance(value, bool):
        print("true" if value else "false")
    else:
        print(value)


def main(argv):
    inv = load()
    if len(argv) >= 2 and argv[0] == "get":
        try:
            show(lookup(inv, argv[1]))
        except KeyError:
            if len(argv) < 3:
                print(f"inventory.py: no {argv[1]} in {PATH}", file=sys.stderr)
                return 2
            print(argv[2])
        return 0
    if len(argv) == 2 and argv[0] == "class":
        if argv[1] not in inv.get("class", {}):
            print(f"inventory.py: no class {argv[1]} in {PATH}", file=sys.stderr)
            return 2
        print(json.dumps({**inv["defaults"], **inv["class"][argv[1]], "class": argv[1]}))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
