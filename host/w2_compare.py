"""Strict comparison of versioned Awig reference cases."""

import json
import re
from pathlib import Path


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_number(text):
    raise ValueError(f"unsupported JSON number {text!r}")


def load_case(path):
    """Read a reference case without accepting ambiguous JSON."""
    try:
        case = json.loads(
            Path(path).read_text(encoding="utf-8"),
            object_pairs_hook=_object,
            parse_float=_reject_number,
            parse_constant=_reject_number,
        )
    except RecursionError as error:
        raise ValueError("JSON nesting exceeds the parser limit") from error
    if type(case) is not dict or case.get("schema") != "awig.reference/1":
        raise ValueError("unsupported reference schema")
    return case


def _key_path(path, key):
    if key.isidentifier():
        return f"{path}.{key}"
    return f"{path}[{json.dumps(key, ensure_ascii=True)}]"


def _compare(expected, actual, path, hex_field=False):
    if type(expected) is not type(actual):
        raise ValueError(
            f"{path}: expected {type(expected).__name__}, got {type(actual).__name__}"
        )
    if type(expected) is dict:
        if any(type(key) is not str for obj in (expected, actual) for key in obj):
            raise ValueError(f"{path}: JSON object keys must be strings")
        missing = sorted(expected.keys() - actual.keys())
        extra = sorted(actual.keys() - expected.keys())
        if missing:
            raise ValueError(f"{_key_path(path, missing[0])}: missing key")
        if extra:
            raise ValueError(f"{_key_path(path, extra[0])}: extra key")
        for key in sorted(expected):
            _compare(expected[key], actual[key], _key_path(path, key), key.endswith("_hex"))
        return
    if type(expected) is list:
        for index, (left, right) in enumerate(zip(expected, actual)):
            _compare(left, right, f"{path}[{index}]")
        if len(expected) != len(actual):
            index = min(len(expected), len(actual))
            change = "missing" if len(actual) < len(expected) else "extra"
            raise ValueError(f"{path}[{index}]: {change} item")
        return
    if type(expected) not in (str, int, bool, type(None)):
        raise ValueError(f"{path}: unsupported JSON value type {type(expected).__name__}")
    if expected == actual:
        return
    if hex_field and type(expected) is str and all(
        re.fullmatch(r"(?:[0-9a-f]{2})*", value) for value in (expected, actual)
    ):
        offset = next(
            (index // 2 for index, (left, right) in enumerate(zip(expected, actual)) if left != right),
            min(len(expected), len(actual)) // 2,
        )
        raise ValueError(f"{path}: bytes differ at offset {offset}")
    raise ValueError(f"{path}: values differ")


def compare(expected, actual):
    """Raise ValueError at the first difference from a canonical JSON value."""
    _compare(expected, actual, "$")
