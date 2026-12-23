"""Shared header vectors: the Sandbox parser (Python) and the host parser (PowerShell) read the same files."""
import importlib.util
import json
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
APP = TESTS.parent / 'src' / 'SecurityReview' / 'app'
VECTORS = sorted((TESTS / 'vectors' / 'headers').glob('*.json'))


def load_module():
    spec = importlib.util.spec_from_file_location('header_analysis', APP / 'header_analysis.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def header_text(vector):
    lines = list(vector['header'])
    pad = vector.get('pad')
    if pad:
        lines += [pad['line']] * pad['count'] + pad['then']
    return '\r\n'.join(lines)


def assert_subset(expected, actual, path):
    if isinstance(expected, dict):
        for key, value in expected.items():
            assert key in actual, f'{path}.{key} is missing'
            assert_subset(value, actual[key], f'{path}.{key}')
    elif isinstance(expected, list):
        assert len(actual) == len(expected), f'{path}: {actual!r} != {expected!r}'
        for index, value in enumerate(expected):
            assert_subset(value, actual[index], f'{path}[{index}]')
    else:
        assert actual == expected and type(actual) is type(expected), f'{path}: {actual!r} != {expected!r}'


def test_there_are_vectors():
    assert len(VECTORS) >= 28


@pytest.mark.parametrize('path', VECTORS, ids=lambda p: p.stem)
def test_vector(path):
    vector = json.loads(path.read_text(encoding='utf-8'))
    result = load_module().analyze_header(header_text(vector), vector['orgDomains'])
    assert_subset(vector['expected'], result, path.stem)
