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


@pytest.mark.parametrize('code,expected', [
    ('', ''),
    ('000', 'fail: explicit authentication failed (000)'),
    ('001', 'fail: implicit authentication failed (001)'),
    ('002', 'fail: spoofed sender prohibited by organization policy (002)'),
    ('010', 'fail: DMARC failed for an accepted domain in your organization (010)'),
    ('100', 'pass: SPF or DKIM passed with aligned domains (100)'),
    ('130', 'pass: trusted ARC sealer overrode DMARC failure (130)'),
    ('199', 'pass: passed explicit or implicit authentication (199)'),
    ('201', 'softpass: From domain PTR aligns with connecting IP PTR subnet (201)'),
    ('299', 'softpass: soft-passed implicit authentication (299)'),
    ('301', 'none: not checked for composite authentication (301)'),
    ('401', 'none: bypassed composite authentication (401)'),
    ('501', 'none: valid NDR with prior sender-recipient contact (501)'),
    ('601', 'fail: intra-org spoofing of an accepted domain (601)'),
    ('699', 'fail: implicit authentication failed (699)'),
    ('701', 'pass: organization has history of legitimate mail from this infrastructure (701)'),
    ('799', 'pass: passed implicit authentication (799)'),
    ('905', 'none: DMARC not enforced due to complex routing (905)'),
    ('999', 'none: bypassed composite authentication (999)'),
    ('099', 'not documented (099)'),
    ('599', 'not documented (599)'),
    ('888', 'not documented (888)'),
])
def test_compauth_reason_text(code, expected):
    assert load_module().compauth_reason_text(code) == expected


def test_truncated_flag_forces_look_closer():
    mod = load_module()
    clean = '\r\n'.join([
        'From: sender@corp.example',
        'Subject: Quarterly update',
        'Authentication-Results: spf=pass; dkim=pass; dmarc=pass; compauth=pass reason=100',
    ])
    normal = mod.analyze_header(clean, ['corp.example'])
    assert normal['verdict'] == 'no_flags'
    assert normal['truncated'] is False

    cut = mod.analyze_header(clean, ['corp.example'], truncated=True)
    assert cut['verdict'] == 'look_closer'
    assert cut['truncated'] is True
    assert cut['ownership'] == 'unknown'
    assert 'HEADER_CUT' in cut['flags']

    bad = '\r\n'.join([
        'From: billing@invoice-pay.example',
        'Subject: Urgent invoice',
        'Authentication-Results: mx.example; spf=fail; dmarc=fail; compauth=fail reason=000',
    ])
    bad_cut = mod.analyze_header(bad, ['corp.example'], truncated=True)
    assert bad_cut['verdict'] == 'problems'
    assert bad_cut['truncated'] is True
    assert 'HEADER_CUT' in bad_cut['flags']
