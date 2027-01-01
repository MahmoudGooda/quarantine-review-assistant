"""The Sandbox analyzer follows the same header trust and ownership rules as the host (synthetic messages)."""
import importlib.util
import json
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[1] / 'src' / 'SecurityReview' / 'app'
spec = importlib.util.spec_from_file_location('inspect_eml_header_trust', APP / 'inspect_eml.py')
analyzer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(analyzer)

FAILED_TOP = ('spf=fail smtp.mailfrom=vendor.invalid; dmarc=fail action=quarantine header.from=vendor.invalid;'
              'compauth=fail reason=000')
LOWER_PASS = 'spf=pass; dkim=pass header.d=vendor.invalid; arc=pass; dmarc=pass; compauth=pass reason=100'


def review(tmp_path, headers, domains=('office.example',)):
    text = ''.join(f'{name}: {value}\r\n' for name, value in headers)
    path = tmp_path / 'synthetic.eml'
    path.write_bytes((text + 'Subject: Delivery\r\nTo: staff@office.example\r\n\r\nMinutes\r\n').encode('utf-8'))
    return analyzer.inspect_input(path, {}, analyzer.Progress(None), {'org_domains': list(domains)})


def message(result):
    return result['messages'][0]


def codes(result):
    return {f['code'] for f in result['findings']}


@pytest.mark.parametrize('host,org', [
    ('ｃorp.example', 'corp.example'), ('corp。example', 'corp.example'),
    ('faß.example', 'fass.example'), ('faß.example', 'xn--fa-hia.example'),
    ('bad\ud800.example', 'corp.example'),
])
def test_ascii_host_equivalents(host, org):
    assert not analyzer.block_domain(host, [org])


@pytest.mark.parametrize('path', sorted((Path(__file__).parent / 'vectors/headers').glob('review-*.json')), ids=lambda p: p.stem)
def test_real_analyzer_review_vectors(tmp_path, path):
    vector = json.loads(path.read_text(encoding='utf-8'))
    result = review(tmp_path, [line.split(': ', 1) for line in vector['header']], vector['orgDomains'])
    info = message(result)
    expected = vector['expected']
    if 'ownership' in expected:
        assert info['ownership'] == expected['ownership']
    if 'from' in expected:
        assert info['from_domain'] == expected['from']['domain']
    if 'analyzer' in vector:
        assert set(vector['analyzer']['codes']) <= codes(result)
        assert not info['alignment']['aligned']
        if 'decision' in vector['analyzer']:
            assert result['decision']['outcome'] == vector['analyzer']['decision']
    for flag in expected.get('flags', []):
        assert {'LOOKALIKE_SENDER': 'LOOKALIKE'}.get(flag, flag) in codes(result)
    if path.stem in {'review-long', 'review-third-party', 'review-unknown', 'review-encoded', 'review-method', 'review-malformed'}:
        assert not info['alignment']['aligned']
        assert result['decision']['outcome'] != 'RELEASE'
        assert result['decision']['scorecard'][0]['status'] != 'green'


def test_a_lower_authentication_header_never_fills_a_missing_value(tmp_path):
    result = review(tmp_path, [('Authentication-Results', FAILED_TOP), ('Authentication-Results', LOWER_PASS),
                               ('From', 'billing@vendor.invalid')])
    info = message(result)
    assert 'dkim' not in info['auth'] and 'arc' not in info['auth']
    assert info['auth']['spf'] == 'fail' and info['auth']['compauth'] == 'fail'
    assert info['auth_full']['dkim'] == [] and info['alignment']['dkim_pass'] is False


def test_arc_authentication_results_are_not_authentication_results(tmp_path):
    result = review(tmp_path, [('ARC-Authentication-Results', 'i=1; mx.example.net; ' + LOWER_PASS),
                               ('From', 'billing@vendor.invalid')])
    assert message(result)['auth'] == {}
    assert 'NO_AUTH' in codes(result)


def test_text_inside_a_quoted_string_is_not_a_result(tmp_path):
    result = review(tmp_path, [('Authentication-Results', 'spf=fail; x="compauth=pass"; compauth=fail reason=000'),
                               ('From', 'billing@vendor.invalid')])
    assert message(result)['auth']['compauth'] == 'fail'


@pytest.mark.parametrize('domains', [['office.example', 'not a domain'], ['office.example', 7], ['office.example', '']])
def test_an_invalid_org_entry_makes_ownership_unknown(tmp_path, domains):
    result = review(tmp_path, [('Authentication-Results', FAILED_TOP), ('From', 'boss@office.example')], domains)
    assert message(result)['ownership'] == 'unknown'
    assert 'INTERNAL_SPOOF' not in codes(result)
    iocs = result['decision']['iocs']
    assert (iocs['sender'], iocs['sender_domain'], iocs['domains'], iocs['urls']) == ('', '', [], [])


@pytest.mark.parametrize('sender', [
    'boss@office.example, other@vendor.invalid',
    'team: boss@office.example;',
    '<boss@office.example> <other@vendor.invalid>',
])
def test_ownership_needs_exactly_one_mailbox(tmp_path, sender):
    result = review(tmp_path, [('Authentication-Results', FAILED_TOP), ('From', sender)])
    assert message(result)['ownership'] == 'unknown'


def test_a_single_exact_configured_domain_stays_internal(tmp_path):
    result = review(tmp_path, [('Authentication-Results', FAILED_TOP),
                               ('From', '=?utf-8?Q?B=C3=B6ss?=\r\n <boss@OFFICE.example>')])
    assert message(result)['ownership'] == 'internal'


def test_gateway_in_front_flags_without_using_lower_results(tmp_path):
    ms_top = ('spf=softfail (sender IP is 198.51.100.20) smtp.mailfrom=vendor.example; '
              'dmarc=none action=none header.from=vendor.example; compauth=none reason=905')
    gw_low = ('gateway.example.net; spf=pass smtp.mailfrom=vendor.example; '
              'dkim=pass header.d=vendor.example; dmarc=pass header.from=vendor.example')
    result = review(tmp_path, [('Authentication-Results', ms_top), ('Authentication-Results', gw_low),
                               ('From', 'billing@vendor.example')])
    assert message(result)['auth']['spf'] == 'softfail'
    assert 'dkim' not in message(result)['auth']
    assert 'GATEWAY_IN_FRONT' in codes(result)
    assert 'AUTH_NOT_MICROSOFT' not in codes(result)


def test_gateway_in_front_renamed_original_header_flags(tmp_path):
    ms_top = ('spf=fail (sender IP is 198.51.100.20) smtp.mailfrom=vendor.example; '
              'dmarc=none action=none header.from=vendor.example; compauth=fail reason=001')
    gw_orig = 'gateway.example.net; spf=pass; dkim=pass header.d=vendor.example; dmarc=pass'
    result = review(tmp_path, [('Authentication-Results', ms_top), ('Authentication-Results-Original', gw_orig),
                               ('From', 'billing@vendor.example')])
    assert message(result)['auth']['spf'] == 'fail'
    assert 'GATEWAY_IN_FRONT' in codes(result)


def test_gateway_enhanced_filtering_suppresses_gateway_flag(tmp_path):
    ms_top = ('spf=pass (sender IP is 203.0.113.10) smtp.mailfrom=vendor.example; '
              'dkim=pass header.d=vendor.example; dmarc=pass action=none header.from=vendor.example; compauth=pass reason=100')
    gw_orig = 'gateway.example.net; spf=pass; dkim=pass header.d=vendor.example; dmarc=pass'
    result = review(tmp_path, [('Authentication-Results', ms_top),
                               ('X-MS-Exchange-ExternalOriginalInternetSender', '203.0.113.10'),
                               ('Authentication-Results-Original', gw_orig),
                               ('From', 'billing@vendor.example')])
    assert 'GATEWAY_IN_FRONT' not in codes(result)
    assert 'AUTH_NOT_MICROSOFT' not in codes(result)


def test_gateway_on_top_emits_auth_not_microsoft(tmp_path):
    gw_top = 'gateway.example.net; spf=pass; dkim=pass header.d=vendor.example; dmarc=pass'
    result = review(tmp_path, [('Authentication-Results', gw_top), ('Authentication-Results', FAILED_TOP),
                               ('From', 'billing@vendor.example')])
    assert 'AUTH_NOT_MICROSOFT' in codes(result)
    assert 'GATEWAY_IN_FRONT' not in codes(result)


def test_forged_lower_microsoft_header_does_not_flag_gateway(tmp_path):
    result = review(tmp_path, [('Authentication-Results', FAILED_TOP), ('Authentication-Results', LOWER_PASS),
                               ('From', 'billing@vendor.invalid')])
    assert 'GATEWAY_IN_FRONT' not in codes(result)
    assert 'AUTH_NOT_MICROSOFT' not in codes(result)


def test_unicode_idn_sender_is_unknown_and_protected_from_blocking(tmp_path):
    text = (f'Authentication-Results: {FAILED_TOP}\r\n'
            'From: alex@büro.example\r\n'
            'Subject: Check\r\nTo: staff@xn--bro-hoa.example\r\n'
            'Content-Type: text/plain; charset=utf-8\r\n\r\n'
            'See https://büro.example/login and https://sub.büro.example/p\r\n')
    path = tmp_path / 'idn-unicode.eml'
    path.write_bytes(text.encode('utf-8'))
    result = analyzer.inspect_input(path, {}, analyzer.Progress(None), {'org_domains': ['xn--bro-hoa.example']})
    assert message(result)['ownership'] == 'unknown'
    iocs = result['decision']['iocs']
    assert iocs['sender'] == ''
    assert iocs['sender_domain'] == ''
    assert 'xn--bro-hoa.example' not in iocs['domains']
    assert 'büro.example' not in iocs['domains']
    assert all('büro.example' not in u and 'xn--bro-hoa.example' not in u for u in iocs['urls'])


def test_punycode_sender_matching_org_is_internal_and_protected_from_blocking(tmp_path):
    result = review(tmp_path, [('Authentication-Results', FAILED_TOP),
                               ('From', 'alex@xn--bro-hoa.example')],
                    domains=('xn--bro-hoa.example',))
    assert message(result)['ownership'] == 'internal'
    iocs = result['decision']['iocs']
    assert (iocs['sender'], iocs['sender_domain']) == ('', '')


@pytest.mark.parametrize('top, expected', [
    ('spf=pass smtp.mailfrom=vendor.example; dkim=pass header.d=vendor.example', "Microsoft's combined result is missing."),
    ('gateway.example.net; spf=pass; dmarc=pass', 'Results were written by gateway.example.net, not Microsoft 365.'),
])
def test_missing_compauth_claims_another_server_only_when_one_is_named(tmp_path, top, expected):
    result = review(tmp_path, [('Authentication-Results', top), ('From', 'billing@vendor.example')])
    finding = [f for f in result['findings'] if f['code'] == 'AUTH_NOT_MICROSOFT'][0]
    assert finding['detail'] == expected
    assert ('another server' not in finding['title']) and ('not written by' in finding['title']) == ('gateway' in top)


def test_repeated_from_header_is_reported_only_when_repeated(tmp_path):
    one = message(review(tmp_path, [('From', 'a@vendor.invalid')]))
    two = message(review(tmp_path, [('From', 'a@vendor.invalid'), ('From', 'b@other.invalid')]))
    assert 'from_repeated' not in one
    assert two['from_repeated'] is True
