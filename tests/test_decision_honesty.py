"""Decision regressions using synthetic, standalone messages."""
from email.message import EmailMessage
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/SecurityReview/app'))
import inspect_eml as analyzer


@pytest.fixture
def review(tmp_path):
    def build(case, domains=('office.example',), action='oreject', destination=None):
        internal = case in ('a', 'b', 'c')
        domain = 'office.example' if internal else 'vendor.invalid'
        passed = case == 'e'
        msg = EmailMessage()
        msg['From'] = 'dispatch@' + domain
        msg['To'] = 'staff@office.example, team@office.example, archive@' + domain
        msg['Cc'] = 'support@office.example'
        msg['Authentication-Results'] = ('dkim=pass; dmarc=pass; compauth=pass' if passed else
            f'dkim=fail; dmarc=fail action={action}; compauth=fail reason=000')
        if case != 'd' and not passed:
            msg['X-Forefront-Antispam-Report'] = 'CAT:SPOOF;SCL:9;'
        msg['Subject'] = 'Delivery'
        dest = destination or ('offixe.invalid' if case == 'c' else domain)
        label = 'https://office.example/document' if passed else 'Open document'
        action_host = 'collect.invalid' if case == 'b' else dest
        form = f'<form action="https://{action_host}/document"><input type="password"></form>' if case in ('b', 'e') else ''
        html = 'Meeting minutes' if case == 'd' else f'Fax <a href="https://{dest}/document">{label}</a>{form}'
        msg.set_content(html, subtype='html')
        path = tmp_path / 'synthetic.eml'
        path.write_bytes(msg.as_bytes())
        return analyzer.inspect_input(path, {}, analyzer.Progress(None), {'org_domains': list(domains)})
    return build


def test_authenticated_deceptive_form_stays_delete_high(review):
    decision = review('e')['decision']
    assert (decision['outcome'], decision['confidence']) == ('DELETE', 'High')


@pytest.mark.parametrize('case,destination', [('a', ''), ('b', 'collect.invalid'), ('c', 'offixe.invalid')])
def test_only_external_destinations_offered(review, case, destination):
    iocs = review(case)['decision']['iocs']
    assert not iocs['sender'] and not iocs['sender_domain']
    assert iocs['domains'] == ([destination] if destination else [])
    assert iocs['urls'] == ([analyzer.defang(f'https://{destination}/document')] if destination else [])


@pytest.mark.parametrize('case,domains', [('0', ['office.example']), ('0', []), ('d', ['office.example'])])
def test_verify_withholds_sender(review, case, domains):
    iocs = review(case, domains)['decision']['iocs']
    assert (iocs['sender'], iocs['sender_domain']) == ('', '')


def test_risky_url_and_form_under_protected_domain_remain_evidence_only(review):
    result = review('e', ['vendor.invalid'], destination='portal.vendor.invalid')
    assert result['assessment']['suspicious_links'] > 0
    assert result['decision']['outcome'] == 'DELETE'
    iocs = result['decision']['iocs']
    assert not any(iocs[key] for key in ('sender', 'sender_domain', 'domains', 'urls', 'not_blocked'))


@pytest.mark.parametrize('host,expected', [
    ('Office.Example.', ''), ('mail.office.example', ''), ('otheroffice.example', 'otheroffice.example'),
    ('external.shared.example', 'external.shared.example'), ('shared.example', ''),
])
def test_block_domain_protection(host, expected):
    assert analyzer.block_domain(host, {'office.example', 'tenant.shared.example'}) == expected


@pytest.mark.parametrize('case,domains,internal,unknown', [
    ('0', ['office.example'], False, False),
    ('0', [], False, True),
    ('0', ['example.com'], False, True),
    ('a', ['office.example'], True, False),
    ('b', ['office.example'], True, False),
    ('c', ['office.example'], True, False),
    ('d', ['office.example'], False, False),
    ('e', ['office.example'], False, False),
])
def test_ownership(review, case, domains, internal, unknown):
    findings = {f['code']: f for f in review(case, domains)['findings']}
    assert ('INTERNAL_SPOOF' in findings) == internal
    assert ('ORG_OWNERSHIP_UNKNOWN' in findings) == unknown
    if internal:
        assert findings['INTERNAL_SPOOF']['severity'] == 'high'
    if unknown:
        assert findings['ORG_OWNERSHIP_UNKNOWN']['severity'] == 'medium'


@pytest.mark.parametrize('case,domains,outcome,confidence,category', [
    ('0', ['office.example'], 'VERIFY', 'Medium', 'Unauthenticated external sender + document lure'),
    ('0', [], 'VERIFY', 'Medium', 'Unauthenticated sender (organization ownership unknown) + document lure'),
    ('a', ['office.example'], 'VERIFY', 'Medium', 'Spoofed internal sender + document lure'),
    ('b', ['office.example'], 'DELETE', 'High', 'Credential phishing (password form)'),
    ('c', ['office.example'], 'DELETE', 'High', 'Credential phishing (lookalike link)'),
    ('d', ['office.example'], 'VERIFY', 'Medium', 'Unauthenticated external sender'),
    ('e', ['office.example'], 'DELETE', 'High', 'Credential phishing (password form and deceptive link)'),
])
def test_decisions(review, case, domains, outcome, confidence, category):
    report = review(case, domains)
    d = report['decision']
    assert (d['outcome'], d['confidence'], d['message_type']) == (outcome, confidence, category)
    if case in ('0', 'a'):
        card = {row['id']: row for row in d['scorecard']}
        assert card['links']['status'] == 'green'
        assert card['links']['answer'] == 'No inspected link was rated risky.'
        assert card['ask']['answer'] == 'Document-sharing wording accompanies a body link.'
        assert report['assessment']['headline'] == d['summary'] == card['links']['answer'] + ' ' + card['ask']['answer']
    if outcome == 'VERIFY':
        assert d['auth_only'] and not d['spoof_pair']
        assert 'RELEASE_SPOOF' not in d['steps']
        assert d['if_all_yes'] == 'Release this confirmed message only.'
        text = analyzer.render_text(report)
        assert d['why'] in text and d['possible_cause'] in text


@pytest.mark.parametrize('values,expected', [
    (['dmarc=fail; compauth=fail reason=000'], ''),
    (['dmarc=fail; compauth=fail action=reject'], ''),
    (['dmarc=fail', 'dmarc=pass action=reject'], ''),
    (['dmarc=fail (action=reject); compauth=fail'], ''),
    (['dmarc=fail action=pct.quarantine; compauth=fail'], 'pct.quarantine'),
])
def test_clause_bound_action(values, expected):
    assert analyzer.parse_auth_results(values).get('dmarc_action', '') == expected
    assert analyzer.parse_auth_full(values)['dmarc_action'] == expected


def test_reason_only_severity(review):
    f = next(x for x in review('0', action='none')['findings'] if x['code'] == 'DMARC_FAIL')
    assert f['severity'] == 'medium'
    assert 'explicit DMARC enforcement action' in f['detail']


def test_overlap_provenance(review):
    f = next(x for x in review('0', [])['findings'] if x['code'] == 'ORG_OWNERSHIP_UNKNOWN')
    assert 'To occurrence 1, mailbox 3 (exact domain)' in f['detail']
    assert '@' not in f['detail']


@pytest.mark.parametrize('sender,domains,code,severity', [
    ('mail.office.example', ['office.example'], None, None),
    ('mail.office.example', ['office.example', 'mail.office.example'], 'INTERNAL_SPOOF', 'high'),
    ('office.example', [], 'ORG_OWNERSHIP_UNKNOWN', 'medium'),
])
def test_enforced_failure_without_composite_result(sender, domains, code, severity):
    msg = EmailMessage()
    msg['From'] = 'service@' + sender
    msg['To'] = 'customer@other.invalid'
    msg['Cc'] = 'team@office.example'
    msg['Authentication-Results'] = 'dmarc=fail action=reject'
    report = analyzer.Report()
    analyzer.analyze_headers(report, msg, 'Message 1', {'config': {'org_domains': domains}})
    matches = [f for f in report.findings if f['code'] in ('INTERNAL_SPOOF', 'ORG_OWNERSHIP_UNKNOWN')]
    assert [(f['code'], f['severity']) for f in matches] == ([(code, severity)] if code else [])
