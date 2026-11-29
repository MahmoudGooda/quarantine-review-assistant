"""Decision regressions using synthetic, standalone messages."""
from email.message import EmailMessage
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/SecurityReview/app'))
import inspect_eml as analyzer


@pytest.fixture
def review(tmp_path):
    def build(case, domains=('office.example',), action='oreject'):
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
        dest = 'offixe.invalid' if case == 'c' else domain
        label = 'https://office.example/document' if passed else 'Open document'
        form = '<form><input type="password"></form>' if case in ('b', 'e') else ''
        html = 'Meeting minutes' if case == 'd' else f'Fax <a href="https://{dest}/document">{label}</a>{form}'
        msg.set_content(html, subtype='html')
        path = tmp_path / 'synthetic.eml'
        path.write_bytes(msg.as_bytes())
        return analyzer.inspect_input(path, {}, analyzer.Progress(None), {'org_domains': list(domains)})
    return build


def test_authenticated_deceptive_form_stays_delete_high(review):
    decision = review('e')['decision']
    assert (decision['outcome'], decision['confidence']) == ('DELETE', 'High')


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
