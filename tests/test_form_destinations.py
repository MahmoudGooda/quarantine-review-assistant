"""Where a password form really sends: synthetic fixtures that follow browser submission rules."""
from email.message import EmailMessage
from pathlib import Path
import sys
import time

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/SecurityReview/app'))
import inspect_eml as analyzer

PASSWORD = '<input type="password">'
A, B = 'https://first.invalid/a', 'https://second.invalid/b'


def form(inner, action=None, attrs=''):
    action_attr = '' if action is None else f' action="{action}"'
    return f'<form{action_attr}{attrs}>{inner}</form>'


def button(formaction=None, attrs=''):
    target = '' if formaction is None else f' formaction="{formaction}"'
    return f'<button{target}{attrs}>Go</button>'


@pytest.fixture
def review(tmp_path):
    def build(html, attached=False, text='Hello'):
        msg = EmailMessage()
        msg['From'] = 'dispatch@vendor.invalid'
        msg['To'] = 'staff@office.example'
        msg['Subject'] = 'Delivery'
        if attached:
            msg.set_content(text)
            msg.add_attachment(html.encode(), maintype='text', subtype='html', filename='page.html')
        else:
            msg.set_content(f'<p>{text}</p>{html}', subtype='html')
        path = tmp_path / 'synthetic.eml'
        path.write_bytes(msg.as_bytes())
        return analyzer.inspect_input(path, {}, analyzer.Progress(None), {'org_domains': ['office.example']})
    return build


def targets(report):
    return sorted(report['decision']['iocs']['urls'])


def listed(report):
    return {u['url']: u['sources'] for u in report['urls']}


def codes(report):
    return {f['code'] for f in report['findings']}


def finding(report, code):
    return next(f for f in report['findings'] if f['code'] == code)


def defanged(*urls):
    return sorted(analyzer.defang(u) for u in urls)


# name: (html, urls listed, block candidates, FORM_ACTION_OVERRIDE expected)
CASES = {
    'formaction only': (form(PASSWORD + button(B)), [B], [B], False),
    'decoy action and formaction': (form(PASSWORD + button(B), A), [A, B], [B], True),
    'two buttons, one without formaction': (form(PASSWORD + button() + button(B), A), [A, B], [A, B], True),
    'button outside the form': (button(B, ' form="f"') + form(PASSWORD, A, ' id="f"'), [A, B], [B], True),
    'type=button is ignored': (form(PASSWORD + button(B, ' type="button"'), A), [A], [A], False),
    'type=reset is ignored': (form(PASSWORD + button(B, ' type="reset"'), A), [A], [A], False),
    'input submit': (form(PASSWORD + f'<input type="submit" formaction="{B}">', A), [A, B], [B], True),
    'input image': (form(PASSWORD + f'<input type="image" formaction="{B}">', A), [A, B], [B], True),
    'invalid button type submits': (form(PASSWORD + button(B, ' type="bogus"'), A), [A, B], [B], True),
    'no submit control': (form(PASSWORD, A), [A], [A], False),
    'base and relative action': ('<base href="https://base.invalid/dir/">' + form(PASSWORD, 'steal'),
                                 ['https://base.invalid/dir/steal'], ['https://base.invalid/dir/steal'], False),
    'base and relative formaction': (form(PASSWORD + button('steal')) + '<base href="https://base.invalid/">',
                                     ['https://base.invalid/steal'], ['https://base.invalid/steal'], False),
    'first base wins': ('<base href="https://base.invalid/"><base href="https://other.invalid/">' + form(PASSWORD, 'x'),
                        ['https://base.invalid/x'], ['https://base.invalid/x'], False),
    'repeated action keeps the first': (f'<form action="{A}" action="{B}">{PASSWORD}</form>', [A], [A], False),
    'repeated formaction keeps the first': (form(PASSWORD + f'<button formaction="{B}" formaction="{A}">Go</button>'),
                                            [B], [B], False),
    'self-closing form stays open': (f'<form action="{A}" />{PASSWORD}', [A], [A], False),
    'nested form is ignored':(f'<form action="{A}"><form action="{B}">{PASSWORD}</form>', [A], [A], False),
    'disabled button is listed but does not submit': (form(PASSWORD + button(B, ' disabled'), A), [A, B], [A], False),
    'disabled button does not keep the action effective': (
        form(PASSWORD + button(attrs=' disabled') + button(B), A), [A, B], [B], True),
    'same host override': (form(PASSWORD + button('https://first.invalid/other'), A),
                           [A, 'https://first.invalid/other'], ['https://first.invalid/other'], False),
    'form without password': (form('<input type="text">' + button(B), A), [A, B], [], False),
}


@pytest.mark.parametrize('attached', [False, True], ids=['body', 'attachment'])
@pytest.mark.parametrize('name', CASES)
def test_destinations(review, name, attached):
    html, urls, candidates, override = CASES[name]
    report = review(html, attached)
    assert sorted(listed(report)) == sorted(urls)
    assert targets(report) == defanged(*candidates)
    assert ('FORM_ACTION_OVERRIDE' in codes(report)) == override


def test_source_labels(review):
    sources = listed(review(form(PASSWORD + button(B) + f'<input type="submit" formaction="{B}/c">', A)))
    assert sources[A] == ['message body (form action, overridden)']
    assert sources[B] == ['message body (button formaction)']
    assert sources[B + '/c'] == ['message body (input formaction)']


def test_override_indicator(review):
    f = finding(review(form(PASSWORD + button(B), A)), 'FORM_ACTION_OVERRIDE')
    assert (f['severity'], f['attack']) == ('medium', 'T1598.003')
    assert 'formaction' in f['detail'] and 'action' in f['detail']
    assert '.invalid' not in f['title'] + f['detail']


def test_override_reaches_the_attachment_explanation(review):
    report = review(form(PASSWORD + button(B), A), attached=True)
    explain = report['messages'][0]['children'][0]['explain']
    assert 'FORM_ACTION_OVERRIDE' in str(explain)


@pytest.mark.parametrize('html', [
    form(PASSWORD, 'steal'),
    form(PASSWORD + button('')),
    form(PASSWORD + button(''), A),
    '<base href="ftp://base.invalid/">' + form(PASSWORD, 'steal'),
    '<base href="relative/"><base href="https://base.invalid/">' + form(PASSWORD, 'steal'),
])
def test_unresolved_destination_is_reported(review, html):
    report = review(html)
    assert 'could not be resolved to a host' in finding(report, 'CRED_FORM')['detail']
    assert not targets(report)


def test_resolved_destination_has_no_unresolved_note(review):
    for html in (form(PASSWORD), form(PASSWORD, A)):
        assert 'could not be resolved' not in finding(review(html), 'CRED_FORM')['detail']


@pytest.mark.parametrize('rated', ['https://192.0.2.7/a', 'https://offixe.invalid/a'])
def test_overridden_action_keeps_its_existing_rules(review, rated):
    assert analyzer.defang(rated) in targets(review(form(PASSWORD + button(B), rated)))


@pytest.mark.parametrize('attached', [False, True], ids=['body', 'attachment'])
def test_lookalike_form_destinations_are_checked(review, attached):
    for html in (form(PASSWORD, 'https://offixe.invalid/a'), form(PASSWORD + button('https://offixe.invalid/a'))):
        assert 'LOOKALIKE_LINK' in codes(review(html, attached))


def test_homoglyph_form_destination_is_checked(review):
    assert 'HOMOGLYPH' in codes(review(form(PASSWORD, 'https://оffice.invalid/a')))


def test_form_checks_respect_organization_and_shared_hosting_protection(review):
    own = review(form(PASSWORD + button('https://mail.office.example/a')))
    assert 'LOOKALIKE_LINK' not in codes(own) and 'CRED_FORM' in codes(own)
    iocs = own['decision']['iocs']
    assert not any(iocs[key] for key in ('urls', 'domains', 'not_blocked'))
    shared = review(form(PASSWORD + button('https://tenant.web.app/a')))['decision']['iocs']
    assert shared['domains'] == ['tenant.web.app']


@pytest.mark.parametrize('wording', ['Verify your password to keep your account', 'Please review and sign the shared document'])
def test_form_destinations_do_not_feed_lure_indicators(review, wording):
    report = review(form(PASSWORD + button('https://offixe.invalid/a'), A), text=wording)
    assert not {'CRED_LURE', 'DOC_LURE'} & codes(report)


def test_many_forms_stay_linear():
    parser = analyzer._LinkParser()
    parser.feed(f'<form>{PASSWORD}<button>Go</button></form>' * 5000)
    started = time.perf_counter()
    analyzer.form_destinations(parser)
    assert time.perf_counter() - started < 1
