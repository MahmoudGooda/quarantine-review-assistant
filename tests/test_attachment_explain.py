"""Exercise the isolated CLI and the explanation's input limits."""
import hashlib
import json
import runpy

from check_stdlib import violations
from make_samples import build_eml
from test_analyzer import ANALYZER, run_cli


def test_runtime_imports_only_stdlib_and_repo_modules():
    assert not list(violations(ANALYZER.parent.parent))


def test_import_check_rejects_external_modules(tmp_path):
    (tmp_path / 'example.py').write_text('import math, external_module\nfrom other import thing\n', encoding='utf-8')
    assert list(violations(tmp_path)) == ['example.py:1: external_module', 'example.py:2: other']


def write_message(tmp_path, items):
    path = tmp_path / 'attachment-explain.eml'
    path.write_bytes(build_eml('Attachment review', 'Synthetic fixture.', attachments=[
        (name, 'application', 'octet-stream', data) for name, data in items
    ]))
    return path


def test_cli_has_a_bounded_explanation_for_every_attachment(tmp_path):
    data = bytes(range(16)) + b'printable '
    name = 'report\u202e https://example.invalid/"' + 'x' * 150 + '.bin'
    message = write_message(tmp_path, [(name, data), ('same.bin', b'\0first'), ('same.bin', b'\0second')])
    output = tmp_path / 'report.json'
    proc = run_cli(message, '', output, '--password-stdin')
    assert proc.returncode == 0, proc.stderr
    report = json.loads(output.read_bytes())
    explanations = [node.get('explain') for node in report['messages'][0]['children']]
    assert all(explanations)
    explain = explanations[0]
    assert explain['explain_schema'] == 1
    identity = explain['identity']
    assert identity['size'] == len(data)
    assert identity['sha256'] == hashlib.sha256(data).hexdigest()
    assert identity['detected_type'] == 'Unknown binary'
    assert identity['mismatch'] is None
    assert '\\u202e' in identity['name'] and '\u202e' not in identity['name']
    assert 'hxxps://example[.]invalid' in identity['name']
    assert identity['name'].startswith('"') and identity['name'].endswith('…"')
    assert len(identity['name']) <= 120
    assert explain['coverage']['status'] == 'Not parsed'
    assert explain['coverage']['where'].startswith('Message 1 > "report')
    assert explain['limitations']
    assert len(explain['summary']) <= 5
    assert explanations[1]['identity']['sha256'] != explanations[2]['identity']['sha256']
    first_summary = json.dumps(explain['summary'], ensure_ascii=False).encode()
    run_cli(message, '', output, '--password-stdin')
    again = json.loads(output.read_bytes())['messages'][0]['children'][0]['explain']
    assert json.dumps(again['summary'], ensure_ascii=False).encode() == first_summary


def test_deadline_returns_partial_coverage_without_changing_legacy_result(tmp_path):
    path = write_message(tmp_path, [('first.txt', b'First text'), ('second.txt', b'More text')])
    analyzer = runpy.run_path(str(ANALYZER))
    analyze = analyzer['inspect_input']
    progress = analyzer['Progress'](None)
    normal = analyze(path, {}, progress)
    analyze.__globals__['EXPLAIN_SECONDS'] = 0
    expired = analyze(path, {}, progress)
    for key in ('findings', 'urls', 'complete', 'decision'):
        assert expired[key] == normal[key]
    for node in expired['messages'][0]['children']:
        assert node['explain']['coverage']['status'] == 'Partially parsed'
        assert node['explain']['coverage']['reason'] == 'Time budget reached'
