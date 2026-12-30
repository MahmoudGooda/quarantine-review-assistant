"""--check-password: proves (or rejects) the download password without parsing a message or writing a report."""
import json
import random
import subprocess
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
BACKEND = TESTS.parent / 'src' / 'SecurityReview' / 'app' / 'inspect_eml.py'
sys.path[:0] = [str(TESTS), str(BACKEND.parent)]
import make_samples as ms  # noqa: E402

PWD = ms.OUTER_PASSWORD
NAME = '00000000-0000-4000-8000-000000000001.eml'


def check(path, password, folder):
    before = sorted(p.name for p in folder.iterdir())
    secret = json.dumps({'zip_password': password, 'attachment_passwords': []}).encode('ascii') + b'\n'
    run = subprocess.run([sys.executable, '-I', '-B', '-X', 'utf8', str(BACKEND), '--input', str(path), '--check-password',
                          '--secrets-stdin', '--json-out', str(folder / 'r.json'), '--text-out', str(folder / 'r.txt'),
                          '--progress-file', str(folder / 'p.txt')], input=secret, capture_output=True, timeout=120)
    assert run.returncode == 0
    assert run.stderr == b''
    assert sorted(p.name for p in folder.iterdir()) == before, 'the check wrote a file'
    return run.stdout.decode('ascii').strip()


def write(folder, name, data):
    path = folder / name
    path.write_bytes(data)
    return path


@pytest.mark.parametrize('outer', ['zipcrypto', 'aes'])
@pytest.mark.parametrize('password,expected', [(PWD, 'ok'), (ms.WRONG_PASSWORD, 'wrong'), ('', 'wrong')])
def test_encrypted_package(tmp_path, outer, password, expected):
    path = write(tmp_path, 'package.zip', ms.package(ms.case_benign(), outer))
    assert check(path, password, tmp_path) == expected


@pytest.mark.parametrize('name,data', [
    ('message.eml', ms.case_benign()),
    ('plain.zip', ms.zipcrypto_free_zip([(NAME, ms.case_benign())])),
])
def test_nothing_to_unlock(tmp_path, name, data):
    path = write(tmp_path, name, data)
    assert check(path, '', tmp_path) == 'not_needed'
    assert check(path, PWD, tmp_path) == 'not_needed'


def test_locked_zip_that_is_not_a_defender_package_cannot_be_checked(tmp_path):
    path = write(tmp_path, 'other.zip', ms.zipcrypto_zip([('a.txt', b'one'), ('b.txt', b'two')], PWD))
    assert check(path, ms.WRONG_PASSWORD, tmp_path) == 'cannot_check'
    assert check(path, '', tmp_path) == 'cannot_check'


def test_damaged_zip_cannot_be_checked(tmp_path):
    path = write(tmp_path, 'broken.zip', b'PK\x03\x04 not a zip')
    assert check(path, PWD, tmp_path) == 'cannot_check'


def test_large_zipcrypto_entry_is_only_rejected_on_the_header(tmp_path):
    path = write(tmp_path, 'large.zip', ms.zipcrypto_zip([(NAME, random.Random(3).randbytes(11 * 1024 * 1024))], PWD))
    assert check(path, PWD, tmp_path) == 'cannot_check'
    # A wrong password passes the one-byte header check about once in 256, so take one that does not.
    assert 'wrong' in {check(path, f'wrong-{i}', tmp_path) for i in range(2)}


def test_large_aes_entry_is_still_proven(tmp_path):
    path = write(tmp_path, 'large.zip', ms.aes_zip([(NAME, random.Random(3).randbytes(11 * 1024 * 1024))], PWD))
    assert check(path, PWD, tmp_path) == 'ok'
    assert check(path, ms.WRONG_PASSWORD, tmp_path) == 'wrong'


def test_the_password_is_never_printed(tmp_path):
    path = write(tmp_path, 'package.zip', ms.package(ms.case_benign(), 'zipcrypto'))
    for password in (PWD, ms.WRONG_PASSWORD):
        assert password not in check(path, password, tmp_path)


def test_check_parses_no_message(tmp_path, monkeypatch):
    import inspect_eml

    def refuse(*args, **kwargs):
        raise AssertionError('the check must not parse a message')

    monkeypatch.setattr(inspect_eml, 'inspect_message', refuse)
    monkeypatch.setattr(inspect_eml, 'BytesParser', refuse)
    path = write(tmp_path, 'package.zip', ms.package(ms.case_benign(), 'zipcrypto'))
    assert inspect_eml.check_password(path, PWD) == 'ok'
