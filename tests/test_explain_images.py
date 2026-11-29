import io
import json
import struct
import zipfile
import zlib
from email.message import EmailMessage

import pytest

from test_analyzer import run_cli


def chunk(tag, payload):
    return struct.pack('>I', len(payload)) + tag + payload + struct.pack('>I', zlib.crc32(tag + payload))


def png(*metadata):
    # Uncompressed DEFLATE preserves these synthetic pixel values in IDAT.
    pixels = b'\0\xff.aZ pixel.invalid'
    header = struct.pack('>IIBBBBB', len(pixels) - 1, 1, 8, 0, 0, 0, 0)
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', header) + b''.join(metadata)
            + chunk(b'IDAT', zlib.compress(pixels, 0)) + chunk(b'IEND', b''))


def explain(tmp_path, data, subtype='png', name='image001.png'):
    msg = EmailMessage()
    msg.set_content('Synthetic fixture')
    msg.add_attachment(data, maintype='image', subtype=subtype, filename=name, disposition='inline')
    path = tmp_path / 'fixture.eml'
    path.write_bytes(msg.as_bytes())
    output = tmp_path / 'report.json'
    proc = run_cli(path, '', output, '--password-stdin')
    assert proc.returncode in (0, 3), proc.stderr
    return json.loads(output.read_bytes())['messages'][0]['children'][0]['explain']


def test_pixel_data_is_never_address_evidence(tmp_path):
    report = explain(tmp_path, png())
    assert 'ATTACHMENT_DOMAIN' not in {r['id'] for r in report['indicators']}
    assert report['coverage']['status'] == 'Parsed'


def test_inline_identity_and_location(tmp_path):
    report = explain(tmp_path, png())
    assert report['identity']['name'] == '"image001.png"'
    assert report['coverage']['where'] == 'Message 1 > "image001.png"'
    assert 'image001[.]png' not in json.dumps(report)


def test_info_only_summary(tmp_path):
    report = explain(tmp_path, png())
    assert [r['sentence'] for r in report['summary']] == [
        'No strong indicators found. This is not a safe verdict.', report['coverage']['reason']]


@pytest.mark.parametrize('tag', [b'tEXt', b'zTXt', b'iTXt'])
def test_png_metadata_addresses(tmp_path, tag):
    value = b'https://example.invalid/x'
    payload = {b'tEXt': value, b'zTXt': b'\0' + zlib.compress(value),
               b'iTXt': b'\1\0\0\0' + zlib.compress(value)}[tag]
    report = explain(tmp_path, png(chunk(tag, b'note\0' + payload)))
    urls = [r for r in report['indicators'] if r['id'] == 'ATTACHMENT_URL']
    assert [r['evidence'] for r in urls] == ['"hxxps://example[.]invalid/x"']
    assert report['coverage']['status'] == 'Parsed'


@pytest.mark.parametrize(('subtype', 'image'), [
    ('png', png()), ('jpeg', bytes.fromhex('ffd8 fffe 0004 ffd9 ffd9')),
    ('gif', bytes.fromhex('474946383961 01000100 000000 21fe013b00 3b'))])
def test_trailer_child_and_truncation(tmp_path, subtype, image):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as archive:
        archive.writestr('note.txt', 'Synthetic')
    report = explain(tmp_path, image + buf.getvalue(), subtype, 'fixture.' + subtype)
    row, = [r for r in report['indicators'] if r['id'] == 'IMAGE_TRAILING_DATA']
    assert row['severity'] == 'Medium' and row['offset'] == len(image)
    assert str(len(buf.getvalue())) in row['evidence']
    assert report['children'][0]['explain']['identity']['detected_type'].startswith('ZIP')
    cut = explain(tmp_path, image[:-1], subtype, 'fixture.' + subtype)
    assert cut['coverage']['status'] == 'Partially parsed'


def test_corrupt_png_crc(tmp_path):
    image = png()
    report = explain(tmp_path, image[:-1] + bytes([image[-1] ^ 1]))
    assert report['coverage']['status'] == 'Partially parsed'

def test_generic_binary_addresses_reject_filename_suffixes_and_short_names(tmp_path):
    data = (b'\x01\0\xff.pr\xf1 \xfe.\xd0\xf1 a.co report.docx source.js tool.exe entry.zip '
            b'asset.xn--abc invalid.abcdefghijklmnopqrstuvwxy good.example https://unit.zip/x\0\xff')
    report = explain(tmp_path, data, 'octet-stream', 'fixture.bin')
    domains = {r['evidence'] for r in report['indicators'] if r['id'] == 'ATTACHMENT_DOMAIN'}
    assert domains == {'"good[.]example"', '"unit[.]zip"'}
    assert [r['evidence'] for r in report['indicators'] if r['id'] == 'ATTACHMENT_URL'] == ['"hxxps://unit[.]zip/x"']


def test_png_decompression_limit(tmp_path):
    compressed = zlib.compress(b'A' * (7 * 1024 * 1024))
    report = explain(tmp_path, png(chunk(b'zTXt', b'note\0\0' + compressed)))
    assert report['coverage']['status'] == 'Partially parsed'
    assert 'limit' in report['coverage']['reason'].lower()

def test_saved_explanation_section_order_and_info_placement(tmp_path):
    report = explain(tmp_path, png())
    text = report['text']
    headings = ['"image001.png"', 'What this means', 'Observations', 'What QRA could not check', 'Technical details', 'Identity']
    positions = [text.index(heading) for heading in headings]
    assert positions == sorted(positions)
    assert text.index('PNG_DIMENSIONS') > positions[-2]
