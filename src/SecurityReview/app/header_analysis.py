"""Message header analysis for the Sandbox analyzer. Pure: text in, values out. Standard library only.

app/HeaderAnalysis.ps1 does the same on the host. Both are tested on tests/vectors/headers: change them together.
Structure is read before RFC 2047 decoding, and only the topmost authentication and antispam headers count.
"""
from __future__ import annotations

import base64
import binascii
import datetime as _dt
import re

MAX_CHARS = 256 * 1024
MAX_FIELDS = 1000
MAX_HOPS = 100

DOMAIN_RE = re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
ADDRESS_RE = re.compile(r'(?:"(?:\\.|[^"\\])*"|[^\s<>"(),;:\\@\[\]]+)@[^\s<>"(),;:\\@\[\]]+')
QUOTED_RE = re.compile(r'"(?:\\.|[^"\\])*"')
WORD_RE = re.compile(r'=\?([^?\s]+)\?([bBqQ])\?([^?\s]*)\?=')
CHARSETS = {'utf-8', 'us-ascii', 'iso-8859-1', 'iso-8859-6', 'iso-8859-15'} | {f'windows-125{n}' for n in range(9)}
HIDDEN_RE = re.compile('[\x00-\x08\x0a-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]')
RECEIVED_IP = re.compile(r'\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{6,})\]')
MONTHS = ('jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec')
DATE_RE = re.compile(r'(?i)^\s*(?:(?:mon|tue|wed|thu|fri|sat|sun),\s*)?(\d{1,2})\s+(' + '|'.join(MONTHS) +
                     r')\s+(\d{4})\s+(\d{2}):(\d{2})(?::(\d{2}))?\s+(?:([+-])(\d{2})(\d{2})|GMT|UTC|UT)(?![\w+-])')
FOREFRONT_KEYS = ('CIP', 'CTRY', 'LANG', 'SCL', 'SRV', 'IPV', 'SFV', 'PTR', 'CAT', 'SFTY', 'DIR', 'H', 'ARC')
MS_MALWARE = {'MALW', 'AMP', 'SAP'}
MS_PHISH = {'HPHSH', 'HPHISH', 'PHSH', 'SPOOF', 'DIMP', 'UIMP', 'GIMP', 'BIMP', 'INTOS'}
MS_SPAM = {'SPM', 'HSPM', 'OSPM'}
_FOLD = str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')
PROBLEM_FLAGS = {'DMARC_FAIL', 'COMPAUTH_FAIL', 'MS_MALWARE', 'MS_PHISH', 'DISPLAY_SPOOF'}
COMPAUTH_REASON_TEXT = {
    '000': 'fail: explicit authentication failed (000)',
    '001': 'fail: implicit authentication failed (001)',
    '002': 'fail: spoofed sender prohibited by organization policy (002)',
    '010': 'fail: DMARC failed for an accepted domain in your organization (010)',
    '100': 'pass: SPF or DKIM passed with aligned domains (100)',
    '101': 'pass: DKIM signed by the From domain (101)',
    '102': 'pass: MAIL FROM and From aligned and SPF passed (102)',
    '103': 'pass: From domain aligns with source IP PTR record (103)',
    '104': 'pass: source IP PTR record aligns with From domain (104)',
    '108': 'pass: DKIM broken by legitimate earlier hops (108)',
    '109': 'pass: no DMARC record, but message would pass (109)',
    '111': 'pass: DMARC error, but SPF or DKIM aligns with From domain (111)',
    '112': 'pass: DMARC DNS lookup timed out (112)',
    '115': 'pass: sent from a Microsoft 365 organization owning the From domain (115)',
    '116': 'pass: From domain MX aligns with connecting IP PTR record (116)',
    '130': 'pass: trusted ARC sealer overrode DMARC failure (130)',
    '201': 'softpass: From domain PTR aligns with connecting IP PTR subnet (201)',
    '202': 'softpass: From domain aligns with connecting IP PTR domain (202)',
    '501': 'none: valid NDR with prior sender-recipient contact (501)',
    '502': 'none: valid NDR for a message sent from your organization (502)',
    '601': 'fail: intra-org spoofing of an accepted domain (601)',
    '701': 'pass: organization has history of legitimate mail from this infrastructure (701)',
    '702': 'pass: organization has history of legitimate mail from this infrastructure (702)',
    '703': 'pass: organization has history of legitimate mail from this infrastructure (703)',
    '704': 'pass: organization has history of legitimate mail from this infrastructure (704)',
    '905': 'none: DMARC not enforced due to complex routing (905)',
}
COMPAUTH_FAMILY_TEXT = {
    '1': 'pass: passed explicit or implicit authentication',
    '2': 'softpass: soft-passed implicit authentication',
    '3': 'none: not checked for composite authentication',
    '4': 'none: bypassed composite authentication',
    '6': 'fail: implicit authentication failed',
    '7': 'pass: passed implicit authentication',
    '9': 'none: bypassed composite authentication',
}


def compauth_reason_text(code: str) -> str:
    """Plain-language compauth reason from Microsoft Learn with the code in brackets."""
    clean = (code or '').strip()
    if not clean:
        return ''
    if clean in COMPAUTH_REASON_TEXT:
        return COMPAUTH_REASON_TEXT[clean]
    if len(clean) == 3 and clean.isdigit() and clean[0] in COMPAUTH_FAMILY_TEXT:
        return f'{COMPAUTH_FAMILY_TEXT[clean[0]]} ({clean})'
    return f'not documented ({clean})'


def detect_gateway(results: list, original_results: list, skip_listed: bool, compauth: str, reason: str) -> tuple[bool, str]:
    """Detect a gateway in front of Microsoft 365 without reading lower headers as auth evidence."""
    gateway_source = ''
    has_lower_gateway = False
    for raw in original_results:
        clean = strip_noise(raw)
        first = clean.split(';')[0].strip()
        if not first:
            continue
        has_lower_gateway = True
        if '=' not in first and not gateway_source:
            gateway_source = first.split()[0]
            break
    if not has_lower_gateway:
        for raw in results[1:]:
            clean = strip_noise(raw)
            first = clean.split(';')[0].strip()
            if first and '=' not in first and not re.search(r'(?i)(?<![^\s;])compauth\s*=', clean):
                has_lower_gateway = True
                gateway_source = first.split()[0]
                break
    in_front = bool(compauth) and not skip_listed and (reason == '905' or has_lower_gateway)
    return in_front, visible(gateway_source)


# ---------------------------------------------------------------- domains
def ascii_lower(value: str) -> str:
    """Only A-Z is folded: some non-ASCII letters (the Kelvin sign) would otherwise lower-case into ASCII ones."""
    return value.translate(_FOLD)


def registrable(domain: str) -> str:
    """Rough registrable-domain guess (no public-suffix list offline)."""
    d = ascii_lower(domain or '').strip('.')
    if re.fullmatch(r'[\d.]+', d) or ':' in d:
        return d  # IP address
    parts = d.split('.')
    if len(parts) <= 2:
        return d
    two_level = {'co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'or', 'ne', 'go', 'ltd', 'plc', 'sch'}
    if parts[-2] in two_level and len(parts[-1]) == 2:
        return '.'.join(parts[-3:])
    return '.'.join(parts[-2:])


def domain_of(addr: str) -> str:
    addr = (addr or '').strip().strip('<>')
    return ascii_lower(addr.rsplit('@', 1)[1]).strip('.> ') if '@' in addr else ''


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def configured_domains(config: dict) -> set[str]:
    """The organization's domains. Any invalid entry makes the whole list unusable, as on the host."""
    values = config.get('org_domains')
    if not isinstance(values, list):
        return set()
    domains = set()
    for value in values:
        domain = value.strip().rstrip('.').lower() if isinstance(value, str) and value.isascii() else ''
        if len(domain) > 253 or not DOMAIN_RE.fullmatch(domain):
            return set()
        if domain != 'example.com':
            domains.add(domain)
    return domains


# ---------------------------------------------------------------- fields
def split_header(text: str) -> tuple[list, bool, bool]:
    """(name, unfolded value) pairs up to the first empty line, plus 'cut' and 'unreadable'."""
    cut = len(text) > MAX_CHARS
    if cut:
        text = text[:MAX_CHARS]
        text = text[:text.rfind('\n') + 1]
    fields = []
    unreadable = False
    open_field = False
    for line in text.split('\n'):
        line = line.rstrip('\r')
        if not line:
            break
        if line[0] in ' \t':
            if open_field:
                fields[-1][1].append(line)
            else:
                unreadable = True
            continue
        match = re.fullmatch(r'([!-9;-~]+):(.*)', line)
        open_field = bool(match)
        if not match:
            unreadable = True
        elif len(fields) >= MAX_FIELDS:
            cut = True
            break
        else:
            fields.append([match[1], [match[2]]])
    return [(name, ''.join(value).strip(' \t')) for name, value in fields], cut, unreadable or not fields


def unfold(value: str) -> str:
    return re.sub(r'\r?\n', '', value).strip(' \t')


# ---------------------------------------------------------------- addresses
def valid_domain(domain: str) -> bool:
    domain = domain.removesuffix('.')
    if len(domain) > 253 or any(not 0 < len(label) <= 63 for label in domain.split('.')):
        return False
    return bool(DOMAIN_RE.fullmatch(ascii_lower(domain).replace('_', '-'))) if domain.isascii() else all(
        not label.startswith('-') and not label.endswith('-')
        for label in domain.split('.'))


def parse_mailboxes(value: str) -> tuple[list, bool]:
    """[(raw display name, address)] of one address field, and whether its structure is broken or a group."""
    segments, buf = [], ''
    quote = angle = group = escaped = False
    depth = 0
    for char in value:
        if escaped:
            escaped = False
            if not depth:
                buf += char
            continue
        if char == '\\' and (quote or depth):
            escaped = True
            if not depth:
                buf += char
            continue
        if quote:
            buf += char
            quote = char != '"'
            continue
        if depth:
            depth += {'(': 1, ')': -1}.get(char, 0)
            continue
        if char == '"':
            quote = True
        elif char == '(':
            depth = 1
            continue
        elif char == '<':
            angle = True
        elif char == '>':
            angle = False
        elif char == ',' and not angle:
            segments.append(buf)
            buf = ''
            continue
        elif char in ':;' and not angle:
            group = True
        buf += char
    segments.append(buf)
    boxes = []
    for segment in segments:
        segment = segment.strip()
        if not segment:
            continue
        masked = QUOTED_RE.sub(lambda m: 'q' * len(m[0]), segment)
        name, address = '', ''
        if '<' not in masked and '>' not in masked:
            address = segment
        elif masked.count('<') == 1 and masked.count('>') == 1 and masked.index('<') < masked.index('>') and masked.endswith('>'):
            name = segment[:masked.index('<')].strip()
            address = segment[masked.index('<') + 1:-1].strip()
        else:
            name = segment
        if len(name) > 1 and name[0] == name[-1] == '"':
            name = re.sub(r'\\(.)', r'\1', name[1:-1])
        boxes.append((name, address if ADDRESS_RE.fullmatch(address) else ''))
    return boxes, bool(quote or depth or angle or group)


def sender_ownership(from_values: list, domains) -> str:
    """internal only for an exact configured domain, with exactly one From header holding exactly one mailbox."""
    if not domains or len(from_values) != 1:
        return 'unknown'
    boxes, broken = parse_mailboxes(unfold(from_values[0]))
    domain = domain_of(boxes[0][1]) if len(boxes) == 1 and not broken else ''
    if not domain or not valid_domain(boxes[0][1].rsplit('@', 1)[-1]):
        return 'unknown'
    if not boxes[0][1].rsplit('@', 1)[1].isascii():
        return 'unknown'   # configured domains are ASCII: a non-ASCII domain is never internal or assumed external
    return 'internal' if domain in domains else 'external'


# ---------------------------------------------------------------- text
def _word(match) -> str:
    charset = match[1].split('*')[0].lower()
    if charset not in CHARSETS:
        return match[0]
    data = match[3]
    if match[2] in 'bB':
        if not re.fullmatch(r'[A-Za-z0-9+/]*={0,2}', data) or len(data.rstrip('=')) % 4 == 1:
            return match[0]
        try:
            raw = base64.b64decode(data.rstrip('=') + '=' * (-len(data.rstrip('=')) % 4))
        except (binascii.Error, ValueError):
            return match[0]
    else:
        out = bytearray()
        index = 0
        while index < len(data):
            char = data[index]
            if char == '=' and re.fullmatch(r'[0-9A-Fa-f]{2}', data[index + 1:index + 3]):
                out.append(int(data[index + 1:index + 3], 16))
                index += 3
                continue
            if ord(char) > 255:
                return match[0]
            out.append(0x20 if char == '_' else ord(char))
            index += 1
        raw = bytes(out)
    try:
        return raw.decode('cp' + charset[8:] if charset.startswith('windows-') else charset)
    except UnicodeDecodeError:
        return match[0]   # never guessed


def decode_words(value: str) -> str:
    out, last, previous_word = [], 0, False
    for match in WORD_RE.finditer(value):
        gap = value[last:match.start()]
        if not (previous_word and not gap.strip()):
            out.append(gap)
        out.append(_word(match))
        last, previous_word = match.end(), True
    out.append(value[last:])
    return ''.join(out)


def visible(value: str) -> str:
    return HIDDEN_RE.sub(lambda m: f'<U+{ord(m[0]):04X}>', value.replace('\t', ' '))


def strip_noise(value: str) -> str:
    """Remove comments (nested) and closed quoted strings, so text inside them is never read as a result."""
    out, depth, index = [], 0, 0
    while index < len(value):
        char = value[index]
        if depth:
            if char == '\\':
                index += 1
            else:
                depth += {'(': 1, ')': -1}.get(char, 0)
        elif char == '"' and (quoted := QUOTED_RE.match(value, index)):
            out.append(' ')
            index = quoted.end()
            continue
        elif char == '(':
            depth = 1
            out.append(' ')
        else:
            out.append(char)
        index += 1
    return ''.join(out)


# ---------------------------------------------------------------- authentication and filtering
AUTH_METHODS = {
    'spf': {'pass', 'fail', 'softfail', 'neutral', 'none', 'temperror', 'permerror'},
    'dkim': {'pass', 'fail', 'none', 'neutral', 'policy', 'temperror', 'permerror'},
    'dmarc': {'pass', 'fail', 'none', 'bestguesspass', 'temperror', 'permerror'},
    'compauth': {'pass', 'fail', 'softpass', 'none'},
    'arc': {'pass', 'fail', 'none'},
}


def authentication(values: list) -> tuple[dict, dict, bool]:
    """Read one raw field. Each property belongs to the method that starts its clause."""
    raw = unfold(values[0]) if values else ''
    clauses = strip_noise(raw).split(';')
    summary, signatures = {}, []
    full = dict.fromkeys(('spf', 'mailfrom', 'dmarc', 'dmarc_action', 'header_from', 'compauth', 'reason', 'arc'), '')
    for clause in clauses:
        method = re.match(r'\s*([a-z]+)\s*=\s*([a-z]+)(?=\s|$)', clause, re.I | re.ASCII)
        if not method:
            continue
        key, value = method[1].lower(), method[2].lower()
        if value not in AUTH_METHODS.get(key, ()) or (key != 'dkim' and key in summary):
            continue
        summary.setdefault(key, value)
        params = {}
        for prop in re.finditer(r'(?<!\S)([\w.]+)\s*=\s*([^\s;]+)', clause[method.end():], re.ASCII):
            params.setdefault(prop[1].lower(), ascii_lower(prop[2]))
        if key == 'dkim':
            signatures.append({'result': value, 'domain': params.get('header.d', '')})
        elif key == 'spf':
            full['mailfrom'] = params.get('smtp.mailfrom', '').strip('<>')
        elif key == 'dmarc':
            summary['dmarc_action'] = params.get('action', '')
            if 'header.from' in params:
                summary['header_from'] = params['header.from']
        elif key == 'compauth' and re.fullmatch('[0-9]{3}', params.get('reason', '')):
            summary['reason'] = params['reason']
    full.update(summary)
    full['dkim'] = signatures
    microsoft = 'compauth' in summary and bool(re.match(r'\s*(?:spf|dkim|dmarc|compauth|arc)\s*=', clauses[0], re.I | re.ASCII))
    return summary, full, microsoft


def parse_auth_results(values: list) -> dict:
    return authentication(values)[0]


def parse_auth_full(values: list) -> dict:
    return authentication(values)[1]


def parse_forefront(value: str) -> dict:
    out = {}
    for part in (value or '').split(';'):
        if ':' in part:
            key, item = part.split(':', 1)
            key = key.strip()
            if key.isascii() and key.upper() in FOREFRONT_KEYS:
                key = key.upper()
                out[key] = item.strip()
    return out


# ---------------------------------------------------------------- delivery path
def parse_date(value: str):
    match = DATE_RE.match(value)
    if not match:
        return None
    day, month, year, hour, minute, second, sign, off_h, off_m = match.groups()
    try:
        stamp = _dt.datetime(int(year), MONTHS.index(month.lower()) + 1, int(day), int(hour), int(minute), int(second or 0))
        if sign:
            offset = _dt.timedelta(hours=int(off_h), minutes=int(off_m))
            stamp = stamp - offset if sign == '+' else stamp + offset
    except (ValueError, OverflowError):
        return None
    return stamp


def delivery_path(received: list) -> list:
    """Hops oldest first. A delay is only given between two neighbouring hops that both carry a readable time."""
    hops, previous = [], None
    for value in reversed(received[:MAX_HOPS]):
        flat = ' '.join(value.split())
        sender = re.search(r'(?i)(?<!\S)from\s+([^\s;]+)', flat)
        server = re.search(r'(?i)(?<!\S)by\s+([^\s;]+)', flat)
        address = RECEIVED_IP.search(flat)
        stamp = parse_date(flat.rsplit(';', 1)[1]) if ';' in flat else None
        delay, skew = None, False
        if stamp and previous:
            delay = int((stamp - previous).total_seconds())
            if delay < 0:
                delay, skew = 0, True
        hops.append({'from': visible(sender[1] if sender else ''), 'by': visible(server[1] if server else ''),
                     'ip': address[1] if address else '', 'timeUtc': stamp.strftime('%Y-%m-%d %H:%M:%S UTC') if stamp else None,
                     'delaySeconds': delay, 'clockSkew': skew})
        previous = stamp
    return hops


# ---------------------------------------------------------------- the whole header
def analyze_header(text: str, org_domains, truncated: bool = False) -> dict:
    fields, cut, unreadable = split_header(text or '')
    cut = cut or bool(truncated)
    values = {}
    for name, value in fields:
        values.setdefault(name.lower(), []).append(value)

    def top(name):
        return values.get(name, [''])[0]

    def first_domain(name):
        boxes = parse_mailboxes(top(name))[0]
        return domain_of(boxes[0][1]) if boxes else ''

    domains = configured_domains({'org_domains': org_domains})
    senders = values.get('from', [])
    boxes, broken = parse_mailboxes(senders[0]) if senders else ([], False)
    raw_name, address = boxes[0] if boxes else ('', '')
    name = decode_words(raw_name)
    from_domain = ascii_lower(address.rpartition('@')[2]).removesuffix('.')
    reply_domain = first_domain('reply-to')

    results = values.get('authentication-results', [])
    auth, _, microsoft = authentication(results)
    clean = strip_noise(results[0]) if results else ''
    first_clause = clean.split(';')[0].strip()
    source = first_clause.split()[0] if first_clause and '=' not in first_clause else ''
    spf, dkim, dmarc, compauth = (auth.get(k, '') for k in ('spf', 'dkim', 'dmarc', 'compauth'))

    filtering = parse_forefront(top('x-forefront-antispam-report'))
    bulk = re.search(r'(?i)(?:^|;)\s*BCL\s*:\s*(\d+)', top('x-microsoft-antispam'))
    if bulk:
        filtering['BCL'] = bulk[1]
    category = filtering.get('CAT', '').upper()
    safety = re.findall(r'9\.\d+', filtering.get('SFTY', ''))

    embedded = re.search(r'[\w.+-]+@([\w-]+\.[\w.-]+)', name)
    lookalike = False
    if from_domain and from_domain not in domains:
        for domain in domains:
            if registrable(from_domain) == registrable(domain):
                continue
            ours, theirs = registrable(domain).split('.')[0], registrable(from_domain).split('.')[0]
            lookalike = lookalike or (len(theirs) <= 63 and len(ours) >= 4 and 0 < levenshtein(theirs, ours) <= 2)

    received = values.get('received', [])
    if len(received) > MAX_HOPS:
        cut = True
    original_results = values.get('authentication-results-original', [])
    skip_listed = any(v.strip() for v in values.get('x-ms-exchange-externaloriginalinternetsender', []))
    reason = auth.get('reason', '')
    gateway_in_front, gateway_source = detect_gateway(results, original_results, skip_listed, compauth if microsoft else '', reason)
    answered = bool(spf or dkim or dmarc or compauth)
    checks = (
        ('DMARC_FAIL', dmarc == 'fail'),
        ('COMPAUTH_FAIL', compauth == 'fail'),
        ('MS_MALWARE', category in MS_MALWARE),
        ('MS_PHISH', category in MS_PHISH or '9.19' in safety or '9.20' in safety),
        ('DISPLAY_SPOOF', bool(embedded and from_domain and registrable(embedded[1].rstrip('.')) != registrable(from_domain))),
        ('SPF_FAIL', spf in ('fail', 'softfail')),
        ('DKIM_FAIL', dkim == 'fail'),
        ('REPLYTO_MISMATCH', bool(reply_domain and from_domain and registrable(reply_domain) != registrable(from_domain))),
        ('LOOKALIKE_SENDER', lookalike),
        ('IDN_SENDER', 'xn--' in from_domain or any(ord(c) > 127 for c in from_domain)),
        ('MS_SPAM', category in MS_SPAM),
        ('MS_BULK', category == 'BULK'),
        ('FIRST_CONTACT', '9.25' in safety),
        ('NO_AUTH', not answered),
        ('AUTH_NOT_MICROSOFT', answered and not microsoft),
        ('GATEWAY_IN_FRONT', gateway_in_front),
        ('FROM_AMBIGUOUS', len(senders) != 1 or len(boxes) != 1 or broken or not address or not valid_domain(address.rsplit('@', 1)[-1])),
        ('HEADER_CUT', cut),
        ('HEADER_UNREADABLE', unreadable),
    )
    flags = [code for code, hit in checks if hit]
    hops = delivery_path(received)
    return {
        'ownership': 'unknown' if cut else sender_ownership(senders, domains),
        'fromHeaders': len(senders), 'fromMailboxes': len(boxes),
        'from': {'address': visible(address), 'domain': visible(from_domain), 'name': visible(name)},
        'subject': visible(decode_words(top('subject'))),
        'replyToDomain': visible(reply_domain),
        'returnPathDomain': visible(first_domain('return-path')),
        'senderDomain': visible(first_domain('sender')),
        'auth': {'spf': spf, 'dkim': dkim, 'dmarc': dmarc, 'dmarcAction': auth.get('dmarc_action', ''), 'compauth': compauth,
                 'reason': reason, 'reasonText': compauth_reason_text(reason), 'arc': auth.get('arc', ''), 'source': visible(source),
                 'microsoft': microsoft, 'gatewaySource': gateway_source, 'skipListed': skip_listed,
                 'otherCopies': max(0, len(results) - 1)},
        'filtering': {key: visible(item) for key, item in filtering.items()},
        'hops': hops, 'hopCount': len(hops),
        'flags': flags,
        'verdict': 'problems' if PROBLEM_FLAGS & set(flags) else ('look_closer' if flags else 'no_flags'),
        'truncated': cut,
    }
