"""Normalize a narrow set of defensive telemetry into one triage queue."""
import hashlib
import json
from datetime import datetime, timezone, timedelta

# Possible ATT&CK associations for review; a log by itself is not proof.
WINDOWS = {
    4625: ('Failed account sign-in', 'Medium', 'T1110'),
    4720: ('New user account created', 'Medium', 'T1136'),
    4728: ('Global group membership changed', 'High', 'T1098'),
    4732: ('Local group membership changed', 'High', 'T1098'),
    4740: ('User account locked out', 'Medium', 'T1110'),
    1102: ('Security audit log cleared', 'Critical', 'T1070.001'),
    4719: ('System audit policy changed', 'High', 'T1562.002'),
    4624: ('Successful account sign-in', 'Low', None),
}


def normalize(row):
    # Also support Elasticsearch search results containing ECS _source records.
    item = row.get('_source', row)
    win = item.get('winlog', {})
    event = item.get('event', {})
    host = item.get('host', {})
    when = item.get('@timestamp') or item.get('timestamp') or item.get('TimeCreated')
    timestamp = datetime.fromisoformat(when)
    if timestamp.tzinfo is None:
        raise ValueError('Missing timezone')
    timestamp = int(timestamp.timestamp())
    if timestamp < 0 or timestamp > 253402300799:
        raise ValueError('Invalid timestamp')
    code = win.get('event_id') or item.get('Id') or event.get('code')
    hostname = (host.get('name') if isinstance(host, dict) else host) or win.get('computer_name') or item.get('MachineName')
    if code and (win or 'Id' in item or event.get('provider') == 'Microsoft-Windows-Security-Auditing'):
        code = int(code)
        if code not in WINDOWS:
            raise ValueError('Unsupported Windows event')
        title, severity, technique = WINDOWS[code]
        source = 'Windows'
        ref = f'Event {code}'
    else:
        alert = item.get('alert') or item.get('suricata', {}).get('eve', {}).get('alert', {})
        title = alert.get('signature') or item.get('rule', {}).get('name')
        if not title or not isinstance(title, str):
            raise ValueError('Missing signature')
        source = 'Security Onion'
        severity = {1: 'High', 2: 'Medium', 3: 'Low', 4: 'Low'}.get(int(alert.get('severity', 2)))
        if not severity:
            raise ValueError('Unexpected priority')
        ref = str(alert.get('signature_id') or item.get('rule', {}).get('id') or 'IDS')
        technique = None
        hostname = item.get('dest_ip') or item.get('destination', {}).get('ip') or hostname
    if not isinstance(hostname, str) or not hostname.strip():
        raise ValueError('Missing host')
    key = hashlib.sha256(json.dumps(item, sort_keys=True).encode()).hexdigest()
    return (key, timestamp, source, title[:180], severity, hostname[:128], ref[:64], technique)


def fixtures():
    now = datetime.now(timezone.utc)
    types = [1102, 'Unexpected outbound connection', 4728, 4740, 'DNS policy alert', 4625, 4720,
             4624, 4719, 4732, 'Unusual TLS certificate', 4625, 4740, 4624, 'Network policy violation']
    hosts = ['DC-01', 'WS-04', 'DC-01', 'WS-02', 'WS-05', 'WS-01', 'DC-01']
    counts = [2, 1, 3, 2, 3, 1, 2, 3, 4, 2, 1, 2]
    index = 0
    for hour, count in enumerate(counts):
        for n in range(count):
            stamp = (now - timedelta(hours=hour, minutes=3+n*9)).isoformat()
            kind = types[index % len(types)]
            host = hosts[index % len(hosts)]
            row = {'@timestamp': stamp, 'host': {'name': host}}
            if isinstance(kind, int):
                row['winlog'] = {'event_id': kind}
            else:
                row['alert'] = {'signature': kind, 'severity': 1 + index % 3, 'signature_id': 4000+types.index(kind)}
            yield normalize(row)
            index += 1
