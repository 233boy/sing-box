"""Run via bash tests/anyreality.sh only."""
import json
import os
from pathlib import Path
import re
import subprocess as sp
from urllib.parse import urlsplit, unquote, parse_qs

from loopback import exercise

BASE = Path('/etc/sing-box')
CORE = str(BASE / 'bin/sing-box')
CONF = BASE / 'conf'
assert Path.cwd() == Path('/work') and not CONF.exists()
assert [l.split()[0] for l in sp.check_output(['ip', '-br', 'link']).splitlines()] == [b'lo']
CONF.mkdir()
print(sp.check_output([CORE, 'version'], text=True).splitlines()[0], '(loopback only)')


def cli(*args, data='', fail=False, ip='127.0.0.1'):
    # Exercise the installed entry point; don't start a service manager in the namespace.
    entry = 'systemctl(){ :; }; pgrep(){ echo 1; }; sleep(){ :; }; . /etc/sing-box/sh/sing-box.sh'
    p = sp.run(['bash', '-c', entry, 'sb', *map(str, args)], input=data, text=True,
               capture_output=True, env=dict(os.environ, ip=ip), timeout=5)
    if (p.returncode != 0) != fail or (p.stderr and not data and not (fail and args[0] == 'client')):
        raise AssertionError((args[:2], p.returncode, p.stderr[:450], p.stdout[:240]))
    return re.sub(r'\033\[[0-9;]*m', '', p.stdout).strip()


def check(config):
    sp.run([CORE, 'check', '-c', 'stdin'], input=json.dumps(config), text=True, check=True)


server = json.loads(cli('gen', 'anyreality', 18443, 'auto', 'probe.test'))
check(server)
inbound = server['inbounds'][0]
assert inbound['type'] == 'anytls' and inbound['listen_port'] == 18443
assert re.fullmatch('[0-9a-f]{48}', inbound['users'][0]['password'])
assert set(inbound['users'][0]) == {'password'}
assert inbound['padding_scheme'] == ['stop=8', '0=30-30', '1=100-400',
    '2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000',
    '3=9-9,500-1000', '4=500-1000', '5=500-1000', '6=500-1000', '7=500-1000']
tls = inbound['tls']
assert set(tls) == {'enabled', 'server_name', 'reality'} and tls['enabled']
assert tls['server_name'] == 'probe.test' and tls['reality']['enabled']
assert tls['reality']['handshake'] == {'server': 'probe.test', 'server_port': 443}
assert re.fullmatch('[0-9a-f]{16}', tls['reality']['short_id'][0])
assert re.fullmatch('public_key_[A-Za-z0-9_-]{43}', server['outbounds'][1]['tag'])
assert not list(CONF.iterdir()) and not list((BASE / 'bin').glob('tls.*'))
print('PASS: gen, padding, automatic credentials, core check, no files')

def uri(output):
    return re.search(r'anytls://\S+', output)[0]


secret = 'test' + '@:/#+%' + 'case'
sid = '0011223344556677'
name = 'AnyTLS-REALITY-18443.json'
added = cli('add', 'AnyTLS-REALITY', 18443, secret, 'probe.test', sid)
assert 'Short ID' in added and sid in added
saved = json.loads((CONF / name).read_text())
check(saved)
pub = saved['outbounds'][1]['tag'].removeprefix('public_key_')
private = saved['inbounds'][0]['tls']['reality']['private_key']
link = uri(added)
parsed = urlsplit(link)
assert unquote(parsed.username) == secret and parsed.hostname == '127.0.0.1' and parsed.port == 18443
assert parse_qs(parsed.query) == dict(security=['reality'], sni=['probe.test'],
    fp=['chrome'], pbk=[pub], sid=[sid], type=['tcp'])
assert link == uri(cli('url', name)) == uri(cli('info', name)) == uri(cli('qr', name))
assert private not in added and private not in link and 'insecure' not in added.lower()
assert urlsplit(uri(cli('url', name, ip='::1'))).hostname == '::1'
assert (CONF / name).stat().st_mode & 0o077 == 0
print('PASS: add, info, URL and QR round-trip including IPv6 and escaped credentials')

client = json.loads(cli('client', name))
check(client)
out = client['outbounds'][0]
assert out['type'] == 'anytls' and out['server'] == '127.0.0.1' and out['server_port'] == 18443
assert out['password'] == secret and private not in json.dumps(client)
assert out['idle_session_check_interval'] == out['idle_session_timeout'] == '30s'
assert out['min_idle_session'] == 5
assert out['tls'] == dict(enabled=True, insecure=False, disable_sni=False, server_name='probe.test',
    utls=dict(enabled=True, fingerprint='chrome'), reality=dict(enabled=True, public_key=pub, short_id=sid))
assert json.loads(cli('client', name, ip='::1'))['outbounds'][0]['server'] == '::1'
print('PASS: client JSON, uTLS, REALITY, session settings and IPv6')

# Edits must not rotate unrelated fields or fall back to plain AnyTLS.
cli('port', name, 14440)
newname = 'AnyTLS-REALITY-14440.json'
assert not (CONF / name).exists() and (CONF / newname).is_file()
assert uri(cli('url', newname)) == link.replace(':18443?', ':14440?')
cli('sni', newname, 'new.test')
assert uri(cli('url', newname)) == link.replace(':18443?', ':14440?').replace('probe.test', 'new.test')
cli('passwd', newname, 'auto')
renewed = json.loads(cli('client', newname))['outbounds'][0]
assert re.fullmatch('[0-9a-f]{48}', renewed['password']) and renewed['tls']['reality']['short_id'] == sid
assert renewed['tls']['reality']['public_key'] == pub
cli('key', newname, 'auto')
rotated = json.loads(cli('client', newname))['outbounds'][0]
assert rotated['tls']['reality']['public_key'] != pub and rotated['password'] == renewed['password']
assert rotated['tls']['reality']['short_id'] == sid
cli('fix', newname)
assert json.loads(cli('client', newname))['outbounds'][0] == rotated
print('PASS: port, SNI, password, key rotation and fix preserve other fields')

exercise(CORE, saved, client)

# Nothing should destroy the existing file on bad input.
original = (CONF / newname).read_bytes()
for args in [('full', newname, 'auto', 'auto', 'probe.test', 'f00'),
             ('sni', newname, 'bad/name'), ('key', newname, 'broken', 'also-broken')]:
    cli(*args, fail=True)
    assert (CONF / newname).read_bytes() == original
for invalid in ['zz', 'f1' * 9, 'abc']:
    cli('gen', 'anyreality', 18443, 'auto', 'probe.test', invalid, fail=True)
cli('gen', 'anyreality', 65536, fail=True)
print('PASS: invalid inputs fail without replacing a working node')

cli('sid', newname, '0123abcd')
updated = json.loads(cli('client', newname))['outbounds'][0]
assert updated['tls']['reality']['short_id'] == '0123abcd'
cli('sid', newname, 'auto')
assert re.fullmatch('[0-9a-f]{16}', json.loads(cli('client', newname))['outbounds'][0]['tls']['reality']['short_id'])
print('PASS: manual and automatic Short ID changes')

cli('key', newname, private, pub)
assert json.loads(cli('client', newname))['outbounds'][0]['tls']['reality']['public_key'] == pub
special = 'quoted ' + '// ?*' + '\\"'
cli('passwd', newname, special)
assert json.loads(cli('client', newname))['outbounds'][0]['password'] == special
assert unquote(urlsplit(uri(cli('url', newname))).username) == special
print('PASS: explicit key pair, quoted arguments, //, wildcard and whitespace')

# Check coexistence in the script's real -c + -C layout and the two adjacent protocols.
cli('add', 'anytls', 14441)
assert 'allowInsecure=1' in cli('url', 'AnyTLS-14441.json')
acme = json.loads(cli('gen', 'anytls', 14442, 'auto', 'acme.test').split('\n', 1)[1])
acme_tls = acme['inbounds'][0]['tls']
assert 'reality' not in acme_tls and ('acme' in acme_tls or 'certificate_provider' in acme_tls)
cli('add', 'reality', 14443, 'auto', 'probe.test')
vless = cli('url', 'VLESS-REALITY-14443.json')
assert 'vless://' in vless and 'flow=xtls-rprx-vision' in vless and 'security=reality' in vless
cli('add', 'anyreality', 14444)
other = json.loads(cli('client', 'AnyTLS-REALITY-14444.json'))['outbounds'][0]
assert re.fullmatch('[0-9a-f]{48}', other['password'])
assert other['tls']['reality']['public_key'] != pub
base_config = BASE / 'config.json'
base_config.write_text(json.dumps({'outbounds': [{'type': 'direct', 'tag': 'direct'}]}))
sp.run([CORE, 'check', '-c', str(base_config), '-C', str(CONF)], check=True)
print('PASS: plain AnyTLS, ACME generation, VLESS-REALITY and multi-config check')

before = {p.name: p.read_bytes() for p in CONF.glob('*.json')}
cli('fix-all')
assert before == {p.name: p.read_bytes() for p in CONF.glob('*.json')}
print('PASS: fix-all keeps multiple nodes independent')

cli('new', 'AnyTLS-14441.json', 'anyreality', 'auto', 'auto', 'probe.test')
converted = 'AnyTLS-REALITY-14441.json'
assert 'security=reality' in cli('url', converted)
cli('new', converted, 'anytls')
assert 'allowInsecure=1' in cli('url', 'AnyTLS-14441.json')
cli('del', 'AnyTLS-REALITY-14444.json')
assert not (CONF / 'AnyTLS-REALITY-14444.json').exists()
print('PASS: convert to/from AnyTLS and delete')

# No overwrite when another node is on disk but the service is stopped.
prior = (CONF / newname).read_bytes()
cli('add', 'anyreality', 14440, fail=True)
assert (CONF / newname).read_bytes() == prior
print('PASS: duplicate configuration rejected')

menu = cli(data='1\n22\n14445\n')
assert 'AnyTLS-REALITY' in menu and 'security=reality' in menu
check(json.loads((CONF / 'AnyTLS-REALITY-14445.json').read_text()))
print('PASS: interactive menu')

# Accept both sing-box Short ID representations, but don't invent missing public keys.
node = CONF / 'AnyTLS-REALITY-14445.json'
record = json.loads(node.read_text())
scalar = record['inbounds'][0]['tls']['reality']['short_id'][0]
record['inbounds'][0]['tls']['reality']['short_id'] = scalar
node.write_text(json.dumps(record))
assert parse_qs(urlsplit(uri(cli('url', node.name))).query)['sid'] == [scalar]
assert json.loads(cli('client', 'anyreality', data='1\n')) == json.loads(cli('client', newname))
record['inbounds'][0]['tls']['reality'].pop('short_id')
node.write_text(json.dumps(record))
cli('fix-all')
assert json.loads(node.read_text()) == record
record['inbounds'][0]['tls']['reality']['short_id'] = scalar
record.pop('outbounds')
node.write_text(json.dumps(record))
cli('client', node.name, fail=True)
cli('fix-all')
assert json.loads(node.read_text()) == record
node.unlink()
assert json.loads(cli('client', 'anyreality')) == json.loads(cli('client', newname))
print('PASS: scalar Short ID, missing public key, anyreality selector')

# Missing private key must not produce an insecure plain AnyTLS share link.
record = json.loads((CONF / newname).read_text())
record['inbounds'][0]['tls']['reality'].pop('private_key')
(CONF / newname).write_text(json.dumps(record))
assert 'insecure' not in cli('url', newname, fail=True).lower()
print('PASS: no silent fallback on incomplete REALITY configuration')

help_text = cli('help')
assert 'anyreality' in help_text and 'sid ' in help_text and 'client' in help_text
print('PASS: help')
