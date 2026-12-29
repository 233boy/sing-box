"""Real sing-box peers and local TLS/HTTP endpoints inside tests/anyreality.sh."""
from contextlib import contextmanager
from copy import deepcopy
import http.server
import json
from pathlib import Path
import secrets
import socket
import ssl
import subprocess as sp
import threading
import time


@contextmanager
def running(core, config, stem, port):
    path = Path(stem + '.json')
    path.write_text(json.dumps(config))
    log = Path(stem + '.log')
    with log.open('wb') as f:
        proc = sp.Popen([core, 'run', '-c', str(path)], stdout=f, stderr=sp.STDOUT)
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError(log.read_text()[-900:])
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.02)
            else:
                raise RuntimeError('listener not ready: ' + stem)
            yield log
        finally:
            proc.terminate()
            proc.wait(timeout=3)


def exercise(core, server, client):
    assert Path.cwd() == Path('/work') and not Path('/etc/hosts').exists()
    Path('/etc/hosts').write_text('127.0.0.1 localhost probe.test\n')
    sp.run(['openssl', 'req', '-config', '/dev/null', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
            '-nodes', '-x509', '-days', '1', '-keyout', 'key.pem', '-out', 'cert.pem',
            '-subj', '/CN=probe.test', '-addext', 'subjectAltName=DNS:probe.test'],
           check=True, stderr=sp.DEVNULL)
    seen = []

    class Target(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(self.path.encode())

        def log_message(self, *args):
            pass

    with http.server.ThreadingHTTPServer(('127.0.0.1', 18080), Target) as target, \
            http.server.ThreadingHTTPServer(('127.0.0.1', 443), http.server.BaseHTTPRequestHandler) as cover:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain('cert.pem', 'key.pem')
        ctx.set_alpn_protocols(['h2', 'http/1.1'])
        cover.socket = ctx.wrap_socket(cover.socket, server_side=True)
        for endpoint in (target, cover):
            threading.Thread(target=endpoint.serve_forever, daemon=True).start()
        with running(core, server, 'server', 18443) as slog:
            for mode in ('valid', 'wrong-pass', 'wrong-sid', 'wrong-public-key'):
                cfg = deepcopy(client)
                cfg['inbounds'] = [dict(type='socks', listen='127.0.0.1', listen_port=10808)]
                node = cfg['outbounds'][0]
                if mode == 'wrong-pass':
                    node['password'] += 'x'
                if mode == 'wrong-public-key':
                    pair = sp.check_output([core, 'generate', 'reality-keypair'], text=True)
                    node['tls']['reality']['public_key'] = pair.strip().split()[-1]
                if mode == 'wrong-sid':
                    node['tls']['reality']['short_id'] = 'ff11223344556677'
                with running(core, cfg, mode, 10808) as clog:
                    path = '/' + secrets.token_hex(12)
                    result = sp.run(['curl', '-qsS', '--max-time', '4', '--proxy', 'socks5h://127.0.0.1:10808',
                                     'http://127.0.0.1:18080' + path], capture_output=True, text=True)
                    if mode == 'valid':
                        if result.returncode or result.stdout != path or seen != [path]:
                            raise AssertionError((result.stderr, slog.read_text()[-1000:], clog.read_text()[-1000:]))
                    else:
                        assert result.returncode and len(seen) == 1 and path not in seen
                    print('PASS: TCP loopback', mode, 'HTTP echo OK' if mode == 'valid' else 'rejected')
