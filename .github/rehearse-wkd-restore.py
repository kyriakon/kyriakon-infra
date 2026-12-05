import argparse
import base64
import hashlib
import hmac
import json
import secrets
import socket
import struct
import subprocess
from datetime import datetime, timedelta, timezone
from email import policy
from email.parser import BytesParser
from pathlib import Path


def digest(data):
    return hashlib.sha256(data).hexdigest()


def refresh(args):
    store, routes, exported = map(Path, (args.store, args.routes, args.export))
    account = json.loads((store / 'accounts' / args.account / 'account.json').read_text())
    group = json.loads((store / 'groups' / account['group'] / 'group.json').read_text())
    stamp = routes.stat()
    mtime, mns = divmod(stamp.st_mtime_ns, 10**9)
    ctime, cns = divmod(stamp.st_ctime_ns, 10**9)
    route_binding = digest(f'{stamp.st_dev}:{stamp.st_ino}:{stamp.st_size}:{mtime}:{mns}:{ctime}:{cns}'.encode())
    session = hmac.new(b'kyriakon account page session id', args.account.encode(),
                       hashlib.sha256).hexdigest()[:26]
    request, intent = '01' + 'Y' * 24, '01' + 'Z' * 24
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=10)
    secret = secrets.token_hex(32)
    cookie_tag = hmac.new(secret.encode(), session.encode(), hashlib.sha256).hexdigest()
    binding = digest(f'{session}.{cookie_tag}'.encode())
    # The drain refuses a session whose proof file this box did not write, so
    # write the proof the login checker writes and name it in the record.
    proof_dir = Path(args.proof_dir)
    proof = secrets.token_hex(32)
    (proof_dir / proof).write_text(json.dumps(dict(
        username=args.account, expires=int((now + timedelta(hours=1)).timestamp()))))
    export = exported.read_bytes()
    challenge = dict(version=1, request=request, account=args.account, session_binding=binding,
                     instance=account['created_at'], group_instance=group['created_at'],
                     primary=account['mail_key'], addresses=[args.address], digest=digest(export),
                     routes_binding=route_binding, expires=int(expires.timestamp()), export=export.decode())
    # File exactly what the handler would file; the real drain verifies the signature and settles it.
    fields = {'kyriakon-wkd-refresh': 1, 'request': request, 'account': args.account,
              'instance': challenge['instance'], 'group-instance': challenge['group_instance'],
              'session': binding, 'primary': challenge['primary'], 'addresses': args.address,
              'digest': challenge['digest'], 'routes': route_binding, 'expires': challenge['expires']}
    payload = ''.join(f'{key}:{value}\n' for key, value in fields.items())
    challenge['payload'] = payload
    signature = subprocess.check_output([
        'gpg', '--batch', '--no-options', '--pinentry-mode', 'loopback', '--passphrase', '',
        '--local-user', challenge['primary'], '--armor', '--detach-sign',
    ], input=payload.encode()).decode().strip()
    (store / 'sessions' / f'{session}.json').write_text(json.dumps(dict(
        version=1, username=args.account, created_at=now.isoformat(),
        expires_at=expires.isoformat(), secret=secret, proof=proof)))
    (store / 'wkd-refresh' / f'{request}.json').write_text(json.dumps(challenge))
    (store / 'intents' / f'{intent}.json').write_text(json.dumps(dict(
        kind='mail-key', id=intent, filed_at=now.isoformat(), username=args.account, session=session,
        action='wkd-refresh', signature=signature, challenge=request, session_binding=binding)))
    print(request)


def packet(kind, body=b''):
    return struct.pack('!BBHHBB', 1, kind, 1, len(body), 0, 0) + body


def query(args):
    local, domain = args.address.split('@')
    # z-base-32 encodes all 160 bits of SHA-1 without padding.
    table = bytes.maketrans(b'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', b'ybndrfg8ejkmcpqxot1uwisza345h769')
    name = base64.b32encode(hashlib.sha1(local.encode()).digest()).translate(table).decode()
    uri = f'/.well-known/openpgpkey/hu/{name}?l={local}'
    params = bytearray()
    for key, value in [('REQUEST_METHOD', 'GET'), ('SERVER_NAME', domain), ('REQUEST_URI', uri)]:
        params.extend(bytes((len(key), len(value))) + key.encode() + value.encode())
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect(args.socket)
        sock.sendall(packet(1, b'\0\1' + bytes(6)) + packet(4, params) + packet(4) + packet(5))
        with sock.makefile('rb') as stream:
            stdout = bytearray()
            while True:
                version, kind, request, length, pad, _ = struct.unpack('!BBHHBB', stream.read(8))
                if version != 1 or request != 1:
                    raise RuntimeError('invalid FastCGI response')
                body = stream.read(length)
                stream.read(pad)
                if kind == 6:
                    stdout.extend(body)
                elif kind == 3:
                    break
    headers, body = bytes(stdout).split(b'\r\n\r\n', 1)
    fields = dict((key.lower(), val.strip()) for key, val in
                  (row.split(b':', 1) for row in headers.split(b'\r\n')))
    status = int(fields[b'status'].split()[0])
    print(f'WKD FastCGI {args.address}: {status}, {len(body)} bytes, '
          f'{fields.get(b"cache-control", b"missing").decode()}')
    if status != args.status or fields.get(b'cache-control') != b'no-store':
        raise RuntimeError('unexpected WKD response')
    if status == 200:
        if not body or fields.get(b'content-type') != b'application/octet-stream':
            raise RuntimeError('200 did not carry a binary key')
    elif body:
        raise RuntimeError('miss or fault carried a body')
    Path(args.output).write_bytes(body)


def ciphertext(args):
    msg = BytesParser(policy=policy.default).parsebytes(Path(args.message).read_bytes())
    if msg.get_content_type() != 'multipart/encrypted' or msg.get_param('protocol') != 'application/pgp-encrypted':
        raise RuntimeError('Maildir did not contain the RFC 3156 envelope')
    ciphertext = msg.get_payload()[1].get_payload(decode=True)
    if not ciphertext.startswith(b'-----BEGIN PGP MESSAGE-----'):
        raise RuntimeError('Maildir envelope did not contain armored ciphertext')
    Path(args.output).write_bytes(ciphertext)


parser = argparse.ArgumentParser()
sub = parser.add_subparsers(required=True)
for fn, names in [(refresh, ('store', 'routes', 'export', 'account', 'address', 'proof_dir')),
                  (query, ('socket', 'address', 'status', 'output')),
                  (ciphertext, ('message', 'output'))]:
    child = sub.add_parser(fn.__name__)
    for name in names:
        child.add_argument(name, type=int if name == 'status' else str)
    child.set_defaults(run=fn)
args = parser.parse_args()
args.run(args)
