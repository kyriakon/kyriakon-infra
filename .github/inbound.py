"""Cold SMTP attempts and a separate encrypted inbox control in rdomain 66."""

from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
import imaplib
from pathlib import Path
import secrets
import smtplib
import subprocess
import sys
import time


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check_budget(start, readable, expires):
    require(readable - start <= 60, 'delivery budget exceeded')
    if expires is not None:
        require(readable < expires, 'challenge expired before decryption')


def submit(source, sender, recipient, marker, grey=False, invalid=False):
    msg = EmailMessage(policy=policy.SMTP)
    msg['From'] = sender
    msg['To'] = recipient
    msg['Subject'] = 'Synthetic delivery'
    msg.set_content(marker)
    host, port = ('192.0.2.66', 18025) if grey else ('192.0.2.66', 25266)
    with smtplib.SMTP(host, port, local_hostname='client.sender.example',
                      source_address=(source, 0), timeout=45) as smtp:
        smtp.ehlo_or_helo_if_needed()
        require(smtp.mail(sender)[0] == 250, 'MAIL rejected')
        code = smtp.rcpt(recipient)[0]
        if invalid:
            require(500 <= code < 600, f'unknown recipient returned {code}')
            return code
        require(code == 250, f'RCPT {code}')
        try:
            code = smtp.data(msg.as_bytes())[0]
        except smtplib.SMTPDataError as exc:
            code = exc.smtp_code
        require(code == (451 if grey else 250), f'unexpected DATA result {code}')
        return code


def greylist():
    start = time.monotonic()
    cases = [('cold', 67, 'first'), ('early retry', 67, 'first'),
             ('rotated source', 68, 'first'), ('changed envelope', 67, 'second')]
    for case, ip, sender in cases:
        code = submit(f'192.0.2.{ip}', sender + '@sender.example',
                      'reader@inbox.example', 'synthetic', grey=True)
        print(f'Greylist {case}: DATA {code}, elapsed {time.monotonic()-start:.2f}s', flush=True)
    # This is a deferral reproduction, not a delivery success or PF test.
    print('Cold path fails first-attempt delivery. No message accepted.')


def direct(work):
    deadline = time.monotonic() + 20
    while True:
        try:
            client = imaplib.IMAP4('127.0.0.1', 14366, timeout=5)
            break
        except ConnectionRefusedError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.2)
    with client as imap:
        imap.login('fixture-reader', (work / 'imap.password').read_text().strip())
        def count():
            status, data = imap.select('INBOX', readonly=True)
            require(status == 'OK', 'cannot open inbox')
            return int(data[0])
        require(count() == 0, 'nonempty inbox')
        # Remaining validity is measured at the first attempt. The clock
        # includes retrieval and decryption, even if a challenge expires early.
        cases = [('signup', 67, 'first', 'reader', 45),
                 ('repeat', 67, 'first', 'reader', 120),
                 ('rotated source', 68, 'first', 'reader', 45),
                 ('reset', 67, 'second', 'reader', 30),
                 ('ordinary', 68, 'human', 'office', None)]
        for index, (case, ip, sender, alias, validity) in enumerate(cases, 1):
            marker = secrets.token_hex(24)
            start = time.monotonic()
            code = submit(f'192.0.2.{ip}', sender + '@sender.example',
                          alias + '@inbox.example', marker)
            while count() < index:
                require(time.monotonic()-start < 60, f'{case}: IMAP timeout')
                time.sleep(0.2)
            require(count() == index, 'unexpected extra mail')
            status, data = imap.fetch(str(index), '(BODY.PEEK[])')
            require(status == 'OK', 'IMAP fetch failed')
            raw = next(part[1] for part in data if isinstance(part, tuple))
            root = work / 'mail/home/fixture-reader/Maildir'
            files = [p for folder in ['cur', 'new'] for p in (root / folder).iterdir()]
            require(len(files) == index, 'Maildir count mismatch')
            token = marker.encode()
            stored = [p.read_bytes() for p in files]
            require(token not in raw and all(token not in body for body in stored),
                    'plaintext in mail store')
            msg = BytesParser(policy=policy.default).parsebytes(raw)
            require(msg.get_content_type() == 'multipart/encrypted', 'missing envelope')
            cipher = msg.get_payload(1).get_payload(decode=True)
            normalized = cipher.replace(b'\r\n', b'\n').strip()
            require(normalized and sum(normalized in body.replace(b'\r\n', b'\n')
                                       for body in stored) == 1,
                    'IMAP ciphertext must match exactly one stored message')
            clear = subprocess.run(['gpg', '--batch', '--decrypt'], input=cipher,
                                   stdout=subprocess.PIPE, check=True).stdout
            require(token in clear, 'wrong decrypted body')
            readable = time.monotonic()
            elapsed = readable - start
            print(f'Direct {case}: DATA {code}, readable after {elapsed:.2f}s', flush=True)
            check_budget(start, readable, start + validity if validity else None)
        code = submit('192.0.2.67', 'first@sender.example', 'missing@inbox.example',
                      'synthetic', invalid=True)
        print(f'Unknown destination: RCPT {code}')


if __name__ == '__main__':
    if sys.argv[1] == 'grey':
        greylist()
    elif sys.argv[1] == 'direct':
        direct(Path(sys.argv[2]))
    else:
        raise SystemExit('choose grey or direct')
