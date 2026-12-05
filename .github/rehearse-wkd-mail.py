import imaplib
import smtplib
import sys
import time
from email import policy
from email.message import EmailMessage
from pathlib import Path


HOST = '127.0.0.1'


def connect(service, port, open_client):
    deadline = time.monotonic() + 20
    while True:
        try:
            return open_client()
        except ConnectionRefusedError as exc:
            if time.monotonic() >= deadline:
                raise RuntimeError(f'{service} did not listen on {HOST}:{port}') from exc
            time.sleep(0.25)


def smtp_status(command, expected, result):
    code, reply = result
    if code != expected:
        raise RuntimeError(f'SMTP {command}: {code} {reply!r}')
    print(f'SMTP {command}: {code} {reply.decode(errors="replace")}', flush=True)


def inbox_count(imap):
    status, data = imap.select('INBOX', readonly=True)
    if status != 'OK':
        raise RuntimeError(f'IMAP EXAMINE INBOX: {status} {data!r}')
    return int(data[0])


def prove(smtp_port, imap_port, recipient, mailbox, marker, maildir, work):
    sender = 'sender@delivery.fixture'
    message = EmailMessage(policy=policy.SMTP)
    message['From'] = sender
    message['To'] = recipient
    message['Subject'] = 'WKD restore fixture'
    message.set_content(marker)
    password = (work / 'imap.password').read_text().strip()

    with connect('IMAP', imap_port, lambda: imaplib.IMAP4(HOST, imap_port, timeout=5)) as imap:
        imap.login(mailbox, password)
        if inbox_count(imap) != 0:
            raise RuntimeError('restored INBOX was not empty before SMTP submission')
        with connect('SMTP', smtp_port, lambda: smtplib.SMTP(
                HOST, smtp_port, local_hostname='sender.delivery.fixture', timeout=5)) as smtp:
            smtp_status('EHLO', 250, smtp.ehlo())
            smtp_status(f'MAIL FROM {sender}', 250, smtp.mail(sender))
            smtp_status(f'RCPT TO {recipient}', 250, smtp.rcpt(recipient))
            smtp_status('DATA', 250, smtp.data(message.as_bytes()))

        deadline = time.monotonic() + 20
        while not (count := inbox_count(imap)):
            if time.monotonic() >= deadline:
                raise RuntimeError(f'{mailbox} INBOX remained empty after SMTP DATA was accepted')
            time.sleep(0.25)
        if count != 1:
            raise RuntimeError(f'expected one message in {mailbox} INBOX, found {count}')
        status, data = imap.fetch('1', '(BODY.PEEK[])')
        literals = [part[1] for part in data if isinstance(part, tuple)]
        if status != 'OK' or len(literals) != 1 or not literals[0]:
            raise RuntimeError(f'IMAP FETCH BODY.PEEK[]: {status}, {len(literals)} literals')
        fetched = literals[0]
        print(f'IMAP {mailbox} EXAMINE INBOX: {count} message; FETCH BODY.PEEK[]: {status}, '
              f'{len(fetched)} bytes', flush=True)

    paths = [*maildir.joinpath('new').iterdir(), *maildir.joinpath('cur').iterdir()]
    if len(paths) != 1 or not paths[0].is_file():
        raise RuntimeError(f'expected one Maildir message in new/ or cur/, found {len(paths)} entries')
    stored = paths[0].read_bytes()
    for label, content in [('maildir', stored), ('imap', fetched)]:
        if marker.encode() in content:
            raise RuntimeError(f'plaintext fixture body appeared in {label}')
        (work / f'{label}-message').write_bytes(content)
    print(f'Maildir {paths[0].relative_to(maildir)}: {len(stored)} bytes; '
          'fixture body absent from raw Maildir and IMAP messages', flush=True)


if __name__ == '__main__':
    smtp, imap, recipient, mailbox, marker, maildir, work = sys.argv[1:]
    prove(int(smtp), int(imap), recipient, mailbox, marker, Path(maildir), Path(work))
