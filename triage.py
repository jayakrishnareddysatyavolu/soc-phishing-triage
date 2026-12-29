"""Read the three training messages without opening links or attachments."""
from email import policy
from email.parser import BytesParser
from pathlib import Path
import re

root = Path(__file__).resolve().parent
for path in sorted(root.glob('M??.eml')):
    msg = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
    sender = msg['From'].addresses[0].domain
    reply = (msg['Reply-To'] or msg['From']).addresses[0].domain
    verdicts = str(msg['Authentication-Results'])
    # Only the exercise's recipient gateway is a trusted source of results.
    if verdicts.split(';')[0].strip() != 'gateway.test':
        raise ValueError(f'Untrusted authentication header in {path.name}')
    auth = dict(re.findall(r'\b(spf|dkim|dmarc)=(\w+)', verdicts))
    print(f'{path.stem} | {msg["Subject"]}')
    print(f'From domain: {sender} | Reply domain: {reply} | Mismatch: {sender != reply}')
    print(' '.join(f'{k.upper()}={auth.get(k, "unknown")}' for k in ('spf', 'dkim', 'dmarc')))
    print('Request:', msg.get_body(preferencelist=('plain',)).get_content().strip())
    print('Attachments:', [part.get_filename() for part in msg.iter_attachments()], '\n')
