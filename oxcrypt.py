#!/usr/bin/env python3
"""Encrypt and decrypt Oxbow Command files for public hosting (GitHub Pages).

Everything private (numbers, images, source files) is stored as AES-256-GCM ciphertext under a/<name>.txt,
where <name> is derived from the access key, so the repo shows no client names, numbers or images.
The browser page (index.html) derives the same key with PBKDF2 and decrypts in the visitor's browser.

  python3 oxcrypt.py web   KEY SITE_DIR OUT_DIR   encrypt data.json + any new thumbs/ photos/ brand/ into OUT_DIR/a/
  python3 oxcrypt.py data  KEY SITE_DIR OUT_DIR   encrypt only data.json (the daily refresh)
  python3 oxcrypt.py src   KEY SITE_DIR OUT_DIR   encrypt the source bundle (csv, tsv, config, scripts, README)
  python3 oxcrypt.py unsrc KEY ENC_FILE DEST_DIR  decrypt a source bundle into DEST_DIR
  python3 oxcrypt.py name  KEY PATH               print the a/ file name for a path
Needs: pip install cryptography (python3 -m pip install --break-system-packages cryptography)
"""
import sys, os, io, base64, hashlib, tarfile
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SALT = b'oxbow-command/v1'
ITER = 200000
SRC_FILES = ['meta.csv', 'google.csv', 'ads.tsv', 'tasks.tsv', 'config.json', 'email.json', 'build_data.py', 'make_thumbs.py',
             'oxcrypt.py', 'verify.py', 'README.md', 'thumbs/thumbs.tsv']


def raw_key(key):
    return hashlib.pbkdf2_hmac('sha256', key.encode(), SALT, ITER, 32)


def name(raw, path):
    return hashlib.sha256(raw + path.encode()).hexdigest()[:24]


def enc(raw, data):
    iv = os.urandom(12)
    return base64.b64encode(iv + AESGCM(raw).encrypt(iv, data, None)).decode()


def dec(raw, text):
    b = base64.b64decode(text)
    return AESGCM(raw).decrypt(b[:12], b[12:], None)


def put(raw, out, path, data, skip=False):
    os.makedirs(os.path.join(out, 'a'), exist_ok=True)
    fn = os.path.join(out, 'a', name(raw, path) + '.txt')
    if skip and os.path.exists(fn):
        return None
    open(fn, 'w').write(enc(raw, data))
    return fn


def assets(site):
    for d in ('thumbs', 'photos', 'brand'):
        for root, _, files in os.walk(os.path.join(site, d)):
            for f in files:
                if f.endswith(('.jpg', '.jpeg', '.png', '.webp')):
                    full = os.path.join(root, f)
                    yield os.path.relpath(full, site).replace(os.sep, '/'), full


def main():
    cmd, key = sys.argv[1], sys.argv[2]
    raw = raw_key(key)
    if cmd == 'name':
        print('a/' + name(raw, sys.argv[3]) + '.txt'); return
    if cmd in ('web', 'data'):
        site, out = sys.argv[3], sys.argv[4]
        print(put(raw, out, 'data.json', open(os.path.join(site, 'data.json'), 'rb').read()))
        if cmd == 'web':
            n = 0
            for rel, full in assets(site):
                if put(raw, out, rel, open(full, 'rb').read(), skip='--force' not in sys.argv): n += 1
            print(n, 'new assets (existing ones kept; add --force to redo all)')
        return
    if cmd == 'src':
        site, out = sys.argv[3], sys.argv[4]
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w:gz') as t:
            for f in SRC_FILES:
                p = os.path.join(site, f)
                if os.path.exists(p): t.add(p, arcname=f)
        print(put(raw, out, 'src.tgz', buf.getvalue())); return
    if cmd == 'unsrc':
        data = dec(raw, open(sys.argv[3]).read())
        os.makedirs(sys.argv[4], exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as t:
            t.extractall(sys.argv[4], filter='data')
        print('ok'); return
    sys.exit('unknown command')


if __name__ == '__main__':
    main()
