# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Samara contributors
"""Makes the encrypted PDF fixtures next to this script, with pypdf.

They are known answers for the reader in ../crypt.rs from an implementation
other than ours (the tests' own encryptor, tests/encrypt.rs, is ours too).
The PDF is made here from scratch: one page drawing made-up text in
Helvetica (not embedded), and a text annotation. Nothing in it comes from
a real machine.

    python3 -m venv /tmp/venv
    /tmp/venv/bin/pip install pypdf==7.2.0 cryptography
    /tmp/venv/bin/python -I make_encrypted.py

pypdf picks random salts, IVs and identifiers, so the bytes differ each
run; the tests only need them to decrypt.
"""

import io
import os
import sys

from pypdf import PdfReader, PdfWriter

CONTENT = b"BT /F1 12 Tf 72 700 Td (SSN 123-45-6789) Tj ET"


def plain():
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R /Annots [6 0 R] >>",
        b"<< /Length %d >>\nstream\n" % len(CONTENT) + CONTENT + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Type /Annot /Subtype /Text /Rect [0 0 10 10] "
        b"/Contents (Annotation marker) >>",
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.7\n")
    offsets = []
    for i, o in enumerate(objs, 1):
        offsets.append(out.tell())
        out.write(b"%d 0 obj\n" % i + o + b"\nendobj\n")
    xref = out.tell()
    out.write(b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1))
    for off in offsets:
        out.write(b"%010d 00000 n \n" % off)
    out.write(b"trailer\n<< /Size %d /Root 1 0 R >>\n" % (len(objs) + 1))
    out.write(b"startxref\n%d\n%%%%EOF\n" % xref)
    return out.getvalue()


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    cases = [
        ("rc4-40", "", "RC4-40"),
        ("rc4-128", "", "RC4-128"),
        ("aes-128", "", "AES-128"),
        ("aes-256-r5", "", "AES-256-R5"),
        ("aes-256", "", "AES-256"),
        # Needs a password: must not be read.
        ("aes-256-password", "secret", "AES-256"),
        ("rc4-128-password", "secret", "RC4-128"),
    ]
    for name, user, algorithm in cases:
        w = PdfWriter(clone_from=PdfReader(io.BytesIO(plain())))
        w.encrypt(user_password=user, owner_password="owner", algorithm=algorithm)
        buf = io.BytesIO()
        w.write(buf)
        with open(os.path.join(here, f"{name}.pdf"), "wb") as f:
            f.write(buf.getvalue())
        print(name, len(buf.getvalue()), file=sys.stderr)


if __name__ == "__main__":
    main()
