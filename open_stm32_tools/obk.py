#!/usr/bin/env python3
"""
    obk.py - Generate .obk files from TPC XML configs.

Replicates STM32TrustedPackageCreator's -obk functionality.

Usage:
    obk-gen config.xml                         # generate from XML
    obk-gen -o output.obk config.xml
    obk-gen dump config.obk                    # inspect existing .obk
"""

import argparse
import hashlib
import struct
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from cryptography.hazmat.primitives import serialization

_PKCS8_TRUNC_PREFIX = bytes([
    0x30, 0x81, 0x43, 0x02, 0x01, 0x00, 0x30, 0x13,
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    0x04, 0x29, 0x30, 0x27, 0x02, 0x01, 0x01, 0x04, 0x20,
])
_PKCS8_TRUNC_SUFFIX = bytes([0xa1, 0x44])


def align_up(n, a):
    return (n + a - 1) & ~(a - 1)


def load_key(path):
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def _to_public(key):
    return key.public_key() if hasattr(key, 'private_numbers') else key


def key_spki_der(key):
    return _to_public(key).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def key_hash_xy(key):
    raw = _to_public(key).public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return hashlib.sha256(raw[1:]).digest()


def key_truncated_pkcs8(key):
    d = key.private_numbers().private_value.to_bytes(32, 'big')
    return _PKCS8_TRUNC_PREFIX + d + _PKCS8_TRUNC_SUFFIX


def _get_kms_client():
    try:
        from google.cloud import kms
    except ImportError:
        print("Error: google-cloud-kms required (pip install google-cloud-kms)", file=sys.stderr)
        sys.exit(1)
    return kms.KeyManagementServiceClient()


def _kms_get_public_key(client, key_name):
    pem = client.get_public_key(request={"name": key_name}).pem
    return serialization.load_pem_public_key(pem.encode())


SCALAR_TAGS = {'Data', 'List', 'Bool', 'Permission'}
SKIP_TAGS = {'Info', 'Hash', 'DA', 'Output'}


def generate_obk(xml_path, output_path=None, kms_keys=None):
    tree = ET.parse(xml_path)
    obdata = tree.getroot().find('Obdata')
    xml_dir = Path(xml_path).parent

    info = obdata.find('Info')
    dest_addr = int(info.findtext('ObDestAddress', '0'), 0)
    do_enc = int(info.findtext('DoEncryption', '0'))
    global_align = int(info.findtext('GlobalAlign', '1'))

    has_hash = obdata.find('Hash') is not None
    has_da = obdata.find('DA') is not None
    kms_client = None

    if output_path is None:
        out_elem = obdata.find('Output')
        if out_elem is not None:
            rel = (out_elem.findtext('Value') or out_elem.findtext('Default') or '').strip()
            if rel:
                output_path = str(xml_dir / rel)
        if not output_path:
            output_path = str(xml_dir / 'output.obk')

    buf = bytearray()

    for elem in obdata:
        tag = elem.tag
        if tag in SKIP_TAGS:
            continue

        value_str = (elem.findtext('Value') or elem.findtext('Default') or '').strip()

        if tag in SCALAR_TAGS:
            if elem.findtext('Reserved', '').strip() == '1':
                continue
            width = int(elem.findtext('Width', '4'))
            val = int(value_str, 0) if value_str else 0
            buf += val.to_bytes(width, 'little')

        elif tag == 'File':
            align = int(elem.findtext('Align', '1'))
            pad = (align - len(buf) % align) % align
            buf += b'\x00' * pad

            key_type = (elem.findtext('Type') or '').strip()
            key_path = (elem.findtext('Value') or elem.findtext('Default') or '').strip().replace('\\', '/')
            key_basename = Path(key_path).name
            kms_resource = (kms_keys or {}).get(key_basename)

            if kms_resource:
                if key_type != 'Public':
                    print(f"Error: key '{key_basename}' requires private key export, "
                          f"which KMS does not support. Use a local PEM file.",
                          file=sys.stderr)
                    sys.exit(1)
                if kms_client is None:
                    kms_client = _get_kms_client()
                key = _kms_get_public_key(kms_client, kms_resource)
            else:
                key = load_key(str(xml_dir / key_path))

            if has_da and key_type == 'Public':
                buf += key_hash_xy(key)
            elif key_type == 'Public':
                buf += key_spki_der(key)
            else:
                buf += key_truncated_pkcs8(key)

        elif tag == 'Text':
            width = int(elem.findtext('Width', '4'))
            text = value_str.encode('ascii') if value_str else b''
            if has_da:
                buf += hashlib.sha256(text).digest()
            else:
                buf += text[:width].ljust(width, b'\x00')

    if has_da:
        min_data = 64
        if len(buf) < min_data:
            buf += b'\x00' * (min_data - len(buf))

    if has_hash:
        total = 32 + len(buf)
        padded = align_up(total, global_align)
        buf += b'\x00' * (padded - total)
        payload = hashlib.sha256(buf).digest() + buf
    else:
        padded = align_up(len(buf), global_align)
        buf += b'\x00' * (padded - len(buf))
        payload = bytes(buf)

    header = struct.pack('<III', dest_addr, len(payload), do_enc)
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    Path(output_path).write_bytes(header + payload)
    print(f'Wrote {output_path} ({len(header) + len(payload)} bytes)')
    print(f'  dest={dest_addr:#010x} payload={len(payload)} enc={do_enc}')


def cmd_dump(args):
    data = Path(args.obkfile).read_bytes()
    if len(data) < 12:
        print('Error: file too small', file=sys.stderr)
        sys.exit(1)

    dest, size, enc = struct.unpack('<III', data[:12])
    payload = data[12:]

    print(f'dest_addr:     {dest:#010x}')
    print(f'payload_size:  {size} ({size:#x})')
    print(f'do_encryption: {enc}')
    print(f'total:         {len(data)}')

    if len(payload) >= 32:
        if hashlib.sha256(payload[32:]).digest() == payload[:32]:
            print(f'hash:          VALID')
        else:
            print(f'hash:          no SHA-256 prefix detected')

    print(f'\npayload:')
    for i in range(0, len(payload), 16):
        h = ' '.join(f'{b:02x}' for b in payload[i:i + 16])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in payload[i:i + 16])
        print(f'  {i:04x}: {h:<48s}  {a}')


def main():
    p = argparse.ArgumentParser(description='Generate .obk files from TPC XML configs')
    sub = p.add_subparsers(dest='command')

    gen_p = sub.add_parser('gen', help='Generate .obk from XML config')
    gen_p.add_argument('xml', help='TPC XML config file')
    gen_p.add_argument('-o', '--output', help='Output .obk file (default: from XML)')
    gen_p.add_argument('--kms-key', action='append', metavar='NAME=RESOURCE',
                       help='Map key filename to KMS resource (repeatable)')

    dump_p = sub.add_parser('dump', help='Inspect an existing .obk file')
    dump_p.add_argument('obkfile', help='.obk file to inspect')

    args = p.parse_args()
    if args.command == 'gen':
        kms_keys = {}
        for spec in (args.kms_key or []):
            name, _, resource = spec.partition('=')
            if not resource:
                print(f"Error: --kms-key must be NAME=RESOURCE, got '{spec}'", file=sys.stderr)
                sys.exit(1)
            kms_keys[name] = resource
        generate_obk(args.xml, args.output, kms_keys=kms_keys)
    elif args.command == 'dump':
        cmd_dump(args)
    else:
        if len(sys.argv) > 1 and sys.argv[1].endswith('.xml'):
            generate_obk(sys.argv[1], None)
        else:
            p.print_help()


if __name__ == '__main__':
    main()
