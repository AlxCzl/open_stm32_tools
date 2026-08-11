#!/usr/bin/env python3
"""
    signing.py - Sign firmware for STiROT secure boot (STM32H5).

Replicates STM32TrustedPackageCreator's MCUboot-variant image signing.
Produces hex files identical in format to TPC's appli_init_sign.hex.

Usage:
    stirot-sign sign \
        -b appli.bin -k auth.pem -E enc.pem -o out.hex \
        [--version 1.0.0] [--slot-size 0xFC000] [--base-addr 0x08000000]

    stirot-sign sign \
        -b appli.bin --kms-auth-key projects/.../cryptoKeyVersions/1 \
        -E enc.pem -o out.hex

    stirot-sign dump signed.hex [-k auth.pem]
"""

import argparse
import hashlib
import os
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

IMAGE_MAGIC = 0x73AB1024
HDR_STRUCT_SIZE = 32
HDR_PAD_SIZE = 0x400
ALIGN = 16
TRAILER_SIZE = 32

IMAGE_F_ENCRYPTED_AES128 = 0x04

TLV_PROT_MAGIC = 0x6908
TLV_INFO_MAGIC = 0x6907

TLV_KEYHASH = 0x0001
TLV_SHA256 = 0x0010
TLV_ECDSA_SIG = 0x0022
TLV_ENC_EC256 = 0x0032
TLV_SEC_CNT = 0x0050
TLV_BOOT_RECORD = 0x0060

BOOT_MAGIC = bytes([
    0x77, 0xC2, 0x95, 0xF3, 0x60, 0xD2, 0xEF, 0x7F,
    0x35, 0x52, 0x50, 0x0F, 0x2C, 0xB6, 0x79, 0x80,
])

ECIES_HKDF_INFO = b"MCUBoot_ECIES_v1"

# Fixed unprot TLV size: 4 header + 36 SHA256 + 36 KEYHASH + 76 SIG(padded 72) + 117 ENC = 269
UNPROT_TLV_FIXED_SIZE = 269


def align_up(n, a):
    return (n + a - 1) & ~(a - 1)


def tlv_entry(typ, data):
    return struct.pack('<HH', typ, len(data)) + data


def tlv_area(magic, entries):
    body = b''.join(tlv_entry(t, d) for t, d in entries)
    return struct.pack('<HH', magic, 4 + len(body)) + body


def parse_version(version):
    """Split 'x.y.z' or 'x.y.z+build' into (major, minor, revision, build)."""
    v, _, build = version.partition('+')
    parts = (v + '.0.0.0').split('.')
    return int(parts[0]), int(parts[1]), int(parts[2]), int(build or 0)


def build_header(img_size, prot_tlv_size, version, flags=IMAGE_F_ENCRYPTED_AES128):
    maj, mi, rev, build = parse_version(version)
    hdr = struct.pack('<IIHHIIBBHI4s',
                      IMAGE_MAGIC, 0, HDR_PAD_SIZE, prot_tlv_size,
                      img_size, flags, maj, mi, rev, build, b'\x00' * 4)
    return hdr + b'\xff' * (HDR_PAD_SIZE - len(hdr))


# The build number is deliberately left out: the counter must not move when only the commit does.
def sec_counter_from_version(version):
    maj, mi, rev, _ = parse_version(version)
    return (maj << 24) | (mi << 16) | rev


def load_private_key(path):
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def pub_keyhash(key):
    pub = key.public_key() if hasattr(key, 'private_numbers') else key
    der = pub.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).digest()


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


def _kms_sign(client, key_name, data):
    digest = hashlib.sha256(data).digest()
    response = client.asymmetric_sign(
        request={"name": key_name, "digest": {"sha256": digest}}
    )
    return response.signature


def pad_ecdsa_der_72(der):
    """Pad ECDSA DER signature to always be 72 bytes (r=33, s=33), matching ST's imgtool."""
    if len(der) == 72 and der[1] == 0x46:
        return der
    assert der[0] == 0x30
    r_len = der[3]
    r_data = der[4:4 + r_len]
    s_off = 4 + r_len
    s_len = der[s_off + 1]
    s_data = der[s_off + 2:s_off + 2 + s_len]
    r_padded = r_data.rjust(33, b'\x00') if len(r_data) < 33 else r_data[:33]
    s_padded = s_data.rjust(33, b'\x00') if len(s_data) < 33 else s_data[:33]
    return bytes([0x30, 0x46, 0x02, 0x21]) + r_padded + bytes([0x02, 0x21]) + s_padded


def ecies_wrap(enc_pubkey, plaintext_key):
    """ECIES-P256: ECDH + HKDF-SHA256 + AES-128-CTR + HMAC-SHA256. Returns 113 bytes."""
    eph = ec.generate_private_key(ec.SECP256R1())
    shared = eph.exchange(ec.ECDH(), enc_pubkey)
    derived = HKDF(hashes.SHA256(), 48, None, ECIES_HKDF_INFO).derive(shared)
    aes_key, mac_key = derived[:16], derived[16:]
    enc = Cipher(algorithms.AES(aes_key), modes.CTR(b'\x00' * 16)).encryptor()
    ct = enc.update(plaintext_key) + enc.finalize()
    mac = HMAC(mac_key, hashes.SHA256())
    mac.update(ct)
    tag = mac.finalize()
    eph_pub = eph.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return eph_pub + tag + ct  # 65 + 32 + 16 = 113


def write_ihex(data, base_addr, path):
    with open(path, 'w') as f:
        prev_seg = None
        for off in range(0, len(data), 16):
            seg = ((base_addr + off) >> 16) & 0xFFFF
            if seg != prev_seg:
                payload = struct.pack('>H', seg)
                cs = (-(2 + 4 + payload[0] + payload[1]) & 0xFF)
                f.write(f':02000004{seg:04X}{cs:02X}\n')
                prev_seg = seg
            chunk = data[off:off + 16]
            addr = (base_addr + off) & 0xFFFF
            n = len(chunk)
            s = n + (addr >> 8) + (addr & 0xFF) + sum(chunk)
            hexdata = ''.join(f'{b:02X}' for b in chunk)
            f.write(f':{n:02X}{addr:04X}00{hexdata}{(-s) & 0xFF:02X}\n')
        f.write(':00000001FF\n')


def read_ihex(path):
    binary = bytearray()
    base_addr = None
    ext_addr = 0
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line.startswith(':'):
            continue
        data = bytes.fromhex(line[1:])
        count, rtype = data[0], data[3]
        addr = (data[1] << 8) | data[2]
        if rtype == 0x04:
            ext_addr = (data[4] << 8 | data[5]) << 16
            if base_addr is None:
                base_addr = ext_addr
        elif rtype == 0x00:
            full_addr = ext_addr + addr
            if base_addr is None:
                base_addr = full_addr
            offset = full_addr - base_addr
            if offset + count > len(binary):
                binary.extend(b'\xff' * (offset + count - len(binary)))
            binary[offset:offset + count] = data[4:4 + count]
    return base_addr or 0, bytes(binary)


def parse_xml_config(xml_path):
    """Extract signing parameters from STiRoT image XML config."""
    cfg = {}
    tree = ET.parse(xml_path)
    xml_dir = Path(xml_path).parent

    for param in tree.getroot().iter('Param'):
        cmd = (param.findtext('Command') or '').strip()
        val = (param.findtext('Value') or '').strip()
        default = (param.findtext('Default') or '').strip()
        name = (param.findtext('Name') or '').strip()
        value = val or default

        linked = param.find('LinkedXML')
        if linked is not None and not value:
            value = _resolve_linked(xml_dir, linked)

        if cmd == '-v' and value:
            cfg['version'] = value
        elif cmd == '-S' and value:
            cfg['slot_size'] = int(value, 0)
        elif cmd == '-H' and value:
            cfg['header_size'] = int(value, 0)
        elif cmd == '-ma' and value:
            cfg['magic'] = int(value, 0)
        elif cmd == '--align' and value:
            cfg['align'] = int(value)
        elif cmd == '--confirm':
            cfg['confirm'] = True
        elif cmd == '--pad':
            cfg['pad'] = True
        elif cmd == '-c':
            cfg['clear'] = True
        elif cmd == '-x' and value:
            cfg['base_addr'] = int(value, 0)
        elif 'input file' in name.lower() and value:
            p = xml_dir / value
            cfg['input_file'] = str(p)
        elif 'output file' in name.lower() and value:
            p = xml_dir / value
            cfg['output_file'] = str(p)

    return cfg


def _resolve_linked(xml_dir, linked_elem):
    rel_path = (linked_elem.findtext('Path') or '').strip()
    target_name = (linked_elem.findtext('Name') or '').strip()
    if not rel_path or not target_name:
        return ''
    linked_path = xml_dir / rel_path
    if not linked_path.exists():
        return ''
    try:
        tree = ET.parse(str(linked_path))
        for param in tree.getroot().iter('Param'):
            if (param.findtext('Name') or '').strip() == target_name:
                v = (param.findtext('Value') or '').strip()
                d = (param.findtext('Default') or '').strip()
                raw = v or d
                if '+' in raw:
                    return hex(sum(int(p.strip(), 0) for p in raw.split('+')))
                return raw
    except Exception:
        pass
    return ''


def elf_to_bin(elf_path):
    """Convert ELF to raw binary using objcopy."""
    bin_path = elf_path + '.bin'
    for prefix in ['arm-none-eabi-', '']:
        try:
            subprocess.run([f'{prefix}objcopy', '-O', 'binary', elf_path, bin_path],
                           check=True, capture_output=True)
            data = Path(bin_path).read_bytes()
            Path(bin_path).unlink()
            return data
        except (FileNotFoundError, subprocess.CalledProcessError):
            continue
    print(f"Error: cannot convert ELF (install arm-none-eabi-objcopy)", file=sys.stderr)
    sys.exit(1)


def cmd_sign(args):
    xml_cfg = parse_xml_config(args.xml) if args.xml else {}

    binary_path = args.binary or xml_cfg.get('input_file')
    output_path = args.output or xml_cfg.get('output_file', 'appli_init_sign.hex')
    version = args.version or xml_cfg.get('version', '1.0.0')
    slot_size = args.slot_size or xml_cfg.get('slot_size', 0xFC000)
    base_addr = args.base_addr if args.base_addr is not None else xml_cfg.get('base_addr', 0x08000000)
    confirm = args.confirm or xml_cfg.get('confirm', False)
    pad = args.pad or xml_cfg.get('pad', False)
    clear = args.clear or xml_cfg.get('clear', False)

    if not binary_path:
        print("Error: --binary required", file=sys.stderr)
        sys.exit(1)

    # Read input
    raw = Path(binary_path).read_bytes()
    if raw[:4] == b'\x7fELF':
        raw = elf_to_bin(binary_path)

    # Align payload to 16 bytes
    payload = bytearray(raw)
    rem = len(payload) % ALIGN
    if rem:
        payload += b'\x00' * (ALIGN - rem)

    # Load keys
    kms_auth_key = getattr(args, 'kms_auth_key', None)
    if kms_auth_key:
        kms_client = _get_kms_client()
        auth_pub = _kms_get_public_key(kms_client, kms_auth_key)
    else:
        if not args.auth_key:
            print("Error: --auth-key or --kms-auth-key required", file=sys.stderr)
            sys.exit(1)
        kms_client = None
        auth_priv = load_private_key(args.auth_key)
        auth_pub = auth_priv.public_key()
    enc_key = load_private_key(args.enc_key)

    sec_cnt = sec_counter_from_version(version)

    # Base protected TLV (SEC_CNT only, no fake padding yet)
    prot_tlv_base_size = 4 + (4 + 4)  # header(4) + SEC_CNT entry(type2+len2+data4)

    # Compute free space in the slot for payload padding
    free = slot_size - HDR_PAD_SIZE - len(payload) - prot_tlv_base_size - UNPROT_TLV_FIXED_SIZE - TRAILER_SIZE
    if free < 0:
        print(f"Error: payload too large ({len(payload)} bytes) for slot ({slot_size} bytes)", file=sys.stderr)
        sys.exit(1)

    # Fake BOOT_RECORD TLV for 16-byte alignment
    fake_tlv_total = free % 16
    if fake_tlv_total < 5:
        fake_tlv_total += 16
    fake_data_len = fake_tlv_total - 4  # subtract TLV header (type + length)

    # Extend payload with zeros
    payload += b'\x00' * (free - fake_tlv_total)

    # Build final protected TLVs
    prot_tlv = tlv_area(TLV_PROT_MAGIC, [
        (TLV_SEC_CNT, struct.pack('<I', sec_cnt)),
        (TLV_BOOT_RECORD, b'\x00' * fake_data_len),
    ])

    # Build header
    header = build_header(len(payload), len(prot_tlv), version)

    # Sign: ECDSA-P256-SHA256 over header || payload || prot_tlv
    signed_data = header + bytes(payload) + prot_tlv
    digest = hashlib.sha256(signed_data).digest()
    if kms_client:
        sig_der = _kms_sign(kms_client, kms_auth_key, signed_data)
    else:
        sig_der = auth_priv.sign(signed_data, ec.ECDSA(hashes.SHA256()))
    padded_sig = pad_ecdsa_der_72(sig_der)

    # ECIES key wrapping
    aes_key = os.urandom(16)
    envelope = ecies_wrap(enc_key.public_key(), aes_key)

    # Build unprotected TLVs
    unprot_tlv = tlv_area(TLV_INFO_MAGIC, [
        (TLV_SHA256, digest),
        (TLV_KEYHASH, pub_keyhash(auth_pub)),
        (TLV_ECDSA_SIG, padded_sig),
        (TLV_ENC_EC256, envelope),
    ])

    assert len(unprot_tlv) == UNPROT_TLV_FIXED_SIZE, \
        f"Unexpected unprot TLV size: {len(unprot_tlv)} != {UNPROT_TLV_FIXED_SIZE}"

    # Assemble image. The image is always flagged encrypted and always carries the wrapped key; -c
    # only leaves the body in clear, for an image written straight into the execution slot. Encrypting
    # covers the body alone: the header and protected TLVs stay readable, and the counter starts at
    # zero on the first body block. So the hash and signature above, taken over the clear body, are
    # what the bootloader checks once it has decrypted.
    image = bytearray(signed_data)
    if not clear:
        enc = Cipher(algorithms.AES(aes_key), modes.CTR(b'\x00' * 16)).encryptor()
        image[HDR_PAD_SIZE:HDR_PAD_SIZE + len(payload)] = enc.update(bytes(payload)) + enc.finalize()
    image += unprot_tlv
    assert len(image) == slot_size - TRAILER_SIZE, \
        f"Image size {len(image)} != expected {slot_size - TRAILER_SIZE}"

    # Trailer, as imgtool writes it: --confirm marks the image bootable, --pad only reserves the
    # space, and neither leaves it off entirely. The slot space is reserved either way, so an image
    # without a trailer is simply TRAILER_SIZE shorter, which is what a device that writes the boot
    # magic itself, after it has checked the transfer, expects to receive.
    if confirm:
        image += b'\xff' * (TRAILER_SIZE - len(BOOT_MAGIC)) + BOOT_MAGIC
    elif pad:
        image += b'\xff' * TRAILER_SIZE

    assert len(image) == slot_size - (0 if (confirm or pad) else TRAILER_SIZE)

    write_ihex(image, base_addr, output_path)
    print(f"Wrote {output_path} ({len(image)} bytes at {base_addr:#010x})")
    print(f"  version={version}  sec_cnt={sec_cnt:#x}  img_size={len(payload):#x}"
          f"  body={'clear' if clear else 'encrypted'}")
    print(f"  SHA256={digest.hex()}")


def cmd_dump(args):
    base_addr, binary = read_ihex(args.hexfile)
    print(f"Base address: {base_addr:#010x}  Size: {len(binary)} ({len(binary):#x})")

    if len(binary) < HDR_PAD_SIZE:
        print("Error: file too small for MCUboot header", file=sys.stderr)
        sys.exit(1)

    magic, load_addr, hdr_size, prot_tlv_size, img_size, flags = \
        struct.unpack_from('<IIHHII', binary, 0)
    maj, mi, rev, build = struct.unpack_from('<BBHI', binary, 0x14)

    print(f"\n--- Header ---")
    print(f"  magic:      {magic:#010x}  {'(STiROT)' if magic == IMAGE_MAGIC else '(UNKNOWN)'}")
    print(f"  hdr_size:   {hdr_size:#x}")
    print(f"  img_size:   {img_size:#x} ({img_size})")
    print(f"  flags:      {flags:#010x}")
    print(f"  version:    {maj}.{mi}.{rev}+{build}")
    print(f"  prot_tlv:   {prot_tlv_size} bytes")

    prot_start = hdr_size + img_size
    if prot_start + prot_tlv_size > len(binary):
        print("Error: protected TLV extends past end of file", file=sys.stderr)
        return

    # Protected TLVs
    prot_magic, prot_total = struct.unpack_from('<HH', binary, prot_start)
    print(f"\n--- Protected TLVs (magic={prot_magic:#06x}, total={prot_total}) ---")
    _dump_tlvs(binary, prot_start + 4, prot_start + prot_total)

    # Unprotected TLVs
    unprot_start = prot_start + prot_tlv_size
    unprot_magic, unprot_total = struct.unpack_from('<HH', binary, unprot_start)
    print(f"\n--- Unprotected TLVs (magic={unprot_magic:#06x}, total={unprot_total}) ---")
    _dump_tlvs(binary, unprot_start + 4, unprot_start + unprot_total)

    # Trailer
    if len(binary) >= 16:
        trailer = binary[-16:]
        is_confirmed = (trailer == BOOT_MAGIC)
        print(f"\n--- Trailer ---")
        print(f"  Boot magic: {'CONFIRMED' if is_confirmed else 'not confirmed'}")

    # Verify hash
    signed_data = bytes(binary[:hdr_size + img_size + prot_tlv_size])
    computed_hash = hashlib.sha256(signed_data).digest()

    stored_hash = None
    pos = unprot_start + 4
    while pos < unprot_start + unprot_total:
        t, l = struct.unpack_from('<HH', binary, pos)
        if t == TLV_SHA256:
            stored_hash = bytes(binary[pos + 4:pos + 4 + l])
        pos += 4 + l

    # Hash and signature are taken over the clear body, so neither can be checked here on an image
    # whose body is encrypted: only the bootloader holds the key that would make them comparable.
    encrypted_body = stored_hash is not None and computed_hash != stored_hash

    if stored_hash:
        print(f"\n--- Verification ---")
        if encrypted_body:
            print(f"  Hash: not checkable (body encrypted, or image corrupt)")
        else:
            print(f"  Hash: OK")

    # Verify signature if key provided
    if args.auth_key and encrypted_body:
        print(f"  Signature: not checkable (body encrypted)")
    elif args.auth_key:
        sig_der = None
        pos = unprot_start + 4
        while pos < unprot_start + unprot_total:
            t, l = struct.unpack_from('<HH', binary, pos)
            if t == TLV_ECDSA_SIG:
                sig_der = bytes(binary[pos + 4:pos + 4 + l])
            pos += 4 + l
        if sig_der:
            key = load_private_key(args.auth_key)
            pub = key.public_key()
            r, s = _parse_padded_der(sig_der)
            proper_der = utils.encode_dss_signature(r, s)
            try:
                pub.verify(proper_der, signed_data, ec.ECDSA(hashes.SHA256()))
                print(f"  Signature: VALID")
            except Exception:
                print(f"  Signature: INVALID")


TLV_NAMES = {
    0x0001: 'KEYHASH', 0x0010: 'SHA256', 0x0022: 'ECDSA_SIG',
    0x0032: 'ENC_EC256', 0x0050: 'SEC_CNT', 0x0060: 'BOOT_RECORD',
    0x0040: 'DEPENDENCY',
}


def _dump_tlvs(binary, start, end):
    pos = start
    while pos < end:
        t, l = struct.unpack_from('<HH', binary, pos)
        d = bytes(binary[pos + 4:pos + 4 + l])
        name = TLV_NAMES.get(t, f'0x{t:04X}')
        if l <= 16:
            print(f"  {name:12s} len={l:3d}  {d.hex()}")
        else:
            print(f"  {name:12s} len={l:3d}  {d[:24].hex()}...")
        pos += 4 + l


def _parse_padded_der(der):
    assert der[0] == 0x30
    r_len = der[3]
    r_bytes = der[4:4 + r_len]
    s_off = 4 + r_len
    s_len = der[s_off + 1]
    s_bytes = der[s_off + 2:s_off + 2 + s_len]
    return int.from_bytes(r_bytes, 'big'), int.from_bytes(s_bytes, 'big')


def main():
    p = argparse.ArgumentParser(description='STiROT image signing tool for STM32H5')
    sub = p.add_subparsers(dest='command')

    sign_p = sub.add_parser('sign', help='Sign a firmware image')
    sign_p.add_argument('-b', '--binary', help='Raw binary or ELF firmware input')
    sign_p.add_argument('-k', '--auth-key', help='ECDSA-P256 signing key (PEM)')
    sign_p.add_argument('--kms-auth-key', metavar='RESOURCE',
                        help='GCP KMS resource path for auth key (replaces -k)')
    sign_p.add_argument('-E', '--enc-key', required=True, help='ECDSA-P256 encryption key (PEM)')
    sign_p.add_argument('-o', '--output', help='Output Intel HEX file')
    sign_p.add_argument('--xml', help='Image config XML for metadata')
    sign_p.add_argument('-v', '--version', help='Image version x.y.z[+build] (default: 1.0.0)')
    sign_p.add_argument('-S', '--slot-size', type=lambda x: int(x, 0), help='Slot size (default: 0xFC000)')
    sign_p.add_argument('--base-addr', type=lambda x: int(x, 0), help='Hex base address (default: 0x08000000)')
    sign_p.add_argument('-c', '--clear', action='store_true',
                        help='Leave the image body in clear (still signed and still carrying the wrapped key)')
    sign_p.add_argument('--pad', action='store_true', help='Write the slot trailer as 0xff')
    sign_p.add_argument('--confirm', action='store_true', help='Mark image as confirmed (write boot magic)')

    dump_p = sub.add_parser('dump', help='Dump/analyze a signed hex image')
    dump_p.add_argument('hexfile', help='Intel HEX file to analyze')
    dump_p.add_argument('-k', '--auth-key', help='Auth key PEM for signature verification')

    args = p.parse_args()
    if args.command == 'sign':
        cmd_sign(args)
    elif args.command == 'dump':
        cmd_dump(args)
    else:
        p.print_help()


if __name__ == '__main__':
    main()
