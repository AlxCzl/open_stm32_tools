#!/usr/bin/env python3
"""
    open_stm32programmer - STM32 Debug Authentication Tool

Reimplements the ADAC protocol from libpsa_sdm.so over SWD.
Supports STM32H5 (mailbox AP) and STM32H7RS (memory-mapped DBGMCU mailbox).

Dependencies: pyocd, cryptography
"""

import sys
import json
import time
import struct
import base64
import argparse
import re
from collections import namedtuple
from pathlib import Path

from intelhex import IntelHex
from pyocd.core.session import Session
from pyocd.core.helpers import ConnectHelper
from pyocd.coresight.coresight_target import CoreSightTarget
from pyocd.target.builtin import BUILTIN_TARGETS
from pyocd.target import TARGET
from pyocd.probe.debug_probe import DebugProbe

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import load_pem_private_key

# ── Constants ──────────────────────────────────────────────────────────

MAGIC_STDA = 0x53544441  # "STDA" as BE fourcc (matches libpsa_sdm.so write of "ADTS" string)

ADAC_DISCOVERY     = 1
ADAC_AUTH_START     = 2
ADAC_AUTH_RESPONSE  = 3
ADAC_CLOSE_SESSION  = 5
ADAC_LOCK_DEBUG     = 6

DAOK = 0x44414F4B
DERR = 0x44455252
FROK = 0x46524F4B
PROK = 0x50524F4B

LIFECYCLE_NAMES = {
    0x1000: "ST_LIFECYCLE_ASSEMBLY_AND_TEST",
    0x10DE: "ST_LIFECYCLE_CLOSED_UNLOCKED",
    0x10ED: "ST_LIFECYCLE_OPEN",
    0x2000: "ST_LIFECYCLE_PSA_ROT_PROVISIONING",
    0x2017: "ST_LIFECYCLE_PROVISIONING",
    0x202E: "ST_LIFECYCLE_IROT_PROVISIONED",
    0x2071: "ST_LIFECYCLE_CLOSED_LOCKED_UNPROVD",
    0x3000: "ST_LIFECYCLE_SECURED",
    0x3027: "ST_LIFECYCLE_CLOSED_LOCKED_PROVD",
    0x305C: "ST_LIFECYCLE_LOCKED",
    0x3072: "ST_LIFECYCLE_CLOSED",
    0x30C6: "ST_LIFECYCLE_TZ_CLOSED",
    0x4000: "ST_LIFECYCLE_NON_PSA_ROT_DEBUG",
    0x5000: "ST_LIFECYCLE_RECOVERABLE_PSA_ROT_DEBUG",
    0x5017: "ST_LIFECYCLE_PROVISIONING (Debug Opened)",
    0x5027: "ST_LIFECYCLE_CLOSED_LOCKED_PROVD (NS Debug Opened)",
    0x502E: "ST_LIFECYCLE_IROT_PROVISIONED (Debug Opened)",
    0x5072: "ST_LIFECYCLE_CLOSED (Debug Opened)",
    0x50C6: "ST_LIFECYCLE_TZ_CLOSED (Debug Opened)",
    0x50DE: "ST_LIFECYCLE_CLOSED_UNLOCKED (NS Debug Opened)",
    0x50ED: "ST_LIFECYCLE_OPEN (Debug Opened)",
    0x6000: "ST_LIFECYCLE_DECOMMISSIONED",
}

CRYPTO_NAMES = {
    0x01: "ECDSA-P256-SHA256 (Certificate)",
    0x80: "SHA256 (Password)",
}

PERM_NAMES = {
    0: "Level 1 Intrusive Non Secure Debug",
    1: "Level 2 Intrusive Non Secure Debug",
    2: "Level 3 Intrusive Non Secure Debug",
    4: "Level 1 Intrusive Debug",
    5: "Level 2 Intrusive Debug",
    6: "Level 3 Intrusive Debug",
    12: "To TZ Regression",
    14: "Full Regression",
}

PERM_BITS_SORTED = sorted(PERM_NAMES, reverse=True)
PERM_LETTER_TO_BIT = {chr(ord('a') + i): b for i, b in enumerate(PERM_BITS_SORTED)}
PERM_BIT_TO_LETTER = {b: l for l, b in PERM_LETTER_TO_BIT.items()}

# ── Flash controller constants (from openocd-stm stm32h5x.c/h) ──────

_FlashRegs = namedtuple('_FlashRegs', ['base', 'keyr', 'sr', 'cr', 'ccr'])
FLASH_REGS_NS = _FlashRegs(0x40022000, 0x004, 0x020, 0x028, 0x030)
FLASH_REGS_S  = _FlashRegs(0x50022000, 0x008, 0x024, 0x02C, 0x034)

FLASH_OPTKEYR = 0x00C
FLASH_OPTCR   = 0x01C

FLASH_KEY1  = 0x45670123
FLASH_KEY2  = 0xCDEF89AB
FLASH_OKEY1 = 0x08192A3B
FLASH_OKEY2 = 0x4C5D6E7F

FLASH_BSY     = 1 << 0
FLASH_WBNE    = 1 << 1
FLASH_DBNE    = 1 << 3
FLASH_LOCK    = 1 << 0
FLASH_PG      = 1 << 1
FLASH_SER     = 1 << 2
FLASH_STRT    = 1 << 5
FLASH_SNB_POS = 6
FLASH_MER     = 1 << 15
FLASH_BKSEL   = 1 << 31
FLASH_OPTLOCK = 1 << 0
FLASH_OPTSTRT = 1 << 1

FLASH_ERROR = (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21) | (1 << 22) | (1 << 23)

FLASH_DATA_WIDTH   = 16
FLASH_SECTOR_SIZE  = 0x2000
FLASH_MEM_BASE     = 0x08000000
FLASH_MEM_BASE_S   = 0x0C000000
FLASH_BANK2_OFFSET = 0x00100000
FLASH_SIZE_ADDR    = 0x08FFF80C

FLASH_SECBB1 = [0xA0 + 4 * i for i in range(4)]
FLASH_SECBB2 = [0x1A0 + 4 * i for i in range(4)]

# OB field definitions: name -> (cur_addr, prg_addr, bit_offset, bit_width)
# Derived from STM32_Prog_DB_0x484.xml
OB_FIELDS = {
    # Product state (OPTSR CUR=0x50, PRG=0x54)
    'PRODUCT_STATE':  (0x40022050, 0x40022054, 0x08, 8),
    # BOR Level
    'BOR_LEV':        (0x40022050, 0x40022054, 0x00, 2),
    'BORH_EN':        (0x40022050, 0x40022054, 0x02, 1),
    # User Configuration
    'IWDG_SW':        (0x40022050, 0x40022054, 0x03, 1),
    'NRST_STOP':      (0x40022050, 0x40022054, 0x06, 1),
    'NRST_STDBY':     (0x40022050, 0x40022054, 0x07, 1),
    'IO_VDD_HSLV':    (0x40022050, 0x40022054, 0x10, 1),
    'IO_VDDIO2_HSLV': (0x40022050, 0x40022054, 0x11, 1),
    'IWDG_STOP':      (0x40022050, 0x40022054, 0x14, 1),
    'IWDG_STDBY':     (0x40022050, 0x40022054, 0x15, 1),
    'BOOT_UBE':       (0x40022050, 0x40022054, 0x16, 8),
    'SWAP_BANK':      (0x40022050, 0x40022054, 0x1F, 1),
    # User Configuration 2 (OPTSR2 CUR=0x70, PRG=0x74)
    'SRAM1_3_RST':    (0x40022070, 0x40022074, 0x02, 1),
    'SRAM2_RST':      (0x40022070, 0x40022074, 0x03, 1),
    'BKPRAM_ECC':     (0x40022070, 0x40022074, 0x04, 1),
    'SRAM3_ECC':      (0x40022070, 0x40022074, 0x05, 1),
    'SRAM2_ECC':      (0x40022070, 0x40022074, 0x06, 1),
    'USBPD_DIS':      (0x40022070, 0x40022074, 0x08, 1),
    'TZEN':           (0x40022070, 0x40022074, 0x18, 8),
    # Boot Configuration
    'NSBOOT_LOCK':    (0x40022080, 0x40022084, 0x00, 8),
    'NSBOOTADD':      (0x40022080, 0x40022084, 0x08, 24),
    'SECBOOT_LOCK':   (0x40022088, 0x4002208C, 0x00, 8),
    'SECBOOTADD':     (0x40022088, 0x4002208C, 0x08, 24),
    # Bank 1 - Secure watermark
    'SECWM1_STRT':    (0x400220E0, 0x400220E4, 0x00, 7),
    'SECWM1_END':     (0x400220E0, 0x400220E4, 0x10, 7),
    # Bank 1 - Write protection
    'WRPSGn1':        (0x400220E8, 0x400220EC, 0x00, 32),
    # Bank 2 - Secure watermark
    'SECWM2_STRT':    (0x400221E0, 0x400221E4, 0x00, 7),
    'SECWM2_END':     (0x400221E0, 0x400221E4, 0x10, 7),
    # Bank 2 - Write protection
    'WRPSGn2':        (0x400221E8, 0x400221EC, 0x00, 32),
    # OTP write protection
    'LOCKBL':         (0x40022090, 0x40022094, 0x00, 32),
    # Flash high-cycle data area
    'EDATA1_STRT':    (0x400220F0, 0x400220F4, 0x00, 3),
    'EDATA1_EN':      (0x400220F0, 0x400220F4, 0x0F, 1),
    'EDATA2_STRT':    (0x400221F0, 0x400221F4, 0x00, 3),
    'EDATA2_EN':      (0x400221F0, 0x400221F4, 0x0F, 1),
    # HDP (Hide Protection)
    'HDP1_STRT':      (0x400220F8, 0x400220FC, 0x00, 7),
    'HDP1_END':       (0x400220F8, 0x400220FC, 0x10, 7),
    'HDP2_STRT':      (0x400221F8, 0x400221FC, 0x00, 7),
    'HDP2_END':       (0x400221F8, 0x400221FC, 0x10, 7),
}

OB_CATEGORIES = [
    ('Product state',          ['PRODUCT_STATE']),
    ('BOR Level',              ['BOR_LEV', 'BORH_EN']),
    ('User Configuration',     ['IWDG_SW', 'NRST_STOP', 'NRST_STDBY', 'IO_VDD_HSLV',
                                'IO_VDDIO2_HSLV', 'IWDG_STOP', 'IWDG_STDBY',
                                'BOOT_UBE', 'SWAP_BANK']),
    ('User Configuration 2',   ['SRAM1_3_RST', 'SRAM2_RST', 'BKPRAM_ECC', 'SRAM3_ECC',
                                'SRAM2_ECC', 'USBPD_DIS', 'TZEN']),
    ('Boot Configuration',     ['NSBOOT_LOCK', 'NSBOOTADD', 'SECBOOT_LOCK', 'SECBOOTADD']),
    ('Bank 1 - Secure watermark',  ['SECWM1_STRT', 'SECWM1_END']),
    ('Bank 1 - Write protection',  ['WRPSGn1']),
    ('Bank 2 - Secure watermark',  ['SECWM2_STRT', 'SECWM2_END']),
    ('Bank 2 - Write protection',  ['WRPSGn2']),
    ('OTP write protection',   ['LOCKBL']),
    ('Flash high-cycle data',  ['EDATA1_STRT', 'EDATA1_EN', 'EDATA2_STRT', 'EDATA2_EN']),
    ('HDP (Hide Protection)',  ['HDP1_STRT', 'HDP1_END', 'HDP2_STRT', 'HDP2_END']),
]

OB_VALUES = {
    'PRODUCT_STATE': {
        0xED: 'Open', 0x17: 'Provisioning', 0x2E: 'iRoT-Provisioned',
        0xC6: 'TZ-Closed', 0x72: 'Closed', 0x5C: 'Locked',
    },
    'BOR_LEV': {
        0x0: 'Level 1 (~2.1V)', 0x1: 'Level 2 (~2.4V)', 0x2: 'Level 3 (~2.7V)',
    },
    'BORH_EN':        {0: 'BOR off', 1: 'BOR from BOR_LEV'},
    'IWDG_SW':        {0: 'Hardware', 1: 'Software'},
    'NRST_STOP':      {0: 'Reset on Stop', 1: 'No reset'},
    'NRST_STDBY':     {0: 'Reset on Standby', 1: 'No reset'},
    'IO_VDD_HSLV':    {0: 'Disabled', 1: 'Enabled'},
    'IO_VDDIO2_HSLV': {0: 'Disabled', 1: 'Enabled'},
    'IWDG_STOP':      {0: 'IWDG active', 1: 'IWDG frozen'},
    'IWDG_STDBY':     {0: 'IWDG active', 1: 'IWDG frozen'},
    'BOOT_UBE':       {0xB4: 'OEM-iRoT (user flash)', 0xC3: 'ST-iRoT (system flash)'},
    'SWAP_BANK':      {0: 'No swap', 1: 'Banks swapped'},
    'SRAM1_3_RST':    {0: 'Erased on reset', 1: 'Not erased'},
    'SRAM2_RST':      {0: 'Erased on reset', 1: 'Not erased'},
    'BKPRAM_ECC':     {0: 'Enabled', 1: 'Disabled'},
    'SRAM3_ECC':      {0: 'Enabled', 1: 'Disabled'},
    'SRAM2_ECC':      {0: 'Enabled', 1: 'Disabled'},
    'USBPD_DIS':      {0: 'Enabled', 1: 'Disabled'},
    'TZEN':           {0xC3: 'Disabled', 0xB4: 'Enabled'},
    'NSBOOT_LOCK':    {0xC3: 'Unlocked', 0xB4: 'Locked'},
    'SECBOOT_LOCK':   {0xC3: 'Unlocked', 0xB4: 'Locked'},
    'EDATA1_EN':      {0: 'Disabled', 1: 'Enabled'},
    'EDATA2_EN':      {0: 'Disabled', 1: 'Enabled'},
}

OB_FIELDS_CI = {k.upper(): k for k in OB_FIELDS}

RSSLIB_PFUNC_BASE = 0x0BF9FB68
SRAM3_BASE = 0x20050000
RSSLIB_SUCCESS = 0xEAEAEAEA

USB_DFU_VID = 0x0483
USB_DFU_PID = 0xDF11
USB_SUPPORTED_DEVICE_ID = 0x484
USB_UNSUPPORTED_CONFIRMATION = "I UNDERSTAND THIS TARGET IS UNSUPPORTED"
USB_SDP_ARGS = SRAM3_BASE + 0x4004
USB_SDP_PAYLOAD = USB_SDP_ARGS + 0x14
USB_SDP_END = SRAM3_BASE + 0x10000

DFU_DNLOAD = 1
DFU_GETSTATUS = 3
DFU_CLRSTATUS = 4
DFU_GETSTATE = 5
DFU_ABORT = 6

DFU_STATE_IDLE = 2
DFU_STATE_DNLOAD_SYNC = 3
DFU_STATE_DNLOAD_BUSY = 4
DFU_STATE_DNLOAD_IDLE = 5
DFU_STATE_UPLOAD_IDLE = 9
DFU_STATE_ERROR = 10

DHCSR = 0xE000EDF0
DCRSR = 0xE000EDF4
DCRDR = 0xE000EDF8
DBGKEY = 0xA05F0000
DEMCR = 0xE000EDFC
AIRCR = 0xE000ED0C

# Double-buffered flash loader (78 bytes). CPU programs from one SRAM buffer
# while host uploads next chunk to the other.
# On entry: R0=control block, R1=adjusted flash base.
# Control block layout (5 words at R7): cmd, ack, src, dst, count.
# Host sets cmd=1 to start, polls ack>=2 for done. Host halts CPU when finished.
# Flash register trick: SR=[R6+0x20], CR=[R6+0x28]. R6=base for NS, base+4 for S.
_FLASH_LOADER = bytes([
    0x07, 0x46, 0x0E, 0x46, 0x01, 0x25,              # MOV R7,R0; MOV R6,R1; MOVS R5,#1
    0x38, 0x68, 0x01, 0x28, 0xFC, 0xD1,              # wait_cmd: LDR R0,[R7]; CMP R0,#1; BNE
    0x7D, 0x60,                                        # STR R5,[R7,#4]  ; ack=1
    0xB8, 0x68, 0xF9, 0x68, 0x3A, 0x69,              # LDR R0,[R7,#8]; LDR R1,[R7,#12]; LDR R2,[R7,#16]
    0x34, 0x6A, 0x2C, 0x42, 0xFC, 0xD1,              # wait: LDR R4,[R6,#0x20]; TST R4,R5; BNE
    0x02, 0x23, 0xB3, 0x62,                            # MOVS R3,#2; STR R3,[R6,#0x28] ; PG=1
    0x03, 0x68, 0x0B, 0x60,                            # LDR/STR word 0
    0x43, 0x68, 0x4B, 0x60,                            # LDR/STR word 1
    0x83, 0x68, 0x8B, 0x60,                            # LDR/STR word 2
    0xC3, 0x68, 0xCB, 0x60,                            # LDR/STR word 3
    0xBF, 0xF3, 0x4F, 0x8F,                            # DSB SY
    0x34, 0x6A, 0x2C, 0x42, 0xFC, 0xD1,              # bsy: LDR R4,[R6,#0x20]; TST R4,R5; BNE
    0x10, 0x30, 0x10, 0x31, 0x01, 0x3A, 0xEE, 0xD1,  # ADDS R0,#16; ADDS R1,#16; SUBS R2,#1; BNE loop
    0x00, 0x23, 0xB3, 0x62,                            # MOVS R3,#0; STR R3,[R6,#0x28] ; PG=0
    0x02, 0x23, 0x7B, 0x60,                            # MOVS R3,#2; STR R3,[R7,#4]    ; ack=2
    0x00, 0x23, 0x3B, 0x60,                            # MOVS R3,#0; STR R3,[R7,#0]    ; cmd=0
    0xDB, 0xE7,                                        # B wait_cmd
])
_LOADER_SRAM_NS = 0x20000000
_LOADER_SRAM_S  = 0x30000000
_LOADER_CTRL = 0x80
_LOADER_BUF_A = 0x100
_LOADER_BUF_B = 0x10100
_LOADER_CHUNK = 0x10000
_VERIFY_CHUNK = 6144 * 16

# ── Silent target stub ─────────────────────────────────────────────────
# Prevents pyocd from attempting ROM table discovery on a locked target.

class _SilentTarget(CoreSightTarget):
    VENDOR = "STMicroelectronics"
    def __init__(self, session):
        super().__init__(session, memory_map=None)
    def init(self):
        pass

_ALIASES = [
    "stm32h573", "stm32h573iitx", "stm32h573xx",
    "stm32h563", "stm32h563xx", "stm32h562", "stm32h562xx",
    "stm32h503", "stm32h503xx",
    "stm32h7s3", "stm32h7s3xx", "stm32h7r3", "stm32h7r3xx",
    "stm32h7rs", "stm32h753", "stm32h753xx",
]
for _a in _ALIASES:
    BUILTIN_TARGETS[_a] = _SilentTarget
    TARGET[_a] = _SilentTarget


# ── Mailbox transport ─────────────────────────────────────────────────
# All STM32 DA targets use memory-mapped DBGMCU mailbox registers,
# accessed through a MEM-AP (APB-AP on H5, AHB-AP on H7RS).
#
# Mailbox registers at DBGMCU_BASE + offset:
#   +0x100 = AUTH_HOST  (host -> target write)
#   +0x104 = AUTH_DEV   (target -> host read)
#   +0x108 = AUTH_ACK   (status: 0=idle, 1=TX full, 2=RX ready)

DBGMCU_PROBE_ADDRS = [0xE0044000, 0x5C001000]

class _MailboxTransport:
    """Memory-mapped DBGMCU mailbox via a MEM-AP (CSW/TAR/DRW)."""

    def __init__(self, probe, ap_sel, dbgmcu_base, verbose):
        self._probe = probe
        self._ap = ap_sel << 24
        self._base = dbgmcu_base
        self._v = verbose

    def _read32(self, addr):
        self._probe.write_ap(self._ap | 0x04, addr)
        return self._probe.read_ap(self._ap | 0x0C)

    def _write32(self, addr, val):
        self._probe.write_ap(self._ap | 0x04, addr)
        self._probe.write_ap(self._ap | 0x0C, val)

    def write_magic(self, value):
        self._write32(self._base + 0x100, value)

    def read_status(self):
        return self._read32(self._base + 0x108)

    def read_rx(self):
        return self._read32(self._base + 0x104)

    def fifo_write(self, word):
        deadline = time.monotonic() + 2.0
        while True:
            st = self._read32(self._base + 0x108)
            if not (st & 0x01):
                break
            if time.monotonic() > deadline:
                raise TimeoutError("TX FIFO full")
            time.sleep(0.001)
        self._write32(self._base + 0x100, word)

    def fifo_read(self):
        deadline = time.monotonic() + 4.0
        while True:
            st = self._read32(self._base + 0x108)
            if st == 2:
                break
            if time.monotonic() > deadline:
                raise TimeoutError("RX FIFO empty")
            time.sleep(0.001)
        return self._read32(self._base + 0x104)


# ── ST-LINK connection ────────────────────────────────────────────────

CSW_NS = 0xC3000052
CSW_S  = 0x83000052

class STLinkConnection:
    """Single ST-LINK connection providing both mailbox and AHB-AP memory access."""

    def __init__(self, ap_mem=None, dbgmcu_base=None, verbose=False, no_reset=False,
                 frequency=8_000_000):
        self._ap_mem_sel = ap_mem if ap_mem is not None else 1
        self._dbgmcu_base_hint = dbgmcu_base
        self._verbose = verbose
        self._no_reset = no_reset
        self._frequency = frequency
        self._probe = None
        self._session = None
        self._ap_mem = self._ap_mem_sel << 24
        self._transport = None
        self._link = None
        self._csw = CSW_S

    def connect(self, retries=3):
        for attempt in range(1, retries + 1):
            try:
                self._do_connect()
                return
            except Exception:
                self.disconnect()
                if attempt == retries:
                    raise
                time.sleep(1)

    def _do_connect(self):
        probe = ConnectHelper.choose_probe()
        if not probe:
            raise RuntimeError("No ST-LINK probe found")
        mode = 'attach' if self._no_reset else 'under-reset'
        self._session = Session(probe, options={
            'connect_mode': mode,
            'frequency': self._frequency,
            'init_type': 'none',
            'target_override': 'stm32h573',
        })
        self._session.open()
        self._probe = self._session.probe
        self._probe.connect(DebugProbe.Protocol.SWD)
        self._log(f"SWD frequency requested: {self._frequency / 1_000_000:g} MHz")

        if not self._no_reset:
            self._probe.assert_reset(True)
            time.sleep(0.05)
            self._probe.assert_reset(False)
            time.sleep(0.1)

        self._probe.write_dp(0x00, 0x1E)
        self._probe.write_dp(0x04, 0x50000000)
        for _ in range(100):
            if self._probe.read_dp(0x04) & 0xA0000000 == 0xA0000000:
                break
            time.sleep(0.01)

        ap_mbox, dbgmcu_base = self._find_dbgmcu()
        self._transport = _MailboxTransport(self._probe, ap_mbox, dbgmcu_base, self._verbose)
        self._log(f"Mailbox: AP{ap_mbox}, DBGMCU={dbgmcu_base:#010x}")

        if not self._no_reset:
            self._probe.assert_reset(False)
            time.sleep(0.1)

        self._link = getattr(self._probe, '_link', None)
        if self._link and hasattr(self._link, 'open_ap'):
            self._link.open_ap(self._ap_mem_sel)
        self._ap_mem = self._ap_mem_sel << 24
        self._csw = CSW_S
        self._log(f"Memory: AP{self._ap_mem_sel}")

    def _find_dbgmcu(self):
        AP_TYPES = {0: 'JTAG', 1: 'AHB3', 2: 'APB', 4: 'AXI', 8: 'AHB5'}
        result = None
        for ap_idx in range(4):
            self._probe.write_dp(0x00, 0x1E)
            ap = ap_idx << 24
            try:
                idr = self._probe.read_ap(ap | 0xFC)
                if idr == 0:
                    continue
            except Exception:
                continue
            ap_type = idr & 0xF
            self._log(f"AP{ap_idx}: IDR={idr:#010x} type={AP_TYPES.get(ap_type, ap_type)}")
            if result:
                continue
            addrs = [self._dbgmcu_base_hint] if self._dbgmcu_base_hint else DBGMCU_PROBE_ADDRS
            for addr in addrs:
                try:
                    self._probe.write_ap(ap | 0x04, addr)
                    idcode = self._probe.read_ap(ap | 0x0C)
                    dev_id = idcode & 0xFFF
                    if 0x400 <= dev_id <= 0x4FF:
                        self._log(f"Found DBGMCU: AP{ap_idx} IDR={idr:#010x}, IDCODE={idcode:#010x} (dev={dev_id:#05x})")
                        result = (ap_idx, addr)
                        break
                except Exception:
                    continue
        if result:
            return result
        raise RuntimeError("Could not find DBGMCU mailbox on any AP")

    def leave_da(self):
        """Clear the mailbox magic and reset so the ROM boots the application.

        Without this the target stays parked in the SDM loop waiting for an
        authentication that will never come: clearing the magic alone is too
        late, the ROM only samples it out of reset.
        """
        if not self._transport:
            return
        self._probe.assert_reset(True)
        time.sleep(0.05)
        self._transport.write_magic(0x00000000)
        time.sleep(0.05)
        self._probe.assert_reset(False)
        time.sleep(0.1)

    def disconnect(self):
        if self._transport:
            try:
                self._transport.write_magic(0x00000000)
            except Exception:
                pass
        if self._session:
            self._session.close()

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *args):
        self.disconnect()

    def _log(self, msg):
        if self._verbose:
            print(f"  [{msg}]")

    @property
    def transport(self):
        return self._transport

    # ── Memory access (AHB-AP via ST-LINK dedicated memory commands) ──

    def set_secure(self, secure):
        self._csw = CSW_S if secure else CSW_NS

    def read32(self, addr):
        if self._link:
            data = self._link.read_mem32(addr, 4, self._ap_mem_sel, self._csw)
            return struct.unpack('<I', bytes(data))[0]
        self._probe.write_ap(self._ap_mem | 0x04, addr)
        return self._probe.read_ap(self._ap_mem | 0x0C)

    def write32(self, addr, val):
        if self._link:
            self._link.write_mem32(addr, list(struct.pack('<I', val)), self._ap_mem_sel, self._csw)
            return
        self._probe.write_ap(self._ap_mem | 0x04, addr)
        self._probe.write_ap(self._ap_mem | 0x0C, val)

    def write_block(self, addr, data):
        if isinstance(data, (bytes, bytearray)):
            if len(data) % 4:
                data = data + b'\x00' * (4 - len(data) % 4)
            if self._link:
                self._link.write_mem32(addr, data, self._ap_mem_sel, self._csw)
                return
            for i in range(0, len(data), 4):
                self.write32(addr + i, struct.unpack_from('<I', data, i)[0])
        else:
            if self._link:
                raw = b''.join(struct.pack('<I', w) for w in data)
                self._link.write_mem32(addr, raw, self._ap_mem_sel, self._csw)
                return
            for i, w in enumerate(data):
                self.write32(addr + i * 4, w)

    def read_block(self, addr, size):
        size = (size + 3) & ~3
        if self._link:
            data = self._link.read_mem32(addr, size, self._ap_mem_sel, self._csw)
            return bytes(data)
        result = b''
        for i in range(0, size, 4):
            result += struct.pack('<I', self.read32(addr + i))
        return result

    # ── CPU control ──

    def cpu_halt(self):
        self.write32(DHCSR, DBGKEY | 0x03)
        deadline = time.monotonic() + 2.0
        while True:
            if self.read32(DHCSR) & (1 << 17):
                return
            if time.monotonic() > deadline:
                raise TimeoutError("CPU halt timeout")
            time.sleep(0.001)

    def cpu_resume(self):
        self.write32(DHCSR, DBGKEY | 0x01)

    def cpu_read_reg(self, reg_num):
        self.write32(DCRSR, reg_num)
        deadline = time.monotonic() + 1.0
        while True:
            if self.read32(DHCSR) & (1 << 16):
                break
            if time.monotonic() > deadline:
                raise TimeoutError("Register read timeout")
        return self.read32(DCRDR)

    def cpu_write_reg(self, reg_num, value):
        self.write32(DCRDR, value)
        self.write32(DCRSR, reg_num | (1 << 16))
        deadline = time.monotonic() + 1.0
        while True:
            if self.read32(DHCSR) & (1 << 16):
                return
            if time.monotonic() > deadline:
                raise TimeoutError("Register write timeout")

    # ── Reset ──

    def reset(self):
        self._probe.assert_reset(True)
        time.sleep(0.1)
        self._probe.assert_reset(False)
        time.sleep(0.5)

    def assert_reset(self, state):
        self._probe.assert_reset(state)


# ── USB DFU connection ────────────────────────────────────────────────

class USBDFUConnection:
    """USB DFU transport for the STM32 system-memory bootloader.

    The STM32 bootloader uses standard DFU control requests. Block zero carries
    bootloader commands; blocks two and above carry memory data relative to the
    address selected by command 0x21.
    """

    def __init__(self, device_index=None, verbose=False, transfer_size=2048,
                 allow_unsupported_target=False):
        self._device_index = device_index
        self._verbose = verbose
        self._transfer_size = transfer_size
        self._device = None
        self._usb_util = None
        self._interface = None
        self._detached_kernel_driver = False
        self._device_path = None
        self._allow_unsupported_target = allow_unsupported_target
        self._target_checked = False

    def connect(self):
        """Open the selected H562/H563/H573 DFU device.

        The first connection stores the physical USB port path. Reconnection
        after provisioning uses that path because the USB device address
        changes after reset.
        """
        try:
            import usb.core
            import usb.util
        except ImportError as e:
            raise RuntimeError("USB support requires pyusb (pip install pyusb)") from e

        devices = list(usb.core.find(find_all=True, idVendor=USB_DFU_VID,
                                     idProduct=USB_DFU_PID) or [])
        devices.sort(key=lambda dev: (getattr(dev, 'bus', 0) or 0,
                                      getattr(dev, 'address', 0) or 0))
        if self._device_path is not None:
            devices = [dev for dev in devices if self._physical_path(dev) == self._device_path]
            if len(devices) != 1:
                raise RuntimeError(
                    f"STM32 DFU device did not reappear at USB path {self._device_path}")
            device_index = 0
        elif self._device_index is None:
            if len(devices) != 1:
                raise RuntimeError(
                    f"Expected one USB DFU device, found {len(devices)}; "
                    "select one with --usb-index")
            device_index = 0
        else:
            device_index = self._device_index
        if device_index < 0 or device_index >= len(devices):
            raise RuntimeError(
                f"USB DFU device index {device_index} not found "
                f"({len(devices)} device(s) detected)")

        self._device = devices[device_index]
        if self._device_path is None:
            self._device_path = self._physical_path(self._device)
            if self._device_path is None:
                self._device = None
                raise RuntimeError("USB backend does not expose a stable physical port path")
        self._usb_util = usb.util
        try:
            try:
                config = self._device.get_active_configuration()
            except usb.core.USBError:
                self._device.set_configuration()
                config = self._device.get_active_configuration()

            interfaces = [intf for intf in config
                          if intf.bInterfaceClass == 0xFE and intf.bInterfaceSubClass == 1
                          and intf.bInterfaceProtocol == 2]
            if not interfaces:
                raise RuntimeError("Device has no DFU-mode interface")
            try:
                device_identity = usb.util.get_string(self._device, 0x14) or ''
            except usb.core.USBError as e:
                raise RuntimeError("Could not read STM32 DFU device identity") from e
            match = re.search(r'@Device ID/0x([0-9A-Fa-f]+)', device_identity)
            if not match:
                raise RuntimeError(f"Invalid STM32 DFU device identity: {device_identity!r}")
            device_id = int(match.group(1), 16)
            if not self._target_checked and device_id != USB_SUPPORTED_DEVICE_ID:
                self._confirm_unsupported_target(device_id, device_identity)
            self._target_checked = True
            intf = next((item for item in interfaces if item.bAlternateSetting == 0), interfaces[0])
            self._interface = intf.bInterfaceNumber

            try:
                kernel_active = self._device.is_kernel_driver_active(self._interface)
            except NotImplementedError:
                kernel_active = False
            if kernel_active:
                self._device.detach_kernel_driver(self._interface)
                self._detached_kernel_driver = True
            usb.util.claim_interface(self._device, self._interface)
            self._device.set_interface_altsetting(interface=self._interface,
                                                  alternate_setting=intf.bAlternateSetting)
            if not self._read_transfer_size(interfaces):
                raise RuntimeError("DFU functional descriptor has no valid transfer size")
            self._recover_idle()
        except Exception:
            self.disconnect()
            raise
        self._log(f"USB DFU device {device_index}, transfer size {self._transfer_size}")

    @staticmethod
    def _physical_path(device):
        ports = getattr(device, 'port_numbers', None)
        bus = getattr(device, 'bus', None)
        if bus is None or not ports:
            return None
        return bus, tuple(ports)

    def _confirm_unsupported_target(self, device_id, identity):
        border = "!" * 78
        warning = (
            f"\n{border}\n"
            "!!! UNSUPPORTED TARGET - IRREVERSIBLE PROVISIONING MAY DAMAGE THE DEVICE !!!\n"
            f"Detected STM32 device ID: 0x{device_id:03X}\n"
            f"USB identity: {identity}\n"
            "USB SDP is supported only for STM32H573-family device ID 0x484.\n"
            "The memory layout, ROM commands, reset behavior, and error handling may differ.\n"
            f"{border}\n"
        )
        print(warning, file=sys.stderr)
        if self._allow_unsupported_target:
            print("Continuing because --allow-unsupported-target was specified.",
                  file=sys.stderr)
            return
        if not sys.stdin.isatty():
            raise RuntimeError(
                "Unsupported target confirmation requires an interactive terminal or "
                "--allow-unsupported-target")
        answer = input(f"Type '{USB_UNSUPPORTED_CONFIRMATION}' to continue: ")
        if answer != USB_UNSUPPORTED_CONFIRMATION:
            raise RuntimeError("Unsupported target provisioning cancelled")

    def disconnect(self):
        if not self._device:
            return
        if self._usb_util is not None and self._interface is not None:
            try:
                self._usb_util.release_interface(self._device, self._interface)
            except Exception:
                pass
        if self._detached_kernel_driver and self._interface is not None:
            try:
                self._device.attach_kernel_driver(self._interface)
            except Exception:
                pass
        if self._usb_util is not None:
            try:
                self._usb_util.dispose_resources(self._device)
            except Exception:
                pass
        self._device = None
        self._interface = None
        self._detached_kernel_driver = False

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *args):
        self.disconnect()

    def _log(self, msg):
        if self._verbose:
            print(f"  [{msg}]")

    def _read_transfer_size(self, interfaces):
        """Read wTransferSize from the DFU functional descriptor.

        On the H573 the descriptor follows the last alternate interface, not
        necessarily alternate setting zero used for memory transfers.
        """
        for intf in interfaces:
            descriptors = bytes(getattr(intf, 'extra_descriptors', b''))
            offset = 0
            while offset + 2 <= len(descriptors):
                length = descriptors[offset]
                if length < 2 or offset + length > len(descriptors):
                    break
                if descriptors[offset + 1] == 0x21 and length >= 7:
                    size = struct.unpack_from('<H', descriptors, offset + 5)[0]
                    if 2 <= size <= 4096:
                        self._transfer_size = size
                        return True
                    return False
                offset += length
        return False

    def _control_out(self, request, value, data=b''):
        if self._device is None or self._interface is None:
            raise RuntimeError("USB DFU device is not connected")
        written = self._device.ctrl_transfer(0x21, request, value, self._interface,
                                             data, timeout=30000)
        if written != len(data):
            raise RuntimeError(f"Short USB DFU transfer: wrote {written} of {len(data)} bytes")

    def _get_status(self):
        if self._device is None or self._interface is None:
            raise RuntimeError("USB DFU device is not connected")
        data = bytes(self._device.ctrl_transfer(0xA1, DFU_GETSTATUS, 0,
                                                self._interface, 6, timeout=30000))
        if len(data) != 6:
            raise RuntimeError(f"Invalid USB DFU status length: {len(data)}")
        status = data[0]
        poll_ms = data[1] | (data[2] << 8) | (data[3] << 16)
        return status, poll_ms, data[4]

    def _get_state(self):
        if self._device is None or self._interface is None:
            raise RuntimeError("USB DFU device is not connected")
        data = bytes(self._device.ctrl_transfer(0xA1, DFU_GETSTATE, 0,
                                                self._interface, 1, timeout=30000))
        if len(data) != 1:
            raise RuntimeError(f"Invalid USB DFU state length: {len(data)}")
        return data[0]

    def _recover_idle(self):
        """Return an existing DFU session to dfuIDLE without executing work.

        GETSTATUS can execute a pending download command, so recovery first
        uses GETSTATE and aborts incomplete upload or download sessions.
        """
        state = self._get_state()
        if state == DFU_STATE_ERROR:
            self._control_out(DFU_CLRSTATUS, 0)
        elif state in (DFU_STATE_DNLOAD_IDLE, DFU_STATE_UPLOAD_IDLE):
            self._control_out(DFU_ABORT, 0)
        elif state == DFU_STATE_DNLOAD_SYNC:
            self._control_out(DFU_ABORT, 0)
        elif state != DFU_STATE_IDLE:
            raise RuntimeError(f"USB DFU device is busy in state {state}")

        state = self._get_state()
        if state != DFU_STATE_IDLE:
            raise RuntimeError(f"Could not recover USB DFU idle state (state {state})")

    def _finish_download(self):
        """Poll a DFU download command until it reaches dfuDNLOAD-IDLE."""
        deadline = time.monotonic() + 30.0
        while True:
            status, poll_ms, state = self._get_status()
            self._log(f"DFU status={status:#04x}, state={state}, poll={poll_ms} ms")
            if status or state == DFU_STATE_ERROR:
                raise RuntimeError(f"USB DFU command failed: status={status:#04x}, state={state}")
            if state == DFU_STATE_DNLOAD_IDLE:
                return
            if state not in (DFU_STATE_DNLOAD_SYNC, DFU_STATE_DNLOAD_BUSY):
                raise RuntimeError(f"Unexpected USB DFU state {state}")
            if time.monotonic() > deadline:
                raise TimeoutError("USB DFU command timeout (30s)")
            if poll_ms:
                time.sleep(poll_ms / 1000)

    def _download(self, block, data):
        self._control_out(DFU_DNLOAD, block, data)
        self._finish_download()

    def set_address(self, address):
        """Set the STM32 DFU address pointer with block-zero command 0x21."""
        self._download(0, b'\x21' + struct.pack('<I', address))

    def write_memory(self, address, data):
        """Write bytes to target RAM using the current DFU transfer size.

        Data starts at block two. A one-byte final block is padded because the
        STM32 bootloader requires RAM writes of at least two bytes.
        """
        self.set_address(address)
        for block, offset in enumerate(range(0, len(data), self._transfer_size), start=2):
            chunk = data[offset:offset + self._transfer_size]
            if len(chunk) == 1:
                chunk += b'\x00'
            self._download(block, chunk)

    def provision(self, args_address):
        """Run H573 data provisioning and reset back into the bootloader.

        Command 0x83 receives the address of the RSSLIB argument structure.
        After it completes, command 0x81 resets the device. A successful reset
        disconnects USB; the connection is then reopened on the same port.
        """
        self._download(0, b'\x83' + struct.pack('<I', args_address))

        # CubeProgrammer resets the H573 after each OBK using special command 0x81.
        self._control_out(DFU_DNLOAD, 0, b'\x81\x04\x00\x00\x00')
        time.sleep(0.02)
        try:
            self._get_status()
        except OSError:
            pass
        else:
            raise RuntimeError("USB SDP reset command did not disconnect the target")

        self.disconnect()
        deadline = time.monotonic() + 10.0
        last_error = None
        while time.monotonic() < deadline:
            try:
                self.connect()
                return
            except Exception as e:
                last_error = e
                time.sleep(0.1)
        raise TimeoutError(f"USB SDP target did not re-enumerate: {last_error}")


# ── DebugMailbox (ADAC protocol layer) ────────────────────────────────

class DebugMailbox:
    """ADAC packet interface matching libpsa_sdm.so's open_comms / message_send / response_packet_receive."""

    def __init__(self, conn):
        self._conn = conn
        self._transport = conn.transport

    def _log(self, msg):
        self._conn._log(msg)

    # ── open_comms (mirrors libpsa_sdm.so FIFO path) ──

    def _drain_mailbox(self):
        self._conn.assert_reset(True)
        time.sleep(0.1)
        self._conn.assert_reset(False)
        time.sleep(0.5)
        for _ in range(10):
            st = self._transport.read_status()
            if st & 0x02:
                self._transport.read_rx()
            else:
                break

    def open_comms(self):
        self._drain_mailbox()

        self._conn.assert_reset(True)
        time.sleep(0.1)
        self._transport.write_magic(MAGIC_STDA)
        time.sleep(0.1)
        self._conn.assert_reset(False)

        deadline = time.monotonic() + 5.0
        while True:
            st = self._transport.read_status()
            if st == 2:
                break
            if time.monotonic() > deadline:
                raise TimeoutError("No DAOK from target")
            time.sleep(0.01)

        ack = self._transport.read_rx()
        if ack == DAOK:
            self._log(f"DAOK received ({DAOK:#010x})")
            print("DA session opened")
        elif ack == DERR:
            self._transport.write_magic(0x00000000)
            raise RuntimeError("Target responded with DERR")
        else:
            raise RuntimeError(f"Unexpected ack: {ack:#010x}")

    # ── request_packet_send (message_send FIFO path) ──

    def send_packet(self, command, payload=b''):
        if len(payload) % 4:
            payload += b'\x00' * (4 - len(payload) % 4)
        word_count = len(payload) // 4
        header = struct.pack('<HHI', 0, command, word_count)
        packet = header + payload
        self._log(f"TX cmd={command} payload={word_count} words")
        for i in range(0, len(packet), 4):
            self._transport.fifo_write(struct.unpack_from('<I', packet, i)[0])

    # ── response_packet_receive (FIFO path) ──

    def recv_packet(self):
        w0 = self._transport.fifo_read()
        w1 = self._transport.fifo_read()
        status = (w0 >> 16) & 0xFFFF
        word_count = w1 & 0x3FFFFFFF
        payload = b''
        for _ in range(word_count):
            payload += struct.pack('<I', self._transport.fifo_read())
        self._log(f"RX status={status:#x} words={word_count} ({len(payload)} bytes)")
        return status, payload


# ── TLV helpers ────────────────────────────────────────────────────────

def parse_tlv_entries(data, pad=False):
    entries = []
    offset = 0
    while offset + 8 <= len(data):
        tlv_type = struct.unpack_from('<H', data, offset + 2)[0]
        tlv_size = struct.unpack_from('<I', data, offset + 4)[0]
        raw_end = min(offset + 8 + tlv_size, len(data))
        tlv_data = data[offset + 8 : raw_end]
        entries.append((tlv_type, tlv_data, data[offset : raw_end]))
        if pad:
            offset += (tlv_size + 8 + 3) & ~3
        else:
            offset += 8 + tlv_size
    return entries


def build_tlv(tlv_type, data):
    return struct.pack('<HHI', 0, tlv_type, len(data)) + data


# ── DA Protocol (mirrors SDMAuthenticate / SDMDiscovery) ───────────────

def da_discovery(mbox):
    mbox.send_packet(ADAC_DISCOVERY)
    status, payload = mbox.recv_packet()
    if status != 0:
        raise RuntimeError(f"Discovery failed: status={status:#x}")
    info = {}
    for tlv_type, tlv_data, _ in parse_tlv_entries(payload):
        info[tlv_type] = tlv_data
    return info


def _extract_discovery(info):
    def _u32(data, off=0):
        return struct.unpack_from('<I', data, off)[0] if off + 4 <= len(data) else 0

    result = {}

    if 3 in info and len(info[3]) >= 4:
        result['target_id'] = _u32(info[3]) & 0xFFF

    if 4 in info and len(info[4]) >= 16:
        w = [_u32(info[4], i) for i in range(0, 16, 4)]
        result['soc_id'] = f"0x{w[3]:08X}_{w[2]:08X}_{w[1]:08X}_{w[0]:08X}"

    if 10 in info and len(info[10]) >= 3:
        d = info[10]
        result['sda_version'] = f"{d[0]}.{d[1]}.{d[2]}"

    if 2 in info:
        code = int.from_bytes(info[2], 'little')
        result['vendor_id'] = "STMicroelectronics" if code == 0x20 else f"Unknown ({code:#x})"

    if 8 in info and len(info[8]) >= 2:
        val = struct.unpack_from('<H', info[8])[0]
        result['psa_lifecycle'] = LIFECYCLE_NAMES.get(val, f"Unknown ({val:#06x})")
        result['psa_lifecycle_raw'] = val

    if 1 in info and len(info[1]) >= 2:
        d = info[1]
        result['psa_auth_version'] = f"{d[0]}.{d[1]}"

    for hdpl, key in [(0x8001, 'hdpl1'), (0x8002, 'hdpl2'), (0x8003, 'hdpl3')]:
        if hdpl in info and len(info[hdpl]) >= 4:
            result[key] = _u32(info[hdpl])

    if 0x100 in info:
        result['token_formats'] = int.from_bytes(info[0x100], 'little')

    if 0x101 in info:
        result['certificate_formats'] = int.from_bytes(info[0x101], 'little')

    if 0x102 in info:
        result['cryptosystems'] = []
        crypto_ids = []
        for b in info[0x102]:
            name = {0x01: "Ecdsa-P256 SHA256", 0x80: "ST Password"}.get(b, f"Unknown ({b:#04x})")
            result['cryptosystems'].append(name)
            crypto_ids.append(b)
        result['_crypto_ids'] = crypto_ids

    if 0x8000 in info and len(info[0x8000]) >= 4:
        val = _u32(info[0x8000])
        result['provisioning_integrity'] = val
        result['provisioning_integrity_status'] = {
            0xEAEAEAEA: "VALID", 0xF5F5F5F5: "INVALID",
        }.get(val, "UNKNOWN")

    if 7 in info and len(info[7]) >= 4:
        perm_mask = _u32(info[7], 0)
        result['permission_mask'] = perm_mask
        result['permissions'] = [
            {b: PERM_NAMES[b]}
            for b in sorted((b for b in PERM_NAMES if perm_mask & (1 << b)), reverse=True)
        ]

    # TZ inference: per AN6008 Table 3, password method only when TZEN=0xC3
    # (disabled), certificate method only when TZEN=0xB4 (enabled)
    crypto_ids = result.get('_crypto_ids', [])
    lifecycle_raw = result.get('psa_lifecycle_raw', 0)
    tz_lifecycles = {0x30C6, 0x50C6}
    if lifecycle_raw in tz_lifecycles:
        result['trustzone'] = "Enabled"
    elif 0x01 in crypto_ids and 0x80 not in crypto_ids:
        result['trustzone'] = "Enabled"
    elif 0x80 in crypto_ids and 0x01 not in crypto_ids:
        result['trustzone'] = "Disabled"
    elif 0x01 in crypto_ids and 0x80 in crypto_ids:
        result['trustzone'] = "Unknown (both auth methods available)"
    else:
        result['trustzone'] = "Unknown"

    return result


def print_discovery(info, as_json=False):
    d = _extract_discovery(info)

    if as_json:
        out = {}
        if 'target_id' in d:
            out['target_id'] = f"0x{d['target_id']:03X}"
        for k in ('soc_id', 'sda_version', 'vendor_id', 'psa_lifecycle',
                  'psa_auth_version'):
            if k in d:
                out[k] = d[k]
        if 'trustzone' in d:
            out['trustzone'] = d['trustzone']
        for key, label in [('hdpl1', 'hdpl1_status'), ('hdpl2', 'hdpl2_status'),
                           ('hdpl3', 'hdpl3_status')]:
            if key in d:
                out[label] = f"0x{d[key]:08X}"
        if 'token_formats' in d:
            out['token_formats'] = f"0x{d['token_formats']:08X}"
        if 'certificate_formats' in d:
            out['certificate_formats'] = f"0x{d['certificate_formats']:08X}"
        if 'cryptosystems' in d:
            out['cryptosystems'] = d['cryptosystems']
        if 'provisioning_integrity' in d:
            out['provisioning_integrity'] = f"0x{d['provisioning_integrity']:08X}"
            out['provisioning_integrity_status'] = d['provisioning_integrity_status']
        if 'permissions' in d:
            out['permissions'] = d['permissions']
        print(json.dumps(out))
        return

    def _row(label, value):
        print(f"  {label + ' ':.<40s} {value}")

    print("General:")
    if 'target_id' in d:
        _row("Target ID", f"0x{d['target_id']:03X}")
    if 'soc_id' in d:
        _row("SoC ID", d['soc_id'])
    if 'vendor_id' in d:
        _row("Vendor", d['vendor_id'])
    if 'sda_version' in d:
        _row("SDA version", d['sda_version'])
    if 'psa_auth_version' in d:
        _row("PSA auth version", d['psa_auth_version'])

    print("Security:")
    if 'psa_lifecycle' in d:
        _row("PSA lifecycle", d['psa_lifecycle'])
    if 'trustzone' in d:
        _row("TrustZone (TZEN)", d['trustzone'])
    for key, label in [('hdpl1', 'HDPL1 status'), ('hdpl2', 'HDPL2 status'),
                       ('hdpl3', 'HDPL3 status')]:
        if key in d:
            val = d[key]
            hint = {0xFFFFFFFF: "not configured", 0x00000000: "configured"}.get(val, "")
            display = f"0x{val:08X}" + (f" ({hint})" if hint else "")
            _row(label, display)
    if 'provisioning_integrity' in d:
        status = d['provisioning_integrity_status']
        _row("Provisioning integrity", f"0x{d['provisioning_integrity']:08X} ({status})")

    print("Authentication:")
    if 'token_formats' in d:
        _row("Token formats", f"0x{d['token_formats']:08X}")
    if 'certificate_formats' in d:
        _row("Certificate formats", f"0x{d['certificate_formats']:08X}")
    if 'cryptosystems' in d:
        for name in d['cryptosystems']:
            _row("Cryptosystem", name)

    if 'permissions' in d and d['permissions']:
        print("Available permissions:")
        bits = sorted((b for b in PERM_NAMES if d['permission_mask'] & (1 << b)), reverse=True)
        for i, bit in enumerate(bits):
            letter = chr(ord('a') + i)
            _row(f"({letter}/{bit})", PERM_NAMES[bit])


def _wait_auth_result(mbox, regression):
    """Read the target's answer to the final AUTH_RESPONSE.

    A plain debug reopening answers with an ordinary ADAC response packet and
    nothing more: the ROM applies the permissions and carries on booting. A
    regression instead reports FROK/PROK once the erase has completed, which it
    may do in place of the response packet.
    """
    first = mbox._transport.fifo_read()

    if first in (FROK, PROK):
        print("Authentication successful!")
        return True
    if first == DERR:
        raise RuntimeError("Authentication failed (DERR)")

    status = (first >> 16) & 0xFFFF
    word_count = mbox._transport.fifo_read() & 0x3FFFFFFF
    for _ in range(word_count):
        mbox._transport.fifo_read()
    if status & 0xFFFD:
        raise RuntimeError(f"Authentication rejected: status={status:#x}")

    if not regression:
        print("Authentication successful!")
        return True

    print("Waiting for regression to complete...")
    deadline = time.monotonic() + 40.0
    while time.monotonic() < deadline:
        try:
            ack = mbox._transport.fifo_read()
        except Exception:
            continue
        if ack in (FROK, PROK):
            print("Regression complete!")
            return True
        if ack == DERR:
            raise RuntimeError("Regression failed (DERR)")
    raise TimeoutError("Regression timeout")


def da_authenticate_cert(mbox, key_path, chain_path, permissions):
    with open(key_path, 'rb') as f:
        private_key = load_pem_private_key(f.read(), password=None)
    with open(chain_path, 'rb') as f:
        chain_data = base64.b64decode(f.read().strip())

    assert len(permissions) == 16

    print("Sending AUTH_START...")
    mbox.send_packet(ADAC_AUTH_START)
    status, resp = mbox.recv_packet()
    if status != 0 or len(resp) < 36:
        raise RuntimeError(f"AUTH_START failed: status={status:#x} len={len(resp)}")
    challenge = resp[4:36]
    print(f"Challenge: {challenge.hex()}")

    token_body  = struct.pack('<HBB', 1, 1, 0)
    token_body += struct.pack('<I', 0)
    token_body += permissions
    token_body += b'\x00' * 32

    der_sig = private_key.sign(token_body + challenge, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, 'big') + s.to_bytes(32, 'big')

    token = struct.pack('<II', 0x02000000, 0x78) + token_body + raw_sig

    chain_entries = parse_tlv_entries(chain_data, pad=True)
    for i, (tlv_type, _, raw_entry) in enumerate(chain_entries):
        print(f"Sending certificate {i+1}/{len(chain_entries)} (type={tlv_type:#06x})...")
        mbox.send_packet(ADAC_AUTH_RESPONSE, raw_entry)
        st, _ = mbox.recv_packet()
        if st & 0xFFFD:
            raise RuntimeError(f"Certificate {i+1} rejected: status={st:#x}")

    print("Sending signed token...")
    mbox.send_packet(ADAC_AUTH_RESPONSE, token)

    print("Waiting for result...")
    # bit 12 = TZ regression, bit 14 = full regression
    return _wait_auth_result(mbox, regression=bool(permissions[1] & 0x50))


def da_authenticate_password(mbox, password):
    if isinstance(password, str):
        password = password.encode('utf-8')

    print("Sending AUTH_START...")
    mbox.send_packet(ADAC_AUTH_START)
    status, _ = mbox.recv_packet()
    if status != 0:
        raise RuntimeError(f"AUTH_START failed: status={status:#x}")

    pwd_tlv = build_tlv(0x8000, password)
    print("Sending password...")
    mbox.send_packet(ADAC_AUTH_RESPONSE, pwd_tlv)

    st, _ = mbox.recv_packet()
    if st & 0xFFFD:
        raise RuntimeError(f"Password rejected: status={st:#x}")

    print("Authentication successful!")
    return True


def da_lock_debug(mbox):
    mbox.send_packet(ADAC_LOCK_DEBUG)
    status, _ = mbox.recv_packet()
    if status != 0:
        raise RuntimeError(f"LOCK_DEBUG failed: status={status:#x}")
    print("Debug locked")


# ── Flash / OB / SDP operations ──────────────────────────────────────

def _flash_reg(session, regs, offset):
    return session.read32(regs.base + offset)


def _flash_wreg(session, regs, offset, val):
    session.write32(regs.base + offset, val)


def _flash_clear_errors(session, regs):
    sr = _flash_reg(session, regs, regs.sr)
    if sr & FLASH_ERROR:
        _flash_wreg(session, regs, regs.ccr, sr & FLASH_ERROR)


def _flash_wait_busy(session, regs, timeout=5.0):
    deadline = time.monotonic() + timeout
    polls = 0
    while True:
        sr = _flash_reg(session, regs, regs.sr)
        if sr & FLASH_ERROR:
            _flash_wreg(session, regs, regs.ccr, sr & FLASH_ERROR)
            raise RuntimeError(f"Flash error: SR={sr:#010x}")
        if not (sr & (FLASH_BSY | FLASH_WBNE | FLASH_DBNE)):
            return
        if time.monotonic() > deadline:
            raise TimeoutError(f"Flash busy timeout (SR={sr:#010x})")
        polls += 1
        if polls > 10:
            time.sleep(0.001)


def _flash_unlock(session, regs):
    cr = _flash_reg(session, regs, regs.cr)
    if not (cr & FLASH_LOCK):
        return
    _flash_wreg(session, regs, regs.keyr, FLASH_KEY1)
    _flash_wreg(session, regs, regs.keyr, FLASH_KEY2)
    cr = _flash_reg(session, regs, regs.cr)
    if cr & FLASH_LOCK:
        raise RuntimeError("Flash unlock failed")


def _flash_opt_unlock(session):
    optcr = _flash_reg(session, FLASH_REGS_NS, FLASH_OPTCR)
    if not (optcr & FLASH_OPTLOCK):
        return
    _flash_wreg(session, FLASH_REGS_NS, FLASH_OPTKEYR, FLASH_OKEY1)
    _flash_wreg(session, FLASH_REGS_NS, FLASH_OPTKEYR, FLASH_OKEY2)
    optcr = _flash_reg(session, FLASH_REGS_NS, FLASH_OPTCR)
    if optcr & FLASH_OPTLOCK:
        raise RuntimeError("Option byte unlock failed")


def _flash_select_regs(session):
    tzen = _flash_read_tzen(session)
    pstate = _flash_read_pstate(session)
    needs_secure = tzen and pstate == 0xED
    if needs_secure:
        session.set_secure(True)
        return FLASH_REGS_S, True
    return FLASH_REGS_NS, False


def flash_mass_erase(session):
    session.cpu_halt()
    regs, needs_secure = _flash_select_regs(session)

    if needs_secure:
        _flash_set_secbb(session, regs, 0xFFFFFFFF)

    try:
        _flash_clear_errors(session, regs)
        _flash_wait_busy(session, regs)
        _flash_unlock(session, regs)
        _flash_wreg(session, regs, regs.cr, FLASH_MER | FLASH_STRT)
        _flash_wait_busy(session, regs, timeout=30.0)
        _flash_wreg(session, regs, regs.cr, FLASH_LOCK)
    finally:
        if needs_secure:
            _flash_set_secbb(session, regs, 0x00000000)
            session.set_secure(False)


def _flash_read_tzen(session):
    optsr2 = session.read32(FLASH_REGS_NS.base + 0x070)
    return ((optsr2 >> 24) & 0xFF) == 0xB4


def _flash_read_pstate(session):
    optsr = session.read32(FLASH_REGS_NS.base + 0x050)
    return (optsr >> 8) & 0xFF


def _flash_set_secbb(session, regs, value):
    _flash_wait_busy(session, regs)
    for off in FLASH_SECBB1 + FLASH_SECBB2:
        _flash_wreg(session, regs, off, value)


def _flash_get_bank1_sectors(session):
    flash_size_kb = session.read32(FLASH_SIZE_ADDR) & 0xFFFF
    if flash_size_kb == 0 or flash_size_kb == 0xFFFF:
        flash_size_kb = 2048
    return (flash_size_kb * 1024 // FLASH_SECTOR_SIZE) // 2


def flash_sector_erase(session, regs, sectors, bank1_sectors):
    _flash_clear_errors(session, regs)
    _flash_wait_busy(session, regs)
    _flash_unlock(session, regs)
    for sector_num in sectors:
        erase_flags = FLASH_SER | FLASH_STRT
        if sector_num >= bank1_sectors:
            snb = sector_num - bank1_sectors
            erase_flags |= (snb << FLASH_SNB_POS) | FLASH_BKSEL
        else:
            erase_flags |= sector_num << FLASH_SNB_POS
        _flash_wreg(session, regs, regs.cr, erase_flags)
        _flash_wait_busy(session, regs, timeout=10.0)
    _flash_wreg(session, regs, regs.cr, FLASH_LOCK)


def _wait_loader_ack(session, ctrl):
    deadline = time.monotonic() + 30.0
    while True:
        if session.read32(ctrl + 0x04) >= 2:
            return
        if time.monotonic() > deadline:
            raise TimeoutError("Flash loader timeout")


def _secure_halt_at_reset(session):
    """Warm-reset CPU and halt at reset vector (guaranteed Secure state)."""
    session.write32(DHCSR, DBGKEY | 0x03)
    time.sleep(0.01)
    demcr = session.read32(DEMCR)
    session.write32(DEMCR, demcr | 1)  # VC_CORERESET
    session.write32(AIRCR, 0x05FA0004)  # VECTKEY | SYSRESETREQ
    time.sleep(0.01)
    deadline = time.monotonic() + 2.0
    while True:
        try:
            if session.read32(DHCSR) & (1 << 17):  # S_HALT
                break
        except Exception:
            pass
        if time.monotonic() > deadline:
            raise TimeoutError("CPU did not halt after reset")
        time.sleep(0.01)
    session.write32(DEMCR, demcr & ~1)


def flash_write_image(session, hex_path, erase=True, verify=True):
    operation_started = time.monotonic()
    ih = IntelHex(str(hex_path))

    segments = []
    for start, end in ih.segments():
        data = ih.tobinstr(start=start, end=end - 1)
        segments.append((start, data))

    if not segments:
        raise ValueError("Hex file contains no data")

    total_bytes = sum(len(d) for _, d in segments)
    print(f"  {hex_path}: {total_bytes} bytes in {len(segments)} segment(s)")

    session.cpu_halt()
    regs, needs_secure = _flash_select_regs(session)
    mem_offset = (FLASH_MEM_BASE_S - FLASH_MEM_BASE) if needs_secure else 0

    if needs_secure:
        _flash_set_secbb(session, regs, 0xFFFFFFFF)

    try:
        bank1_sectors = _flash_get_bank1_sectors(session)

        if erase:
            sectors_to_erase = set()
            for addr, data in segments:
                offset = addr - FLASH_MEM_BASE
                first_sector = offset // FLASH_SECTOR_SIZE
                last_sector = (offset + len(data) - 1) // FLASH_SECTOR_SIZE
                for s in range(first_sector, last_sector + 1):
                    sectors_to_erase.add(s)

            print(f"  Erasing {len(sectors_to_erase)} sector(s)...")
            erase_started = time.monotonic()
            flash_sector_erase(session, regs, sorted(sectors_to_erase), bank1_sectors)
            print(f"  Erased {len(sectors_to_erase)} sector(s) in {time.monotonic() - erase_started:.2f}s")

        write_started = time.monotonic()
        if session._link:
            if needs_secure:
                _secure_halt_at_reset(session)
                _flash_set_secbb(session, regs, 0xFFFFFFFF)

            sram = _LOADER_SRAM_S if needs_secure else _LOADER_SRAM_NS
            ctrl = sram + _LOADER_CTRL
            bufs = [sram + _LOADER_BUF_A, sram + _LOADER_BUF_B]
            loader_r6 = regs.base + (regs.sr - 0x020)

            session.write_block(sram, _FLASH_LOADER)
            session.write_block(ctrl, b'\x00' * 0x14)

            _flash_wait_busy(session, regs)
            _flash_unlock(session, regs)

            session.cpu_write_reg(0, ctrl)
            session.cpu_write_reg(1, loader_r6)
            session.cpu_write_reg(16, 0x01000000)  # xPSR: Thumb
            session.cpu_write_reg(15, sram)
            session.cpu_resume()

            chunks = []
            for addr, data in segments:
                pad = (FLASH_DATA_WIDTH - len(data) % FLASH_DATA_WIDTH) % FLASH_DATA_WIDTH
                if pad:
                    data = data + b'\xFF' * pad
                for off in range(0, len(data), _LOADER_CHUNK):
                    chunks.append((addr + mem_offset + off, data[off:off + _LOADER_CHUNK]))

            written = 0
            for i, (flash_addr, chunk) in enumerate(chunks):
                buf = bufs[i % 2]
                session.write_block(buf, chunk)
                if i > 0:
                    _wait_loader_ack(session, ctrl)
                session.write_block(ctrl + 0x04, struct.pack(
                    '<IIII', 0, buf, flash_addr, len(chunk) // FLASH_DATA_WIDTH))
                session.write32(ctrl + 0x00, 1)
                written += len(chunk)
                print(f"  Writing... {written * 100 // total_bytes}%", end='\r')

            if chunks:
                _wait_loader_ack(session, ctrl)

            sr = _flash_reg(session, regs, regs.sr)
            if sr & FLASH_ERROR:
                session.cpu_halt()
                _flash_wreg(session, regs, regs.ccr, sr & FLASH_ERROR)
                raise RuntimeError(f"Flash error: SR={sr:#010x}")

            session.cpu_halt()
            _flash_wreg(session, regs, regs.cr, FLASH_LOCK)
            print(f"  Writing... 100% ({time.monotonic() - write_started:.2f}s)")

        else:
            _flash_wait_busy(session, regs)
            _flash_unlock(session, regs)
            _flash_wreg(session, regs, regs.cr, FLASH_PG)

            written = 0
            for addr, data in segments:
                pad_len = (FLASH_DATA_WIDTH - len(data) % FLASH_DATA_WIDTH) % FLASH_DATA_WIDTH
                if pad_len:
                    data = data + b'\xFF' * pad_len

                for i in range(0, len(data), FLASH_DATA_WIDTH):
                    session.write_block(addr + mem_offset + i, data[i:i + FLASH_DATA_WIDTH])
                    _flash_wait_busy(session, regs)
                    written += FLASH_DATA_WIDTH

                    if written % 0x4000 == 0:
                        pct = written * 100 // total_bytes
                        print(f"  Writing... {pct}%", end='\r')

            _flash_wreg(session, regs, regs.cr, 0)
            _flash_wreg(session, regs, regs.cr, FLASH_LOCK)
            print(f"  Writing... 100% ({time.monotonic() - write_started:.2f}s)")

        if verify:
            print(f"  Verifying...")
            verify_started = time.monotonic()
            for addr, data in segments:
                for i in range(0, len(data), _VERIFY_CHUNK):
                    chunk_len = min(_VERIFY_CHUNK, len(data) - i)
                    actual = session.read_block(addr + mem_offset + i, chunk_len)
                    expected = data[i:i + chunk_len]
                    if actual[:chunk_len] != expected:
                        mismatch = next(j for j in range(chunk_len)
                                        if expected[j] != actual[j])
                        raise RuntimeError(
                            f"Verify failed at {addr + i + mismatch:#010x}: "
                            f"expected {expected[mismatch]:#04x}, got {actual[mismatch]:#04x}")
            print(f"  Verified in {time.monotonic() - verify_started:.2f}s")

        print(f"  Flash complete: {total_bytes} bytes written in "
              f"{time.monotonic() - operation_started:.2f}s")

    finally:
        if needs_secure:
            _flash_set_secbb(session, regs, 0x00000000)
            session.set_secure(False)


def ob_read(session, names=None):
    if names is None:
        names = list(OB_FIELDS.keys())
    result = {}
    reg_cache = {}
    for name in names:
        canon = OB_FIELDS_CI.get(name.upper())
        if not canon:
            raise ValueError(f"Unknown option byte: {name}")
        cur_addr, _, bit_off, bit_width = OB_FIELDS[canon]
        if cur_addr not in reg_cache:
            reg_cache[cur_addr] = session.read32(cur_addr)
        mask = (1 << bit_width) - 1
        result[canon] = (reg_cache[cur_addr] >> bit_off) & mask
    return result


def ob_write(session, fields):
    by_prg = {}
    for name, value in fields.items():
        canon = OB_FIELDS_CI.get(name.upper())
        if not canon:
            raise ValueError(f"Unknown option byte: {name}")
        cur_addr, prg_addr, bit_off, bit_width = OB_FIELDS[canon]
        mask = (1 << bit_width) - 1
        if value & ~mask:
            raise ValueError(f"{canon}: value {value:#x} exceeds {bit_width}-bit field")
        if prg_addr not in by_prg:
            by_prg[prg_addr] = (cur_addr, [])
        by_prg[prg_addr][1].append((canon, value, bit_off, bit_width))

    _flash_wait_busy(session, FLASH_REGS_NS)
    _flash_opt_unlock(session)
    for prg_addr, (cur_addr, field_list) in by_prg.items():
        reg_val = session.read32(cur_addr)
        for _, value, bit_off, bit_width in field_list:
            mask = ((1 << bit_width) - 1) << bit_off
            reg_val = (reg_val & ~mask) | ((value << bit_off) & mask)
        session.write32(prg_addr, reg_val)

    _flash_wreg(session, FLASH_REGS_NS, FLASH_OPTCR, FLASH_OPTSTRT)
    try:
        _flash_wait_busy(session, FLASH_REGS_NS)
        _flash_wreg(session, FLASH_REGS_NS, FLASH_OPTCR, FLASH_OPTLOCK)
    except Exception:
        # Some OB changes (SECBOOT_LOCK, BOOT_UBE, TZEN) trigger an
        # option byte reload that resets the debug port. The write
        # itself succeeded; the target is just rebooting.
        time.sleep(0.5)


def _crc32_stm(words):
    """Calculate the word-oriented STM32 CRC used by RSSLIB provisioning."""
    crc = 0xFFFFFFFF
    poly = 0x04C11DB7
    for w in words:
        crc ^= w
        for _ in range(32):
            if crc & 0x80000000:
                crc = ((crc << 1) ^ poly) & 0xFFFFFFFF
            else:
                crc = (crc << 1) & 0xFFFFFFFF
    return crc


def sdp_provision(session, obk_path):
    """Provision one OBK through SWD by calling RSSLIB on the target CPU."""
    data = Path(obk_path).read_bytes()
    if len(data) < 12:
        raise ValueError("OBK file too small")

    p_destination, size, do_enc_flag = struct.unpack_from('<III', data, 0)
    payload = data[12:12 + size]
    if len(payload) < size:
        raise ValueError(f"OBK file truncated: expected {size} bytes, got {len(payload)}")

    do_encryption = 0xF5F5A0AA if do_enc_flag == 1 else 0xCACA0AA0

    crc_buf = payload + struct.pack('<III', p_destination, size, do_encryption)
    n_words = len(crc_buf) // 4
    crc_words = [struct.unpack_from('<I', crc_buf, i * 4)[0] for i in range(n_words)]
    crc = _crc32_stm(crc_words)

    func_ptr = session.read32(RSSLIB_PFUNC_BASE)
    session._log(f"RSSLIB DataProvisioning @ {func_ptr:#010x}")

    # STiROT marks the first 16KB of SRAM3 as secure (MPCBB3 SECCFGR0/1=0xFFFFFFFF),
    # but leaves blocks at offset 0x4000+ non-secure for SDP access via the debug AP.
    base = SRAM3_BASE + 0x4000

    session.cpu_halt()
    session._log("CPU halted")

    session.write32(base, 0x0000BE00)
    session.write_block(base + 0x18, payload)
    session.write32(base + 0x04, base + 0x18)
    session.write32(base + 0x08, p_destination)
    session.write32(base + 0x0C, size)
    session.write32(base + 0x10, do_encryption)
    session.write32(base + 0x14, crc)

    session.cpu_write_reg(0, base + 0x04)
    session.cpu_write_reg(14, base | 0x01)
    session.cpu_write_reg(15, func_ptr)
    session.cpu_write_reg(16, 0x01000000)

    session._log("Executing RSSLIB_DataProvisioning...")
    session.cpu_resume()

    deadline = time.monotonic() + 20.0
    while True:
        if session.read32(DHCSR) & (1 << 17):
            break
        if time.monotonic() > deadline:
            raise TimeoutError("RSSLIB_DataProvisioning timeout (20s)")
        time.sleep(0.05)

    result = session.cpu_read_reg(0)
    session._log(f"RSSLIB returned {result:#010x}")

    if result == RSSLIB_SUCCESS:
        print(f"SDP: {Path(obk_path).name} provisioned successfully")
    elif result == 0xF5F5E0E0:
        raise RuntimeError("SDP failed: RAM not in SRAM3, OBK addr misaligned, or data too large")
    else:
        raise RuntimeError(f"SDP failed: unexpected return {result:#010x}")


def sdp_provision_usb(connection, obk_path):
    """Provision one OBK through the STM32H573 system bootloader.

    An OBK contains a 12-byte header followed by its payload::

        destination, payload_size, encryption_flag, payload

    The bootloader expects the payload at 0x20054018 and this five-word RSSLIB
    argument structure at 0x20054004::

        payload_pointer, destination, size, encryption_magic, crc

    The CRC covers the payload followed by destination, size, and encryption
    magic. USB command 0x83 receives the argument-structure address.
    """
    data = Path(obk_path).read_bytes()
    if len(data) < 12:
        raise ValueError("OBK file too small")

    p_destination, size, do_enc_flag = struct.unpack_from('<III', data, 0)
    if len(data) < 12 + size:
        raise ValueError(f"OBK file truncated: expected {size} payload bytes, got {len(data) - 12}")
    if len(data) != 12 + size:
        raise ValueError(f"OBK file has {len(data) - 12 - size} unexpected trailing bytes")
    if p_destination % 4:
        raise ValueError(f"OBK destination must be 32-bit aligned, got {p_destination:#010x}")
    if size % 4:
        raise ValueError(f"OBK payload size must be 32-bit aligned, got {size}")
    if size > USB_SDP_END - USB_SDP_PAYLOAD:
        raise ValueError(f"OBK payload is too large for USB staging RAM ({size} bytes)")
    if do_enc_flag not in (0, 1):
        raise ValueError(f"OBK encryption flag must be 0 or 1, got {do_enc_flag}")

    payload = data[12:12 + size]
    do_encryption = 0xF5F5A0AA if do_enc_flag == 1 else 0xCACA0AA0
    crc_buf = payload + struct.pack('<III', p_destination, size, do_encryption)
    crc_words = [struct.unpack_from('<I', crc_buf, offset)[0]
                 for offset in range(0, len(crc_buf), 4)]
    crc = _crc32_stm(crc_words)
    args = struct.pack('<IIIII', USB_SDP_PAYLOAD, p_destination, size,
                       do_encryption, crc)

    connection._log(f"Staging {size} payload bytes at {USB_SDP_PAYLOAD:#010x}")
    connection.write_memory(USB_SDP_PAYLOAD, payload)
    connection.write_memory(USB_SDP_ARGS, args)
    connection._log("Executing STM32H573 data provisioning command 0x83")
    connection.provision(USB_SDP_ARGS)
    print(f"SDP: {Path(obk_path).name} provisioned successfully over USB")


# ── CLI ────────────────────────────────────────────────────────────────

def parse_permissions(s):
    mask = 0
    for tok in s.replace(' ', '').split(','):
        tok = tok.lower()
        if tok == 'full':
            return b'\xFF' * 16
        elif tok in PERM_LETTER_TO_BIT:
            mask |= 1 << PERM_LETTER_TO_BIT[tok]
        elif tok.isdigit() and int(tok) in PERM_NAMES:
            mask |= 1 << int(tok)
        else:
            valid = ', '.join(f"{l}/{b}" for l, b in PERM_LETTER_TO_BIT.items())
            raise ValueError(f"Unknown permission '{tok}'. Valid: full, {valid}")
    return struct.pack('<I', mask) + b'\x00' * 12


def _make_conn(args, no_reset=False):
    base = int(args.dbgmcu_base, 0) if args.dbgmcu_base else None
    ap = args.ap if args.ap is not None else None
    return STLinkConnection(ap_mem=ap, dbgmcu_base=base, verbose=args.verbose,
                            no_reset=no_reset, frequency=args.frequency)


def cmd_discovery(args):
    with _make_conn(args) as conn:
        mbox = DebugMailbox(conn)
        mbox.open_comms()
        info = da_discovery(mbox)
        print_discovery(info, as_json=args.json)
        conn.leave_da()


def cmd_auth(args):
    with _make_conn(args) as conn:
        mbox = DebugMailbox(conn)
        mbox.open_comms()
        info = da_discovery(mbox)
        print_discovery(info, as_json=args.json)

        crypto_data = info.get(0x102, b'')
        crypto_type = crypto_data[-1] if crypto_data else 0

        if crypto_type == 0x01:
            if not args.key or not args.chain:
                sys.exit("Error: certificate auth requires --key and --chain")
            perms = parse_permissions(args.permissions)
            da_authenticate_cert(mbox, args.key, args.chain, perms)
        elif crypto_type == 0x80:
            if not args.password:
                sys.exit("Error: password auth requires --password")
            da_authenticate_password(mbox, args.password)
        else:
            sys.exit(f"Error: unsupported cryptosystem {crypto_type:#04x}")


def cmd_close(args):
    with _make_conn(args) as conn:
        mbox = DebugMailbox(conn)
        mbox.open_comms()
        da_lock_debug(mbox)


def _fmt_ob(name, val):
    _, _, _, width = OB_FIELDS[name]
    fmt_w = (width + 3) // 4
    line = f"  {name:.<30s} 0x{val:0{fmt_w}X}"
    desc = OB_VALUES.get(name, {}).get(val)
    if desc:
        line += f"  ({desc})"
    return line


def cmd_ob_read(args):
    with _make_conn(args) as conn:
        names = args.names if args.names else None
        values = ob_read(conn, names)
        if args.json:
            print(json.dumps({k: f"0x{v:X}" for k, v in values.items()}))
        elif names:
            for name, val in values.items():
                print(_fmt_ob(name, val))
        else:
            for cat_name, cat_fields in OB_CATEGORIES:
                print(f"{cat_name}:")
                for name in cat_fields:
                    if name in values:
                        print(_fmt_ob(name, values[name]))
                print()


def cmd_ob_write(args):
    fields = {}
    for a in args.assignments:
        if '=' not in a:
            sys.exit(f"Error: expected NAME=VALUE, got '{a}'")
        name, val_str = a.split('=', 1)
        fields[name] = int(val_str, 0)
    with _make_conn(args) as conn:
        ob_write(conn, fields)
        print(f"Option bytes written: {', '.join(fields.keys())}")


def cmd_erase(args):
    with _make_conn(args) as conn:
        flash_mass_erase(conn)
        print("Mass erase complete")


def cmd_sdp(args):
    if args.usb:
        if not Path(args.obk_file).is_file():
            raise ValueError(f"OBK file not found: {args.obk_file}")
        with USBDFUConnection(device_index=args.usb_index, verbose=args.verbose,
                              allow_unsupported_target=args.allow_unsupported_target) as conn:
            sdp_provision_usb(conn, args.obk_file)
    else:
        with _make_conn(args, no_reset=True) as conn:
            sdp_provision(conn, args.obk_file)


def cmd_flash(args):
    hex_path = Path(args.hex_file)
    if not hex_path.exists():
        sys.exit(f"Error: file not found: {hex_path}")
    with _make_conn(args) as conn:
        flash_write_image(conn, hex_path,
                          erase=not args.no_erase,
                          verify=not args.no_verify)


def cmd_reset(args):
    with _make_conn(args) as conn:
        conn.reset()
        print("Reset complete")


def main():
    p = argparse.ArgumentParser(
        description="STM32 Programmer (Debug Auth + Provisioning)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
examples:
  %(prog)s da discovery
  %(prog)s da auth --password 0123456789012345 -p full
  %(prog)s da close
  %(prog)s ob read TZEN PRODUCT_STATE
  %(prog)s ob write TZEN=0xB4
  %(prog)s flash firmware.hex
  %(prog)s erase
  %(prog)s sdp DA_Config.obk
  %(prog)s sdp --usb DA_Config.obk
  %(prog)s reset
""",
    )
    p.add_argument('-v', '--verbose', action='store_true')
    p.add_argument('--json', action='store_true', help='JSON output')
    p.add_argument('--ap', type=int, default=None,
                   help='AHB-AP index override (default: 1)')
    p.add_argument('--dbgmcu-base', type=str, default=None,
                   help='DBGMCU base address override (hex)')
    p.add_argument('-f', '--frequency', type=int, default=8_000_000,
                   help='SWD clock frequency in Hz (default: 8000000)')
    sub = p.add_subparsers(dest='command', required=True)

    # ── da ──
    da = sub.add_parser('da', help='Debug Authentication (ADAC)')
    da_sub = da.add_subparsers(dest='da_command', required=True)
    da_sub.add_parser('discovery', help='ADAC discovery — print target info')
    a = da_sub.add_parser('auth', help='Authenticate')
    a.add_argument('--key', help='Leaf private key PEM')
    a.add_argument('--chain', help='Base64-encoded certificate chain')
    a.add_argument('--password', help='Password (for password-based auth)')
    a.add_argument('-p', '--permissions', required=True,
                   help='Comma-separated letters or bit numbers, or "full"')
    da_sub.add_parser('close', help='Lock debug')

    # ── ob ──
    ob = sub.add_parser('ob', help='Option bytes read/write')
    ob_sub = ob.add_subparsers(dest='ob_command', required=True)
    ob_r = ob_sub.add_parser('read', help='Read option bytes')
    ob_r.add_argument('names', nargs='*', help='OB field names (all if omitted)')
    ob_w = ob_sub.add_parser('write', help='Write option bytes')
    ob_w.add_argument('assignments', nargs='+', help='NAME=VALUE pairs')

    # ── flash ──
    fl = sub.add_parser('flash', help='Flash a hex file')
    fl.add_argument('hex_file', help='Intel HEX file to flash')
    fl.add_argument('--no-erase', action='store_true', help='Skip sector erase')
    fl.add_argument('--no-verify', action='store_true', help='Skip readback verify')

    # ── erase ──
    sub.add_parser('erase', help='Mass erase flash')

    # ── sdp ──
    sdp = sub.add_parser('sdp', help='Secure Data Provisioning (OBKey)')
    sdp.add_argument('obk_file', help='.obk file path')
    sdp.add_argument('--usb', action='store_true', help='Provision through the USB DFU bootloader')
    sdp.add_argument('--usb-index', type=int,
                     help='Zero-based USB DFU device index (required if multiple are connected)')
    sdp.add_argument('--allow-unsupported-target', action='store_true',
                     help='Bypass interactive confirmation for a non-0x484 USB target')

    # ── reset ──
    sub.add_parser('reset', help='Hardware reset')

    args = p.parse_args()
    try:
        if args.command == 'da':
            {'discovery': cmd_discovery, 'auth': cmd_auth,
             'close': cmd_close}[args.da_command](args)
        elif args.command == 'ob':
            {'read': cmd_ob_read, 'write': cmd_ob_write}[args.ob_command](args)
        elif args.command == 'flash':
            cmd_flash(args)
        elif args.command == 'erase':
            cmd_erase(args)
        elif args.command == 'sdp':
            cmd_sdp(args)
        elif args.command == 'reset':
            cmd_reset(args)
    except (OSError, TimeoutError, RuntimeError, ValueError) as e:
        sys.exit(f"Error: {e}")


if __name__ == '__main__':
    main()
