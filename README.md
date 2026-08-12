# open-stm32-tools

Open Python replacements for STM32 programming and trusted-package creation
operations used by the STM32H5 secure-boot flow.

## Install

With uv:

```sh
uv sync
```

With plain Python:

```sh
python -m pip install -e .
```

## Commands

```sh
open-stm32programmer --help
obk-gen --help
stirot-sign --help
```

The modules can also be run without installed console scripts:

```sh
python -m open_stm32_tools.programmer --help
python -m open_stm32_tools.obk --help
python -m open_stm32_tools.signing --help
```

The Python modules are importable for higher-level orchestration:

```python
from open_stm32_tools import obk, programmer, signing
```

## STM32H573 USB SDP

`PRODUCT_STATE=Provisioning` is the expected state for this operation. On the
STM32H573 it activates system-memory bootloader Pattern 17, and the bootloader
data-provisioning command is available only at HDPL1.

Run provisioning with:

```sh
open-stm32programmer sdp --usb file.obk
```

The command performs these steps:

1. Opens an `0483:df11` DFU-mode device and verifies device ID `0x484`.
2. Reads the DFU transfer size and stores the physical USB port path.
3. Parses and validates the OBK header.
4. Writes the OBK payload to SRAM3 at `0x20054018`.
5. Builds the RSSLIB argument structure at `0x20054004`.
6. Sends data-provisioning command `0x83` with the argument address.
7. Polls DFU status until provisioning completes.
8. Sends reset command `0x81` and reconnects on the same physical USB port.

The RSSLIB argument structure contains five little-endian words:

```text
0x20054018       payload address
OBK destination destination address from the OBK header
OBK size        payload size from the OBK header
encryption      0xF5F5A0AA when enabled, otherwise 0xCACA0AA0
CRC             STM32 CRC over payload, destination, size, and encryption
```

Provisioning writes secure data and can be irreversible. Check the OBK and
target before running the command.

Only STM32H573 is supported. The USB bootloader reports device ID `0x484` for
the STM32H56x/H573 family, so the programmer cannot distinguish all members of
that family from the USB identity alone. Confirm the exact part number before
provisioning.

For any detected device ID other than `0x484`, the programmer prints a large
warning and requires this exact interactive confirmation:

```text
I UNDERSTAND THIS TARGET IS UNSUPPORTED
```

Automated environments must pass `--allow-unsupported-target` to bypass the
prompt. This flag does not add support for the target; it only acknowledges the
risk.

### Protocol capture

The framing, staging layout, completion polling, reset, and re-enumeration
sequence were validated against a CubeProgrammer capture and an end-to-end
STM32H573 test. To record another operation, start the capture while the target
is enumerated as `0483:df11`:

```sh
lsusb -d 0483:df11
tshark -D
sudo tshark -i usbmonN -w h573-sdp.pcapng
```

In another terminal, run the official operation from the repository root:

```sh
./STM32CubeProgrammer/bin/STM32_Programmer_CLI \
  -c port=usb1 -sdp test.obk -vb 3 -log cube-sdp.log
```

Stop `tshark` after CubeProgrammer finishes. Also record the descriptors:

```sh
lsusb -v -d 0483:df11 > h573-lsusb.txt
dfu-util -l > h573-dfu-util.txt
```

## License and provenance

Original code in this project is licensed under the Apache License 2.0. See
`LICENSE` and `PROVENANCE.md` for the scope of that grant and the documented
interoperability sources.

This project is independent and is not affiliated with, authorized by, or
endorsed by STMicroelectronics. STM32 and STiROT are trademarks or registered
trademarks of STMicroelectronics or its affiliates.
