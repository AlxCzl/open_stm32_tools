# Provenance

## Project origin

`open-stm32-tools` is an independently maintained interoperability project. It
implements operations needed to communicate with STM32 devices and to produce
artifacts consumed by STM32 secure-boot flows.

The implementation was developed from observed tool and device behavior,
generated artifact formats, USB and debug-protocol communication, public
technical information, and testing against STM32 hardware. Functional
behavior, protocol fields, register addresses, constants, and file-format facts
are recorded to enable interoperability.

No executable, shared library, firmware image, cryptographic key, certificate,
or source file from an official STMicroelectronics programming or trusted
package creation tool is intended to be distributed by this repository.

## Component notes

### Programmer

The programmer implementation communicates with ST-LINK and STM32 debug and
flash interfaces through pyOCD. Its debug-authentication and provisioning
behavior was implemented from protocol observations and device behavior.

Source comments identify the OpenOCD STM32H5 flash driver as a technical
reference for flash register definitions and controller semantics. Register
addresses, bit definitions, and hardware behavior are interoperability facts.
No OpenOCD source file is included in this project. Any future contribution
that copies or adapts copyrightable OpenOCD implementation code must preserve
the applicable OpenOCD license and must not be submitted as Apache-2.0-only
code.

The USB DFU transport follows the public USB DFU class protocol and ST
application note AN3156. STM32H573 data-provisioning command framing follows
the public STM32 system-memory bootloader documentation in AN2606. Its OBK
staging layout, command completion, and re-enumeration behavior were confirmed
from an STM32H573 USB interoperability capture and target testing.

### OBK generation and image signing

The trusted-package functionality was implemented by analyzing configuration
inputs, generated artifacts, secure-boot image formats, and target validation
behavior. It is intended to generate interoperable output without distributing
the official package creator.

## Third-party dependencies

Third-party Python packages, operating-system tools, and hardware interfaces
used by this project remain under their respective licenses. In particular,
pyOCD, cryptography, and IntelHex are dependencies and are not relicensed by
this project.

## License scope

The Apache License 2.0 grant applies only to material for which this project's
contributors hold the necessary rights. It does not grant rights to third-party
software, documentation, firmware, patents, trademarks, or confidential
information.

Contributors must submit independently authored work or clearly identify the
origin and license of adapted material. Do not contribute decompiled code,
proprietary binaries, confidential documentation, restricted test vectors, or
cryptographic secrets.

## Trademarks and affiliation

This project is independent and is not affiliated with, authorized by, or
endorsed by STMicroelectronics. STM32, ST-LINK, STiROT, and related names are
trademarks or registered trademarks of STMicroelectronics or its affiliates.
Their use here is solely to describe interoperability and compatibility.
