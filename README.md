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

## License and provenance

Original code in this project is licensed under the Apache License 2.0. See
`LICENSE` and `PROVENANCE.md` for the scope of that grant and the documented
interoperability sources.

This project is independent and is not affiliated with, authorized by, or
endorsed by STMicroelectronics. STM32 and STiROT are trademarks or registered
trademarks of STMicroelectronics or its affiliates.
