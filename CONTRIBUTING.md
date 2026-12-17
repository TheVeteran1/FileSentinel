# Contributing

Thanks for taking an interest in FileSentinel. Contributions that improve correctness, portability, documentation, or testing are welcome.

## Before opening a pull request

1. Keep changes focused and explain the problem they solve.
2. Build on the platform you changed.
3. Include clear reproduction steps for bug fixes.
4. Update the README when commands, dependencies, supported platforms, or limitations change.
5. Do not commit generated binaries, local baselines, event logs, credentials, or personal data.

## Build checks

- Linux: install `build-essential` and `libssl-dev`, then run `make`.
- Windows: use the MSYS2 UCRT64 terminal, install the UCRT64 GCC toolchain and Make, then run `make`.

Please state which operating system and compiler you tested. Windows support is still being validated, so reports from native Windows environments are especially useful.

## Pull request description

Include the purpose of the change, relevant platform(s), build/test results, and any known limitations.
