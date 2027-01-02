[//]: # (SPDX-License-Identifier: CC-BY-4.0)
#   slhdsa-c
[![License: Apache](https://img.shields.io/badge/license-Apache--2.0-green.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![License: ISC](https://img.shields.io/badge/License-ISC-blue.svg)](https://opensource.org/licenses/ISC)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A portable C90 implementation of SLH-DSA ("Stateless Hash-Based Digital Signature Standard") as described in [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205).

* Supports all 12 parameter sets in FIPS 205, both "pure" and "internal" functions (without recompiling for various parameter sets), as well as prehash modes.
* Self-contained implementation without external dependencies. Can be easily included into applications.
* Passes NIST ACVP tests (all 1248 test cases currently in the default set.) Simple test wrapper included.
* ACVP tests for prehash modes with: SHA2-224, SHA2-256, SHA2-384, SHA2-512, SHA2-512/224, SHA2-512/256, SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE-128, SHAKE-256

This code was derived from [SLotH](https://github.com/slh-dsa/sloth) driver code written by Markku-Juhani O. Saarinen between 2023 and 2025. This source code has been relicensed and donated to the slhdsa-c project.

| FIPS 205 Name      | Cat | PK |  SK |   Sig |
|--------------------|-----|----|-----|-------|
| SLH-DSA-SHA2-128s  |  1  | 32 |  64 |  7856 |
| SLH-DSA-SHAKE-128s |  1  | 32 |  64 |  7856 |
| SLH-DSA-SHA2-128f  |  1  | 32 |  64 | 17088 |
| SLH-DSA-SHAKE-128f |  1  | 32 |  64 | 17088 |
| SLH-DSA-SHA2-192s  |  3  | 48 |  96 | 16224 |
| SLH-DSA-SHAKE-192s |  3  | 48 |  96 | 16224 |
| SLH-DSA-SHA2-192f  |  3  | 48 |  96 | 35664 |
| SLH-DSA-SHAKE-192f |  3  | 48 |  96 | 35664 |
| SLH-DSA-SHA2-256s  |  5  | 64 | 128 | 29792 |
| SLH-DSA-SHAKE-256s |  5  | 64 | 128 | 29792 |
| SLH-DSA-SHA2-256f  |  5  | 64 | 128 | 49856 |
| SLH-DSA-SHAKE-256f |  5  | 64 | 128 | 49856 |

## Status

slhdsa-c is work in progress. **WE DO NOT CURRENTLY RECOMMEND RELYING ON THIS LIBRARY IN A
PRODUCTION ENVIRONMENT OR TO PROTECT ANY SENSITIVE DATA.** Once we have the first stable version,
this notice will be removed.

## Security

**Zeroization.** In compliance with [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205), Section 3.1, slhdsa-c zeroizes intermediate buffers before returning from function calls. This reduces the likelihood of secret data leaking on the stack, but it does not eliminate it. For example, the C standard makes no guarantee about where a compiler allocates local structures and whether/where it makes copies of them. Also, in addition to entire structures, there may also be potentially exploitable leakage of individual values on the stack. If you need bullet-proof zeroization of the stack, you need to consider additional measures. A custom zeroization function can be provided via `SLH_CONFIG_CUSTOM_ZEROIZE`; see [slh_sys.h](slh_sys.h).


## x86-64 assembly code

On x86-64 ELF platforms such as Linux, the SHA2 parameter sets use assembly code for the compression functions of SHA2-256 and SHA2-512. The instruction set extensions are detected at run time, so a single binary runs on all x86-64 processors:

| CPU features        | SHA2-256                | SHA2-512                |
|---------------------|-------------------------|-------------------------|
| AVX-512 F/BW/DQ/VL  | 16 lanes                | 8 lanes                 |
| AVX2                | 8 lanes                 | 4 lanes                 |
| SHA-NI              | single lane             | portable C              |
| none of them        | portable C              | portable C              |

Key generation, signing, and verification use several lanes wherever they can ([`slh_sha2_mw.c`](slh_sha2_mw.c)). The remaining hashes use SHA-NI if available. The results are the same in all cases. The multi-way code needs about 25 kB of stack.

* All other platforms use the portable C code; so do all platforms if `SLH_NO_ASM` is defined, e.g. `CFLAGS=-DSLH_NO_ASM make`.
* Applications that do not use the makefile need to build the `*_x86_64.S` files too, unless `SLH_NO_ASM` is defined. These files are empty for other platforms.
* For testing, define `SLH_TEST_DISPATCH_OVERRIDE`. The environment variable `SLH_X86_CPU` then selects the features that may be used, as the sum of 1 (SHA-NI), 2 (AVX2), and 4 (AVX-512, which also needs AVX2):

```console
$ make clean
$ CFLAGS=-DSLH_TEST_DISPATCH_OVERRIDE make
$ SLH_X86_CPU=3 python3 test/acvp_client.py
```

##  Building and Running Known Answer Tests

The implementation in this directory includes the necessary hash functions and, hence, has no external library dependencies. On a Linux system, you can typically use `make` to build the test wrapper executable `xfips205`.

```console
$ make
gcc -Wall -Wextra -Werror=unused-result -Wpedantic -Werror -Wmissing-prototypes -Wshadow -Wpointer-arith -Wredundant-decls -Wno-long-long -Wno-unknown-pragmas -O3 -fomit-frame-pointer -std=c99 -pedantic -c sha2_256.c -o sha2_256.o
...
-O3 -fomit-frame-pointer -std=c99 -pedantic -o xfips205 sha2_256.o sha2_512.o sha3_api.o sha3_f1600.o slh_dsa.o slh_prehash.o slh_sha2.o slh_shake.o test/xfips205.o
```

###	Running the ACVP tests

[`test/acvp_client.py`](test/acvp_client.py) implement ACVP tests and can also be executed through `make test`.
The ACVP version can be specified by passing the `--version` argument to the [`test/acvp_client.py`](test/acvp_client.py). 
The static test vectors are automatically fetched from NIST's [ACVP-Server](https://github.com/usnistgov/ACVP-Server) repository on first execution.s

```console
$ make test
python3 test/acvp_client.py
Using ACVP test vectors version v1.1.0.40
Running 1248 tests with 16 parallel jobs
[PASS] keyGen SLH-DSA-SHA2-128s [1] slh_keygen_internal()
...
[PASS] sigVer SLH-DSA-SHAKE-256s [497] slh_verify_internal()

=== test summary ===
PASS: 1248
FAIL: 0
ALL GOOD!
```

`--coverage=quick` runs a subset of the tests that still covers every parameter set, signature interface, pre-hash function and sigVer failure reason; `--coverage=minimal` runs one test per parameter set, e.g. for testing under valgrind.

[`scripts/tests`](scripts/tests) builds and runs the tests for a given platform, e.g. under QEMU in the corresponding nix shell:

```console
$ nix develop .#cross-riscv32 -c ./scripts/tests --platform=linux/riscv32 --coverage=quick
```

##  Structure of the implementation

External applications should include `slh_dsa.h` and optionally `slh_prehash.h` if prehash modes are required, and link the files in the `slhdsa-c` directory (not `test`).

```
slhdsa-c
├── LICENSE             # "MIT or Apache 2.0" licenses
├── Makefile            # generic makefile
├── plat_local.h        # macros for rotations, endianness
├── README.md           # this file
├── sha2_256.c          # SHA2-256 core implementation
├── sha2_512.c          # SHA2-512 core implementation
├── sha2_api.h          # SHA2 hash API
├── sha3_api.c          # SHA3/SHAKE core implementation
├── sha3_api.h          # SHA2 hash API
├── sha3_f1600.c        # Keccak-f1600 permutation for SHA3
├── slh_adrs.h          # SLH-DSA address manipulation
├── slh_dsa.c           # implementation file for internal and pure functions
├── slh_dsa.h           # SLH-DSA API (include this externally)
├── slh_param.h         # SLH-DSA parameter set / instantiation structure
├── slh_prehash.c       # implementation of the pre-hash wrapper
├── slh_prehash.h       # HashSLH API (include this externally if you need it)
├── slh_sha2.c          # SLH-DSA instantiation for SHA2 hash family
├── slh_shake.c         # SLH-DSA instantiation for SHA3/SHAKE hash family
├── slh_var.h           # internal SLH-DSA context structure
└── test                # testing stuff (not for application)
    ├── Makefile        # makefile for local test tasks
    ├── acvp_client.py  # ACVP client
    └── xfips205.c      # command-line test harness
```

## Reporting security bugs

If you think you have found a security bug in slhdsa-c, please report the vulnerability through
Github's [private vulnerability reporting](https://github.com/pq-code-package/slhdsa-c/security).
Please do **not** create a public GitHub issue.
