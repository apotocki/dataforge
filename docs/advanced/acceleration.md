# Hardware Acceleration

The **SHA-1** and **SHA-2** families and **CRC-32** support compile-time selectable
hardware-accelerated processing. All variants always have a portable scalar
fallback, so acceleration never changes results — only throughput.

## Acceleration profile

A single macro `DATAFORGE_ACCEL_PROFILE` selects the ISA tier for **all**
accelerated algorithms. Set it via `-DDATAFORGE_ACCEL_PROFILE=<value>`:

| Value | Name | Description |
|------:|------|-------------|
| `-1` | `AUTO` *(default)* | Runtime CPU detection — picks the best backend at first use via CPUID / `getauxval`, cached for the lifetime of the process. |
| `0` | `SCALAR` | Pure C++ — no ISA intrinsics. Compiles and runs anywhere. |
| `1` | `X86_SHA_NI` | x86 forced: SHA-NI + SSE4.1 for SHA-1/224/256; SSE4.1 for SHA-512 family. No runtime probing — CPU **must** support these. |
| `2` | `X86_AVX512` | x86 forced: SHA-NI for SHA-1/224/256 + AVX-512 message schedule for **all** SHA-2 variants including SHA-224/256. CPU **must** support AVX-512F/VL. |
| `3` | `ARM_NEON` | AArch64 forced: NEON-vectorised SHA-512 message schedule; SHA-1/224/256 use scalar. Runs on **any** AArch64 CPU. |
| `4` | `ARM_SHA` | AArch64 forced: SHA2 crypto extension for SHA-1/224/256; NEON for SHA-384/512. Requires `HWCAP_SHA2` (e.g. Cortex-A53+crypto, A55, A57…). |
| `5` | `ARM_CRYPTO` | AArch64 forced: SHA2 crypto extension for SHA-1/224/256 **and** SHA-512 hardware extension for SHA-384/512. Requires both `HWCAP_SHA2` and `HWCAP_SHA512` (ARMv8.2-A+sha3, e.g. Cortex-A55 rev≥1, Apple M-series, Neoverse). |

> **Note:** "Forced" profiles (`1`–`5`) call intrinsics directly without any
> runtime CPU check. Running a forced binary on a CPU that lacks the required ISA
> will cause an illegal-instruction signal. A profile targeting the wrong
> architecture (e.g. `X86_SHA_NI` on ARM) is silently downgraded to `SCALAR`.

## Backends

### SHA-1

- **x86 SHA-NI** — Intel SHA Extensions (`_mm_sha1rnds4` / `_mm_sha1nexte` /
  `_mm_sha1msg1` / `_mm_sha1msg2`). Fastest single-block path for SHA-1.
  Used by `X86_SHA_NI`, `X86_AVX512`, and `AUTO` (when CPUID detects SHA).
- **ARM SHA1** — AArch64 crypto extensions (`vsha1cq` / `vsha1pq` / `vsha1mq` /
  `vsha1su0q` / `vsha1su1q`). Used by `ARM_SHA`, `ARM_CRYPTO` and `AUTO` (when
  `HWCAP_SHA1` is set in `getauxval(AT_HWCAP)`).

### SHA-2 (224 / 256)

- **x86 SHA-NI** — Intel SHA Extensions (`_mm_sha256rnds2` / `msg1` / `msg2`).
  Fastest single-block path. Used by `X86_SHA_NI`, `X86_AVX512`, and `AUTO`.
- **x86 AVX-512** — vectorised message schedule (AVX-512F + AVX-512VL, `vprord`)
  for SHA-224/256. Used by `X86_AVX512` only (SHA-NI is faster per block, so it
  is never selected in `AUTO` mode for this family).
- **ARM SHA2** — AArch64 crypto extensions (`vsha256hq` / `vsha256su*`).
  Used by `ARM_SHA`, `ARM_CRYPTO` and `AUTO` (when `HWCAP_SHA2` is present).

### SHA-2 (384 / 512 / 512-224 / 512-256)

- **x86 AVX-512** — vectorised message schedule using `vprorq` (64-bit lane
  rotate), 8-way unrolled compression. Used by `X86_AVX512` and `AUTO` (when
  AVX-512F/VL is available and the OS has enabled the register state via `XCR0`).
- **x86 SSE4.1** — same two-wide XMM schedule but 64-bit rotations decomposed
  into shift-or pairs. Used by `X86_SHA_NI` and `AUTO` (when AVX-512 is absent).
  Present on virtually all x86-64 hardware since ~2008.
- **ARM SHA-512** — ARMv8.2-A extension (`vsha512hq` / `vsha512h2q` /
  `vsha512su0q` / `vsha512su1q`). Used by `ARM_CRYPTO` and `AUTO` (when
  `HWCAP2_SHA512` is set in `getauxval(AT_HWCAP2)`).
- **ARM NEON** — vectorised message schedule using baseline NEON 64-bit lane
  operations (shift-or pairs). Available on **all AArch64** CPUs (Cortex-A53
  and later). Used by `ARM_NEON`, `ARM_SHA`, `ARM_CRYPTO` (as fallback when SHA-512
  extension is absent), and `AUTO` (when SHA-512 extension is absent).

### CRC-32

All named variants (`crc32_type`) and `crc32_update`; a `crc_custom_qrk<32>` is computed byte by byte.

- **x86 PCLMULQDQ** — folding by carry-less multiplication, 64 bytes a step.
  Used by `X86_SHA_NI`, `X86_AVX512`, and `AUTO` (when CPUID detects PCLMULQDQ).
- **ARM PMULL** — the same folding. Used by `ARM_SHA`, `ARM_CRYPTO`, and `AUTO`
  (when `HWCAP_PMULL` is set).
- **ARM CRC32** — the CRC32 instructions, for the polynomials of ZIP and CRC-32C: data
  shorter than 64 bytes, the rest after the folding, and CPUs without PMULL. Used by
  `ARM_CRYPTO` and `AUTO` (when `HWCAP_CRC32` is set).
- **Portable** — slicing-by-8. MSVC's ARM64 compiler and `ARM_NEON` always take it.

On GCC/Clang the intrinsics for each backend are enabled per-function via
`__attribute__((target(...)))`, so no global `-msha` / `-mavx512*` /
`-march=armv8-a+sha2` / `-march=armv8.2-a+sha3` flags are needed to *build*
them; on MSVC they are always available.

## How `AUTO` chooses a backend

| Algorithm | x86 | AArch64 |
|-----------|-----|---------|
| SHA-1 | SHA-NI → scalar | SHA1 crypto ext → scalar |
| SHA-224/256 | SHA-NI → scalar | SHA2 crypto ext → scalar |
| SHA-384/512/… | AVX-512 → SSE4.1 → scalar | SHA-512 ext → NEON → scalar |
| CRC-32 | PCLMULQDQ → slicing-by-8 | PMULL → CRC32 instructions → slicing-by-8 |

## Setting the profile

Define the macro for the code that includes DataForge, in CMake:

```cmake
target_compile_definitions(myapp PRIVATE DATAFORGE_ACCEL_PROFILE=2)
```

or on the compiler's command line:

```bash
g++ ... -DDATAFORGE_ACCEL_PROFILE=2
```

DataForge's own CMake build needs no option: it makes a test binary for `AUTO`, for `SCALAR` and for each forced
profile the machine's CPU supports (`dataforge_tests_auto`, `dataforge_tests_scalar`, ...).
