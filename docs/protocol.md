# brocas Storage, Chunking & Sync Protocol

This document covers `brocas`'s module architecture, BLAKE3 hashing, FastCDC
chunking, on-disk CAS layout, Merkle DAG manifests, binary wire framing, sync
protocol, dependency setup, and test suite.

## Header Layout

```
include/brocas/
  cas.h               Umbrella header
  hash.h              Hash256 (32-byte strongly typed hash) and Hasher (BLAKE3)
  fastcdc.h           Fast Content-Defined Chunking (Gear hashing, normalized chunk masks)
  store.h             Disk-backed sharded CAS chunk store, atomic writes, mark-and-sweep GC
  manifest.h          Merkle DAG directory and file manifests, canonical serialization, diff
  protocol.h          Binary wire framing (BRCA magic, CRC32, framing parser, message types)
  sync.h              Sync wire engine ("send only what receiver lacks", resumable transfers)
  socket_transport.h  Stream socket transport interface for network sync
```

## Core Modules

### BLAKE3 Cryptographic Hashing (`hash.h`)

Uses vendored upstream BLAKE3 1.5.0 (`third_party/blake3/`) with automatic SIMD
runtime dispatch (SSE2, SSE4.1, AVX2, AVX-512, ARM NEON). SIMD targets are
compiled into the BLAKE3 static object and selected dynamically at runtime via
CPU feature discovery; unsupported architectures fall back to an optimized pure
C implementation.

Provides strongly typed `Hash256` value objects (hex conversions, ordering, and
`std::hash`) and `Hasher` for incremental and file streams.

### Fast Content-Defined Chunking (`fastcdc.h`)

Uses a Gear hash matrix with normalized chunking masks to minimize chunk size
variance:
- `min_size`: default 16 KiB
- `avg_size`: default 64 KiB
- `max_size`: default 256 KiB

Small localized edits in multi-megabyte files leave >90% of chunks identical.

### Content-Addressed Store (`store.h`)

Disk-backed chunk repository with a sharded two-level directory structure
(`.cas/chunks/ab/cd/<hash>`):
- Writes stage to temporary files and commit with atomic renames.
- Detects corruption or bit rot on read.
- Mark-and-sweep garbage collection (`collect_garbage()`) reclaims unreferenced
  chunks from registered root manifests.

### Merkle DAG Manifests (`manifest.h`)

Directory and file tree representations capturing file modes, permissions,
timestamps, sizes, and symlink targets:
- Large files are chunked into Merkle trees of FastCDC chunks (`FileManifest`).
- Deterministic canonical serialization guarantees identical hash trees for
  identical directory states.
- Provides `ingest_directory()`, `checkout_directory()`, and
  `diff_manifests()`.

### Wire Framing & Sync Protocol (`protocol.h`, `sync.h`, `socket_transport.h`)

- **Binary framing (`protocol.h`)**: Runs over arbitrary byte streams with
  `BRCA` magic, packet headers, length fields, and CRC32 payload checksums.
- **Delta sync (`sync.h`)**: Executes a "send only what the receiver lacks"
  protocol. The receiver evaluates the Merkle manifest against its local CAS
  store, requests only missing hashes, and verifies incoming chunks before
  committing.
- **Resumability**: Transfers interrupted mid-flight resume by querying the
  store, never re-transmitting already committed chunks.
- **Transport (`socket_transport.h`)**: Stream socket transport interface; on
  Windows, `brocas::brocas` automatically links `ws2_32` publicly (`PUBLIC`).

## Platforms & Dependency Layouts

| Platform | Compiler | SIMD Acceleration | Verified Architectures |
|---|---|---|---|
| **Windows** | MSVC 2022+ | SSE2, SSE4.1, AVX2, AVX-512 runtime dispatch | x86-64 |
| **Linux** | GCC 12+, Clang 15+ | SSE2, SSE4.1, AVX2, AVX-512 runtime dispatch | x86-64, aarch64 (NEON) |
| **macOS** | Apple Clang (Xcode 14+) | ARM NEON; x86-64 SSE/AVX | arm64, x86-64 |

There are no git submodules. Consumers resolve `brocas` via `add_subdirectory()` (or `bro_dependency(brocas GITHUB wlejon/brocas)` in Bro projects, which uses an existing target, a sibling checkout at `../brocas`, or `main` fetched from GitHub at configure time).

### CMake options

| Option | Default | Purpose |
|--------|---------|---------|
| `BROCAS_BUILD_TESTS` | `ON` top-level / `OFF` embedded | Build the ctest suite |
| `BROCAS_COVERAGE` | `OFF` | Instrument top-level GCC/Clang builds for gcov coverage |

## Test Suite

The test suite executes real `ctest` binaries against isolated temporary
scratch directories (`ScopedTempDir`) and verifies behavior in both Debug and
Release builds without assertions in library code:

- **`test_hash`**: Validates against official BLAKE3 test vectors, hex
  round-trips, incremental multi-buffer hashing, and file stream hashing.
- **`test_fastcdc`**: Checks Gear hash bounds, stream chunk boundary
  consistency, and deduplication efficiency across mutated buffers.
- **`test_store`**: Tests atomic chunk write staging, two-level sharded layout,
  simulated bit rot and disk corruption detection, root registration, and
  mark-and-sweep GC.
- **`test_manifest`**: Recursively ingests deep directory trees, checks
  deterministic Merkle DAG serialization, byte-exact checkout (contents,
  permissions, timestamps, symlinks), and manifest diffs.
- **`test_sync`**: Runs end-to-end wire sync, confirms only missing chunks are
  sent, simulates ~50% wire drops, and verifies seamless resumption.
- **`test_sync_process`**: Exercises cross-process socket sync over real TCP/loopback streams.
- **`test_fuzz`**: Fuzzes manifest parsers and the binary framing state machine
  with truncated, corrupted, malformed, and random byte streams.

All tests clean up temporary files on exit with zero machine leftovers.
