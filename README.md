# brocas

[![CI](https://github.com/wlejon/brocas/actions/workflows/ci.yml/badge.svg)](https://github.com/wlejon/brocas/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Content-addressed storage (CAS), Merkle DAG manifests, Fast Content-Defined
Chunking (FastCDC), and a resumable delta sync wire protocol in pure C++20.
Operates standalone with zero external dependencies (BLAKE3 1.5.0 is vendored).

Part of the **[bro ecosystem](https://github.com/wlejon/bro/blob/main/docs/ecosystem.md)**
as its data-storage and synchronization substrate.

## Capabilities & Platforms

| Component | Summary |
|---|---|
| **BLAKE3 (`hash.h`)** | Strongly typed `Hash256` and streaming `Hasher` with runtime SIMD dispatch |
| **FastCDC (`fastcdc.h`)** | Gear-hash chunking (16 / 64 / 256 KiB defaults) for high delta deduplication |
| **Chunk Store (`store.h`)** | Two-level sharded store, atomic staged writes, read verification, mark-and-sweep GC |
| **Manifests (`manifest.h`)** | Canonical Merkle DAGs for files, directories, symlinks, modes, and diffs |
| **Wire Sync (`protocol.h`, `sync.h`)** | `BRCA`-framed CRC32 delta transfer sending only missing chunks with resume |

| Platform | Compiler | SIMD Dispatch |
|---|---|---|
| **Windows** | MSVC 2022+ (x86-64) | SSE2, SSE4.1, AVX2, AVX-512 |
| **Linux** | GCC 12+, Clang 15+ (x86-64, aarch64) | SSE2–AVX-512, ARM NEON |
| **macOS** | Apple Clang / Xcode 14+ (arm64, x86-64) | ARM NEON, SSE/AVX |

## Quick Start

```cpp
#include <brocas/cas.h>

bro::cas::Store store(".cas");
bro::cas::Hash256 root = bro::cas::ingest_directory(store, "/path/to/src");
store.register_root("latest", root);

auto stats = bro::cas::checkout_directory(store, root, "/path/to/dst");
if (stats.ok) {
    auto gc = store.collect_garbage();
}
```

## Building

Requires CMake 3.24+ and a C++20 compiler. No external packages are needed.

```bash
# Linux (GCC 12+ / Clang 15+ + Ninja)
cmake -B build-release -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-release
ctest --test-dir build-release --output-on-failure
```

```powershell
# Windows (MSVC 2022)
cmake -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

```bash
# macOS (Apple Clang + Ninja)
cmake -B build-release -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-release
ctest --test-dir build-release --output-on-failure
```

### Consuming in CMake

```cmake
add_subdirectory(path/to/brocas)
target_link_libraries(your_target PRIVATE brocas::brocas)
```

On Windows, `brocas::brocas` automatically links `ws2_32` publicly (`PUBLIC`) for socket
transport.

## Documentation

- [Storage, Chunking & Sync Protocol](docs/protocol.md) — header layout,
  BLAKE3 SIMD dispatch, FastCDC parameters, on-disk CAS structure, wire
  framing, delta sync protocol, dependency layouts, and test suite.

## License

[MIT](LICENSE)
