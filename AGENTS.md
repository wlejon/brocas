# brocas — Agent Guide

## Role & API Surface
- **Role**: Pure C++20 content-addressed storage (CAS), FastCDC chunking, Merkle DAG directory/file manifests, and resumable `BRCA`-framed delta sync protocol.
- **Namespace**: `bro::cas` (umbrella header `<brocas/cas.h>`).
- **JS API status**: C++-only — no `<name>_api` target or Bronze bindings.
- **Consumers**: Bro ecosystem data-storage and synchronization layers.

## Build & Test
```bash
# Linux / macOS (Ninja)
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 4
ctest --test-dir build --output-on-failure

# Windows (MSVC / Visual Studio 2022)
cmake -B build
cmake --build build --config Release --parallel 4
ctest --test-dir build -C Release --output-on-failure
```
- Seven ctest executables: `test_hash`, `test_fastcdc`, `test_store`, `test_manifest`, `test_sync`, `test_sync_process`, `test_fuzz`.

## CMake Targets & Options
- **Targets**: `brocas` (alias `brocas::brocas`, static library) and internal `blake3` static library.
- **Options**:
  - `BROCAS_BUILD_TESTS` (`ON` top-level / `OFF` embedded) — build ctest suite.
  - `BROCAS_COVERAGE` (`OFF`) — enable gcov instrumentation (GCC/Clang, top-level only).

## Dependencies
- Zero external or sibling dependencies.
- Vendored upstream BLAKE3 1.5.0 under `third_party/blake3/` (runtime SIMD dispatch: SSE2/SSE4.1/AVX2/AVX-512 on x86-64, NEON on arm64).
- System: links `ws2_32` (`PUBLIC`) on Windows for `socket_transport`.

## Directory Map
- `include/brocas/` — public headers (`cas.h`, `hash.h`, `fastcdc.h`, `store.h`, `manifest.h`, `protocol.h`, `sync.h`, `socket_transport.h`).
- `src/` — hashing, FastCDC, sharded store, manifest ingest/checkout/diff, wire protocol, sync engine, and socket transport.
- `third_party/blake3/` — vendored BLAKE3 C sources.
- `tests/` — unit, process-sync, and fuzz tests plus official `test_vectors.json`.
- `docs/protocol.md` — architecture, wire framing, and test documentation.

## Invariants
- Keep every source and documentation file strictly under 1,000 lines; decompose oversized files.
- Edit any downstream consumers in their standalone sibling checkouts (`../<name>`), never inside `_deps/<name>-src`.
- Keep `brocas` standalone with zero external package dependencies.
- Preserve atomic staged writes, read-time corruption detection, and deterministic canonical manifest serialization.
- Tests must isolate temporary state under `ScopedTempDir` and leave zero files on exit.
