#include "test_harness.h"
#include <brocas/manifest.h>
#include <brocas/store.h>
#include <brocas/sync.h>

#include <atomic>
#include <fstream>
#include <thread>
#include <vector>

using namespace bro::cas;
using namespace bro::cas::test;

void test_store_basic() {
    ScopedTempDir temp("test_store_basic");
    Store store(temp.path());

    std::string payload = "The quick brown fox jumps over the lazy dog";
    Hash256 h = store.put_chunk(payload.data(), payload.size());

    TEST_CHECK_TRUE(store.has_chunk(h));
    auto sz = store.chunk_size(h);
    TEST_CHECK_TRUE(sz.has_value());
    TEST_CHECK_EQ(*sz, static_cast<uint64_t>(payload.size()));

    // Verify sharded path layout: .cas/chunks/ab/cd/<hash>
    auto p = store.chunk_path(h);
    std::string hex = h.to_hex();
    TEST_CHECK_EQ(p.parent_path().parent_path().filename().string(), hex.substr(0, 2));
    TEST_CHECK_EQ(p.parent_path().filename().string(), hex.substr(2, 2));
    TEST_CHECK_EQ(p.filename().string(), hex);

    // Read back
    auto read_data = store.read_chunk(h);
    TEST_CHECK_TRUE(read_data.has_value());
    TEST_CHECK_EQ(std::string(read_data->begin(), read_data->end()), payload);

    // Deduplication: writing again succeeds
    TEST_CHECK_TRUE(store.write_chunk(h, payload.data(), payload.size()));
}

void test_store_integrity_check() {
    ScopedTempDir temp("test_store_integrity");
    Store store(temp.path());

    std::string payload = "Data to be intentionally corrupted on disk";
    Hash256 h = store.put_chunk(payload.data(), payload.size());

    // Chunk is valid initially
    TEST_CHECK_TRUE(store.read_chunk(h).has_value());

    // Corrupt 1 byte in the chunk file on disk
    auto path = store.chunk_path(h);
    {
        std::fstream f(path, std::ios::in | std::ios::out | std::ios::binary);
        f.seekp(0);
        char b = 0;
        f.read(&b, 1);
        b ^= 0xFF;
        f.seekp(0);
        f.write(&b, 1);
    }

    // Now reading chunk must detect corruption and return nullopt
    auto corrupt_read = store.read_chunk(h);
    TEST_CHECK_FALSE(corrupt_read.has_value());

    // Re-putting the valid payload must heal the corrupted blob on disk!
    Hash256 healed = store.put_chunk(payload.data(), payload.size());
    TEST_CHECK_EQ(healed, h);
    auto healed_read = store.read_chunk(h);
    TEST_CHECK_TRUE(healed_read.has_value());
    TEST_CHECK_EQ(std::string(healed_read->begin(), healed_read->end()), payload);

    // Truncate blob to 5 bytes -> must fail read and heal on re-put.
    {
        std::ofstream f(path, std::ios::binary | std::ios::trunc);
        f.write("short", 5);
    }
    TEST_CHECK_FALSE(store.read_chunk(h).has_value());
    TEST_CHECK_TRUE(store.write_chunk(h, payload.data(), payload.size()));
    auto restored = store.read_chunk(h);
    TEST_CHECK_TRUE(restored.has_value());
    TEST_CHECK_EQ(std::string(restored->begin(), restored->end()), payload);
}

void test_store_roots_and_gc() {
    ScopedTempDir temp("test_store_roots");
    Store store(temp.path());

    // Create chunks
    std::string data1 = "Chunk 1 content";
    std::string data2 = "Chunk 2 content";
    std::string data3 = "Chunk 3 unreferenced content";
    std::string data4 = "Chunk 4 unreferenced content";

    Hash256 h1 = store.put_chunk(data1.data(), data1.size());
    Hash256 h2 = store.put_chunk(data2.data(), data2.size());
    Hash256 h3 = store.put_chunk(data3.data(), data3.size());
    Hash256 h4 = store.put_chunk(data4.data(), data4.size());

    // Create a manifest referencing h1 and h2
    Manifest manifest;
    FileEntry e1;
    e1.name = "file1.txt";
    e1.kind = EntryKind::Regular;
    e1.size = data1.size();
    e1.hash = h1;
    manifest.add_entry(e1);

    FileEntry e2;
    e2.name = "file2.txt";
    e2.kind = EntryKind::Regular;
    e2.size = data2.size();
    e2.hash = h2;
    manifest.add_entry(e2);

    manifest.sort();
    auto man_bytes = manifest.serialize();
    Hash256 man_hash = store.put_chunk(man_bytes);

    // Register root
    TEST_CHECK_FALSE(store.register_root("../escape", man_hash));
    TEST_CHECK_FALSE(store.register_root("..", man_hash));
    TEST_CHECK_FALSE(store.register_root(".", man_hash));
    TEST_CHECK_FALSE(store.register_root("sub/root", man_hash));
    TEST_CHECK_FALSE(store.register_root("sub\\root", man_hash));
    TEST_CHECK_FALSE(store.get_root("../escape").has_value());
    TEST_CHECK_FALSE(store.unregister_root("../escape"));

    TEST_CHECK_TRUE(store.register_root("release-1.0", man_hash));
    auto root_opt = store.get_root("release-1.0");
    TEST_CHECK_TRUE(root_opt.has_value());
    TEST_CHECK_EQ(*root_opt, man_hash);

    auto roots = store.list_roots();
    TEST_CHECK_EQ(roots.size(), 1U);
    TEST_CHECK_EQ(roots[0].first, "release-1.0");
    TEST_CHECK_EQ(roots[0].second, man_hash);

    // Run GC: h3 and h4 should be swept, h1, h2, man_hash kept
    GCStats stats1 = store.collect_garbage();
    TEST_CHECK_EQ(stats1.chunks_reclaimed, 2U);
    TEST_CHECK_EQ(stats1.chunks_kept, 3U); // man_hash, h1, h2
    TEST_CHECK_EQ(stats1.bytes_reclaimed, data3.size() + data4.size());

    TEST_CHECK_TRUE(store.has_chunk(h1));
    TEST_CHECK_TRUE(store.has_chunk(h2));
    TEST_CHECK_TRUE(store.has_chunk(man_hash));
    TEST_CHECK_FALSE(store.has_chunk(h3));
    TEST_CHECK_FALSE(store.has_chunk(h4));

    // Unregister root
    TEST_CHECK_TRUE(store.unregister_root("release-1.0"));
    TEST_CHECK_FALSE(store.get_root("release-1.0").has_value());

    // Run GC again: now everything should be swept
    GCStats stats2 = store.collect_garbage();
    TEST_CHECK_EQ(stats2.chunks_reclaimed, 3U);
    TEST_CHECK_EQ(stats2.chunks_kept, 0U);
    TEST_CHECK_FALSE(store.has_chunk(h1));
    TEST_CHECK_FALSE(store.has_chunk(h2));
    TEST_CHECK_FALSE(store.has_chunk(man_hash));
}

void test_store_concurrent_read_write_gc() {
    ScopedTempDir temp("test_store_concurrent");
    Store store(temp.path());

    // Pin a stable root whose chunks must survive concurrent GC and writers.
    std::string pinned_payload = "pinned-chunk-survives-gc";
    Hash256 pinned_hash = store.put_chunk(pinned_payload.data(), pinned_payload.size());
    Manifest root_man;
    FileEntry fe;
    fe.name = "pinned.bin";
    fe.kind = EntryKind::Regular;
    fe.size = pinned_payload.size();
    fe.hash = pinned_hash;
    fe.mtime = UINT64_MAX; // Also verify extreme mtime does not trigger UB on checkout
    root_man.add_entry(fe);
    auto man_bytes = root_man.serialize();
    Hash256 root_hash = store.put_chunk(man_bytes);
    TEST_CHECK_TRUE(store.register_root("pinned", root_hash));

    std::atomic<bool> stop{false};
    std::vector<std::thread> threads;

    // 2 writer threads putting unique & shared chunks and re-registering root atomically.
    for (int w = 0; w < 2; ++w) {
        threads.emplace_back([&, w] {
            for (int i = 0; i < 40; ++i) {
                std::string data = "worker-" + std::to_string(w) + "-item-" + std::to_string(i);
                Hash256 h = store.put_chunk(data.data(), data.size());
                auto back = store.read_chunk(h);
                if (back) {
                    TEST_CHECK_EQ(std::string(back->begin(), back->end()), data);
                }
                TEST_CHECK_TRUE(store.register_root("pinned", root_hash));
            }
        });
    }

    // 1 reader thread continuously verifying the pinned root and chunk.
    threads.emplace_back([&] {
        while (!stop.load(std::memory_order_relaxed)) {
            auto r = store.get_root("pinned");
            TEST_CHECK_TRUE(r.has_value());
            if (r) TEST_CHECK_EQ(*r, root_hash);
            auto d = store.read_chunk(pinned_hash);
            TEST_CHECK_TRUE(d.has_value());
        }
    });

    // 1 GC thread repeatedly sweeping unreachable chunks while writers and readers run.
    threads.emplace_back([&] {
        for (int i = 0; i < 8; ++i) {
            (void)store.collect_garbage();
        }
    });

    threads[0].join();
    threads[1].join();
    threads[3].join();
    stop.store(true, std::memory_order_relaxed);
    threads[2].join();

    // Pinned root and chunk must remain intact and checkout cleanly even with extreme mtime.
    TEST_CHECK_TRUE(store.read_chunk(pinned_hash).has_value());
    ScopedTempDir out_dir("test_store_concurrent_checkout");
    auto cs = checkout_directory(store, root_hash, out_dir.path());
    TEST_CHECK_TRUE(cs.ok);
    TEST_CHECK_EQ(cs.files_created, 1U);

    // Concurrent MemoryTransport::close() vs send_frame()/recv_frame()/is_connected() under TSan.
    for (int iter = 0; iter < 16; ++iter) {
        auto [a, b] = MemoryTransport::create_pair();
        std::thread receiver([&] {
            while (b->is_connected()) {
                auto f = b->recv_frame();
                if (!f) break;
            }
        });
        std::thread closer([&] {
            a->close();
            b->close();
        });
        (void)a->send_frame(Frame{MessageType::Complete, {}});
        closer.join();
        receiver.join();
    }
}

int main() {
    test_store_basic();
    test_store_integrity_check();
    test_store_roots_and_gc();
    test_store_concurrent_read_write_gc();
    std::cout << "All store tests passed!" << std::endl;
    return 0;
}
