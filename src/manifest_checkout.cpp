#include <brocas/manifest.h>

#include <chrono>
#include <fstream>
#include <system_error>
#include <unordered_set>
#if !defined(_WIN32)
#include <fcntl.h>
#include <unistd.h>
#endif

namespace bro::cas {

namespace {

void restore_file_mtime(const std::filesystem::path& p, uint64_t unix_secs) {
    if (unix_secs == 0) return;
    // Clamp extreme/corrupt timestamps before signed duration arithmetic to prevent UB.
    constexpr uint64_t kMaxSafeUnixSecs = 4102444800ULL; // 2100-01-01T00:00:00Z
    if (unix_secs > kMaxSafeUnixSecs) unix_secs = kMaxSafeUnixSecs;
    std::error_code ec;
    auto sys_tp = std::chrono::system_clock::time_point(std::chrono::seconds(static_cast<int64_t>(unix_secs)));
    auto now_sys = std::chrono::system_clock::now();
    auto diff = sys_tp - now_sys;
    auto file_tp = std::filesystem::file_time_type::clock::now() +
                   std::chrono::duration_cast<std::filesystem::file_time_type::duration>(diff);
    std::filesystem::last_write_time(p, file_tp, ec);
}

void restore_file_perms(const std::filesystem::path& p, uint32_t mode) {
    using std::filesystem::perms;
    perms perm = perms::none;
    if (mode & 0400) perm |= perms::owner_read;
    if (mode & 0200) perm |= perms::owner_write;
    if (mode & 0100) perm |= perms::owner_exec;
    if (mode & 0040) perm |= perms::group_read;
    if (mode & 0020) perm |= perms::group_write;
    if (mode & 0010) perm |= perms::group_exec;
    if (mode & 0004) perm |= perms::others_read;
    if (mode & 0002) perm |= perms::others_write;
    if (mode & 0001) perm |= perms::others_exec;

    std::error_code ec;
    std::filesystem::permissions(p, perm, std::filesystem::perm_options::replace, ec);
}

bool is_valid_entry_name(std::string_view name) {
    if (name.empty() || name == "." || name == "..") {
        return false;
    }
    for (char c : name) {
        if (c == '/' || c == '\\' || c == '\0') {
            return false;
        }
    }
    return true;
}

bool is_safe_symlink_target(const std::filesystem::path& root_dir,
                            const std::filesystem::path& link_dir,
                            const std::string& target) {
    if (target.empty()) return false;
    std::filesystem::path tp(target);
    if (tp.is_absolute() || tp.has_root_name() || tp.has_root_directory()) return false;
    // `..` only as a leading run, then names going down: checked one link at a
    // time, `sub/up -> ..` and `x -> sub/up/..` each look inside the tree, but
    // x resolves through sub/up to the root and then above it. With `..` only
    // first, a target goes up (lexically checked below, from a directory this
    // checkout made) and then down through names, each of which is a real
    // directory or a link that, by the same rule, resolves inside the tree; so
    // no order of entries chains out of it.
    bool descended = false;
    for (const auto& comp : tp) {
        if (comp == "..") {
            if (descended) return false;
        } else if (!comp.empty() && comp != ".") {
            descended = true;
        }
    }
    // Both paths are lexical and built from the same absolute root, so no link
    // in the root (macOS's /var -> /private/var) or Windows short name makes
    // an in-tree target look outside it. The directories under the root were
    // made by this checkout, which refuses to descend through a symlink.
    auto norm_dest = (link_dir / tp).lexically_normal();
    auto rel = norm_dest.lexically_relative(root_dir.lexically_normal());
    if (rel.empty()) return false;  // not relatable (another drive or root)
    auto first = *rel.begin();
    return first != "..";
}

bool write_file_nofollow(const std::filesystem::path& dest,
                         const std::vector<std::span<const uint8_t>>& parts) {
#if !defined(_WIN32)
    int fd = ::open(dest.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
    if (fd < 0) return false;
    for (auto part : parts) {
        size_t written = 0;
        while (written < part.size()) {
            ssize_t n = ::write(fd, part.data() + written, part.size() - written);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                ::close(fd);
                std::error_code ec;
                std::filesystem::remove(dest, ec);
                return false;
            }
            written += static_cast<size_t>(n);
        }
    }
    return ::close(fd) == 0;
#else
    std::error_code ec;
    auto st = std::filesystem::symlink_status(dest, ec);
    if (!ec && std::filesystem::is_symlink(st)) return false;
    std::ofstream f(dest, std::ios::binary | std::ios::trunc);
    if (!f.is_open()) return false;
    for (auto part : parts) {
        if (!part.empty()) {
            f.write(reinterpret_cast<const char*>(part.data()),
                    static_cast<std::streamsize>(part.size()));
        }
    }
    f.flush();
    if (!f.good()) {
        f.close();
        std::filesystem::remove(dest, ec);
        return false;
    }
    f.close();
    return true;
#endif
}

constexpr int kMaxCheckoutDepth = 128;

CheckoutStats checkout_directory_impl(const Store& store, const Hash256& root_hash,
                                      const std::filesystem::path& checkout_root,
                                      const std::filesystem::path& target_dir,
                                      CheckoutOptions options, int depth) {
    if (depth > kMaxCheckoutDepth || root_hash.is_zero()) {
        return CheckoutStats::failure();
    }

    auto manifest_data = store.read_chunk(root_hash);
    if (!manifest_data) {
        return CheckoutStats::failure();
    }

    auto manifest = Manifest::deserialize(*manifest_data);
    if (!manifest) {
        return CheckoutStats::failure();
    }

    CheckoutStats stats;
    std::error_code ec;
    auto target_st = std::filesystem::symlink_status(target_dir, ec);
    if (!ec && std::filesystem::is_symlink(target_st)) {
        return CheckoutStats::failure();
    }
    std::filesystem::create_directories(target_dir, ec);
    if (ec) {
        return CheckoutStats::failure();
    }

    std::unordered_set<std::string> seen_names;
    for (const auto& entry : manifest->entries) {
        if (!is_valid_entry_name(entry.name) || !seen_names.insert(entry.name).second) {
            return CheckoutStats::failure();
        }
        auto dest = target_dir / entry.name;
        auto existing_st = std::filesystem::symlink_status(dest, ec);
        const bool exists_as_symlink = !ec && std::filesystem::is_symlink(existing_st);

        if (entry.kind == EntryKind::Directory) {
            if (exists_as_symlink) {
                return CheckoutStats::failure();
            }
            std::filesystem::create_directories(dest, ec);
            if (ec) {
                return CheckoutStats::failure();
            }
            stats.dirs_created++;

            CheckoutStats sub_stats =
                checkout_directory_impl(store, entry.hash, checkout_root, dest, options, depth + 1);
            if (!sub_stats) {
                return CheckoutStats::failure();
            }
            stats.files_created += sub_stats.files_created;
            stats.dirs_created += sub_stats.dirs_created;
            stats.symlinks_created += sub_stats.symlinks_created;
            stats.total_bytes += sub_stats.total_bytes;

            if (options.restore_permissions) {
                restore_file_perms(dest, entry.mode);
            }
            if (options.restore_mtime) {
                restore_file_mtime(dest, entry.mtime);
            }
        } else if (entry.kind == EntryKind::Regular) {
            if (exists_as_symlink) {
                return CheckoutStats::failure();
            }
            auto chunk_data = store.read_chunk(entry.hash);
            if (!chunk_data) {
                return CheckoutStats::failure();
            }
            std::vector<std::span<const uint8_t>> parts;
            if (!chunk_data->empty()) parts.emplace_back(chunk_data->data(), chunk_data->size());
            if (!write_file_nofollow(dest, parts)) {
                return CheckoutStats::failure();
            }

            stats.files_created++;
            stats.total_bytes += entry.size;

            if (options.restore_permissions) {
                restore_file_perms(dest, entry.mode);
            }
            if (options.restore_mtime) {
                restore_file_mtime(dest, entry.mtime);
            }
        } else if (entry.kind == EntryKind::MultiChunkRegular) {
            if (exists_as_symlink) {
                return CheckoutStats::failure();
            }
            auto fm_data = store.read_chunk(entry.hash);
            if (!fm_data) {
                return CheckoutStats::failure();
            }
            auto fm = FileManifest::deserialize(*fm_data);
            if (!fm) {
                return CheckoutStats::failure();
            }
            std::vector<std::vector<uint8_t>> owned_chunks;
            owned_chunks.reserve(fm->chunks.size());
            std::vector<std::span<const uint8_t>> parts;
            parts.reserve(fm->chunks.size());
            for (const auto& chunk : fm->chunks) {
                auto chunk_data = store.read_chunk(chunk.hash);
                if (!chunk_data) {
                    return CheckoutStats::failure();
                }
                owned_chunks.push_back(std::move(*chunk_data));
                if (!owned_chunks.back().empty()) {
                    parts.emplace_back(owned_chunks.back().data(), owned_chunks.back().size());
                }
            }
            if (!write_file_nofollow(dest, parts)) {
                return CheckoutStats::failure();
            }

            stats.files_created++;
            stats.total_bytes += entry.size;

            if (options.restore_permissions) {
                restore_file_perms(dest, entry.mode);
            }
            if (options.restore_mtime) {
                restore_file_mtime(dest, entry.mtime);
            }
        } else if (entry.kind == EntryKind::Symlink) {
            if (options.restore_symlinks) {
                if (!is_safe_symlink_target(checkout_root, target_dir, entry.symlink_target)) {
                    return CheckoutStats::failure();
                }
                std::filesystem::remove(dest, ec);
                std::filesystem::create_symlink(entry.symlink_target, dest, ec);
                if (ec) {
                    return CheckoutStats::failure();
                }
            }
            stats.symlinks_created++;
        }
    }

    return stats;
}

} // namespace

CheckoutStats checkout_directory(const Store& store, const Hash256& root_hash,
                                 const std::filesystem::path& target_dir,
                                 CheckoutOptions options) {
    std::error_code ec;
    auto abs_root = std::filesystem::absolute(target_dir, ec).lexically_normal();
    if (ec) abs_root = target_dir.lexically_normal();
    if (!abs_root.has_filename()) abs_root = abs_root.parent_path();  // a trailing separator
    return checkout_directory_impl(store, root_hash, abs_root, abs_root, options, 0);
}

} // namespace bro::cas
