// SPDX-License-Identifier: MIT OR Apache-2.0
// Drop-in C++20 single-header implementation of the canonical ZAPDB binary KV
// snapshot/replication wire format for lux-cpp/zapdb (node-cpp / zood).
//
// Wire-compatible byte-for-byte with:
//   - Go:   lux.network/zapdb (backup.go + pb/types_zap.go)
//   - Rust: lux-rs/zapdb (src/zap_stream.rs)
//
// See ../ZAP_STREAM_FORMAT.md for the full specification.

#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <istream>
#include <limits>
#include <optional>
#include <ostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace zapdb::stream {

inline constexpr std::uint8_t kBitDelete = 1U << 0;
inline constexpr std::uint8_t kBitValuePointer = 1U << 1;
inline constexpr std::uint8_t kBitDiscardEarlierVersions = 1U << 2;
inline constexpr std::uint8_t kBitMergeEntry = 1U << 3;
inline constexpr std::uint8_t kBitTxn = 1U << 6;
inline constexpr std::uint8_t kBitFinTxn = 1U << 7;

inline constexpr std::size_t kMinKvEncodedSize = 37;
inline constexpr std::size_t kMinKvListEncodedSize = 12;
inline constexpr std::size_t kDefaultMaxFrameSize = 256ULL * 1024ULL * 1024ULL;
inline constexpr std::uint8_t kKeyspaceSeparator = 0x00;

namespace detail {

inline void append_u32_le(std::vector<std::uint8_t>& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((v >> 16U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((v >> 24U) & 0xFFU));
}

inline void append_u64_le(std::vector<std::uint8_t>& out, std::uint64_t v) {
    for (unsigned shift = 0; shift < 64; shift += 8) {
        out.push_back(static_cast<std::uint8_t>((v >> shift) & 0xFFU));
    }
}

inline std::uint32_t read_u32_le(std::span<const std::uint8_t> data, std::size_t& pos) {
    if (pos + 4 > data.size()) {
        throw std::runtime_error("zapdb: truncated u32 in ZAP stream");
    }
    std::uint32_t v = static_cast<std::uint32_t>(data[pos]) |
                      (static_cast<std::uint32_t>(data[pos + 1]) << 8U) |
                      (static_cast<std::uint32_t>(data[pos + 2]) << 16U) |
                      (static_cast<std::uint32_t>(data[pos + 3]) << 24U);
    pos += 4;
    return v;
}

inline std::uint64_t read_u64_le(std::span<const std::uint8_t> data, std::size_t& pos) {
    if (pos + 8 > data.size()) {
        throw std::runtime_error("zapdb: truncated u64 in ZAP stream");
    }
    std::uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i) {
        v |= static_cast<std::uint64_t>(data[pos + i]) << (i * 8U);
    }
    pos += 8;
    return v;
}

inline std::vector<std::uint8_t> read_len_prefixed(
    std::span<const std::uint8_t> data,
    std::size_t& pos) {
    const std::size_t len = static_cast<std::size_t>(read_u32_le(data, pos));
    if (len > data.size() - pos) {
        throw std::runtime_error("zapdb: truncated length-prefixed field in ZAP stream");
    }
    std::vector<std::uint8_t> out(data.begin() + static_cast<std::ptrdiff_t>(pos),
                                  data.begin() + static_cast<std::ptrdiff_t>(pos + len));
    pos += len;
    return out;
}

inline std::uint32_t checked_u32(std::size_t n) {
    if (n > std::numeric_limits<std::uint32_t>::max()) {
        throw std::overflow_error("zapdb: ZAP field length exceeds u32::max");
    }
    return static_cast<std::uint32_t>(n);
}

}  // namespace detail

struct ZapKv {
    std::vector<std::uint8_t> key;
    std::vector<std::uint8_t> value;
    std::vector<std::uint8_t> user_meta;
    std::uint64_t version = 0;
    std::uint64_t expires_at = 0;
    std::vector<std::uint8_t> meta;
    std::uint32_t stream_id = 0;
    bool stream_done = false;

    [[nodiscard]] bool is_deleted() const noexcept {
        return !meta.empty() && ((meta[0] & kBitDelete) != 0U);
    }

    [[nodiscard]] std::size_t encoded_size() const noexcept {
        return kMinKvEncodedSize + key.size() + value.size() + user_meta.size() + meta.size();
    }

    void encode_to(std::vector<std::uint8_t>& out) const {
        out.reserve(out.size() + encoded_size());
        detail::append_u32_le(out, detail::checked_u32(key.size()));
        out.insert(out.end(), key.begin(), key.end());
        detail::append_u32_le(out, detail::checked_u32(value.size()));
        out.insert(out.end(), value.begin(), value.end());
        detail::append_u32_le(out, detail::checked_u32(user_meta.size()));
        out.insert(out.end(), user_meta.begin(), user_meta.end());
        detail::append_u64_le(out, version);
        detail::append_u64_le(out, expires_at);
        detail::append_u32_le(out, detail::checked_u32(meta.size()));
        out.insert(out.end(), meta.begin(), meta.end());
        detail::append_u32_le(out, stream_id);
        out.push_back(stream_done ? 1U : 0U);
    }

    [[nodiscard]] std::vector<std::uint8_t> encode() const {
        std::vector<std::uint8_t> out;
        encode_to(out);
        return out;
    }

    [[nodiscard]] static ZapKv decode(std::span<const std::uint8_t> data) {
        if (data.size() < kMinKvEncodedSize) {
            throw std::runtime_error("zapdb: ZAP KV shorter than minimum 37 bytes");
        }
        std::size_t pos = 0;
        ZapKv kv;
        kv.key = detail::read_len_prefixed(data, pos);
        kv.value = detail::read_len_prefixed(data, pos);
        kv.user_meta = detail::read_len_prefixed(data, pos);
        kv.version = detail::read_u64_le(data, pos);
        kv.expires_at = detail::read_u64_le(data, pos);
        kv.meta = detail::read_len_prefixed(data, pos);
        kv.stream_id = detail::read_u32_le(data, pos);
        if (pos + 1 > data.size()) {
            throw std::runtime_error("zapdb: truncated stream_done byte in ZAP KV");
        }
        kv.stream_done = data[pos++] != 0U;
        if (pos != data.size()) {
            throw std::runtime_error("zapdb: trailing bytes in ZAP KV");
        }
        return kv;
    }
};

struct ZapKvList {
    std::vector<ZapKv> kvs;
    std::uint64_t alloc_ref = 0;

    [[nodiscard]] std::size_t encoded_size() const noexcept {
        std::size_t total = kMinKvListEncodedSize;
        for (const auto& kv : kvs) {
            total += 4 + kv.encoded_size();
        }
        return total;
    }

    void encode_to(std::vector<std::uint8_t>& out) const {
        out.reserve(out.size() + encoded_size());
        detail::append_u32_le(out, detail::checked_u32(kvs.size()));
        for (const auto& kv : kvs) {
            detail::append_u32_le(out, detail::checked_u32(kv.encoded_size()));
            kv.encode_to(out);
        }
        detail::append_u64_le(out, alloc_ref);
    }

    [[nodiscard]] std::vector<std::uint8_t> encode() const {
        std::vector<std::uint8_t> out;
        encode_to(out);
        return out;
    }

    [[nodiscard]] static ZapKvList decode(std::span<const std::uint8_t> data) {
        if (data.size() < kMinKvListEncodedSize) {
            throw std::runtime_error("zapdb: ZAP KVList shorter than minimum 12 bytes");
        }
        std::size_t pos = 0;
        const std::size_t count = static_cast<std::size_t>(detail::read_u32_le(data, pos));
        const std::size_t remaining = data.size() - pos;
        const std::size_t max_entries =
            remaining >= 8 ? (remaining - 8) / (4 + kMinKvEncodedSize) : 0;
        if (count > max_entries) {
            throw std::runtime_error("zapdb: ZAP KVList count exceeds frame bytes");
        }

        ZapKvList list;
        list.kvs.reserve(count);
        for (std::size_t i = 0; i < count; ++i) {
            const std::size_t kv_size = static_cast<std::size_t>(detail::read_u32_le(data, pos));
            if (kv_size > data.size() - pos) {
                throw std::runtime_error("zapdb: truncated ZAP KV entry inside KVList");
            }
            list.kvs.push_back(ZapKv::decode(data.subspan(pos, kv_size)));
            pos += kv_size;
        }
        list.alloc_ref = detail::read_u64_le(data, pos);
        if (pos != data.size()) {
            throw std::runtime_error("zapdb: trailing bytes in ZAP KVList");
        }
        return list;
    }
};

inline std::size_t write_zap_frame(std::ostream& os, const ZapKvList& list) {
    const auto payload = list.encode();
    std::vector<std::uint8_t> header;
    header.reserve(8);
    detail::append_u64_le(header, static_cast<std::uint64_t>(payload.size()));
    os.write(reinterpret_cast<const char*>(header.data()), 8);
    os.write(reinterpret_cast<const char*>(payload.data()),
             static_cast<std::streamsize>(payload.size()));
    if (!os) {
        throw std::runtime_error("zapdb: failed writing ZAP frame to stream");
    }
    return 8 + payload.size();
}

inline std::optional<ZapKvList> read_zap_frame(
    std::istream& is,
    std::size_t max_frame_size = kDefaultMaxFrameSize) {
    std::array<std::uint8_t, 8> header{};
    is.read(reinterpret_cast<char*>(header.data()), 8);
    const std::streamsize got = is.gcount();
    if (got == 0) {
        return std::nullopt;
    }
    if (got != 8) {
        throw std::runtime_error("zapdb: truncated ZAP frame length header");
    }

    std::size_t pos = 0;
    const std::uint64_t frame_len = detail::read_u64_le(header, pos);
    if (frame_len < kMinKvListEncodedSize || frame_len > max_frame_size) {
        throw std::runtime_error("zapdb: invalid or oversized ZAP frame length");
    }

    std::vector<std::uint8_t> payload(static_cast<std::size_t>(frame_len));
    is.read(reinterpret_cast<char*>(payload.data()),
            static_cast<std::streamsize>(payload.size()));
    if (static_cast<std::size_t>(is.gcount()) != payload.size()) {
        throw std::runtime_error("zapdb: truncated ZAP frame payload");
    }
    return ZapKvList::decode(payload);
}

inline std::vector<std::uint8_t> encode_namespaced_key(
    std::string_view keyspace,
    std::span<const std::uint8_t> key) {
    if (keyspace.empty() || keyspace.size() > 255 ||
        keyspace.find('\0') != std::string_view::npos) {
        throw std::invalid_argument("zapdb: invalid keyspace name");
    }
    std::vector<std::uint8_t> out;
    out.reserve(keyspace.size() + 1 + key.size());
    out.insert(out.end(), keyspace.begin(), keyspace.end());
    out.push_back(kKeyspaceSeparator);
    out.insert(out.end(), key.begin(), key.end());
    return out;
}

inline std::pair<std::string_view, std::span<const std::uint8_t>> decode_namespaced_key(
    std::span<const std::uint8_t> namespaced) {
    const auto it = std::find(namespaced.begin(), namespaced.end(), kKeyspaceSeparator);
    if (it == namespaced.end()) {
        throw std::runtime_error("zapdb: namespaced key missing NUL separator");
    }
    const auto sep = static_cast<std::size_t>(it - namespaced.begin());
    if (sep == 0 || sep > 255) {
        throw std::runtime_error("zapdb: invalid keyspace prefix length");
    }
    std::string_view ks(reinterpret_cast<const char*>(namespaced.data()), sep);
    return {ks, namespaced.subspan(sep + 1)};
}

}  // namespace zapdb::stream
