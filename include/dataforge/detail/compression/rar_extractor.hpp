/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "arj_decoder.hpp"          // arj_detail::crc32: the same CRC-32
#include "rar5_decoder.hpp"
#include "rar5_crypto.hpp"
#include "rar3_decoder.hpp"
#include "rar3_crypto.hpp"
#include "rar4_headers.hpp"
#include "../hashes/blake2sp.hpp"

namespace dataforge {

namespace rar5_detail {

inline constexpr unsigned char signature[8] = { 0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00 };
inline constexpr unsigned char signature4[7] = { 0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00 }; // RAR 1.5-4.x

enum header_type : uint64_t { main_header = 1, file_header = 2, service_header = 3, encryption_header = 4, end_header = 5 };

namespace hflags {
    inline constexpr uint64_t extra = 0x0001;
    inline constexpr uint64_t data = 0x0002;
    inline constexpr uint64_t split_before = 0x0008;
    inline constexpr uint64_t split_after = 0x0010;
}

// Reads the fields of a header; a read past the end sets ok to false (and gives zeros).
class field_reader
{
public:
    explicit field_reader(std::span<const unsigned char> s) : s_{ s } {}

    uint64_t vint()
    {
        uint64_t v = 0;
        for (unsigned shift = 0; shift < 70; shift += 7) {
            if (p_ >= s_.size()) { ok = false; return 0; }
            const unsigned char b = s_[p_++];
            if (shift < 64) v |= uint64_t(b & 0x7f) << shift;
            if (!(b & 0x80)) return v;
        }
        ok = false;
        return 0;
    }

    uint64_t le(unsigned n)
    {
        if (s_.size() - p_ < n || p_ > s_.size()) { ok = false; p_ = s_.size(); return 0; }
        uint64_t v = 0;
        for (unsigned i = 0; i < n; ++i) v |= uint64_t(s_[p_ + i]) << (8 * i);
        p_ += n;
        return v;
    }

    std::span<const unsigned char> bytes(uint64_t n)
    {
        if (n > s_.size() - p_) { ok = false; p_ = s_.size(); return {}; }
        auto r = s_.subspan(p_, static_cast<size_t>(n));
        p_ += static_cast<size_t>(n);
        return r;
    }

    std::string str(uint64_t n)
    {
        auto b = bytes(n);
        return std::string{ reinterpret_cast<const char*>(b.data()), b.size() };
    }

    std::span<const unsigned char> rest() { return bytes(s_.size() - p_); }
    size_t position() const noexcept { return p_; }
    bool empty() const noexcept { return p_ >= s_.size(); }

    bool ok = true;

private:
    std::span<const unsigned char> s_;
    size_t p_ = 0;
};

// The parts of a header common to all types.
struct header
{
    uint64_t type = 0;
    uint64_t flags = 0;
    uint64_t data_size = 0;
    std::span<const unsigned char> fields;   // after the common fields, up to the extra area
    std::span<const unsigned char> extra;    // the extra area
};

// h: the header data from its type (as covered by the size field)
inline bool parse_common(std::span<const unsigned char> h, header& r)
{
    field_reader f{ h };
    r.type = f.vint();
    r.flags = f.vint();
    uint64_t extra_size = (r.flags & hflags::extra) ? f.vint() : 0;
    r.data_size = (r.flags & hflags::data) ? f.vint() : 0;
    if (!f.ok) return false;
    const size_t start = f.position();
    if (extra_size > h.size() - start) return false;
    const size_t extra_at = h.size() - static_cast<size_t>(extra_size);
    r.fields = h.subspan(start, extra_at - start);
    r.extra = h.subspan(extra_at);
    return true;
}

inline rar_time unix_or_filetime(field_reader& f, bool is_unix)
{
    rar_time t;
    if (is_unix) {
        t.fmt = rar_time::format::unix_seconds;
        t.value = f.le(4);
    } else {
        t.fmt = rar_time::format::windows_filetime;
        t.value = f.le(8);
    }
    return t;
}

inline bool parse_main(header const& h, rar_archive_header& a)
{
    a = rar_archive_header{};
    field_reader f{ h.fields };
    a.flags = f.vint();
    if (a.flags & rar_archive_flags::volume_number) a.volume_number = f.vint();
    if (!f.ok) return false;
    field_reader e{ h.extra };
    while (!e.empty()) {
        const uint64_t size = e.vint();
        field_reader r{ e.bytes(size) };
        if (!e.ok) return false;
        const uint64_t type = r.vint();
        if (type == 2) { // metadata
            const uint64_t fl = r.vint();
            if (fl & 0x0001) {
                std::string name = r.str(r.vint());
                if (auto z = name.find('\0'); z != std::string::npos) name.resize(z);
                a.original_name = std::move(name);
            }
            if (fl & 0x0002) {
                rar_time t;
                if (fl & 0x0004) {
                    if (fl & 0x0008) {
                        t.fmt = rar_time::format::unix_nanoseconds;
                        t.value = r.le(8);
                    } else {
                        t.fmt = rar_time::format::unix_seconds;
                        t.value = r.le(4);
                    }
                } else {
                    t.fmt = rar_time::format::windows_filetime;
                    t.value = r.le(8);
                }
                a.original_time = t;
            }
            if (!r.ok) return false;
        }
        // 1, the locator: not used (the archive is read in order)
    }
    return e.ok;
}

inline bool parse_entry(header const& h, rar_entry& e)
{
    e = rar_entry{};
    field_reader f{ h.fields };
    const uint64_t ff = f.vint();
    const uint64_t unpacked = f.vint();
    e.attributes = f.vint();
    if (ff & 0x0002) {
        rar_time t;
        t.fmt = rar_time::format::unix_seconds;
        t.value = f.le(4);
        e.modified = t;
    }
    if (ff & 0x0004) e.crc32 = static_cast<uint32_t>(f.le(4));
    const uint64_t ci = f.vint();
    e.host_os = static_cast<rar_host_os>(f.vint() & 0xff);
    e.name = f.str(f.vint());
    if (!f.ok) return false;

    e.directory = (ff & 0x0001) != 0;
    if (!(ff & 0x0008)) e.unpacked_size = unpacked;
    e.packed_size = h.data_size;
    e.algorithm_version = static_cast<unsigned>(ci & 0x3f);
    e.solid = (ci & 0x40) != 0;
    e.method = static_cast<unsigned>((ci >> 7) & 7);
    const unsigned n = static_cast<unsigned>((ci >> 10) & 0x1f);
    if (n > 23) return false;
    e.dictionary_size = min_dictionary << n;
    if (e.algorithm_version == 1) {
        e.dictionary_size += e.dictionary_size / 32 * ((ci >> 15) & 0x1f);
        if (ci & 0x100000) e.algorithm_version = 0; // version 1 sizes, the version 0 algorithm
    }
    e.split_before = (h.flags & hflags::split_before) != 0;
    e.split_after = (h.flags & hflags::split_after) != 0;

    field_reader x{ h.extra };
    while (!x.empty()) {
        const uint64_t size = x.vint();
        field_reader r{ x.bytes(size) };
        if (!x.ok) return false;
        switch (r.vint()) {
        case 0x01: { // encryption
            e.encrypted = true;
            rar_encryption c;
            c.version = static_cast<unsigned>(r.vint());
            const uint64_t fl = r.vint();
            c.tweaked_checksums = (fl & 0x0002) != 0;
            c.kdf_log2 = static_cast<unsigned>(r.le(1));
            auto salt = r.bytes(16);
            auto iv = r.bytes(16);
            if (r.ok) {
                std::copy(salt.begin(), salt.end(), c.salt.begin());
                std::copy(iv.begin(), iv.end(), c.iv.begin());
            }
            if (fl & 0x0001) {
                auto chk = r.bytes(12);
                if (r.ok) {
                    std::array<unsigned char, 12> a;
                    std::copy(chk.begin(), chk.end(), a.begin());
                    c.check = a;
                }
            }
            e.encryption = c;
            break;
        }
        case 0x02: // hash
            if (r.vint() == 0) {
                auto d = r.bytes(32);
                if (r.ok) {
                    std::array<unsigned char, 32> a;
                    std::copy(d.begin(), d.end(), a.begin());
                    e.blake2sp = a;
                }
            }
            break;
        case 0x03: { // times
            const uint64_t fl = r.vint();
            const bool is_unix = (fl & 0x0001) != 0;
            std::optional<rar_time>* slots[3] = { &e.modified, &e.created, &e.accessed };
            const uint64_t bits[3] = { 0x0002, 0x0004, 0x0008 };
            for (int i = 0; i < 3; ++i) {
                if (fl & bits[i]) *slots[i] = unix_or_filetime(r, is_unix);
            }
            if (is_unix && (fl & 0x0010)) {
                for (int i = 0; i < 3; ++i) {
                    if (fl & bits[i]) {
                        rar_time& t = **slots[i];
                        t.value = t.value * 1000000000ULL + (r.le(4) & 0x3fffffff);
                        t.fmt = rar_time::format::unix_nanoseconds;
                    }
                }
            }
            break;
        }
        case 0x04: // version
            r.vint();
            e.version = r.vint();
            break;
        case 0x05: { // redirection
            e.redirection = static_cast<rar_redirection>(r.vint() & 0xff);
            e.redirection_to_directory = (r.vint() & 0x0001) != 0;
            e.redirection_target = r.str(r.vint());
            break;
        }
        case 0x06: { // unix owner
            rar_unix_owner o;
            const uint64_t fl = r.vint();
            if (fl & 0x0001) o.user = r.str(r.vint());
            if (fl & 0x0002) o.group = r.str(r.vint());
            if (fl & 0x0004) o.uid = r.vint();
            if (fl & 0x0008) o.gid = r.vint();
            e.unix_owner = std::move(o);
            break;
        }
        case 0x07: { // service data
            auto d = r.rest();
            e.service_data.assign(d.begin(), d.end());
            break;
        }
        default:
            break;
        }
        if (!r.ok) return false;
    }
    return x.ok;
}

// The CRC32 and the BLAKE2sp of a data stream, computed only when the header has them.
class checks
{
public:
    void start(bool crc, bool b2)
    {
        do_crc_ = crc;
        do_b2_ = b2;
        crc_.reset();
        if (b2) b2_.reset();
    }

    void update(std::span<const unsigned char> s)
    {
        if (do_crc_) crc_.update(s);
        if (do_b2_) b2_.update(s.data(), s.size());
    }

    // nullptr if the values match; hash_key: of the tweaked checksums of an encrypted entry
    const char* verify(rar_entry const& e, std::span<const unsigned char, 32> const* hash_key = nullptr)
    {
        if (e.crc32 && do_crc_) {
            const uint32_t v = hash_key ? tweak_crc32(crc_.value(), *hash_key) : crc_.value();
            if (v != *e.crc32) return "rar: CRC error";
        }
        if (e.blake2sp && do_b2_) {
            std::array<unsigned char, 32> d;
            b2_.final(d.data());
            if (hash_key) d = hmac_sha256(*hash_key, d);
            if (!std::equal(d.begin(), d.end(), e.blake2sp->begin())) return "rar: BLAKE2sp hash error";
        }
        return nullptr;
    }

private:
    arj_detail::crc32 crc_;
    blake2sp_detail::hasher b2_;
    bool do_crc_ = false;
    bool do_b2_ = false;
};

}

// Reads a RAR archive (the RAR 5.0 format, or the RAR 1.5-4.x one): the input is its bytes, the output the
// events described in compression/rar.hpp.
template <typename ErrorHandlerT>
class rar_extractor : public generic_pusher<ErrorHandlerT>
{
    using base_t = generic_pusher<ErrorHandlerT>;

    enum class state { seek_signature, header, data, end, failed };
    enum class data_kind { skip, entry, service };

    state st_ = state::seek_signature;
    std::vector<unsigned char> buf_;
    uint64_t max_dictionary_;

    rar_archive_header archive_;
    bool archive_started_ = false;  // the first main header was read
    bool after_main_ = false;       // a main header was read in this volume
    uint64_t next_volume_ = 0;      // the volume number expected next

    rar_entry entry_;
    data_kind kind_ = data_kind::skip;
    uint64_t data_left_ = 0;        // the packed bytes of the current data area not read yet
    bool pending_split_ = false;    // an entry continues in the next volume
    bool split_service_ = false;    // ... and it is a service header
    bool directory_end_ = false;    // the data area read is of a directory: its end is reported
    std::string split_name_;
    uint64_t emitted_ = 0;          // the unpacked bytes of the entry given
    rar5_detail::decoder dec_;      // the files (a solid stream goes from one to the next)
    rar5_detail::decoder sdec_;     // the service headers
    unsigned format_ = 5;           // of the archive: 5, or 4 (RAR 1.5-4.x)
    rar3_detail::decoder dec3_;     // RAR 4: the files
    rar3_detail::decoder sdec3_;    // RAR 4: the service headers
    rar3_detail::key_cache keys3_;
    bool link_pending_ = false;     // RAR 4: a symbolic link, its target being read from its data
    std::string link_target_;
    rar5_detail::checks unpacked_checks_, part_checks_;

    rar5_detail::key_cache keys_;
    rar5_detail::cbc_decryptor dcr_;        // the data of an encrypted entry
    bool decrypt_ = false;
    uint64_t encrypted_size_ = 0;           // the packed bytes of the encrypted entry, of all its parts
    bool tweaked_ = false;                  // the checksums of the entry are tweaked
    std::array<unsigned char, 32> hash_key_{};
    bool headers_encrypted_ = false;        // in this volume: rar -hp
    std::array<unsigned char, 32> header_key_{};
    std::vector<unsigned char> header_plain_;

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename ToQuarkT>
    rar_extractor(rar_qrk<ErrorHandlerT> const& q, ToQuarkT const&)
        : base_t{ q }
        , max_dictionary_{ q.max_dictionary }
    {
        keys_.set_password(std::span{ reinterpret_cast<const unsigned char*>(q.password.data()), q.password.size() });
        keys3_.set_password(q.password);
    }

    rar_extractor(rar_extractor const&) = delete;
    rar_extractor(rar_extractor&&) = default;
    rar_extractor& operator=(rar_extractor const&) = delete;
    rar_extractor& operator=(rar_extractor&&) = default;

    ~rar_extractor()
    {
        kdf_detail::secure_zero(hash_key_.data(), hash_key_.size());
        kdf_detail::secure_zero(header_key_.data(), header_key_.size());
    }

    template <CompatibleSpan<unsigned char> SpanT, typename ConsumerT>
    void push(SpanT s, ConsumerT cons)
    {
        if (st_ == state::end || st_ == state::failed) return;
        auto bytes = span_cast<const unsigned char>(std::span{ s.data(), s.size() });
        buf_.insert(buf_.end(), bytes.begin(), bytes.end());
        process(cons);
    }

    template <Integral<8> T, typename ConsumerT>
    void push(T v, ConsumerT cons)
    {
        const unsigned char b = static_cast<unsigned char>(v);
        push(std::span<const unsigned char>{ &b, 1 }, cons);
    }

    template <typename ConsumerT>
    void finish(ConsumerT cons)
    {
        if (st_ != state::end && st_ != state::failed) {
            process(cons);
            if (format_ == 4 && st_ == state::header && buf_.empty() && archive_started_ && !pending_split_) {
                // RAR 1.5-4.x archives may end without the end of archive header
                st_ = state::end;
                cons(rar_archive_end{});
            }
            if (st_ != state::end && st_ != state::failed) {
                fail("rar: unexpected end of the archive");
            }
        }
        reset();
    }

    void reset()
    {
        st_ = state::seek_signature;
        buf_.clear();
        archive_started_ = after_main_ = false;
        next_volume_ = 0;
        kind_ = data_kind::skip;
        data_left_ = 0;
        pending_split_ = split_service_ = false;
        directory_end_ = false;
        split_name_.clear();
        emitted_ = 0;
        decrypt_ = tweaked_ = false;
        headers_encrypted_ = false;
        dcr_.wipe();
        format_ = 5;
        link_pending_ = false;
        link_target_.clear();
    }

private:
    void fail(const char* msg)
    {
        st_ = state::failed;
        buf_.clear();
        this->on_error(msg);
    }

    // an error of the data of the entry: RAR 4 has no password check, a wrong password shows here
    void fail_data(const char* msg)
    {
        fail(format_ == 4 && entry_.encrypted ? "rar: bad encrypted data or CRC (a wrong password?)" : msg);
    }

    template <typename ConsumerT>
    void process(ConsumerT& cons)
    {
        size_t pos = 0;
        bool more = true;
        while (more && st_ != state::failed) {
            switch (st_) {
            case state::seek_signature: more = seek_signature(pos); break;
            case state::header: more = on_header(pos, cons); break;
            case state::data: more = on_data(pos, cons); break;
            case state::end: pos = buf_.size(); more = false; break;
            case state::failed: break;
            }
        }
        if (st_ == state::failed) return;
        buf_.erase(buf_.begin(), buf_.begin() + static_cast<ptrdiff_t>((std::min)(pos, buf_.size())));
    }

    bool seek_signature(size_t& pos)
    {
        auto s = std::span<const unsigned char>{ buf_ }.subspan(pos);
        auto it = std::search(s.begin(), s.end(), std::begin(rar5_detail::signature4), std::begin(rar5_detail::signature4) + 6);
        while (it != s.end()) {
            const size_t at = static_cast<size_t>(it - s.begin());
            if (s.size() - at < 8) break; // the rest may come in the next portion
            if ((s[at + 6] == 0x01 && s[at + 7] == 0x00) || s[at + 6] == 0x00) {
                const unsigned f = s[at + 6] == 0x00 ? 4 : 5;
                if (archive_started_ && f != format_) { fail("rar: a volume of another format"); return false; }
                format_ = f;
                pos += at + (f == 4 ? 7 : 8);
                st_ = state::header;
                after_main_ = false;
                headers_encrypted_ = false;
                return true;
            }
            it = std::search(it + 1, s.end(), std::begin(rar5_detail::signature4), std::begin(rar5_detail::signature4) + 6);
        }
        // keep the bytes that may begin the signature
        const size_t keep = (std::min)(s.size(), size_t{ 7 });
        pos = buf_.size() - keep;
        return false;
    }

    // the size of a header from its first bytes (CRC32, the vint): 0 if more bytes are needed, -1 if bad
    static int64_t header_size(std::span<const unsigned char> s, size_t& vlen)
    {
        uint64_t size = 0;
        vlen = 0;
        for (;;) {
            if (4 + vlen >= s.size()) return 0;
            const unsigned char b = s[4 + vlen];
            size |= uint64_t(b & 0x7f) << (7 * vlen);
            ++vlen;
            if (!(b & 0x80)) break;
            if (vlen == 3) return -1;
        }
        if (!size) return -1;
        return static_cast<int64_t>(4 + vlen + size);
    }

    template <typename ConsumerT>
    bool on_header(size_t& pos, ConsumerT& cons)
    {
        if (format_ == 4) return on_header4(pos, cons);
        if (!headers_encrypted_) return on_plain_header(std::span<const unsigned char>{ buf_ }.subspan(pos), pos, cons);
        // an IV and the header encrypted, a whole number of blocks
        auto s = std::span<const unsigned char>{ buf_ }.subspan(pos);
        if (s.size() < 32) return false;
        std::span<const unsigned char, 32> key{ header_key_ };
        std::span<const unsigned char, 16> iv{ s.data(), 16 };
        auto first = rar5_detail::cbc_decrypt(key, iv, s.subspan(16, 16));
        size_t vlen;
        const int64_t total = header_size(first, vlen);
        if (total <= 0) { fail("rar: bad encrypted header (a wrong password?)"); return false; }
        const size_t padded = (static_cast<size_t>(total) + 15) & ~size_t{ 15 };
        if (s.size() < 16 + padded) return false;
        header_plain_ = rar5_detail::cbc_decrypt(key, iv, s.subspan(16, padded));
        size_t used = 0;
        auto plain = std::span<const unsigned char>{ header_plain_ };
        if (!on_plain_header(plain, used, cons)) {
            if (st_ != state::failed) fail("rar: bad encrypted header");
            return false;
        }
        pos += 16 + padded;
        return true;
    }

    template <typename ConsumerT>
    bool on_plain_header(std::span<const unsigned char> s, size_t& pos, ConsumerT& cons)
    {
        if (s.size() < 5) return false;
        // the size: a vint of at most 3 bytes
        uint64_t size = 0;
        size_t vlen = 0;
        for (;;) {
            if (4 + vlen >= s.size()) return false;
            const unsigned char b = s[4 + vlen];
            size |= uint64_t(b & 0x7f) << (7 * vlen);
            ++vlen;
            if (!(b & 0x80)) break;
            if (vlen == 3) { fail("rar: bad header size"); return false; }
        }
        if (!size) { fail("rar: bad header size"); return false; }
        if (s.size() < 4 + vlen + size) return false;
        const uint32_t crc = uint32_t(s[0]) | (uint32_t(s[1]) << 8) | (uint32_t(s[2]) << 16) | (uint32_t(s[3]) << 24);
        if (arj_detail::crc32_of(s.subspan(4, vlen + static_cast<size_t>(size))) != crc) {
            fail("rar: header CRC error");
            return false;
        }
        auto hd = s.subspan(4 + vlen, static_cast<size_t>(size));
        pos += 4 + vlen + static_cast<size_t>(size);

        rar5_detail::header h;
        if (!rar5_detail::parse_common(hd, h)) { fail("rar: bad header"); return false; }
        if (!after_main_ && h.type != rar5_detail::main_header) {
            if (h.type == rar5_detail::encryption_header && !headers_encrypted_) return on_encryption_header(h);
            fail("rar: the main archive header is missing");
            return false;
        }
        kind_ = data_kind::skip;
        data_left_ = h.data_size;
        switch (h.type) {
        case rar5_detail::main_header:
            return on_main(h, cons);
        case rar5_detail::file_header:
            return on_file(h, cons);
        case rar5_detail::service_header:
            return on_service(h, cons);
        case rar5_detail::end_header: {
            rar5_detail::field_reader f{ h.fields };
            const uint64_t fl = f.vint();
            if (!f.ok) { fail("rar: bad end of archive header"); return false; }
            if (fl & 0x0001) {
                next_volume_ = archive_.volume_number + 1;
                st_ = state::seek_signature;
                return true;
            }
            if (pending_split_) { fail("rar: the last volume is missing"); return false; }
            st_ = state::end;
            cons(rar_archive_end{});
            return true;
        }
        default: // an unknown block: skipped with its data
            st_ = state::data;
            return true;
        }
    }

    // ---- RAR 1.5-4.x ----
    template <typename ConsumerT>
    bool on_header4(size_t& pos, ConsumerT& cons)
    {
        auto s = std::span<const unsigned char>{ buf_ }.subspan(pos);
        size_t used = 0;
        if (headers_encrypted_) {
            // rar -hp: an 8-byte salt, then the header encrypted (AES-128-CBC, the key and the IV of the salt),
            // padded to the block
            if (s.size() < 8 + 16) return false;
            if (!keys3_.has_password()) { fail("rar: the archive is encrypted: a password is required"); return false; }
            auto const& k = keys3_.get(std::span<const unsigned char, 8>{ s.data(), 8 });
            std::span<const unsigned char, 16> iv{ k.iv };
            auto first = rar5_detail::cbc_decrypt(std::span<const unsigned char>{ k.key }, iv, s.subspan(8, 16));
            const size_t size = rar4_detail::le(first, 5, 2);
            if (size < 7) { fail("rar: bad encrypted header (a wrong password?)"); return false; }
            const size_t padded = (size + 15) & ~size_t{ 15 };
            if (s.size() < 8 + padded) return false;
            header_plain_ = rar5_detail::cbc_decrypt(std::span<const unsigned char>{ k.key }, iv, s.subspan(8, padded));
            s = std::span<const unsigned char>{ header_plain_ };
            used = 8 + padded;
        }
        if (s.size() < 7) return false;
        const unsigned crc = rar4_detail::le(s, 0, 2), type = s[2], flags = rar4_detail::le(s, 3, 2), size = rar4_detail::le(s, 5, 2);
        if (size < 7) { fail("rar: bad header size"); return false; }
        if (s.size() < size) return false;
        auto hd = s.first(size);
        if ((arj_detail::crc32_of(hd.subspan(2)) & 0xffff) != crc) {
            fail(headers_encrypted_ ? "rar: bad encrypted header (a wrong password?)" : "rar: header CRC error");
            return false;
        }
        pos += used ? used : size;
        if (!after_main_ && type != rar4_detail::main_head) { fail("rar: the main archive header is missing"); return false; }
        kind_ = data_kind::skip;
        data_left_ = 0;
        switch (type) {
        case rar4_detail::main_head:
            return on_main4(flags, cons);
        case rar4_detail::file_head:
        case rar4_detail::newsub_head: {
            const bool service = type == rar4_detail::newsub_head;
            rar4_detail::file_fields ff;
            if (!rar4_detail::parse_file(hd.subspan(7), flags, service, ff)) {
                fail(service ? "rar: bad service header" : "rar: bad file header");
                return false;
            }
            data_left_ = ff.packed;
            st_ = state::data;
            rar_entry e = std::move(ff.e);
            if (!service) return on_part(std::move(e), false, cons);
            e.service_data.assign(ff.service_data.begin(), ff.service_data.end());
            if (e.name == "RR" || e.name == "AV") return true;    // the recovery record, the authenticity data
            if (pending_split_ && !split_service_ && !e.split_before) return true;
            return on_part(std::move(e), true, cons);
        }
        case rar4_detail::endarc_head: {
            size_t p = 7;
            if (flags & 0x0002) p += 4;   // the CRC of the data of the volume
            if (flags & 0x0008) {
                if (size < p + 2) { fail("rar: bad end of archive header"); return false; }
                if (rar4_detail::le(hd, p, 2) != archive_.volume_number) { fail("rar: the volumes are out of order"); return false; }
            }
            if (flags & 0x0001) {
                next_volume_ = archive_.volume_number + 1;
                st_ = state::seek_signature;
                return true;
            }
            if (pending_split_) { fail("rar: the last volume is missing"); return false; }
            st_ = state::end;
            cons(rar_archive_end{});
            return true;
        }
        default:
            // the old comment, authenticity, service, recovery and signature blocks, unknown ones: skipped
            if (flags & rar4_detail::long_block) {
                if (size < 11) { fail("rar: bad header size"); return false; }
                data_left_ = rar4_detail::le(hd, 7, 4);
            }
            st_ = state::data;
            return true;
        }
    }

    template <typename ConsumerT>
    bool on_main4(unsigned flags, ConsumerT& cons)
    {
        namespace mf = rar4_detail::mflags;
        if (after_main_) { fail("rar: a second main archive header"); return false; }
        rar_archive_header a;
        a.format = 4;
        if (flags & mf::volume) a.flags |= rar_archive_flags::volume;
        if (flags & mf::solid) a.flags |= rar_archive_flags::solid;
        if (flags & mf::protect) a.flags |= rar_archive_flags::recovery_record;
        if (flags & mf::lock) a.flags |= rar_archive_flags::locked;
        a.encrypted_headers = (flags & mf::password) != 0;
        if (archive_started_) {
            a.volume_number = next_volume_;
            a.flags |= rar_archive_flags::volume_number;
        }
        archive_ = a;
        after_main_ = true;
        headers_encrypted_ = a.encrypted_headers;
        st_ = state::header;
        if (!archive_started_) {
            archive_started_ = true;
            cons(rar_archive_begin{ archive_ });
        } else {
            cons(rar_volume_begin{ archive_ });
        }
        return true;
    }

    // the keys of the parameters of an encryption record or header; nullptr after an error
    rar5_detail::keys const* keys_of(unsigned version, unsigned log2, std::span<const unsigned char, 16> salt,
        std::optional<std::array<unsigned char, 12>> const& check)
    {
        if (!keys_.has_password()) { fail("rar: the archive is encrypted: a password is required"); return nullptr; }
        if (version != 0) { fail("rar: unknown encryption version"); return nullptr; }
        if (log2 > rar5_detail::max_kdf_log2) { fail("rar: the KDF iteration count is too large"); return nullptr; }
        rar5_detail::keys const& k = keys_.get(salt, log2);
        if (check) {
            if (!rar5_detail::check_value_valid(std::span<const unsigned char, 12>{ *check })) { fail("rar: bad password check value"); return nullptr; }
            if (!std::equal(k.check.begin(), k.check.end(), check->begin())) { fail("rar: wrong password"); return nullptr; }
        }
        return &k;
    }

    bool on_encryption_header(rar5_detail::header const& h)
    {
        rar5_detail::field_reader f{ h.fields };
        const unsigned version = static_cast<unsigned>(f.vint());
        const uint64_t fl = f.vint();
        const unsigned log2 = static_cast<unsigned>(f.le(1));
        auto salt = f.bytes(16);
        std::optional<std::array<unsigned char, 12>> check;
        if (fl & 0x0001) {
            auto c = f.bytes(12);
            if (f.ok) {
                std::array<unsigned char, 12> a;
                std::copy(c.begin(), c.end(), a.begin());
                check = a;
            }
        }
        if (!f.ok) { fail("rar: bad archive encryption header"); return false; }
        auto k = keys_of(version, log2, std::span<const unsigned char, 16>{ salt.data(), 16 }, check);
        if (!k) return false;
        header_key_ = k->key;
        headers_encrypted_ = true;
        st_ = state::header;
        return true;
    }

    template <typename ConsumerT>
    bool on_main(rar5_detail::header const& h, ConsumerT& cons)
    {
        if (after_main_) { fail("rar: a second main archive header"); return false; }
        if (!rar5_detail::parse_main(h, archive_)) { fail("rar: bad main archive header"); return false; }
        archive_.encrypted_headers = headers_encrypted_;
        after_main_ = true;
        st_ = h.data_size ? state::data : state::header;
        if (!archive_started_) {
            archive_started_ = true;
            cons(rar_archive_begin{ archive_ });
        } else {
            if (archive_.volume_number != next_volume_) { fail("rar: the volumes are out of order"); return false; }
            cons(rar_volume_begin{ archive_ });
        }
        return true;
    }

    // the decryption of the data area of the entry (of each part of a split one)
    bool start_decryption()
    {
        decrypt_ = tweaked_ = false;
        if (!entry_.encrypted) return true;
        if (format_ == 4) {
            if (!entry_.encryption) { fail("rar: the encryption of RAR 1.5-2.x is not supported"); return false; }
            if (!keys3_.has_password()) { fail("rar: the archive is encrypted: a password is required"); return false; }
            auto const& k = keys3_.get(std::span<const unsigned char, 8>{ entry_.encryption->salt.data(), 8 });
            dcr_.start(std::span<const unsigned char>{ k.key }, std::span<const unsigned char, 16>{ k.iv });
            decrypt_ = true;
            encrypted_size_ = 0;
            return true;
        }
        if (!entry_.encryption) { fail("rar: bad file encryption record"); return false; }
        auto const& c = *entry_.encryption;
        auto k = keys_of(c.version, c.kdf_log2, std::span<const unsigned char, 16>{ c.salt }, c.check);
        if (!k) return false;
        dcr_.start(std::span<const unsigned char, 32>{ k->key }, std::span<const unsigned char, 16>{ c.iv });
        hash_key_ = k->hash_key;
        decrypt_ = true;
        tweaked_ = c.tweaked_checksums;
        encrypted_size_ = 0;
        return true;
    }

    // the checks and the decoder of a data area; false if it cannot be read
    bool start_data(bool service, bool solid)
    {
        if (entry_.method > 5) { fail("rar: unknown compression method"); return false; }
        if (format_ == 4) {
            if (!entry_.method) return true;
            if (entry_.unpack_version != 29 && entry_.unpack_version != 36) {
                fail(entry_.unpack_version < 29 ? "rar: the compression of RAR 1.5-2.x is not supported" : "rar: unknown compression version");
                return false;
            }
            auto& d = service ? sdec3_ : dec3_;
            d.start(entry_.dictionary_size, solid, max_dictionary_, entry_.unpacked_size);
            if (auto e = d.error()) { fail(e); return false; }
            return true;
        }
        if (entry_.algorithm_version > 1) { fail("rar: unknown compression algorithm version"); return false; }
        if (entry_.method) {
            auto& d = service ? sdec_ : dec_;
            d.start(entry_.dictionary_size, solid, max_dictionary_, entry_.algorithm_version);
            if (auto e = d.error()) { fail(e); return false; }
        }
        return true;
    }

    template <typename ConsumerT>
    bool on_file(rar5_detail::header const& h, ConsumerT& cons)
    {
        rar_entry e;
        if (!rar5_detail::parse_entry(h, e)) { fail("rar: bad file header"); return false; }
        return on_part(std::move(e), false, cons);
    }

    template <typename ConsumerT>
    bool on_service(rar5_detail::header const& h, ConsumerT& cons)
    {
        rar_entry e;
        if (!rar5_detail::parse_entry(h, e)) { fail("rar: bad service header"); return false; }
        st_ = state::data;
        if (e.name == "QO" || e.name == "RR") return true; // quick open data, recovery record: skipped
        // a service header between the parts of a split file (not seen in the archives of RAR): skipped
        if (pending_split_ && !split_service_ && !e.split_before) return true;
        e.directory = false;
        return on_part(std::move(e), true, cons);
    }

    // a file or a service header: an entry or the next part of a split one
    template <typename ConsumerT>
    bool on_part(rar_entry&& e, bool service, ConsumerT& cons)
    {
        if (e.split_before) {
            if (!pending_split_ || split_service_ != service || e.name != split_name_) {
                fail(service ? "rar: a continued service header without its first part" : "rar: a continued entry without its first part");
                return false;
            }
            entry_ = std::move(e);
        } else {
            if (pending_split_) { fail("rar: the continuation of a split entry is missing"); return false; }
            entry_ = std::move(e);
            if (!entry_.directory && !start_data(service, !service && entry_.solid)) return false;
            // the checks of the whole unpacked data are in the header of the last part: both are computed
            // when the entry is split
            unpacked_checks_.start(entry_.split_after || entry_.crc32, entry_.split_after || entry_.blake2sp);
            emitted_ = 0;
            link_pending_ = format_ == 4 && !service && entry_.redirection == rar_redirection::unix_symlink;
            link_target_.clear();
            if (link_pending_) {
                // reported when its data (the target) are read
            } else if (service) {
                cons(rar_service_begin{ entry_ });
            } else {
                cons(rar_entry_begin{ entry_ });
            }
        }
        // the encrypted data of a split entry is one CBC stream, cut anywhere between the volumes; the checksum
        // key of each part is of its own salt
        if (!entry_.directory && !entry_.split_before && !start_decryption()) return false;
        if (entry_.split_before && entry_.encrypted && format_ == 5) {
            if (!entry_.encryption) { fail("rar: bad file encryption record"); return false; }
            auto const& c = *entry_.encryption;
            auto k = keys_of(c.version, c.kdf_log2, std::span<const unsigned char, 16>{ c.salt }, c.check);
            if (!k) return false;
            hash_key_ = k->hash_key;
            tweaked_ = c.tweaked_checksums;
        }
        // the checks of a part followed by another one are of its packed data (encrypted: the ciphertext, not tweaked)
        part_checks_.start(entry_.split_after && entry_.crc32, entry_.split_after && entry_.blake2sp);
        pending_split_ = entry_.split_after;
        split_service_ = service;
        if (pending_split_) split_name_ = entry_.name;
        kind_ = entry_.directory ? data_kind::skip : service ? data_kind::service : data_kind::entry;
        directory_end_ = entry_.directory;
        st_ = state::data;
        return true;
    }

    template <typename ConsumerT>
    void output(std::span<const unsigned char> s, ConsumerT& cons)
    {
        if (entry_.unpacked_size) {
            // the data past the unpacked size are dropped, as the reference decoders do
            const uint64_t left = *entry_.unpacked_size - (std::min)(emitted_, *entry_.unpacked_size);
            if (s.size() > left) s = s.first(static_cast<size_t>(left));
        }
        if (s.empty()) return;
        emitted_ += s.size();
        unpacked_checks_.update(s);
        if (link_pending_) {
            if (link_target_.size() < 0x10000) link_target_.append(reinterpret_cast<const char*>(s.data()), (std::min)(s.size(), size_t{ 0x10000 }));
            return;
        }
        cons(s);
    }

    // the packed (decrypted) bytes of the data area to the output or the decoder
    template <typename ConsumerT>
    bool unpack(std::span<const unsigned char> s, ConsumerT& cons)
    {
        if (s.empty()) return true;
        if (entry_.method == 0) {
            output(s, cons);
            return true;
        }
        auto out = [this, &cons](std::span<const unsigned char> o) { output(o, cons); };
        if (format_ == 4) {
            auto& d = kind_ == data_kind::entry ? dec3_ : sdec3_;
            d.push(s, out);
            if (auto e = d.error()) { fail_data(e); return false; }
            return true;
        }
        auto& d = kind_ == data_kind::entry ? dec_ : sdec_;
        d.push(s, out);
        if (auto e = d.error()) { fail(e); return false; }
        return true;
    }

    template <typename ConsumerT>
    bool on_data(size_t& pos, ConsumerT& cons)
    {
        const size_t n = static_cast<size_t>((std::min)(static_cast<uint64_t>(buf_.size() - pos), data_left_));
        if (n) {
            auto s = std::span<const unsigned char>{ buf_ }.subspan(pos, n);
            if (kind_ != data_kind::skip) {
                part_checks_.update(s);
                encrypted_size_ += s.size();
                if (!unpack(decrypt_ ? dcr_.push(s) : s, cons)) return false;
            }
            pos += n;
            data_left_ -= n;
        }
        if (data_left_) return false;
        st_ = state::header;
        if (kind_ != data_kind::skip && decrypt_ && !entry_.split_after) {
            if (encrypted_size_ % 16) { fail("rar: the encrypted data is not a whole number of blocks"); return false; }
            if (!unpack(dcr_.finish(), cons)) return false;
            decrypt_ = false;
        }
        if (kind_ == data_kind::skip) {
            if (directory_end_) {
                directory_end_ = false;
                cons(rar_entry_end{ entry_ });
            }
            return true;
        }
        std::span<const unsigned char, 32> hk{ hash_key_ };
        if (entry_.split_after) {
            if (auto e = part_checks_.verify(entry_)) { fail(e); return false; }
            return true;
        }
        if (entry_.method) {
            auto out = [this, &cons](std::span<const unsigned char> o) { output(o, cons); };
            if (format_ == 4) {
                auto& d = kind_ == data_kind::entry ? dec3_ : sdec3_;
                d.finish(out);
                if (auto e = d.error()) { fail_data(e); return false; }
            } else {
                auto& d = kind_ == data_kind::entry ? dec_ : sdec_;
                d.finish(out);
                if (auto e = d.error()) { fail(e); return false; }
            }
        }
        if (entry_.unpacked_size && emitted_ != *entry_.unpacked_size) { fail_data("rar: the data is shorter than the unpacked size"); return false; }
        if (auto e = unpacked_checks_.verify(entry_, tweaked_ ? &hk : nullptr)) { fail_data(e); return false; }
        if (link_pending_) {
            link_pending_ = false;
            entry_.redirection_target = std::move(link_target_);
            link_target_.clear();
            cons(rar_entry_begin{ entry_ });
        }
        if (kind_ == data_kind::entry) cons(rar_entry_end{ entry_ }); else cons(rar_service_end{ entry_ });
        return true;
    }
};

template <typename FromEHT, IntegralBasedQuark<8> ToQuarkT>
struct cvt_resolver<rar_qrk<FromEHT>, ToQuarkT>
{
    using type = rar_extractor<FromEHT>;
};

}
