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
        case 0x01: // encryption
            e.encrypted = true;
            break;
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

    // nullptr if the values match
    const char* verify(rar_entry const& e)
    {
        if (e.crc32 && do_crc_ && crc_.value() != *e.crc32) return "rar: CRC error";
        if (e.blake2sp && do_b2_) {
            unsigned char d[32];
            b2_.final(d);
            if (!std::equal(d, d + 32, e.blake2sp->begin())) return "rar: BLAKE2sp hash error";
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

// Reads a RAR 5 archive: the input is its bytes, the output the events described in compression/rar.hpp.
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
    bool directory_end_ = false;    // the data area read is of a directory: its end is reported
    std::string split_name_;
    uint64_t emitted_ = 0;          // the unpacked bytes of the entry given
    rar5_detail::decoder dec_;      // the files (a solid stream goes from one to the next)
    rar5_detail::decoder sdec_;     // the service headers
    rar5_detail::checks unpacked_checks_, part_checks_;

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename ToQuarkT>
    rar_extractor(rar_qrk<ErrorHandlerT> const& q, ToQuarkT const&)
        : base_t{ q }
        , max_dictionary_{ q.max_dictionary }
    {}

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
        pending_split_ = false;
        directory_end_ = false;
        split_name_.clear();
        emitted_ = 0;
    }

private:
    void fail(const char* msg)
    {
        st_ = state::failed;
        buf_.clear();
        this->on_error(msg);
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
            if (s[at + 6] == 0x01 && s[at + 7] == 0x00) {
                pos += at + 8;
                st_ = state::header;
                after_main_ = false;
                return true;
            }
            if (s[at + 6] == 0x00) {
                fail("rar: RAR 1.5-4.x archives are not supported");
                return false;
            }
            it = std::search(it + 1, s.end(), std::begin(rar5_detail::signature4), std::begin(rar5_detail::signature4) + 6);
        }
        // keep the bytes that may begin the signature
        const size_t keep = (std::min)(s.size(), size_t{ 7 });
        pos = buf_.size() - keep;
        return false;
    }

    template <typename ConsumerT>
    bool on_header(size_t& pos, ConsumerT& cons)
    {
        auto s = std::span<const unsigned char>{ buf_ }.subspan(pos);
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
            if (h.type == rar5_detail::encryption_header) {
                fail("rar: archives with encrypted headers are not supported");
            } else {
                fail("rar: the main archive header is missing");
            }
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

    template <typename ConsumerT>
    bool on_main(rar5_detail::header const& h, ConsumerT& cons)
    {
        if (after_main_) { fail("rar: a second main archive header"); return false; }
        if (!rar5_detail::parse_main(h, archive_)) { fail("rar: bad main archive header"); return false; }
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

    // the checks and the decoder of a data area; false if it cannot be read
    bool start_data(rar5_detail::decoder& d, bool solid)
    {
        if (entry_.encrypted) { fail("rar: encrypted entries are not supported"); return false; }
        if (entry_.algorithm_version > 0) { fail("rar: the compression algorithm of RAR 7 (version 1) is not supported"); return false; }
        if (entry_.method > 5) { fail("rar: unknown compression method"); return false; }
        if (entry_.method) {
            d.start(entry_.dictionary_size, solid, max_dictionary_);
            if (auto e = d.error()) { fail(e); return false; }
        }
        return true;
    }

    template <typename ConsumerT>
    bool on_file(rar5_detail::header const& h, ConsumerT& cons)
    {
        rar_entry e;
        if (!rar5_detail::parse_entry(h, e)) { fail("rar: bad file header"); return false; }
        if (e.split_before) {
            if (!pending_split_ || e.name != split_name_) { fail("rar: a continued entry without its first part"); return false; }
            entry_ = std::move(e);
        } else {
            if (pending_split_) { fail("rar: the continuation of a split entry is missing"); return false; }
            entry_ = std::move(e);
            if (!entry_.directory && !start_data(dec_, entry_.solid)) return false;
            // the checks of the whole unpacked data are in the header of the last part: both are computed
            // when the entry is split
            unpacked_checks_.start(entry_.split_after || entry_.crc32, entry_.split_after || entry_.blake2sp);
            emitted_ = 0;
            cons(rar_entry_begin{ entry_ });
        }
        // the checks of a part followed by another one are of its packed data
        part_checks_.start(entry_.split_after && entry_.crc32, entry_.split_after && entry_.blake2sp);
        pending_split_ = entry_.split_after;
        if (pending_split_) split_name_ = entry_.name;
        kind_ = entry_.directory ? data_kind::skip : data_kind::entry;
        directory_end_ = entry_.directory;
        st_ = state::data;
        return true;
    }

    template <typename ConsumerT>
    bool on_service(rar5_detail::header const& h, ConsumerT& cons)
    {
        rar_entry e;
        if (!rar5_detail::parse_entry(h, e)) { fail("rar: bad service header"); return false; }
        st_ = state::data;
        if (e.name == "QO" || e.name == "RR") return true; // quick open data, recovery record: skipped
        if (e.split_before || e.split_after) return true;  // not read across the volumes
        if (pending_split_) return true;                  // not between the parts of an entry
        entry_ = std::move(e);
        if (!start_data(sdec_, false)) return false;
        unpacked_checks_.start(entry_.crc32.has_value(), entry_.blake2sp.has_value());
        part_checks_.start(false, false);
        emitted_ = 0;
        kind_ = data_kind::service;
        cons(rar_service_begin{ entry_ });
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
        cons(s);
    }

    template <typename ConsumerT>
    bool on_data(size_t& pos, ConsumerT& cons)
    {
        const size_t n = static_cast<size_t>((std::min)(static_cast<uint64_t>(buf_.size() - pos), data_left_));
        if (n) {
            auto s = std::span<const unsigned char>{ buf_ }.subspan(pos, n);
            if (kind_ != data_kind::skip) {
                part_checks_.update(s);
                if (entry_.method == 0) {
                    output(s, cons);
                } else {
                    auto& d = kind_ == data_kind::entry ? dec_ : sdec_;
                    auto out = [this, &cons](std::span<const unsigned char> o) { output(o, cons); };
                    d.push(s, out);
                    if (auto e = d.error()) { fail(e); return false; }
                }
            }
            pos += n;
            data_left_ -= n;
        }
        if (data_left_) return false;
        st_ = state::header;
        if (kind_ == data_kind::skip) {
            if (directory_end_) {
                directory_end_ = false;
                cons(rar_entry_end{ entry_ });
            }
            return true;
        }
        if (entry_.split_after) {
            if (auto e = part_checks_.verify(entry_)) { fail(e); return false; }
            return true;
        }
        if (entry_.method) {
            auto& d = kind_ == data_kind::entry ? dec_ : sdec_;
            auto out = [this, &cons](std::span<const unsigned char> o) { output(o, cons); };
            d.finish(out);
            if (auto e = d.error()) { fail(e); return false; }
        }
        if (entry_.unpacked_size && emitted_ != *entry_.unpacked_size) { fail("rar: the data is shorter than the unpacked size"); return false; }
        if (auto e = unpacked_checks_.verify(entry_)) { fail(e); return false; }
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
