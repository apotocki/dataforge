/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The layout of an ARJ header (all numbers little-endian):
//   0x60 0xEA                 header id
//   2 bytes                   basic header size (0: the end of the archive), at most 2600
//   basic header:
//     1  first_hdr_size       the size of the fixed part, 30 or more
//     1  archiver version, 1 minimum version to extract, 1 host OS, 1 flags,
//     1  method (main header: security version), 1 file type, 1 reserved,
//     4  time modified (main header: created), 4 compressed size (main: modified),
//     4  original size (main: archive size), 4 CRC-32 of the original (main: security envelope position),
//     2  filespec position, 2 file mode (main: security envelope size), 2 host data,
//     ...  the rest of the fixed part (first_hdr_size - 30 bytes)
//     the name, zero-terminated; the comment, zero-terminated
//   4 bytes                   CRC-32 of the basic header
//   extended headers: 2 bytes size (0: no more), the data, 4 bytes CRC-32 of the data
//   the compressed data of an entry (compressed size bytes)

#include <algorithm>
#include <cstring>
#include <span>
#include <vector>

#include "arj_decoder.hpp"

namespace dataforge {

namespace arj_detail {

inline uint16_t le16(const unsigned char* p) noexcept { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }
inline uint32_t le32(const unsigned char* p) noexcept
{
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8)
        | (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

inline constexpr size_t max_basic_header_size = 2600;
inline constexpr size_t min_first_hdr_size = 30;

// The result of looking at the header at the start of `s`.
struct header_view
{
    enum class status { need_more, end_of_archive, header, bad } st = status::need_more;
    const char* error = nullptr;
    size_t size = 0;                       // the bytes of the header with its extended headers
    std::span<const unsigned char> basic;  // the basic header
};

inline header_view look_at_header(std::span<const unsigned char> s)
{
    header_view hv;
    if (s.size() < 4) return hv;
    if (s[0] != 0x60 || s[1] != 0xEA) {
        hv.st = header_view::status::bad;
        hv.error = "arj: bad header id";
        return hv;
    }
    size_t bsz = le16(s.data() + 2);
    if (bsz == 0) {
        hv.st = header_view::status::end_of_archive;
        hv.size = 4;
        return hv;
    }
    if (bsz > max_basic_header_size || bsz < min_first_hdr_size + 2) {
        hv.st = header_view::status::bad;
        hv.error = "arj: bad header size";
        return hv;
    }
    if (s.size() < 4 + bsz + 4) return hv;
    auto basic = s.subspan(4, bsz);
    if (crc32_of(basic) != le32(s.data() + 4 + bsz)) {
        hv.st = header_view::status::bad;
        hv.error = "arj: header CRC error";
        return hv;
    }
    size_t pos = 4 + bsz + 4;
    for (;;) {
        if (s.size() < pos + 2) return hv;
        size_t esz = le16(s.data() + pos);
        pos += 2;
        if (!esz) break;
        if (s.size() < pos + esz + 4) return hv;
        if (crc32_of(s.subspan(pos, esz)) != le32(s.data() + pos + esz)) {
            hv.st = header_view::status::bad;
            hv.error = "arj: extended header CRC error";
            return hv;
        }
        pos += esz + 4;
    }
    unsigned first = basic[0];
    if (first < min_first_hdr_size || first + 2 > bsz) {
        hv.st = header_view::status::bad;
        hv.error = "arj: bad header size";
        return hv;
    }
    hv.st = header_view::status::header;
    hv.size = pos;
    hv.basic = basic;
    return hv;
}

// The fields common to both kinds of headers; false if the name or the comment is not terminated.
inline bool parse_common(std::span<const unsigned char> b, arj_header_base& h)
{
    h.archiver_version = b[1];
    h.min_version = b[2];
    h.host_os = static_cast<arj_host_os>(b[3]);
    h.flags = b[4];
    auto rest = b.subspan(b[0]);
    auto z = std::find(rest.begin(), rest.end(), 0);
    if (z == rest.end()) return false;
    h.name.assign(reinterpret_cast<const char*>(rest.data()), static_cast<size_t>(z - rest.begin()));
    rest = rest.subspan(static_cast<size_t>(z - rest.begin()) + 1);
    z = std::find(rest.begin(), rest.end(), 0);
    if (z == rest.end()) return false;
    h.comment.assign(reinterpret_cast<const char*>(rest.data()), static_cast<size_t>(z - rest.begin()));
    return true;
}

inline bool parse_main_header(std::span<const unsigned char> b, arj_archive_header& h)
{
    if (!parse_common(b, h)) return false;
    bool is_unix = h.host_os == arj_host_os::unix_os;
    h.security_version = b[5];
    h.created = { le32(b.data() + 8), is_unix };
    h.modified = { le32(b.data() + 12), is_unix };
    h.archive_size = le32(b.data() + 16);
    h.security_envelope_position = le32(b.data() + 20);
    h.security_envelope_size = le16(b.data() + 26);
    return true;
}

inline bool parse_entry_header(std::span<const unsigned char> b, arj_entry& e)
{
    if (!parse_common(b, e)) return false;
    bool is_unix = e.host_os == arj_host_os::unix_os;
    e.method = b[5];
    e.file_type = static_cast<arj_file_type>(b[6]);
    e.modified = { le32(b.data() + 8), is_unix };
    e.compressed_size = le32(b.data() + 12);
    e.original_size = le32(b.data() + 16);
    e.crc = le32(b.data() + 20);
    e.filespec_position = le16(b.data() + 24);
    e.file_mode = le16(b.data() + 26);
    e.host_data = le16(b.data() + 28);
    unsigned first = b[0];
    e.ext_file_position.reset();
    e.accessed.reset();
    e.created.reset();
    if (first >= 34) e.ext_file_position = le32(b.data() + 30);
    if (first >= 42) {
        e.accessed = arj_time{ le32(b.data() + 34), is_unix };
        e.created = arj_time{ le32(b.data() + 38), is_unix };
    }
    return true;
}

}

// Reads an ARJ archive: the input is its bytes, the output the events described in compression/arj.hpp.
template <typename ErrorHandlerT>
class arj_extractor : public generic_pusher<ErrorHandlerT>
{
    using base_t = generic_pusher<ErrorHandlerT>;

    enum class state { seek_main, header, data, end, failed };

    state st_ = state::seek_main;
    std::vector<unsigned char> buf_;
    arj_archive_header archive_;
    arj_entry entry_;
    arj_detail::decoder dec_;
    arj_detail::crc32 crc_;
    uint64_t data_left_ = 0;   // the compressed bytes of the entry not read yet
    bool decode_ = false;      // the data of the entry is decoded (a file), or skipped

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename ToQuarkT>
    arj_extractor(arj_qrk<ErrorHandlerT> const& q, ToQuarkT const&)
        : base_t{ q }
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
                fail("arj: unexpected end of the archive");
            }
        }
        reset();
    }

    void reset()
    {
        st_ = state::seek_main;
        buf_.clear();
        data_left_ = 0;
        decode_ = false;
    }

private:
    void fail(const char* msg)
    {
        st_ = state::failed;
        buf_.clear();
        this->on_error(msg);
    }

    // looks for the main header from buf_[0]; returns false if more input is needed
    bool seek_main(size_t& pos)
    {
        for (;;) {
            auto s = std::span<const unsigned char>{ buf_ }.subspan(pos);
            auto it = std::search(s.begin(), s.end(), std::begin(signature), std::end(signature));
            if (it == s.end()) {
                // keep a last 0x60: the id may continue in the next portion
                pos = buf_.size() - ((!s.empty() && s.back() == 0x60) ? 1 : 0);
                return false;
            }
            pos += static_cast<size_t>(it - s.begin());
            auto hv = arj_detail::look_at_header(std::span<const unsigned char>{ buf_ }.subspan(pos));
            if (hv.st == arj_detail::header_view::status::need_more) return false;
            if (hv.st == arj_detail::header_view::status::header &&
                static_cast<arj_file_type>(hv.basic[6]) == arj_file_type::comment_header) {
                return true;
            }
            ++pos; // not a main header: go on looking
        }
    }

    template <typename ConsumerT>
    void process(ConsumerT& cons)
    {
        size_t pos = 0;
        bool more = true;
        while (more && st_ != state::failed) {
            switch (st_) {
            case state::seek_main:
                if (!seek_main(pos)) { more = false; break; }
                [[fallthrough]];
            case state::header:
                more = on_header(pos, cons);
                break;
            case state::data:
                more = on_data(pos, cons);
                break;
            case state::end:
                pos = buf_.size();
                more = false;
                break;
            case state::failed:
                break;
            }
        }
        if (st_ == state::failed) return;
        buf_.erase(buf_.begin(), buf_.begin() + static_cast<ptrdiff_t>((std::min)(pos, buf_.size())));
    }

    template <typename ConsumerT>
    bool on_header(size_t& pos, ConsumerT& cons)
    {
        using status = arj_detail::header_view::status;
        auto hv = arj_detail::look_at_header(std::span<const unsigned char>{ buf_ }.subspan(pos));
        switch (hv.st) {
        case status::need_more: return false;
        case status::bad: fail(hv.error); return false;
        case status::end_of_archive:
            if (st_ == state::seek_main) { fail("arj: bad main header"); return false; }
            pos += hv.size;
            st_ = state::end;
            cons(arj_archive_end{});
            return true;
        case status::header: break;
        }
        pos += hv.size;
        if (st_ == state::seek_main) {
            if (!arj_detail::parse_main_header(hv.basic, archive_)) { fail("arj: bad main header"); return false; }
            st_ = state::header;
            cons(arj_archive_begin{ archive_ });
            return true;
        }
        if (!arj_detail::parse_entry_header(hv.basic, entry_)) { fail("arj: bad entry header"); return false; }
        if (entry_.flags & arj_flags::garbled) { fail("arj: encrypted entries are not supported"); return false; }
        if (entry_.flags & (arj_flags::volume | arj_flags::extfile)) {
            fail("arj: multi-volume archives are not supported");
            return false;
        }
        decode_ = entry_.file_type == arj_file_type::binary || entry_.file_type == arj_file_type::text;
        if (decode_) {
            if (entry_.method > 4) { fail("arj: unsupported compression method"); return false; }
            dec_.start(entry_.method, entry_.original_size);
            crc_.reset();
        }
        data_left_ = entry_.compressed_size;
        st_ = state::data;
        cons(arj_entry_begin{ entry_ });
        return true;
    }

    template <typename ConsumerT>
    bool on_data(size_t& pos, ConsumerT& cons)
    {
        size_t n = static_cast<size_t>((std::min)(static_cast<uint64_t>(buf_.size() - pos), data_left_));
        if (n) {
            if (decode_) {
                dec_.push(std::span<const unsigned char>{ buf_ }.subspan(pos, n), [this, &cons](std::span<const unsigned char> s) {
                    crc_.update(s);
                    cons(s);
                });
                if (auto e = dec_.error()) { fail(e); return false; }
            }
            pos += n;
            data_left_ -= n;
        }
        if (data_left_) return false;
        if (decode_) {
            dec_.finish([this, &cons](std::span<const unsigned char> s) {
                crc_.update(s);
                cons(s);
            });
            if (auto e = dec_.error()) { fail(e); return false; }
            if (crc_.value() != entry_.crc) { fail("arj: CRC error"); return false; }
        }
        st_ = state::header;
        cons(arj_entry_end{ entry_ });
        return true;
    }

    static constexpr unsigned char signature[2] = { 0x60, 0xEA };
};

// Decodes one raw compressed stream of an ARJ entry.
template <typename ErrorHandlerT>
class arj_codec_decoder : public generic_pusher<ErrorHandlerT>
{
    using base_t = generic_pusher<ErrorHandlerT>;

    arj_detail::decoder dec_;
    unsigned method_;
    uint64_t original_size_;

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename ToQuarkT>
    arj_codec_decoder(arj_codec_qrk<ErrorHandlerT> const& q, ToQuarkT const&)
        : base_t{ q }
        , method_{ q.method }
        , original_size_{ q.original_size }
    {
        dec_.start(method_, original_size_);
    }

    template <CompatibleSpan<unsigned char> SpanT, typename ConsumerT>
    void push(SpanT s, ConsumerT cons)
    {
        dec_.push(span_cast<const unsigned char>(std::span{ s.data(), s.size() }), [&cons](std::span<const unsigned char> o) { cons(o); });
        check();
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
        dec_.finish([&cons](std::span<const unsigned char> o) { cons(o); });
        const char* e = dec_.error();
        dec_.start(method_, original_size_);
        if (e) this->on_error(e);
    }

    void reset() { dec_.start(method_, original_size_); }

private:
    void check()
    {
        if (auto e = dec_.error()) this->on_error(e);
    }
};

template <typename FromEHT, IntegralBasedQuark<8> ToQuarkT>
struct cvt_resolver<arj_qrk<FromEHT>, ToQuarkT>
{
    using type = arj_extractor<FromEHT>;
};

template <typename FromEHT, IntegralBasedQuark<8> ToQuarkT>
struct cvt_resolver<arj_codec_qrk<FromEHT>, ToQuarkT>
{
    using type = buffered_puller<arj_codec_decoder<FromEHT>>;
};

}
