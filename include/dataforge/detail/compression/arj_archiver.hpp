/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Writing ARJ archives (the header layout is in arj_extractor.hpp). An entry's header is written
// with zero sizes and CRC before its data and patched (output_patch) when the entry is closed; the
// bytes are committed (output_commit) after each entry.

#include <span>
#include <vector>

#include "../utility/output_patch.hpp"
#include "arj_encoder.hpp"
#include "arj_extractor.hpp"

namespace dataforge {

namespace arj_detail {

inline constexpr uint8_t written_archiver_version = 11; // as ARJ 3.10
inline constexpr uint8_t written_min_version = 1;

inline void put16(std::vector<unsigned char>& v, uint32_t x)
{
    v.push_back(static_cast<unsigned char>(x));
    v.push_back(static_cast<unsigned char>(x >> 8));
}

inline void put32(std::vector<unsigned char>& v, uint32_t x)
{
    put16(v, x & 0xFFFF);
    put16(v, x >> 16);
}

// id, size, the basic header, its CRC, no extended headers; nullptr if it is too long
inline const char* make_header(std::vector<unsigned char> const& basic, std::vector<unsigned char>& out)
{
    if (basic.size() > max_basic_header_size) return "arj: the name or the comment is too long";
    out.clear();
    out.push_back(0x60);
    out.push_back(0xEA);
    put16(out, static_cast<uint32_t>(basic.size()));
    out.insert(out.end(), basic.begin(), basic.end());
    put32(out, crc32_of(basic));
    put16(out, 0);
    return nullptr;
}

inline void put_names(std::vector<unsigned char>& b, arj_header_base const& h)
{
    b.insert(b.end(), h.name.begin(), h.name.end());
    b.push_back(0);
    b.insert(b.end(), h.comment.begin(), h.comment.end());
    b.push_back(0);
}

inline const char* main_header_bytes(arj_archive_header const& h, std::vector<unsigned char>& out)
{
    std::vector<unsigned char> b;
    b.push_back(static_cast<unsigned char>(min_first_hdr_size));
    b.push_back(h.archiver_version ? h.archiver_version : written_archiver_version);
    b.push_back(h.min_version ? h.min_version : written_min_version);
    b.push_back(static_cast<unsigned char>(h.host_os));
    b.push_back(static_cast<unsigned char>(h.flags & ~(arj_flags::garbled | arj_flags::volume | arj_flags::extfile | arj_flags::secured)));
    b.push_back(h.security_version);
    b.push_back(static_cast<unsigned char>(arj_file_type::comment_header));
    b.push_back(0);
    put32(b, h.created.value);
    put32(b, h.modified.value);
    put32(b, 0); // archive size
    put32(b, 0); // security envelope position
    put16(b, 0); // filespec position
    put16(b, 0); // security envelope size
    put16(b, 0); // host data
    put_names(b, h);
    return make_header(b, out);
}

inline const char* entry_header_bytes(arj_entry const& e, std::vector<unsigned char>& out)
{
    bool ext = e.accessed || e.created;
    std::vector<unsigned char> b;
    b.push_back(static_cast<unsigned char>(ext ? 46 : min_first_hdr_size));
    b.push_back(e.archiver_version ? e.archiver_version : written_archiver_version);
    b.push_back(e.min_version ? e.min_version : written_min_version);
    b.push_back(static_cast<unsigned char>(e.host_os));
    b.push_back(static_cast<unsigned char>(e.flags & ~(arj_flags::garbled | arj_flags::volume | arj_flags::extfile | arj_flags::secured)));
    b.push_back(e.method);
    b.push_back(static_cast<unsigned char>(e.file_type));
    b.push_back(0);
    put32(b, e.modified.value);
    put32(b, e.compressed_size);
    put32(b, e.original_size);
    put32(b, e.crc);
    put16(b, e.filespec_position);
    put16(b, e.file_mode);
    put16(b, e.host_data);
    if (ext) {
        put32(b, 0); // the position of a split entry
        put32(b, e.accessed ? e.accessed->value : 0);
        put32(b, e.created ? e.created->value : 0);
        put32(b, 0); // the original size of a split entry
    }
    put_names(b, e);
    return make_header(b, out);
}

}

// Writes an ARJ archive: the input is arj_entry_begin (or arj_compressed_entry_begin), the data of the
// entry (bytes, spans of bytes), arj_entry_end (or the next entry, or finish()); the output is bytes
// with output_patch and output_commit.
template <typename ErrorHandlerT>
class arj_archiver : public generic_pusher<ErrorHandlerT>
{
    using base_t = generic_pusher<ErrorHandlerT>;

    arj_archive_header header_;
    bool started_ = false;  // the main header is written
    bool open_ = false;     // an entry is open
    bool has_data_ = false; // the open entry is a file
    bool precompressed_ = false; // its data are the compressed stream given by the caller
    arj_entry entry_;
    uint64_t emitted_ = 0, header_at_ = 0, comp_ = 0, orig_ = 0;
    arj_detail::crc32 crc_;
    arj_detail::encoder enc_;
    std::vector<unsigned char> hdr_;

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename FromQuarkT>
    arj_archiver(FromQuarkT const&, arj_qrk<ErrorHandlerT> const& q)
        : base_t{ q }
        , header_{ q.header }
    {}

    template <typename ConsumerT>
    void push(arj_entry_begin b, ConsumerT cons)
    {
        begin(b.entry, false, cons);
    }

    template <typename ConsumerT>
    void push(arj_compressed_entry_begin b, ConsumerT cons)
    {
        begin(b.entry, true, cons);
    }

    template <typename ConsumerT>
    void push(arj_entry_end, ConsumerT cons)
    {
        close(cons);
    }

    template <CompatibleSpan<unsigned char> SpanT, typename ConsumerT>
    void push(SpanT s, ConsumerT cons)
    {
        if (!open_ || !has_data_) {
            this->on_error("arj: data outside a file entry");
            return;
        }
        auto bytes = span_cast<const unsigned char>(std::span{ s.data(), s.size() });
        if (bytes.empty()) return;
        if (precompressed_) {
            comp_ += bytes.size();
            emit(cons, bytes);
            return;
        }
        crc_.update(bytes);
        orig_ += bytes.size();
        enc_.push(bytes, [this, &cons](std::span<const unsigned char> o) { comp_ += o.size(); emit(cons, o); });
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
        start(cons);
        close(cons);
        static constexpr unsigned char end_of_archive[4] = { 0x60, 0xEA, 0, 0 };
        emit(cons, std::span<const unsigned char>{ end_of_archive });
        cons(output_commit{ emitted_ });
        reset();
    }

    void reset()
    {
        started_ = open_ = has_data_ = precompressed_ = false;
        emitted_ = header_at_ = comp_ = orig_ = 0;
    }

private:
    template <typename ConsumerT>
    void begin(arj_entry const& e, bool precompressed, ConsumerT& cons)
    {
        start(cons);
        close(cons);
        entry_ = e;
        has_data_ = entry_.file_type == arj_file_type::binary || entry_.file_type == arj_file_type::text;
        precompressed_ = precompressed;
        if (precompressed_ && !has_data_) {
            this->on_error("arj: a compressed entry must be a file");
            return;
        }
        if (!has_data_) {
            entry_.method = 0;
        } else if (entry_.method > 4) {
            this->on_error("arj: unsupported compression method");
            return;
        }
        auto slash = entry_.name.find_last_of('/');
        entry_.filespec_position = static_cast<uint16_t>(slash == std::string::npos ? 0 : slash + 1);
        entry_.compressed_size = 0;
        if (!precompressed_) entry_.original_size = entry_.crc = 0; // else given by the caller
        if (auto err = arj_detail::entry_header_bytes(entry_, hdr_)) {
            this->on_error(err);
            return;
        }
        header_at_ = emitted_;
        emit(cons, hdr_);
        comp_ = orig_ = 0;
        crc_.reset();
        if (has_data_ && !precompressed_) enc_.start(entry_.method);
        open_ = true;
    }

    template <typename ConsumerT>
    void emit(ConsumerT& cons, std::span<const unsigned char> s)
    {
        cons(s);
        emitted_ += s.size();
    }

    template <typename ConsumerT>
    void start(ConsumerT& cons)
    {
        if (started_) return;
        started_ = true;
        if (auto e = arj_detail::main_header_bytes(header_, hdr_)) {
            this->on_error(e);
            return;
        }
        emit(cons, hdr_);
        cons(output_commit{ emitted_ });
    }

    template <typename ConsumerT>
    void close(ConsumerT& cons)
    {
        if (!open_) return;
        open_ = false;
        if (has_data_ && precompressed_) {
            if (comp_ > 0xFFFFFFFFu) {
                this->on_error("arj: the entry is larger than 4 GiB");
                return;
            }
            if (entry_.method == 0 && comp_ != entry_.original_size) {
                this->on_error("arj: stored data of another size than the original size");
                return;
            }
            entry_.compressed_size = static_cast<uint32_t>(comp_);
            arj_detail::entry_header_bytes(entry_, hdr_);
            cons(output_patch{ header_at_, std::span<const unsigned char>{ hdr_ } });
        } else if (has_data_) {
            enc_.finish([this, &cons](std::span<const unsigned char> o) { comp_ += o.size(); emit(cons, o); });
            if (auto e = enc_.error()) { this->on_error(e); return; }
            if (orig_ > 0xFFFFFFFFu || comp_ > 0xFFFFFFFFu) {
                this->on_error("arj: the entry is larger than 4 GiB");
                return;
            }
            if (!orig_) entry_.method = 0;
            entry_.compressed_size = static_cast<uint32_t>(comp_);
            entry_.original_size = static_cast<uint32_t>(orig_);
            entry_.crc = crc_.value();
            arj_detail::entry_header_bytes(entry_, hdr_); // the same size as the placeholder
            cons(output_patch{ header_at_, std::span<const unsigned char>{ hdr_ } });
        }
        cons(output_commit{ emitted_ });
    }
};

// Encodes one raw compressed stream of an ARJ entry.
template <typename ErrorHandlerT>
class arj_codec_encoder : public generic_pusher<ErrorHandlerT>
{
    using base_t = generic_pusher<ErrorHandlerT>;

    arj_detail::encoder enc_;
    unsigned method_;

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename FromQuarkT>
    arj_codec_encoder(FromQuarkT const&, arj_codec_qrk<ErrorHandlerT> const& q)
        : base_t{ q }
        , method_{ q.method }
    {
        enc_.start(method_);
    }

    template <CompatibleSpan<unsigned char> SpanT, typename ConsumerT>
    void push(SpanT s, ConsumerT cons)
    {
        check();
        enc_.push(span_cast<const unsigned char>(std::span{ s.data(), s.size() }), [&cons](std::span<const unsigned char> o) { cons(o); });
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
        check();
        enc_.finish([&cons](std::span<const unsigned char> o) { cons(o); });
    }

    void reset() { enc_.start(method_); }

private:
    void check()
    {
        if (auto e = enc_.error()) this->on_error(e);
    }
};

template <IntegralBasedQuark<8> FromQuarkT, typename ToEHT>
struct cvt_resolver<FromQuarkT, arj_qrk<ToEHT>>
{
    using type = arj_archiver<ToEHT>;
};

template <IntegralBasedQuark<8> FromQuarkT, typename ToEHT>
struct cvt_resolver<FromQuarkT, arj_codec_qrk<ToEHT>>
{
    using type = buffered_puller<arj_codec_encoder<ToEHT>>;
};

}
