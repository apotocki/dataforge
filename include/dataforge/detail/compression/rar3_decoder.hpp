/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The decompression of RAR 2.9-4.x (unpack version 29): one bit stream (MSB first) per file, or per solid
// stream, of
//   - LZ blocks: four canonical Huffman tables (299 literal / length symbols, 60 distance slots, 17 low
//     distance bits, 28 lengths), sent as changes of the previous lengths through a 20-symbol table; symbols:
//     literals, the end of the file or new tables (256), a filter (257), the last match again (258), the
//     4 last distances (259-262), short distances (263-270), matches (271-298);
//   - PPMd blocks: PPMd var.H (ppmd7.hpp) with an escape symbol for the end, new tables, filters, matches.
// Filters are programs of the RAR virtual machine; RAR writes only the standard ones (delta, x86 E8 and
// E8E9, RGB, audio), recognized here by the CRC32 of their code and run natively: no general VM.
// The output goes through a window of 4 MiB (the largest dictionary of the format).
//
// Written after libarchive's RAR reader (archive_read_support_format_rar.c, Andres Mejia and others,
// BSD-2-Clause), which describes the algorithm and the filters; the code is ours. The solid streams and the
// filters in PPMd blocks, which libarchive does not read, were worked out from archives of RAR 6.24.

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <limits>
#include <optional>
#include <span>
#include <vector>

#include "rar5_decoder.hpp"
#include "ppmd7.hpp"
#include "arj_decoder.hpp"

namespace dataforge::rar3_detail {

inline constexpr unsigned main_size = 299, offset_size = 60, lowoffset_size = 17, length_size = 28;
inline constexpr unsigned table_size = main_size + offset_size + lowoffset_size + length_size;
inline constexpr size_t window_size = size_t{ 4 } << 20;
inline constexpr uint32_t vm_memory = 0x40000, vm_work = 0x3C000;

enum class filter_kind : uint8_t { delta, e8, e8e9, rgb, audio, unknown };

// the standard filters by the CRC32 of their code and its length
inline filter_kind filter_of(uint32_t crc, uint32_t length) noexcept
{
    const uint64_t fp = uint64_t(crc) | (uint64_t(length) << 32);
    switch (fp) {
    case 0x1D0E06077Dull: return filter_kind::delta;
    case 0x35AD576887ull: return filter_kind::e8;
    case 0x393CD7E57Eull: return filter_kind::e8e9;
    case 0x951C2C5DC8ull: return filter_kind::rgb;
    case 0xD8BC85E701ull: return filter_kind::audio;
    default: return filter_kind::unknown;
    }
}

// Reads the bytes of a filter definition, MSB first; past the end: zeros and at_eof.
struct mem_bits
{
    std::span<const unsigned char> b;
    size_t pos = 0;     // in bits
    bool at_eof = false;

    uint32_t get(unsigned n) noexcept
    {
        uint32_t v = 0;
        for (unsigned i = 0; i < n; ++i, ++pos) {
            if ((pos >> 3) >= b.size()) { at_eof = true; v <<= 1; continue; }
            v = (v << 1) | ((b[pos >> 3] >> (7 - (pos & 7))) & 1u);
        }
        return v;
    }

    // the variable-length numbers of the RAR VM
    uint32_t number() noexcept
    {
        switch (get(2)) {
        case 0: return get(4);
        case 1: {
            const uint32_t v = get(8);
            if (v >= 16) return v;
            return 0xFFFFFF00u | (v << 4) | get(4);
        }
        case 2: return get(16);
        default: return get(32);
        }
    }
};

class decoder
{
public:
    static constexpr size_t lz_margin = 70000;   // more than a filter definition (64 KiB) and the tables
    static constexpr size_t ppm_margin = 4096;   // more than a PPMd step (a few symbols of up to 65 escapes)

    decoder() = default;
    decoder(decoder const&) = delete;
    decoder& operator=(decoder const&) = delete;
    decoder(decoder&&) = default;
    decoder& operator=(decoder&&) = default;

    // dictionary: of the file header (bounded by max_dictionary); size: the unpacked size if known; solid:
    // continues the stream of the preceding file
    void start(uint64_t dictionary, bool solid, uint64_t max_dictionary, std::optional<uint64_t> size)
    {
        err_ = nullptr;
        max_dictionary_ = max_dictionary;
        if (dictionary > max_dictionary) { fail("rar: the dictionary of the entry exceeds the allowed size"); return; }
        size_ = size;
        in_.clear();
        in_size_ = 0;
        bitpos_ = 0;
        file_done_ = false;
        if (!solid || window_.empty()) {
            if (window_.size() != window_size) window_.assign(window_size, 0);
            spos_ = flushed_ = 0;
            std::fill(std::begin(lengths_), std::end(lengths_), 0);
            std::fill(std::begin(old_dist_), std::end(old_dist_), 0u);
            last_dist_ = last_len_ = 0;
            last_low_ = low_repeats_ = 0;
            ppm_ = ppm_valid_ = false;
            ppm_escape_ = 2;
            new_table_ = true;
            tables_ready_ = false;
            programs_.clear();
            last_program_ = 0;
        } else {
            new_table_ = new_table_after_end_;
            if (!new_table_ && !ppm_ && !tables_ready_) new_table_ = true;
        }
        new_table_after_end_ = false;
        ended_by_size_ = false;
        filters_.clear();
        ppm_filter_ = {};
        file_start_ = flushed_ = spos_;
    }

    template <typename OutT>
    void push(std::span<const unsigned char> in, OutT& out)
    {
        if (err_ || file_done_) return;
        append(in);
        run(out, false);
    }

    template <typename OutT>
    void finish(OutT& out)
    {
        if (err_) return;
        if (!file_done_) run(out, true);
        if (err_) return;
        flush(out, true);
        // the data of an empty file are not read (RAR writes tables there that the next file sends again)
        if (!err_ && ended_by_size_ && spos_ > file_start_) read_tail();
    }

    const char* error() const noexcept { return err_; }

private:
    void fail(const char* msg) noexcept { if (!err_) err_ = msg; }

    // ---- the input: a buffer of the unread bytes and 8 zero bytes after them ----
    void append(std::span<const unsigned char> in)
    {
        const size_t consumed = static_cast<size_t>(bitpos_ >> 3);
        if (consumed > (size_t{ 1 } << 20) && consumed * 2 > in_size_) {
            in_.erase(in_.begin(), in_.begin() + static_cast<ptrdiff_t>(consumed));
            in_size_ -= consumed;
            bitpos_ -= uint64_t{ consumed } << 3;
        }
        in_.resize(in_size_);
        in_.insert(in_.end(), in.begin(), in.end());
        in_size_ = in_.size();
        in_.resize(in_size_ + 8, 0);
    }

    size_t available() const noexcept { return in_size_ - (std::min)(in_size_, static_cast<size_t>(bitpos_ >> 3)); }
    bool past_end() const noexcept { return bitpos_ > uint64_t{ in_size_ } * 8; }

    uint32_t peek16() const noexcept
    {
        const size_t i = static_cast<size_t>(bitpos_ >> 3);
        if (i + 2 >= in_.size()) {
            uint32_t v = 0;
            for (unsigned k = 0; k < 3; ++k) v = (v << 8) | (i + k < in_.size() ? in_[i + k] : 0u);
            return (v >> (8 - (bitpos_ & 7))) & 0xffff;
        }
        const uint32_t v = (uint32_t(in_[i]) << 16) | (uint32_t(in_[i + 1]) << 8) | uint32_t(in_[i + 2]);
        return (v >> (8 - (bitpos_ & 7))) & 0xffff;
    }

    // n: 1 to 16
    uint32_t get(unsigned n) noexcept
    {
        const uint32_t v = peek16() >> (16 - n);
        bitpos_ += n;
        return v;
    }

    uint16_t decode(rar5_detail::huffman const& h) noexcept
    {
        unsigned len;
        const uint16_t s = h.decode(peek16(), len);
        bitpos_ += len;
        return s;
    }

    struct byte_in
    {
        decoder* d;
        uint32_t operator()() noexcept { return d->get(8); }
    };

    // ---- the window ----
    size_t at(uint64_t p) const noexcept { return static_cast<size_t>(p & (window_size - 1)); }

    void literal(unsigned char b) noexcept { window_[at(spos_++)] = b; }

    void copy(uint32_t len, uint32_t dist) noexcept
    {
        for (uint32_t i = 0; i < len; ++i, ++spos_) window_[at(spos_)] = window_[at(spos_ - dist)];
    }

    bool at_size() const noexcept { return size_ && spos_ - file_start_ >= *size_; }

    // ---- decoding ----
    template <typename OutT>
    void run(OutT& out, bool final)
    {
        while (!err_ && !file_done_) {
            if (at_size()) { file_done_ = ended_by_size_ = true; break; }
            if (!final && available() < (ppm_ ? ppm_margin : lz_margin)) break;
            if (past_end()) { fail("rar: the compressed data is truncated"); return; }
            if (spos_ - flushed_ > window_size - 0x10000) {
                flush(out, false);
                if (err_) return;
                if (spos_ - flushed_ > window_size - 0x10000) { fail("rar: a filter needs more than the window"); return; }
            }
            if (new_table_) {
                if (!read_tables()) return;
                continue;
            }
            if (ppm_) ppm_step(); else lz_step();
        }
        if (!err_) flush(out, false);
    }

    // The file has its size: what is left of its data, the tables of an empty file and the end mark, belongs
    // to the solid stream (the end mark says whether the next file starts with new tables).
    void read_tail()
    {
        auto left = [this] { return bitpos_ < uint64_t{ in_size_ } * 8; };
        for (int guard = 0; guard < 4 && left() && !err_; ++guard) {
            if (new_table_) {
                if (!read_tables()) return;
                continue;
            }
            if (ppm_) {
                const int sym = ppm_symbol();
                if (sym < 0 || static_cast<unsigned>(sym) != ppm_escape_) return;
                const int code = ppm_symbol();
                if (code == 0) { new_table_ = true; continue; }
                if (code == 2) new_table_after_end_ = true; // the next file restarts the range decoder
                return;
            }
            if (!tables_ready_) return;
            const unsigned sym = decode(main_);
            if (sym != 256 || bitpos_ + 2 > uint64_t{ in_size_ } * 8) return;
            if (!get(1)) {
                new_table_after_end_ = get(1) != 0;
                return;
            }
            new_table_ = true;
        }
    }

    bool read_tables()
    {
        bitpos_ = (bitpos_ + 7) & ~uint64_t{ 7 };
        new_table_ = false;
        if (get(1)) {
            // PPMd
            const unsigned flags = get(7);
            uint32_t mem = 0;
            if (flags & 0x20) mem = (get(8) + 1) << 20;
            // the escape symbol: of the block that sets it, else of the preceding blocks (2 at the start of the
            // stream; libarchive resets it to 2 in each block, which breaks the blocks after the first)
            if (flags & 0x40) {
                ppm_escape_ = get(8);
                model_.init_esc = ppm_escape_;
            }
            if (flags & 0x20) {
                unsigned order = (flags & 0x1f) + 1;
                if (order > 16) order = 16 + (order - 16) * 3;
                if (order == 1) { fail("rar: bad PPMd parameters"); return false; }
                if (mem > max_dictionary_) { fail("rar: the PPMd memory exceeds the allowed size"); return false; }
                if (!model_.alloc(mem)) { fail("rar: bad PPMd parameters"); return false; }
                bin_ = byte_in{ this };
                if (!rc_.init(bin_)) { fail("rar: bad PPMd data"); return false; }
                model_.init(order);
                ppm_valid_ = true;
            } else {
                if (!ppm_valid_) { fail("rar: a PPMd block without its model"); return false; }
                bin_ = byte_in{ this };
                if (!rc_.init(bin_)) { fail("rar: bad PPMd data"); return false; }
            }
            ppm_ = true;
            return true;
        }
        ppm_ = false;
        last_low_ = low_repeats_ = 0;
        if (!get(1)) std::fill(std::begin(lengths_), std::end(lengths_), 0);
        unsigned char bl[20];
        for (unsigned i = 0; i < 20;) {
            const unsigned v = get(4);
            if (v == 15) {
                const unsigned z = get(4);
                if (z) {
                    for (unsigned k = 0; k < z + 2 && i < 20; ++k) bl[i++] = 0;
                    continue;
                }
            }
            bl[i++] = static_cast<unsigned char>(v);
        }
        pre_.build(bl, 20);
        for (unsigned i = 0; i < table_size;) {
            if (past_end()) { fail("rar: truncated Huffman tables"); return false; }
            const unsigned v = decode(pre_);
            if (v < 16) {
                lengths_[i] = static_cast<unsigned char>((lengths_[i] + v) & 15);
                ++i;
            } else if (v < 18) {
                if (!i) { fail("rar: bad Huffman tables"); return false; }
                const unsigned n = v == 16 ? get(3) + 3 : get(7) + 11;
                for (unsigned k = 0; k < n && i < table_size; ++k, ++i) lengths_[i] = lengths_[i - 1];
            } else {
                const unsigned n = v == 18 ? get(3) + 3 : get(7) + 11;
                for (unsigned k = 0; k < n && i < table_size; ++k) lengths_[i++] = 0;
            }
        }
        if (past_end()) { fail("rar: truncated Huffman tables"); return false; }
        main_.build(lengths_, main_size);
        dist_.build(lengths_ + main_size, offset_size);
        low_.build(lengths_ + main_size + offset_size, lowoffset_size);
        len_.build(lengths_ + main_size + offset_size + lowoffset_size, length_size);
        tables_ready_ = true;
        return true;
    }

    void push_dist(uint32_t d) noexcept
    {
        old_dist_[3] = old_dist_[2];
        old_dist_[2] = old_dist_[1];
        old_dist_[1] = old_dist_[0];
        old_dist_[0] = d;
    }

    void match(uint32_t len, uint32_t dist) noexcept
    {
        last_dist_ = dist;
        last_len_ = len;
        copy(len, dist);
    }

    void lz_step()
    {
        static constexpr unsigned char length_bases[28] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32,
            40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224 };
        static constexpr unsigned char length_bits[28] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
            4, 4, 4, 4, 5, 5, 5, 5 };
        static constexpr uint32_t dist_bases[60] = { 0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384,
            512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072,
            196608, 262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
            1048576, 1310720, 1572864, 1835008, 2097152, 2359296, 2621440, 2883584, 3145728, 3407872, 3670016, 3932160 };
        static constexpr unsigned char dist_bits[60] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9,
            10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 18,
            18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18 };
        static constexpr unsigned char short_bases[8] = { 0, 4, 8, 16, 32, 64, 128, 192 };
        static constexpr unsigned char short_bits[8] = { 2, 2, 3, 4, 5, 6, 6, 6 };

        const unsigned sym = decode(main_);
        if (sym < 256) {
            literal(static_cast<unsigned char>(sym));
            return;
        }
        if (sym == 256) {
            if (!get(1)) {
                // the end of the file; whether the next file of a solid stream starts with new tables
                new_table_after_end_ = get(1) != 0;
                file_done_ = true;
            } else {
                new_table_ = true;
            }
            return;
        }
        if (sym == 257) {
            read_filter_lz();
            return;
        }
        uint32_t len, dist;
        if (sym == 258) {
            if (!last_len_) return;
            dist = last_dist_;
            len = last_len_;
        } else if (sym <= 262) {
            const unsigned idx = sym - 259;
            dist = old_dist_[idx];
            const unsigned ls = decode(len_);
            if (ls >= 28) { fail("rar: corrupt compressed data"); return; }
            len = length_bases[ls] + 2u + (length_bits[ls] ? get(length_bits[ls]) : 0u);
            for (unsigned i = idx; i > 0; --i) old_dist_[i] = old_dist_[i - 1];
            old_dist_[0] = dist;
        } else if (sym <= 270) {
            dist = short_bases[sym - 263] + 1u + get(short_bits[sym - 263]);
            len = 2;
            push_dist(dist);
        } else {
            const unsigned ls = sym - 271;
            if (ls >= 28) { fail("rar: corrupt compressed data"); return; }
            len = length_bases[ls] + 3u + (length_bits[ls] ? get(length_bits[ls]) : 0u);
            const unsigned ds = decode(dist_);
            if (ds >= 60) { fail("rar: corrupt compressed data"); return; }
            dist = dist_bases[ds] + 1;
            const unsigned db = dist_bits[ds];
            if (db) {
                if (ds > 9) {
                    if (db > 4) dist += get(db - 4) << 4;
                    if (low_repeats_ > 0) {
                        --low_repeats_;
                        dist += last_low_;
                    } else {
                        const unsigned lo = decode(low_);
                        if (lo == 16) {
                            low_repeats_ = 15;
                            dist += last_low_;
                        } else {
                            dist += lo;
                            last_low_ = lo;
                        }
                    }
                } else {
                    dist += get(db);
                }
            }
            if (dist >= 0x40000) ++len;
            if (dist >= 0x2000) ++len;
            push_dist(dist);
        }
        match(len, dist);
    }

    // ---- PPMd ----
    int ppm_symbol()
    {
        // the decoder may have been moved since the last step: the byte source points to it
        bin_.d = this;
        rc_.in = &bin_;
        const int s = model_.decode_symbol(rc_);
        if (s < 0) fail("rar: bad PPMd data");
        return s;
    }

    void ppm_step()
    {
        if (ppm_filter_.active) {
            // the bytes of a filter definition, one per step
            const int b = ppm_symbol();
            if (b < 0) return;
            ppm_filter_.code.push_back(static_cast<unsigned char>(b));
            if (ppm_filter_.code.size() == ppm_filter_.length) {
                ppm_filter_.active = false;
                parse_filter(ppm_filter_.code, ppm_filter_.flags);
            }
            return;
        }
        const int sym = ppm_symbol();
        if (sym < 0) return;
        if (static_cast<unsigned>(sym) != ppm_escape_) {
            literal(static_cast<unsigned char>(sym));
            return;
        }
        const int code = ppm_symbol();
        if (code < 0) return;
        switch (code) {
        case 0:
            new_table_ = true;
            return;
        case 2:
            // the end of the file: the next file of a solid stream starts with a PPMd block header
            new_table_after_end_ = true;
            file_done_ = true;
            return;
        case 3: {
            const int flags = ppm_symbol();
            if (flags < 0) return;
            uint32_t length = (unsigned(flags) & 7) + 1;
            if (length == 7) {
                const int b = ppm_symbol();
                if (b < 0) return;
                length = unsigned(b) + 7;
            } else if (length == 8) {
                const int b1 = ppm_symbol();
                if (b1 < 0) return;
                const int b2 = ppm_symbol();
                if (b2 < 0) return;
                length = (unsigned(b1) << 8) | unsigned(b2);
            }
            if (!length) { fail("rar: bad filter"); return; }
            ppm_filter_.active = true;
            ppm_filter_.flags = static_cast<unsigned char>(flags);
            ppm_filter_.length = length;
            ppm_filter_.code.clear();
            return;
        }
        case 4: {
            uint32_t dist = 0;
            for (int i = 2; i >= 0; --i) {
                const int b = ppm_symbol();
                if (b < 0) return;
                dist |= uint32_t(b) << (i * 8);
            }
            const int l = ppm_symbol();
            if (l < 0) return;
            copy(unsigned(l) + 32, dist + 2);
            return;
        }
        case 5: {
            const int l = ppm_symbol();
            if (l < 0) return;
            copy(unsigned(l) + 4, 1);
            return;
        }
        default:
            literal(static_cast<unsigned char>(sym));
            return;
        }
    }

    // ---- filters ----
    void read_filter_lz()
    {
        const unsigned flags = get(8);
        uint32_t length = (flags & 7) + 1;
        if (length == 7) {
            length = get(8) + 7;
        } else if (length == 8) {
            length = get(8) << 8;
            length |= get(8);
        }
        std::vector<unsigned char> code(length);
        for (auto& c : code) c = static_cast<unsigned char>(get(8));
        parse_filter(code, static_cast<unsigned char>(flags));
    }

    void parse_filter(std::span<const unsigned char> code, unsigned char flags)
    {
        mem_bits br{ code };
        uint32_t num;
        if (flags & 0x80) {
            num = br.number();
            if (num == 0) {
                filters_.clear();
                programs_.clear();
            } else {
                --num;
            }
            if (num > programs_.size()) { fail("rar: bad filter"); return; }
            last_program_ = num;
        } else {
            num = last_program_;
        }
        program* prog = num < programs_.size() ? &programs_[num] : nullptr;
        if (prog) ++prog->usage;

        uint64_t start = br.number() + spos_;
        if (flags & 0x40) start += 258;
        uint32_t length = (flags & 0x20) ? br.number() : (prog ? prog->old_length : 0);
        if (length > vm_memory) { fail("rar: bad filter"); return; }

        uint32_t regs[7] = {};
        regs[3] = vm_work;
        regs[4] = length;
        regs[5] = prog ? prog->usage : 0;
        if (flags & 0x10) {
            const unsigned mask = br.get(7);
            for (unsigned i = 0; i < 7; ++i) {
                if (mask & (1u << i)) regs[i] = br.number();
            }
        }
        if (!prog) {
            const uint32_t len = br.number();
            if (len == 0 || len > 0x10000) { fail("rar: bad filter"); return; }
            std::vector<unsigned char> bytecode(len);
            for (auto& b : bytecode) b = static_cast<unsigned char>(br.get(8));
            unsigned char x = 0;
            for (size_t i = 1; i < bytecode.size(); ++i) x ^= bytecode[i];
            if (x != bytecode[0]) { fail("rar: bad filter"); return; }
            programs_.push_back(program{ filter_of(arj_detail::crc32_of(bytecode), len), 0, 0 });
            prog = &programs_.back();
        }
        prog->old_length = length;
        if (flags & 0x08) {
            const uint32_t n = br.number();
            if (n > 0x2000 - 0x40) { fail("rar: bad filter"); return; }
            for (uint32_t i = 0; i < n; ++i) br.get(8); // the global data: not used by the standard filters
        }
        if (br.at_eof) { fail("rar: bad filter"); return; }
        if (!filters_.empty() && start < filters_.back().start) { fail("rar: bad filter"); return; }
        filter f{ prog->kind, {}, start, length };
        std::copy(std::begin(regs), std::end(regs), std::begin(f.regs));
        filters_.push_back(f);
    }

    struct program
    {
        filter_kind kind;
        uint32_t usage;
        uint32_t old_length;
    };

    struct filter
    {
        filter_kind kind;
        uint32_t regs[7];
        uint64_t start;     // in the stream
        uint32_t length;
    };

    static uint32_t le32(const unsigned char* p) noexcept
    {
        return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
    }

    static void put_le32(unsigned char* p, uint32_t v) noexcept
    {
        p[0] = static_cast<unsigned char>(v); p[1] = static_cast<unsigned char>(v >> 8);
        p[2] = static_cast<unsigned char>(v >> 16); p[3] = static_cast<unsigned char>(v >> 24);
    }

    // runs f on in (its block) into out; false for a bad or unknown filter
    bool execute(filter const& f, std::vector<unsigned char> const& in, std::vector<unsigned char>& out, uint64_t file_pos)
    {
        const uint32_t length = f.regs[4];
        if (length != in.size()) return false;
        switch (f.kind) {
        case filter_kind::delta: {
            if (length > vm_work / 2) return false;
            const uint32_t channels = f.regs[0];
            out.assign(length, 0);
            size_t src = 0;
            for (uint32_t c = 0; c < channels; ++c) {
                unsigned char last = 0;
                for (uint32_t i = c; i < length; i += channels) {
                    if (src >= length) return false;
                    last = static_cast<unsigned char>(last - in[src++]);
                    out[i] = last;
                }
            }
            return true;
        }
        case filter_kind::e8:
        case filter_kind::e8e9: {
            if (length > vm_work || length <= 4) return false;
            out = in;
            constexpr uint32_t file_size = 0x1000000;
            const bool e9 = f.kind == filter_kind::e8e9;
            for (uint32_t i = 0; i <= length - 5; ++i) {
                if (out[i] == 0xE8 || (e9 && out[i] == 0xE9)) {
                    const uint32_t cur = static_cast<uint32_t>(file_pos) + i + 1;
                    const int32_t addr = static_cast<int32_t>(le32(&out[i + 1]));
                    if (addr < 0 && cur >= static_cast<uint32_t>(-static_cast<int64_t>(addr))) {
                        put_le32(&out[i + 1], static_cast<uint32_t>(addr) + file_size);
                    } else if (addr >= 0 && static_cast<uint32_t>(addr) < file_size) {
                        put_le32(&out[i + 1], static_cast<uint32_t>(addr) - cur);
                    }
                    i += 4;
                }
            }
            return true;
        }
        case filter_kind::rgb: {
            const uint32_t stride = f.regs[0], byte_offset = f.regs[1];
            if (length > vm_work / 2 || stride > length || length < 3 || byte_offset > 2) return false;
            out.assign(length, 0);
            size_t src = 0;
            for (uint32_t c = 0; c < 3; ++c) {
                unsigned char b = 0;
                for (uint32_t j = c; j < length; j += 3) {
                    if (src >= length) return false;
                    if (j >= stride) {
                        const size_t pv = j - stride;   // the byte one line above
                        const int p0 = out[pv], p3 = pv + 3 < length ? out[pv + 3] : 0;
                        const int d1 = std::abs(p3 - p0);
                        const int d2 = std::abs(int(b) - p0);
                        const int d3 = std::abs(p3 - p0 + int(b) - p0);
                        if (d1 > d2 || d1 > d3) b = static_cast<unsigned char>(d2 <= d3 ? p3 : p0);
                    }
                    b = static_cast<unsigned char>(b - in[src++]);
                    out[j] = b;
                }
            }
            for (uint32_t i = byte_offset; i + 2 < length; i += 3) {
                out[i] = static_cast<unsigned char>(out[i] + out[i + 1]);
                out[i + 2] = static_cast<unsigned char>(out[i + 2] + out[i + 1]);
            }
            return true;
        }
        case filter_kind::audio: {
            if (length > vm_work / 2) return false;
            const uint32_t channels = f.regs[0];
            out.assign(length, 0);
            size_t src = 0;
            for (uint32_t c = 0; c < channels; ++c) {
                int weight[3] = {}, delta[3] = {}, err[7] = {};
                int last_delta = 0;
                unsigned count = 0;
                unsigned char last_byte = 0;
                for (uint32_t j = c; j < length; j += channels) {
                    if (src >= length) return false;
                    const int d = static_cast<signed char>(in[src++]);
                    delta[2] = delta[1];
                    delta[1] = static_cast<int16_t>(last_delta - delta[0]);
                    delta[0] = last_delta;
                    const unsigned char pred = static_cast<unsigned char>(
                        ((8 * last_byte + weight[0] * delta[0] + weight[1] * delta[1] + weight[2] * delta[2]) >> 3) & 0xff);
                    const unsigned char b = static_cast<unsigned char>(pred - d);
                    const int pe = d * 8;
                    err[0] += std::abs(pe);
                    err[1] += std::abs(pe - delta[0]); err[2] += std::abs(pe + delta[0]);
                    err[3] += std::abs(pe - delta[1]); err[4] += std::abs(pe + delta[1]);
                    err[5] += std::abs(pe - delta[2]); err[6] += std::abs(pe + delta[2]);
                    last_delta = static_cast<signed char>(b - last_byte);
                    out[j] = last_byte = b;
                    if (!(count++ & 0x1f)) {
                        unsigned idx = 0;
                        for (unsigned k = 1; k < 7; ++k) {
                            if (err[k] < err[idx]) idx = k;
                        }
                        std::fill(std::begin(err), std::end(err), 0);
                        switch (idx) {
                        case 1: if (weight[0] >= -16) --weight[0]; break;
                        case 2: if (weight[0] < 16) ++weight[0]; break;
                        case 3: if (weight[1] >= -16) --weight[1]; break;
                        case 4: if (weight[1] < 16) ++weight[1]; break;
                        case 5: if (weight[2] >= -16) --weight[2]; break;
                        case 6: if (weight[2] < 16) ++weight[2]; break;
                        default: break;
                        }
                    }
                }
            }
            return true;
        }
        default:
            return false;
        }
    }

    // ---- the output ----
    template <typename OutT>
    void emit_window(uint64_t from, uint64_t to, OutT& out)
    {
        while (from < to) {
            const size_t i = at(from);
            const size_t n = static_cast<size_t>((std::min)(to - from, static_cast<uint64_t>(window_size - i)));
            out(std::span<const unsigned char>{ window_.data() + i, n });
            from += n;
        }
    }

    // gives the output up to the first filter that cannot run yet (final: all of it)
    template <typename OutT>
    void flush(OutT& out, bool final)
    {
        while (!err_) {
            if (filters_.empty()) {
                if (spos_ > flushed_) {
                    emit_window(flushed_, spos_, out);
                    flushed_ = spos_;
                }
                return;
            }
            const filter f = filters_.front();
            if (flushed_ < f.start) {
                const uint64_t e = (std::min)(f.start, spos_);
                if (e == flushed_) {
                    if (final) filters_.clear(); // a filter after the end of the file: never run
                    else return;
                    continue;
                }
                emit_window(flushed_, e, out);
                flushed_ = e;
                continue;
            }
            if (flushed_ > f.start) { fail("rar: bad filter"); return; }
            if (spos_ < f.start + f.length) {
                if (final) fail("rar: a filter ends after the end of the data");
                return;
            }
            // the block, then the filters of the same block one after another
            block_.resize(f.length);
            for (uint32_t i = 0; i < f.length; ++i) block_[i] = window_[at(f.start + i)];
            const uint64_t start = f.start;
            uint32_t len = f.length;
            do {
                filter const g = filters_.front();
                filters_.pop_front();
                if (!execute(g, block_, filtered_, start - file_start_)) {
                    fail(g.kind == filter_kind::unknown ? "rar: an unknown filter (only the standard ones are supported)" : "rar: bad filter");
                    return;
                }
                block_.swap(filtered_);
                len = static_cast<uint32_t>(block_.size());
            } while (!filters_.empty() && filters_.front().start == start && filters_.front().length == len);
            if (!filters_.empty() && filters_.front().start < start + f.length) { fail("rar: bad filter"); return; }
            out(std::span<const unsigned char>{ block_ });
            flushed_ = start + len;
        }
    }

    const char* err_ = nullptr;
    uint64_t max_dictionary_ = 0;
    std::optional<uint64_t> size_;

    std::vector<unsigned char> in_;
    size_t in_size_ = 0;
    uint64_t bitpos_ = 0;

    std::vector<unsigned char> window_;
    uint64_t spos_ = 0;         // the stream position
    uint64_t flushed_ = 0;      // the stream given
    uint64_t file_start_ = 0;   // the stream position of the start of the file
    bool file_done_ = false;
    bool ended_by_size_ = false;

    bool new_table_ = true;
    bool new_table_after_end_ = false;
    bool tables_ready_ = false;
    unsigned char lengths_[table_size] = {};
    rar5_detail::huffman pre_, main_, dist_, low_, len_;
    uint32_t old_dist_[4] = {};
    uint32_t last_dist_ = 0, last_len_ = 0;
    unsigned last_low_ = 0, low_repeats_ = 0;

    bool ppm_ = false, ppm_valid_ = false;
    unsigned ppm_escape_ = 2;
    ppmd7_detail::model model_;
    byte_in bin_{ nullptr };
    ppmd7_detail::range_decoder<byte_in> rc_;
    struct
    {
        bool active = false;
        unsigned char flags = 0;
        uint32_t length = 0;
        std::vector<unsigned char> code;
    } ppm_filter_;

    std::vector<program> programs_;
    uint32_t last_program_ = 0;
    std::deque<filter> filters_;
    std::vector<unsigned char> block_, filtered_;
};

}
