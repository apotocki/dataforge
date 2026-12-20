/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The decompression of RAR 5 (algorithm version 0): a sequence of blocks, each a header (flags, a check
// byte, the size) and a bit stream (MSB first) of Huffman-coded symbols: literals, matches (length and
// distance, with a cache of the 4 last distances) and filter definitions. Five canonical Huffman tables
// (code lengths of 15 bits at most) are sent, run-length coded with a 20-symbol table, in the blocks
// that have the table flag. The output goes through a window (the dictionary); a filter (delta, x86
// E8 / E8E9, ARM) transforms a range of the output, not the window.
//
// The algorithm version 1 of RAR 7 (dictionaries over 4 GiB, up to 64 GiB, not only powers of 2) differs
// only by its distance table: 80 slots instead of 64, the same slot coding continued. Found on archives of
// RAR 7.20 (libarchive does not read this version).
//
// Written after libarchive's RAR 5 reader (archive_read_support_format_rar5.c, Grzegorz Antoniak,
// BSD-2-Clause), which describes the algorithm; the code is ours.

#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstring>
#include <deque>
#include <limits>
#include <span>
#include <vector>

namespace dataforge::rar5_detail {

inline constexpr unsigned huff_bc = 20;    // the table of the code lengths
inline constexpr unsigned huff_nc = 306;   // literals (256), filter (256), repeat (257), cache (258-261), lengths (262-305)
inline constexpr unsigned huff_dc = 64;    // distance slots (algorithm version 0: distances up to 4 GiB)
inline constexpr unsigned huff_dc_v1 = 80; // distance slots (algorithm version 1 of RAR 7: up to 1 TiB)
inline constexpr unsigned huff_ldc = 16;   // the low 4 bits of the long distances
inline constexpr unsigned huff_rc = 44;    // the lengths of the matches with a cached distance
inline constexpr unsigned huff_table_size = huff_nc + huff_dc_v1 + huff_ldc + huff_rc;

inline constexpr uint64_t min_dictionary = uint64_t{ 128 } << 10;
inline constexpr uint32_t max_filter_length = 0x400000;
inline constexpr size_t block_padding = 32; // zeros after a block: a symbol never reads past them

// A canonical Huffman decoding table: codes of the same length are consecutive and ordered by symbol.
class huffman
{
public:
    // lengths: 0 (unused) to 15
    void build(const unsigned char* lengths, unsigned n) noexcept
    {
        size_ = n;
        quick_bits_ = n > 256 ? 10 : 7; // the literal and length tables (RAR 5: 306 symbols, RAR 2.9: 299)
        unsigned count[16] = {};
        for (unsigned i = 0; i < n; ++i) ++count[lengths[i] & 15];
        count[0] = 0;
        uint32_t upper = 0;
        limit_[0] = 0;
        pos_[0] = 0;
        for (unsigned l = 1; l < 16; ++l) {
            upper += count[l];
            limit_[l] = upper << (16 - l);   // the codes of length l are below limit_[l] (left-justified)
            pos_[l] = pos_[l - 1] + count[l - 1];
            upper <<= 1;
        }
        unsigned next[16];
        std::copy(std::begin(pos_), std::end(pos_), std::begin(next));
        std::fill(std::begin(symbols_), std::end(symbols_), uint16_t{ 0 });
        for (unsigned i = 0; i < n; ++i) {
            unsigned l = lengths[i] & 15;
            if (l) symbols_[next[l]++] = static_cast<uint16_t>(i);
        }
        const unsigned quick_size = 1u << quick_bits_;
        unsigned l = 1;
        for (unsigned code = 0; code < quick_size; ++code) {
            const uint32_t bits = code << (16 - quick_bits_);
            if (bits >= limit_[quick_bits_]) {      // a longer code: not in the quick table
                quick_len_[code] = 0;
                quick_sym_[code] = 0;
                continue;
            }
            while (bits >= limit_[l]) ++l;
            quick_len_[code] = static_cast<unsigned char>(l);
            quick_sym_[code] = symbol(bits, l);
        }
    }

    // bits: the next 16 bits of the stream; sets len to the length of the code
    uint16_t decode(uint32_t bits, unsigned& len) const noexcept
    {
        if (bits < limit_[quick_bits_]) {
            const unsigned code = bits >> (16 - quick_bits_);
            len = quick_len_[code];
            return quick_sym_[code];
        }
        unsigned l = 15;
        for (unsigned i = quick_bits_ + 1; i < 15; ++i) {
            if (bits < limit_[i]) { l = i; break; }
        }
        len = l;
        return symbol(bits, l);
    }

private:
    uint16_t symbol(uint32_t bits, unsigned l) const noexcept
    {
        const uint32_t p = pos_[l] + ((bits - limit_[l - 1]) >> (16 - l));
        return p < size_ ? symbols_[p] : uint16_t{ 0 }; // an incomplete code: as the reference decoders
    }

    uint32_t limit_[16] = {};
    uint32_t pos_[16] = {};
    uint16_t symbols_[huff_nc] = {};
    unsigned char quick_len_[1u << 10] = {};
    uint16_t quick_sym_[1u << 10] = {};
    unsigned size_ = 0;
    unsigned quick_bits_ = 7;
};

// Reads the bits of a block, MSB first; the block is followed by block_padding zero bytes.
class bit_reader
{
public:
    void reset(const unsigned char* p) noexcept { p_ = p; pos_ = 0; }

    uint32_t peek16() const noexcept
    {
        const unsigned char* b = p_ + (pos_ >> 3);
        const uint32_t v = (uint32_t(b[0]) << 16) | (uint32_t(b[1]) << 8) | uint32_t(b[2]);
        return (v >> (8 - (pos_ & 7))) & 0xffff;
    }

    // n: 1 to 16
    uint32_t get(unsigned n) noexcept
    {
        const uint32_t v = peek16() >> (16 - n);
        pos_ += n;
        return v;
    }

    uint16_t decode(huffman const& h) noexcept
    {
        unsigned len;
        const uint16_t s = h.decode(peek16(), len);
        pos_ += len;
        return s;
    }

    uint64_t position() const noexcept { return pos_; }

private:
    const unsigned char* p_ = nullptr;
    uint64_t pos_ = 0;
};

enum class filter_type : uint8_t { delta = 0, e8 = 1, e8e9 = 2, arm = 3 };

struct filter
{
    filter_type type;
    unsigned channels;   // delta
    uint64_t start;      // in the output of the entry
    uint32_t length;
};

// Decodes the compressed data of the entries of an archive: start() before the data of each entry, push()
// its packed bytes in any portions, finish() at their end. The output goes to a callable taking spans.
// Errors are reported by error() (a message), after which the decoder does nothing until start().
class decoder
{
public:
    // dictionary: needed by the entry (from its header); solid: it continues the dictionary of the preceding
    // entry (the window, the tables, the distance cache); version: of the algorithm (0 or 1)
    void start(uint64_t dictionary, bool solid, uint64_t max_dictionary, unsigned version = 0)
    {
        err_ = nullptr;
        const unsigned dc = version ? huff_dc_v1 : huff_dc;
        if (dc != dc_) {
            dc_ = dc;
            tables_ready_ = false; // the tables of the other version do not apply
        }
        st_ = state::header;
        hdr_len_ = 0;
        filters_.clear();
        last_filter_end_ = 0;
        if (dictionary < min_dictionary) dictionary = min_dictionary;
        if (dictionary > max_dictionary) { fail("rar: the dictionary of the entry exceeds the allowed size"); return; }
        if (dictionary > (std::numeric_limits<size_t>::max)() / 2) { fail("rar: the dictionary is too large for this platform"); return; }
        uint64_t size = std::bit_ceil(dictionary);
        if (solid && !window_.empty()) {
            if (size > window_.size()) { fail("rar: the dictionary grows inside a solid stream"); return; }
            base_ += pos_;
        } else {
            // a larger window of a preceding entry serves as well; its old content is never read by valid data
            if (window_.size() < size) {
                window_.clear();
                window_.shrink_to_fit();
                window_.resize(static_cast<size_t>(size));
            }
            base_ = 0;
            tables_ready_ = false;
            std::fill(std::begin(dist_cache_), std::end(dist_cache_), uint64_t{ 0 });
            last_len_ = 0;
        }
        mask_ = window_.size() - 1;
        pos_ = flushed_ = 0;
    }

    template <typename OutT>
    void push(std::span<const unsigned char> in, OutT& out)
    {
        while (!in.empty() && !err_) {
            switch (st_) {
            case state::header: {
                // flags, check byte, 1 to 3 bytes of the size
                if (hdr_len_ < 2) {
                    hdr_[hdr_len_++] = in[0];
                    in = in.subspan(1);
                    continue;
                }
                const unsigned need = 3 + ((hdr_[0] >> 3) & 7);
                if (need > 5) { fail("rar: bad block header"); return; }
                hdr_[hdr_len_++] = in[0];
                in = in.subspan(1);
                if (hdr_len_ < need) continue;
                uint32_t size = 0;
                for (unsigned i = 2; i < need; ++i) size |= uint32_t(hdr_[i]) << (8 * (i - 2));
                unsigned char check = 0x5a ^ hdr_[0];
                for (unsigned i = 2; i < need; ++i) check ^= hdr_[i];
                if (check != hdr_[1]) { fail("rar: block header checksum error"); return; }
                if (!size) { fail("rar: empty block"); return; }
                block_size_ = size;
                block_.clear();
                block_.reserve(size + block_padding);
                st_ = state::body;
                break;
            }
            case state::body: {
                const size_t n = (std::min)(in.size(), static_cast<size_t>(block_size_ - block_.size()));
                block_.insert(block_.end(), in.begin(), in.begin() + static_cast<ptrdiff_t>(n));
                in = in.subspan(n);
                if (block_.size() == block_size_) {
                    block_.resize(block_size_ + block_padding, 0);
                    decode_block(out);
                    hdr_len_ = 0;
                    if (!err_) st_ = (hdr_[0] & 0x40) ? state::done : state::header;
                }
                break;
            }
            case state::done:
                in = {}; // after the last block: ignored
                break;
            }
        }
    }

    // the packed data of the entry ended: gives the rest of the output
    template <typename OutT>
    void finish(OutT& out)
    {
        if (err_) return;
        if (st_ == state::body || (st_ == state::header && hdr_len_)) { fail("rar: the compressed data is truncated"); return; }
        flush(out, true);
    }

    const char* error() const noexcept { return err_; }

private:
    enum class state { header, body, done };

    void fail(const char* msg) noexcept { if (!err_) err_ = msg; }

    // the window position of the output position p of the entry
    size_t at(uint64_t p) const noexcept { return static_cast<size_t>((base_ + p) & mask_); }

    template <typename OutT>
    void decode_block(OutT& out)
    {
        const unsigned bit_size = (hdr_[0] & 7) + 1;
        const uint64_t end = (uint64_t(block_size_) - 1) * 8 + bit_size;
        br_.reset(block_.data());
        if (hdr_[0] & 0x80) {
            if (!parse_tables(end)) return;
        } else if (!tables_ready_) {
            fail("rar: a block without the Huffman tables");
            return;
        }
        const uint64_t half = window_.size() / 2;
        while (br_.position() < end) {
            if (pos_ - flushed_ >= half) {
                flush(out, false);
                if (err_) return;
                // a filter waits for its data: the window must not overwrite what is not given yet
                if (pos_ - flushed_ + 0x2000 > window_.size()) { fail("rar: a filter needs more than the dictionary"); return; }
            }
            const uint16_t num = br_.decode(ld_);
            if (num < 256) {
                window_[at(pos_++)] = static_cast<unsigned char>(num);
            } else if (num >= 262) {
                uint32_t len = code_length(num - 262);
                const uint16_t slot = br_.decode(dd_);
                uint64_t dist = 1;
                if (slot < 4) {
                    dist += slot;
                } else {
                    const unsigned dbits = slot / 2 - 1;
                    dist += uint64_t(2 | (slot & 1)) << dbits;
                    if (dbits >= 4) {
                        if (dbits > 4) {
                            // up to 26 bits (version 0), 34 (version 1); get() reads 16 at most
                            unsigned n = dbits - 4;
                            uint64_t high = 0;
                            while (n > 16) {
                                const unsigned k = (std::min)(n - 16, 16u);
                                high = (high << k) | br_.get(k);
                                n -= k;
                            }
                            dist += ((high << n) | br_.get(n)) << 4;
                        }
                        dist += br_.decode(ldd_);
                    } else {
                        dist += br_.get(dbits);
                    }
                }
                if (dist > 0x100) {
                    ++len;
                    if (dist > 0x2000) {
                        ++len;
                        if (dist > 0x40000) ++len;
                    }
                }
                dist_cache_[3] = dist_cache_[2];
                dist_cache_[2] = dist_cache_[1];
                dist_cache_[1] = dist_cache_[0];
                dist_cache_[0] = dist;
                last_len_ = len;
                copy(len, dist);
            } else if (num == 256) {
                if (!parse_filter()) return;
            } else if (num == 257) {
                if (last_len_) copy(last_len_, dist_cache_[0]);
            } else {
                const unsigned idx = num - 258;
                const uint64_t dist = dist_cache_[idx];
                for (unsigned i = idx; i > 0; --i) dist_cache_[i] = dist_cache_[i - 1];
                dist_cache_[0] = dist;
                const uint32_t len = code_length(br_.decode(rd_));
                last_len_ = len;
                copy(len, dist);
            }
        }
        if (br_.position() > end) { fail("rar: corrupt compressed data"); return; }
        flush(out, false);
    }

    uint32_t code_length(unsigned code) noexcept
    {
        if (code < 8) return 2 + code;
        const unsigned lbits = code / 4 - 1;
        return 2 + ((4 | (code & 3)) << lbits) + br_.get(lbits);
    }

    void copy(uint32_t len, uint64_t dist) noexcept
    {
        // byte by byte: the source and the destination overlap when dist < len
        for (uint32_t i = 0; i < len; ++i, ++pos_) window_[at(pos_)] = window_[at(pos_ - dist)];
    }

    bool parse_tables(uint64_t end)
    {
        unsigned char bl[huff_bc];
        for (unsigned i = 0; i < huff_bc;) {
            const unsigned v = br_.get(4);
            if (v == 15) {
                const unsigned z = br_.get(4);
                if (!z) {
                    bl[i++] = 15;
                } else {
                    for (unsigned k = 0; k < z + 2 && i < huff_bc; ++k) bl[i++] = 0;
                }
            } else {
                bl[i++] = static_cast<unsigned char>(v);
            }
        }
        if (br_.position() > end) { fail("rar: truncated Huffman tables"); return false; }
        bd_.build(bl, huff_bc);
        unsigned char t[huff_table_size];
        const unsigned table_size = huff_nc + dc_ + huff_ldc + huff_rc;
        for (unsigned i = 0; i < table_size;) {
            if (br_.position() > end) { fail("rar: truncated Huffman tables"); return false; }
            const uint16_t num = br_.decode(bd_);
            if (num < 16) {
                t[i++] = static_cast<unsigned char>(num);
            } else if (num < 18) {
                const unsigned n = num == 16 ? br_.get(3) + 3 : br_.get(7) + 11;
                if (!i) { fail("rar: bad Huffman tables"); return false; }
                for (unsigned k = 0; k < n && i < table_size; ++k, ++i) t[i] = t[i - 1];
            } else {
                const unsigned n = num == 18 ? br_.get(3) + 3 : br_.get(7) + 11;
                for (unsigned k = 0; k < n && i < table_size; ++k) t[i++] = 0;
            }
        }
        if (br_.position() > end) { fail("rar: truncated Huffman tables"); return false; }
        ld_.build(t, huff_nc);
        dd_.build(t + huff_nc, dc_);
        ldd_.build(t + huff_nc + dc_, huff_ldc);
        rd_.build(t + huff_nc + dc_ + huff_ldc, huff_rc);
        tables_ready_ = true;
        return true;
    }

    uint32_t filter_number() noexcept
    {
        const unsigned bytes = br_.get(2) + 1;
        uint32_t v = 0;
        for (unsigned i = 0; i < bytes; ++i) v |= br_.get(8) << (8 * i);
        return v;
    }

    bool parse_filter()
    {
        const uint32_t start = filter_number();
        const uint32_t length = filter_number();
        const unsigned type = br_.get(3);
        const uint64_t abs_start = pos_ + start;
        if (length < 4 || length > max_filter_length || type > 3 || abs_start < last_filter_end_) {
            fail("rar: bad filter");
            return false;
        }
        filter f{ static_cast<filter_type>(type), 0, abs_start, length };
        if (f.type == filter_type::delta) f.channels = br_.get(5) + 1;
        last_filter_end_ = abs_start + length;
        filters_.push_back(f);
        return true;
    }

    unsigned char window_at(uint64_t p) const noexcept { return window_[at(p)]; }

    uint32_t window_le32(uint64_t p) const noexcept
    {
        return uint32_t(window_at(p)) | (uint32_t(window_at(p + 1)) << 8) | (uint32_t(window_at(p + 2)) << 16) | (uint32_t(window_at(p + 3)) << 24);
    }

    static void put_le32(unsigned char* p, uint32_t v) noexcept
    {
        p[0] = static_cast<unsigned char>(v); p[1] = static_cast<unsigned char>(v >> 8);
        p[2] = static_cast<unsigned char>(v >> 16); p[3] = static_cast<unsigned char>(v >> 24);
    }

    // the filtered output of f into filtered_
    void run_filter(filter const& f)
    {
        filtered_.resize(f.length);
        unsigned char* d = filtered_.data();
        switch (f.type) {
        case filter_type::delta: {
            // the source holds the channels one after another; the output interleaves them
            uint64_t src = f.start;
            for (unsigned c = 0; c < f.channels; ++c) {
                unsigned char prev = 0;
                for (uint32_t p = c; p < f.length; p += f.channels) {
                    prev = static_cast<unsigned char>(prev - window_at(src++));
                    d[p] = prev;
                }
            }
            break;
        }
        case filter_type::e8:
        case filter_type::e8e9: {
            for (uint32_t i = 0; i < f.length; ++i) d[i] = window_at(f.start + i);
            constexpr uint32_t file_size = 0x1000000;
            const bool e9 = f.type == filter_type::e8e9;
            for (uint32_t i = 0; i + 4 < f.length;) {
                const unsigned char b = window_at(f.start + i++);
                if (b == 0xe8 || (e9 && b == 0xe9)) {
                    const uint32_t offset = static_cast<uint32_t>((f.start + i) % file_size);
                    const uint32_t addr = window_le32(f.start + i);
                    if (addr & 0x80000000u) {
                        if (((addr + offset) & 0x80000000u) == 0) put_le32(d + i, addr + file_size);
                    } else if ((addr - file_size) & 0x80000000u) {
                        put_le32(d + i, addr - offset);
                    }
                    i += 4;
                }
            }
            break;
        }
        case filter_type::arm: {
            for (uint32_t i = 0; i < f.length; ++i) d[i] = window_at(f.start + i);
            for (uint32_t i = 0; i + 3 < f.length; i += 4) {
                if (window_at(f.start + i + 3) == 0xeb) {
                    uint32_t offset = window_le32(f.start + i) & 0x00ffffffu;
                    offset -= static_cast<uint32_t>((f.start + i) / 4);
                    put_le32(d + i, (offset & 0x00ffffffu) | 0xeb000000u);
                }
            }
            break;
        }
        }
    }

    template <typename OutT>
    void emit_window(uint64_t from, uint64_t to, OutT& out)
    {
        while (from < to) {
            const size_t i = at(from);
            const size_t n = static_cast<size_t>((std::min)(to - from, static_cast<uint64_t>(window_.size() - i)));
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
                if (pos_ > flushed_) {
                    emit_window(flushed_, pos_, out);
                    flushed_ = pos_;
                }
                return;
            }
            filter const& f = filters_.front();
            if (flushed_ < f.start) {
                const uint64_t e = (std::min)(f.start, pos_);
                if (e == flushed_) {
                    if (final) fail("rar: a filter starts after the end of the data");
                    return;
                }
                emit_window(flushed_, e, out);
                flushed_ = e;
                continue;
            }
            if (pos_ < f.start + f.length) {
                if (final) fail("rar: a filter ends after the end of the data");
                return;
            }
            run_filter(f);
            out(std::span<const unsigned char>{ filtered_ });
            flushed_ += f.length;
            filters_.pop_front();
        }
    }

    std::vector<unsigned char> window_;
    uint64_t mask_ = 0;
    uint64_t base_ = 0;      // the window position of the start of the entry (solid streams)
    uint64_t pos_ = 0;       // the output of the entry decoded
    uint64_t flushed_ = 0;   // the output of the entry given

    state st_ = state::header;
    unsigned char hdr_[5] = {};
    unsigned hdr_len_ = 0;
    uint32_t block_size_ = 0;
    std::vector<unsigned char> block_;
    bit_reader br_;

    huffman bd_, ld_, dd_, ldd_, rd_;
    unsigned dc_ = huff_dc;  // the size of the distance table
    bool tables_ready_ = false;
    uint64_t dist_cache_[4] = {};
    uint32_t last_len_ = 0;

    std::deque<filter> filters_;
    uint64_t last_filter_end_ = 0;
    std::vector<unsigned char> filtered_;

    const char* err_ = nullptr;
};

}
