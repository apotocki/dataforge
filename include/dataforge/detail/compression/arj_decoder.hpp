/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The decoder of the ARJ compression methods, written from the description of the format:
//   method 0: stored;
//   methods 1-3: LZ77 with a 26624-byte window, the literals and lengths and the distances coded with
//     static Huffman codes sent per block (the scheme of Haruhiko Okumura's ar002, as in LHA -lh5-);
//   method 4: LZ77 with the same window and simple variable-length codes ("fastest").
// The stream has no end marker: decoding stops when the original size is reached.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace dataforge::arj_detail {

inline constexpr size_t dicsiz = 26624;    // the window
inline constexpr unsigned threshold = 3;   // the shortest match
inline constexpr unsigned maxmatch = 256;  // the longest match
inline constexpr unsigned nc = 255 + maxmatch + 2 - threshold; // literals and lengths: 510
inline constexpr unsigned np = 17;         // distance classes
inline constexpr unsigned nt = 19;         // code-length codes
inline constexpr unsigned npt = nt;        // the larger of np and nt
inline constexpr unsigned cbit = 9;
inline constexpr unsigned pbit = 5;
inline constexpr unsigned tbit = 5;

// CRC-32 of ARJ: the reflected polynomial 0xEDB88320 with the initial value and final xor 0xFFFFFFFF
// (the CRC of ZIP and PNG).
struct crc32_table
{
    std::array<uint32_t, 256> t{};
    constexpr crc32_table()
    {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1) ? (c >> 1) ^ 0xEDB88320u : (c >> 1);
            t[i] = c;
        }
    }
};

inline constexpr crc32_table crc32_tbl{};

class crc32
{
    uint32_t v_ = 0xFFFFFFFFu;
public:
    void update(std::span<const unsigned char> s) noexcept
    {
        uint32_t v = v_;
        for (unsigned char b : s) v = crc32_tbl.t[(v ^ b) & 0xFF] ^ (v >> 8);
        v_ = v;
    }
    uint32_t value() const noexcept { return v_ ^ 0xFFFFFFFFu; }
    void reset() noexcept { v_ = 0xFFFFFFFFu; }
};

inline uint32_t crc32_of(std::span<const unsigned char> s) noexcept
{
    crc32 c;
    c.update(s);
    return c.value();
}

// Decodes one compressed stream. The input is buffered; a step (a literal, a match, or a block header
// before it) is decoded only when at least `margin` bytes are buffered, so that a step never runs out
// of input in the middle, or after finish(), when the missing bits read as zeros.
// Errors are reported by error() (a message), after which the decoder does nothing.
class decoder
{
public:
    static constexpr size_t margin = 4096; // more than the longest block header (about 1.7 KB)

    decoder() = default;

    void start(unsigned method, uint64_t original_size)
    {
        method_ = method;
        remaining_ = original_size;
        in_.clear();
        bitpos_ = 0;
        final_ = false;
        err_ = nullptr;
        r_ = out_from_ = 0;
        blocksize_ = 0;
        if (method_ >= 1 && method_ <= 4) {
            window_.assign(dicsiz, 0);
            if (method_ <= 3) {
                c_len_.assign(nc, 0);
                pt_len_.assign(npt, 0);
                c_table_.assign(4096, 0);
                pt_table_.assign(256, 0);
                left_.assign(2 * nc - 1, 0);
                right_.assign(2 * nc - 1, 0);
            }
        } else if (method_ != 0) {
            err_ = "arj: unsupported compression method";
        }
    }

    uint64_t remaining() const noexcept { return remaining_; }
    const char* error() const noexcept { return err_; }

    // OutT: a callable taking std::span<const unsigned char>
    template <typename OutT>
    void push(std::span<const unsigned char> in, OutT&& out)
    {
        if (err_) return;
        if (method_ == 0) {
            auto n = static_cast<size_t>((std::min)(static_cast<uint64_t>(in.size()), remaining_));
            if (n) {
                out(in.first(n));
                remaining_ -= n;
            }
            return;
        }
        if (!remaining_) return; // the rest of the input is not needed
        in_.insert(in_.end(), in.begin(), in.end());
        run(out);
    }

    // The end of the compressed input: decodes the rest. After it error() tells whether the data
    // were complete.
    template <typename OutT>
    void finish(OutT&& out)
    {
        if (err_) return;
        final_ = true;
        if (method_ != 0) run(out);
        if (!err_ && remaining_) err_ = "arj: the compressed data is truncated";
    }

private:
    unsigned method_ = 0;
    uint64_t remaining_ = 0;
    const char* err_ = nullptr;

    // input
    std::vector<unsigned char> in_;
    size_t bitpos_ = 0; // in bits, from in_[0]
    bool final_ = false;

    // the window and what of it is not given out yet
    std::vector<unsigned char> window_;
    size_t r_ = 0, out_from_ = 0;

    // methods 1-3
    unsigned blocksize_ = 0;
    std::vector<unsigned char> c_len_, pt_len_;
    std::vector<uint16_t> c_table_, pt_table_, left_, right_;

    // the bits, most significant first; past the end of the input they are zeros
    unsigned byte_at(size_t i) const noexcept { return i < in_.size() ? in_[i] : 0u; }

    uint32_t peek16() const noexcept
    {
        size_t b = bitpos_ >> 3;
        uint32_t w = (byte_at(b) << 16) | (byte_at(b + 1) << 8) | byte_at(b + 2);
        return (w >> (8 - (bitpos_ & 7))) & 0xFFFFu;
    }

    void skip(unsigned n) noexcept { bitpos_ += n; }

    uint32_t getbits(unsigned n) noexcept // n <= 16
    {
        uint32_t v = peek16() >> (16 - n);
        bitpos_ += n;
        return v;
    }

    bool can_step() const noexcept
    {
        return final_ || in_.size() - (std::min)(in_.size(), bitpos_ >> 3) >= margin;
    }

    template <typename OutT>
    void run(OutT& out)
    {
        while (remaining_ && !err_ && can_step()) {
            if (final_ && bitpos_ > in_.size() * 8) {
                err_ = "arj: the compressed data is truncated";
                break;
            }
            if (method_ == 4) step_fastest(out); else step_huffman(out);
        }
        if (out_from_ < r_) {
            out(std::span<const unsigned char>{ window_.data() + out_from_, r_ - out_from_ });
            out_from_ = r_;
        }
        size_t used = (std::min)(in_.size(), bitpos_ >> 3);
        if (!remaining_ || err_) {
            in_.clear();
            bitpos_ = 0;
        } else if (used >= 65536) {
            in_.erase(in_.begin(), in_.begin() + static_cast<ptrdiff_t>(used));
            bitpos_ -= used * 8;
        }
    }

    template <typename OutT>
    void put(unsigned char b, OutT& out)
    {
        window_[r_++] = b;
        if (r_ == dicsiz) {
            out(std::span<const unsigned char>{ window_.data() + out_from_, dicsiz - out_from_ });
            r_ = out_from_ = 0;
        }
    }

    // a match of `len` bytes, `dist` + 1 bytes back
    template <typename OutT>
    void copy_match(size_t len, size_t dist, OutT& out)
    {
        if (dist >= dicsiz) {
            err_ = "arj: the match distance is out of the window";
            return;
        }
        len = static_cast<size_t>((std::min)(static_cast<uint64_t>(len), remaining_));
        remaining_ -= len;
        size_t i = (r_ + dicsiz - dist - 1) % dicsiz;
        while (len--) {
            put(window_[i], out);
            if (++i == dicsiz) i = 0;
        }
    }

    // methods 1-3

    template <typename OutT>
    void step_huffman(OutT& out)
    {
        unsigned c = decode_c();
        if (err_) return;
        if (c <= 0xFF) {
            put(static_cast<unsigned char>(c), out);
            --remaining_;
        } else {
            size_t len = c - (0x100 - threshold);
            size_t dist = decode_p();
            if (err_) return;
            copy_match(len, dist, out);
        }
    }

    unsigned decode_c()
    {
        if (blocksize_ == 0) {
            blocksize_ = getbits(16);
            read_pt_len(nt, tbit, 3);
            if (!err_) read_c_len();
            if (!err_) read_pt_len(np, pbit, -1);
            if (err_) return 0;
        }
        --blocksize_;
        uint32_t bb = peek16();
        unsigned j = c_table_[bb >> 4];
        if (j >= nc) {
            uint32_t mask = 1u << 3;
            do {
                if (!mask) { err_ = "arj: bad Huffman code"; return 0; }
                j = (bb & mask) ? right_[j] : left_[j];
                mask >>= 1;
            } while (j >= nc);
        }
        skip(c_len_[j]);
        return j;
    }

    size_t decode_p()
    {
        uint32_t bb = peek16();
        unsigned j = pt_table_[bb >> 8];
        if (j >= np) {
            uint32_t mask = 1u << 7;
            do {
                if (!mask) { err_ = "arj: bad Huffman code"; return 0; }
                j = (bb & mask) ? right_[j] : left_[j];
                mask >>= 1;
            } while (j >= np);
        }
        skip(pt_len_[j]);
        if (j != 0) return (size_t{ 1 } << (j - 1)) + getbits(j - 1);
        return 0;
    }

    void read_pt_len(unsigned nn, unsigned nbit, int i_special)
    {
        unsigned n = getbits(nbit);
        if (n == 0) {
            unsigned c = getbits(nbit);
            if (c >= nn) { err_ = "arj: bad code-length table"; return; }
            std::fill(pt_len_.begin(), pt_len_.end(), static_cast<unsigned char>(0));
            std::fill(pt_table_.begin(), pt_table_.end(), static_cast<uint16_t>(c));
            return;
        }
        if (n > nn) { err_ = "arj: bad code-length table"; return; }
        unsigned i = 0;
        while (i < n) {
            uint32_t bb = peek16();
            unsigned c = bb >> 13;
            if (c == 7) {
                uint32_t mask = 1u << 12;
                while (mask & bb) { mask >>= 1; ++c; }
                if (c > 16) { err_ = "arj: bad code-length table"; return; }
            }
            skip(c < 7 ? 3 : c - 3);
            pt_len_[i++] = static_cast<unsigned char>(c);
            if (static_cast<int>(i) == i_special) {
                unsigned z = getbits(2);
                if (i + z > nn) { err_ = "arj: bad code-length table"; return; }
                while (z--) pt_len_[i++] = 0;
            }
        }
        while (i < nn) pt_len_[i++] = 0;
        make_table(nn, pt_len_.data(), 8, pt_table_.data());
    }

    void read_c_len()
    {
        unsigned n = getbits(cbit);
        if (n == 0) {
            unsigned c = getbits(cbit);
            if (c >= nc) { err_ = "arj: bad code-length table"; return; }
            std::fill(c_len_.begin(), c_len_.end(), static_cast<unsigned char>(0));
            std::fill(c_table_.begin(), c_table_.end(), static_cast<uint16_t>(c));
            return;
        }
        if (n > nc) { err_ = "arj: bad code-length table"; return; }
        unsigned i = 0;
        while (i < n) {
            uint32_t bb = peek16();
            unsigned c = pt_table_[bb >> 8];
            if (c >= nt) {
                uint32_t mask = 1u << 7;
                do {
                    if (!mask) { err_ = "arj: bad Huffman code"; return; }
                    c = (bb & mask) ? right_[c] : left_[c];
                    mask >>= 1;
                } while (c >= nt);
            }
            skip(pt_len_[c]);
            if (c <= 2) {
                unsigned z = c == 0 ? 1 : (c == 1 ? getbits(4) + 3 : getbits(cbit) + 20);
                if (i + z > nc) { err_ = "arj: bad code-length table"; return; }
                while (z--) c_len_[i++] = 0;
            } else {
                c_len_[i++] = static_cast<unsigned char>(c - 2);
            }
        }
        while (i < nc) c_len_[i++] = 0;
        make_table(nc, c_len_.data(), 12, c_table_.data());
    }

    // The canonical Huffman decoding table: codes up to `tablebits` long are looked up directly by
    // their first `tablebits` bits, longer ones continue in a tree (left_, right_) under that entry.
    void make_table(unsigned nchar, const unsigned char* bitlen, unsigned tablebits, uint16_t* table)
    {
        uint32_t count[17]{}, weight[17]{}, start[18]{};
        for (unsigned i = 0; i < nchar; ++i) {
            if (bitlen[i] > 16) { err_ = "arj: bad code-length table"; return; }
            ++count[bitlen[i]];
        }
        for (unsigned i = 1; i <= 16; ++i) start[i + 1] = start[i] + (count[i] << (16 - i));
        if (start[17] != 0x10000u) { err_ = "arj: bad code-length table"; return; }

        unsigned jutbits = 16 - tablebits;
        unsigned i = 1;
        for (; i <= tablebits; ++i) {
            start[i] >>= jutbits;
            weight[i] = 1u << (tablebits - i);
        }
        for (; i <= 16; ++i) weight[i] = 1u << (16 - i);

        uint32_t k0 = start[tablebits + 1] >> jutbits;
        for (uint32_t e = 1u << tablebits; k0 < e; ++k0) table[k0] = 0;

        unsigned avail = nchar;
        uint32_t mask = 1u << (15 - tablebits);
        for (unsigned ch = 0; ch < nchar; ++ch) {
            unsigned len = bitlen[ch];
            if (!len) continue;
            uint32_t k = start[len];
            uint32_t nextcode = k + weight[len];
            if (len <= tablebits) {
                for (uint32_t e = k; e < nextcode; ++e) table[e] = static_cast<uint16_t>(ch);
            } else {
                uint16_t* p = &table[k >> jutbits];
                for (unsigned n = len - tablebits; n; --n) {
                    if (*p == 0) {
                        if (avail >= left_.size()) { err_ = "arj: bad code-length table"; return; }
                        right_[avail] = left_[avail] = 0;
                        *p = static_cast<uint16_t>(avail++);
                    }
                    p = (k & mask) ? &right_[*p] : &left_[*p];
                    k <<= 1;
                }
                *p = static_cast<uint16_t>(ch);
            }
            start[len] = nextcode;
        }
    }

    // method 4

    template <typename OutT>
    void step_fastest(OutT& out)
    {
        // the length: a unary prefix of up to 7 ones selects the width of the value
        unsigned plus = 0, pwr = 1, width = 0;
        for (; width < 7; ++width) {
            if (!getbits(1)) break;
            plus += pwr;
            pwr <<= 1;
        }
        unsigned c = (width ? getbits(width) : 0) + plus;
        if (c == 0) {
            put(static_cast<unsigned char>(getbits(8)), out);
            --remaining_;
            return;
        }
        size_t len = c - 1 + threshold;
        // the distance: widths 9 to 13
        plus = 0;
        pwr = 1u << 9;
        for (width = 9; width < 13; ++width) {
            if (!getbits(1)) break;
            plus += pwr;
            pwr <<= 1;
        }
        size_t dist = getbits(width) + plus;
        copy_match(len, dist, out);
    }
};

}
