/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The encoder of the ARJ compression methods (the stream format is described in arj_decoder.hpp):
//   methods 1-3: LZ77 matches found with hash chains, the literals, lengths and distances coded with
//     Huffman codes built for each block of symbols; the methods differ in the effort of the search
//     (1: long chains and lazy matching, the best compression; 3: short chains, greedy);
//   method 4: LZ77 with the fixed variable-length codes, distances up to 15872.
// The output is not the same as ARJ's (another search), but any ARJ decoder reads it.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <queue>
#include <span>
#include <utility>
#include <vector>

#include "arj_decoder.hpp"

namespace dataforge::arj_detail {

// Bits, most significant first; the last byte is padded with zeros.
class bit_writer
{
    std::vector<unsigned char> out_;
    uint32_t acc_ = 0;
    unsigned nbits_ = 0;

public:
    void put(unsigned n, uint32_t v) // n <= 16
    {
        acc_ = (acc_ << n) | (v & ((1u << n) - 1));
        nbits_ += n;
        while (nbits_ >= 8) {
            nbits_ -= 8;
            out_.push_back(static_cast<unsigned char>(acc_ >> nbits_));
        }
        acc_ &= (1u << nbits_) - 1;
    }

    void pad()
    {
        if (nbits_) {
            out_.push_back(static_cast<unsigned char>(acc_ << (8 - nbits_)));
            acc_ = 0;
            nbits_ = 0;
        }
    }

    size_t pending() const noexcept { return out_.size(); }

    template <typename OutT>
    void take(OutT& out)
    {
        if (!out_.empty()) {
            out(std::span<const unsigned char>{ out_ });
            out_.clear();
        }
    }

    void reset() noexcept { out_.clear(); acc_ = 0; nbits_ = 0; }
};

// Huffman code lengths of at most `limit` bits for the symbols of nonzero frequency (at least two of
// them); the frequencies are halved until the tree is not deeper than the limit.
inline void make_code_lengths(const uint32_t* freq, unsigned n, unsigned char* len, unsigned limit = 16)
{
    std::vector<uint64_t> f(freq, freq + n);
    std::vector<int> parent(2 * n);
    for (;;) {
        using item = std::pair<uint64_t, int>;
        std::priority_queue<item, std::vector<item>, std::greater<item>> q;
        for (unsigned i = 0; i < n; ++i) {
            if (f[i]) q.push({ f[i], static_cast<int>(i) });
        }
        int next = static_cast<int>(n);
        while (q.size() > 1) {
            auto a = q.top(); q.pop();
            auto b = q.top(); q.pop();
            parent[static_cast<size_t>(a.second)] = next;
            parent[static_cast<size_t>(b.second)] = next;
            q.push({ a.first + b.first, next++ });
        }
        int root = q.top().second;
        unsigned maxlen = 0;
        for (unsigned i = 0; i < n; ++i) {
            if (!f[i]) { len[i] = 0; continue; }
            unsigned d = 0;
            for (int p = static_cast<int>(i); p != root; p = parent[static_cast<size_t>(p)]) ++d;
            len[i] = static_cast<unsigned char>((std::min)(d, 255u));
            maxlen = (std::max)(maxlen, d);
        }
        if (maxlen <= limit) return;
        for (auto& x : f) {
            if (x) x = (x + 1) / 2;
        }
    }
}

// The canonical codes of the decoder: by length, then by symbol.
inline void make_codes(unsigned n, const unsigned char* len, uint16_t* code)
{
    unsigned count[17]{};
    for (unsigned i = 0; i < n; ++i) ++count[len[i]];
    unsigned start[18]{};
    for (unsigned i = 1; i <= 16; ++i) start[i + 1] = (start[i] + count[i]) << 1;
    for (unsigned i = 0; i < n; ++i) {
        if (len[i]) code[i] = static_cast<uint16_t>(start[len[i]]++);
    }
}

class encoder
{
public:
    static constexpr size_t wsize = 32768;              // the match finder's window (>= dicsiz)
    static constexpr size_t hsize = size_t{ 1 } << 15;
    static constexpr size_t block_symbols = 16384;       // literals and matches in a Huffman block
    static constexpr size_t out_portion = 16384;

    encoder() = default;

    void start(unsigned method)
    {
        method_ = method;
        err_ = nullptr;
        win_.clear();
        pos_ = ins_ = 0;
        bw_.reset();
        switch (method) {
        case 0: return;
        case 1: chain_ = 2048; lazy_ = true; nice_ = 256; break;
        case 2: chain_ = 256; lazy_ = true; nice_ = 128; break;
        case 3: chain_ = 32; lazy_ = false; nice_ = 64; break;
        case 4: chain_ = 32; lazy_ = false; nice_ = 64; break;
        default: err_ = "arj: unsupported compression method"; return;
        }
        max_dist_ = method == 4 ? 15872 : dicsiz - 1;
        head_.assign(hsize, 0);
        prev_.assign(wsize, 0);
        if (method <= 3) {
            bc_.clear();
            bd_.clear();
            bc_.reserve(block_symbols);
            bd_.reserve(block_symbols);
            std::fill(std::begin(c_freq_), std::end(c_freq_), 0u);
            std::fill(std::begin(p_freq_), std::end(p_freq_), 0u);
        }
    }

    const char* error() const noexcept { return err_; }

    template <typename OutT>
    void push(std::span<const unsigned char> in, OutT&& out)
    {
        if (err_) return;
        if (method_ == 0) {
            if (!in.empty()) out(in);
            return;
        }
        while (!in.empty()) {
            size_t n = (std::min)(in.size(), wsize);
            win_.insert(win_.end(), in.begin(), in.begin() + static_cast<ptrdiff_t>(n));
            in = in.subspan(n);
            run(false);
            if (bw_.pending() >= out_portion) bw_.take(out);
        }
        bw_.take(out);
    }

    template <typename OutT>
    void finish(OutT&& out)
    {
        if (err_ || method_ == 0) return;
        run(true);
        if (method_ <= 3 && !bc_.empty()) write_block();
        bw_.pad();
        bw_.take(out);
        start(method_);
    }

private:
    unsigned method_ = 0;
    const char* err_ = nullptr;
    unsigned chain_ = 0, nice_ = 0;
    bool lazy_ = false;
    size_t max_dist_ = 0;

    // the data from the start of the window; positions are indices in win_
    std::vector<unsigned char> win_;
    size_t pos_ = 0;   // the next byte to code
    size_t ins_ = 0;   // the positions before it are in the hash chains
    std::vector<uint32_t> head_, prev_; // position + 1, 0: none

    bit_writer bw_;

    // the symbols of the current block (methods 1-3): bc_ the literal (< 256) or 253 + length,
    // bd_ the distance - 1 of a match
    std::vector<uint16_t> bc_, bd_;
    uint32_t c_freq_[nc]{}, p_freq_[np]{};

    struct match { size_t len = 0, dist = 0; };

    size_t hash(size_t p) const noexcept
    {
        return ((size_t{ win_[p] } << 10) ^ (size_t{ win_[p + 1] } << 5) ^ win_[p + 2]) & (hsize - 1);
    }

    void insert_upto(size_t p)
    {
        while (ins_ < p && ins_ + 2 < win_.size()) {
            size_t h = hash(ins_);
            prev_[ins_ & (wsize - 1)] = head_[h];
            head_[h] = static_cast<uint32_t>(ins_ + 1);
            ++ins_;
        }
        // the last two bytes cannot be hashed yet: they are inserted when more data comes
    }

    match find(size_t p) const
    {
        match best;
        size_t maxlen = (std::min)(size_t{ maxmatch }, win_.size() - p);
        if (maxlen < threshold) return best;
        const unsigned char* cur = win_.data() + p;
        unsigned chain = chain_;
        for (uint32_t cand = head_[hash(p)]; cand && chain--; ) {
            size_t c = cand - 1;
            if (c >= p) break;
            size_t dist = p - c;
            if (dist > max_dist_) break;
            const unsigned char* m = win_.data() + c;
            if (m[best.len] == cur[best.len] && m[0] == cur[0] && m[1] == cur[1]) {
                size_t l = 2;
                while (l < maxlen && m[l] == cur[l]) ++l;
                if (l > best.len) {
                    best.len = l;
                    best.dist = dist;
                    if (l >= maxlen || l >= nice_) break;
                }
            }
            cand = prev_[c & (wsize - 1)];
        }
        // a short match far away costs more than its literals
        if (best.len < threshold || (best.len == threshold && best.dist > 8192)) best = {};
        return best;
    }

    void run(bool final)
    {
        // Without the end of the input, a position is coded only when the longest match from it and from
        // the next one (lazy matching) is in the window: the output does not depend on the portions.
        for (;;) {
            size_t limit = final ? win_.size() : (win_.size() > maxmatch + 1 ? win_.size() - maxmatch - 1 : 0);
            if (pos_ >= limit) break;
            insert_upto(pos_);
            match m = find(pos_);
            if (m.len && lazy_ && m.len < nice_ && pos_ + 1 < win_.size()) {
                insert_upto(pos_ + 1);
                match m2 = find(pos_ + 1);
                if (m2.len > m.len) {
                    emit_literal(win_[pos_]);
                    ++pos_;
                    continue;
                }
            }
            if (m.len) {
                emit_match(m.len, m.dist);
                pos_ += m.len;
            } else {
                emit_literal(win_[pos_]);
                ++pos_;
            }
            slide();
        }
    }

    // keeps the window from growing: drops wsize bytes when 2 * wsize are behind the position
    void slide()
    {
        if (pos_ < 2 * wsize) return;
        win_.erase(win_.begin(), win_.begin() + static_cast<ptrdiff_t>(wsize));
        pos_ -= wsize;
        ins_ -= wsize;
        auto adjust = [](uint32_t& v) { v = v > wsize ? static_cast<uint32_t>(v - wsize) : 0; };
        for (auto& v : head_) adjust(v);
        for (auto& v : prev_) adjust(v);
    }

    void emit_literal(unsigned char b)
    {
        if (method_ == 4) {
            bw_.put(1, 0);
            bw_.put(8, b);
            return;
        }
        bc_.push_back(b);
        bd_.push_back(0);
        ++c_freq_[b];
        if (bc_.size() == block_symbols) write_block();
    }

    void emit_match(size_t len, size_t dist)
    {
        size_t d = dist - 1;
        if (method_ == 4) {
            // the length: c = len - 2 in [2^w - 1, 2^(w+1) - 1), w ones (and a zero if w < 7), w bits
            unsigned c = static_cast<unsigned>(len - 2);
            unsigned w = 0;
            while (c + 1 >= (2u << w)) ++w;
            if (w < 7) bw_.put(w + 1, ((1u << w) - 1) << 1); else bw_.put(7, 0x7F);
            bw_.put(w, c - ((1u << w) - 1));
            // the distance: widths 9..13, (w - 9) ones (and a zero if w < 13), w bits
            unsigned pw = 9;
            uint32_t base = 0;
            while (pw < 13 && d >= base + (1u << pw)) { base += 1u << pw; ++pw; }
            unsigned ones = pw - 9;
            if (pw < 13) bw_.put(ones + 1, ((1u << ones) - 1) << 1); else bw_.put(4, 0xF);
            bw_.put(pw, static_cast<uint32_t>(d - base));
            return;
        }
        unsigned c = static_cast<unsigned>(len + (0x100 - threshold));
        bc_.push_back(static_cast<uint16_t>(c));
        bd_.push_back(static_cast<uint16_t>(d));
        ++c_freq_[c];
        ++p_freq_[p_class(d)];
        if (bc_.size() == block_symbols) write_block();
    }

    static unsigned p_class(size_t d) noexcept
    {
        unsigned k = 0;
        while (d) { d >>= 1; ++k; }
        return k; // 0 for 0, else 2^(k-1) <= d < 2^k
    }

    // a table with one symbol (or none) is sent as "0 entries, this symbol" and costs no bits per use
    static int single_symbol(const uint32_t* freq, unsigned n)
    {
        int s = -1;
        for (unsigned i = 0; i < n; ++i) {
            if (freq[i]) {
                if (s >= 0) return -1;
                s = static_cast<int>(i);
            }
        }
        return s < 0 ? 0 : s;
    }

    static unsigned used_count(const unsigned char* len, unsigned n)
    {
        while (n && !len[n - 1]) --n;
        return n;
    }

    void write_pt_len(const unsigned char* len, unsigned nn, unsigned nbit, int i_special)
    {
        unsigned n = used_count(len, nn);
        bw_.put(nbit, n);
        unsigned i = 0;
        while (i < n) {
            unsigned k = len[i++];
            if (k <= 6) bw_.put(3, k);
            else bw_.put(k - 3, (1u << (k - 3)) - 2);
            if (static_cast<int>(i) == i_special) {
                while (i < 6 && !len[i]) ++i;
                bw_.put(2, (i - 3) & 3);
            }
        }
    }

    void write_block()
    {
        unsigned char c_len[nc]{}, t_len[nt]{}, p_len[np]{};
        uint16_t c_code[nc]{}, t_code[nt]{}, p_code[np]{};
        uint32_t t_freq[nt]{};

        int c_single = single_symbol(c_freq_, nc);
        unsigned n_c = 0;
        int t_single = 0;
        if (c_single < 0) {
            make_code_lengths(c_freq_, nc, c_len);
            make_codes(nc, c_len, c_code);
            n_c = used_count(c_len, nc);
            for (unsigned i = 0; i < n_c; ) {
                unsigned k = c_len[i++];
                if (k) { ++t_freq[k + 2]; continue; }
                unsigned run = 1;
                while (i < n_c && !c_len[i]) { ++i; ++run; }
                if (run <= 2) t_freq[0] += run;
                else if (run <= 18) ++t_freq[1];
                else if (run == 19) { ++t_freq[0]; ++t_freq[1]; }
                else ++t_freq[2];
            }
            t_single = single_symbol(t_freq, nt);
            if (t_single < 0) {
                make_code_lengths(t_freq, nt, t_len);
                make_codes(nt, t_len, t_code);
            }
        }
        int p_single = single_symbol(p_freq_, np);
        if (p_single < 0) {
            make_code_lengths(p_freq_, np, p_len);
            make_codes(np, p_len, p_code);
        }

        bw_.put(16, static_cast<uint32_t>(bc_.size()));
        if (c_single >= 0) {
            bw_.put(tbit, 0); bw_.put(tbit, 0);
            bw_.put(cbit, 0); bw_.put(cbit, static_cast<uint32_t>(c_single));
        } else {
            if (t_single >= 0) { bw_.put(tbit, 0); bw_.put(tbit, static_cast<uint32_t>(t_single)); }
            else write_pt_len(t_len, nt, tbit, 3);
            auto put_t = [&](unsigned s) { if (t_single < 0) bw_.put(t_len[s], t_code[s]); };
            bw_.put(cbit, n_c);
            for (unsigned i = 0; i < n_c; ) {
                unsigned k = c_len[i++];
                if (k) { put_t(k + 2); continue; }
                unsigned run = 1;
                while (i < n_c && !c_len[i]) { ++i; ++run; }
                if (run <= 2) { while (run--) put_t(0); }
                else if (run <= 18) { put_t(1); bw_.put(4, run - 3); }
                else if (run == 19) { put_t(0); put_t(1); bw_.put(4, 15); }
                else { put_t(2); bw_.put(cbit, run - 20); }
            }
        }
        if (p_single >= 0) { bw_.put(pbit, 0); bw_.put(pbit, static_cast<uint32_t>(p_single)); }
        else write_pt_len(p_len, np, pbit, -1);

        for (size_t i = 0; i < bc_.size(); ++i) {
            unsigned c = bc_[i];
            if (c_single < 0) bw_.put(c_len[c], c_code[c]);
            if (c > 0xFF) {
                size_t d = bd_[i];
                unsigned k = p_class(d);
                if (p_single < 0) bw_.put(p_len[k], p_code[k]);
                if (k > 1) bw_.put(k - 1, static_cast<uint32_t>(d - (size_t{ 1 } << (k - 1))));
            }
        }
        bc_.clear();
        bd_.clear();
        std::fill(std::begin(c_freq_), std::end(c_freq_), 0u);
        std::fill(std::begin(p_freq_), std::end(p_freq_), 0u);
    }
};

}
