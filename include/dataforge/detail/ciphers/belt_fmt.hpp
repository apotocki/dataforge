/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// belt-fmt, STB 34.101.31-2020: format preserving encryption of a string of digits
// 0 <= x < mod (2 <= mod <= 65536), 2 to 600 digits, with an optional 16-byte IV (synchro).
//
// The string is split into halves L (the first ceil(n/2) digits) and R; three rounds of
//   L += F_i(R), R += G_i(L)        (digit by digit modulo mod, no carries)
// where F_i / G_i take the half as a number (sum x_k mod^k) in 8b bytes, append 4 bytes of the
// S-box table H and 4 bytes of the header (mod, n, IV, mod, n), encrypt the 8b + 8 bytes
// (belt-block for b = 1, a 3-round 192-bit construction for b = 2, belt-wbl otherwise) and add
// the result taken as a number in base mod. b = B(mod, length of the half) approximates
// ceil(length * log2(mod) / 64) the way the standard defines it (a rational approximation of log2).
// Decryption subtracts in the reverse order. The layout follows the reference implementation Bee2.

#include <cstdint>
#include <cstring>
#include <span>
#include <vector>
#include <stdexcept>

#include "../quarks.hpp"
#include "dataforge/ciphers/modes.hpp"
#include "belt_wide.hpp" // expand_key, encrypt_bytes, wbl_encrypt

namespace dataforge::belt_detail {

// minimal unsigned 128-bit arithmetic for B(mod, n): the values stay below 2^90
struct fmt_u128
{
    uint64_t hi = 0, lo = 0;

    static fmt_u128 bit(size_t pos) noexcept
    {
        fmt_u128 r;
        if (pos < 64) r.lo = uint64_t(1) << pos; else r.hi = uint64_t(1) << (pos - 64);
        return r;
    }

    fmt_u128& mul(uint64_t w) noexcept // w < 2^32
    {
        const uint64_t l0 = (lo & 0xffffffffu) * w, l1 = (lo >> 32) * w;
        const uint64_t nlo = l0 + (l1 << 32);
        hi = hi * w + (l1 >> 32) + (nlo < l0 ? 1 : 0);
        lo = nlo;
        return *this;
    }

    fmt_u128& operator+=(fmt_u128 const& r) noexcept
    {
        const uint64_t nlo = lo + r.lo;
        hi += r.hi + (nlo < lo ? 1 : 0);
        lo = nlo;
        return *this;
    }

    fmt_u128& operator-=(fmt_u128 const& r) noexcept
    {
        const uint64_t nlo = lo - r.lo;
        hi -= r.hi + (lo < r.lo ? 1 : 0);
        lo = nlo;
        return *this;
    }

    bool operator>=(fmt_u128 const& r) const noexcept { return hi != r.hi ? hi > r.hi : lo >= r.lo; }

    // the quotient, by long division
    uint64_t div(fmt_u128 const& d) const noexcept
    {
        fmt_u128 rem;
        uint64_t q = 0;
        for (size_t i = 128; i-- > 0;) {
            rem.hi = (rem.hi << 1) | (rem.lo >> 63);
            rem.lo = (rem.lo << 1) | (((i >= 64 ? hi >> (i - 64) : lo >> i)) & 1);
            if (rem >= d) {
                rem -= d;
                if (i < 64) q |= uint64_t(1) << i;
            }
        }
        return q;
    }
};

// B(mod, n): the number of 64-bit words for a number of n digits, beltFMTCalcB of Bee2
inline size_t fmt_calc_b(uint_least32_t mod, size_t n)
{
    if (mod == 49667 && n == 320) return 39;
    if (mod == 65536) return (16 * n + 63) / 64;
    size_t k = 0;
    for (uint_least32_t m = mod; m; m >>= 1) ++k; // the bit length of mod
    if ((uint_least32_t(1) << k) - mod > mod - (uint_least32_t(1) << (k - 1))) --k;

    fmt_u128 t0 = fmt_u128::bit(3 * k);                        // 8^k
    fmt_u128 t1 = fmt_u128::bit(2 * k); t1.mul(mod);           // 4^k mod
    fmt_u128 t2 = fmt_u128::bit(k); t2.mul(mod).mul(mod);      // 2^k mod^2
    fmt_u128 t3{ 0, mod }; t3.mul(mod).mul(mod);               // mod^3

    fmt_u128 den = t0;                                         // t0 + t3 + 9 (t1 + t2)
    den += t3;
    fmt_u128 t4 = t1;
    t4 += t2;
    t4.mul(9);
    den += t4;

    fmt_u128 num = den;                                        // n (4764 k den + 25201 t3 + 61857 t2 - 61857 t1 - 25201 t0)
    num.mul(4764).mul(k);
    num += t3.mul(25201);
    num += t2.mul(61857);
    num -= t1.mul(61857);
    num -= t0.mul(25201);
    num.mul(n);

    den.mul(768).mul(397);                                     // 304896 den
    num += den;                                                // ceil(num / den)
    num -= fmt_u128{ 0, 1 };
    return static_cast<size_t>(num.div(den));
}

// a little-endian number of 32-bit limbs
struct fmt_number
{
    std::vector<uint_least32_t> limbs;

    void mul_add(uint_least32_t m, uint_least32_t a) noexcept // this = this * m + a
    {
        uint64_t carry = a;
        for (auto& l : limbs) {
            uint64_t v = uint64_t(l) * m + carry;
            l = static_cast<uint_least32_t>(v);
            carry = v >> 32;
        }
    }

    uint_least32_t div_mod(uint_least32_t m) noexcept // this /= m, returns the remainder
    {
        uint64_t rem = 0;
        for (size_t i = limbs.size(); i-- > 0;) {
            uint64_t v = (rem << 32) | limbs[i];
            limbs[i] = static_cast<uint_least32_t>(v / m);
            rem = v % m;
        }
        return static_cast<uint_least32_t>(rem);
    }
};

// bin[0..8b) = sum str[k] mod^k, little-endian
inline void fmt_str2bin(unsigned char* bin, size_t b, uint_least32_t mod, const uint_least16_t* str, size_t n)
{
    std::memset(bin, 0, 8 * b);
    if (mod == 65536) {
        for (size_t k = 0; k < n; ++k) {
            bin[2 * k] = static_cast<unsigned char>(str[k]);
            bin[2 * k + 1] = static_cast<unsigned char>(str[k] >> 8);
        }
        return;
    }
    fmt_number a;
    a.limbs.assign(2 * b, 0);
    for (size_t k = n; k-- > 0;) a.mul_add(mod, str[k]);
    le_copy<32, 8>(a.limbs.data(), a.limbs.size(), bin);
}

// str[k] = str[k] +/- (digit k of the number bin[0..nbytes) in base mod)
template <bool SubV>
void fmt_bin2str(uint_least32_t mod, uint_least16_t* str, size_t n, const unsigned char* bin, size_t nbytes)
{
    if (mod == 65536) {
        for (size_t k = 0; k < n; ++k) {
            const uint_least16_t d = static_cast<uint_least16_t>(bin[2 * k] | (bin[2 * k + 1] << 8));
            str[k] = static_cast<uint_least16_t>(SubV ? str[k] - d : str[k] + d);
        }
        return;
    }
    fmt_number a;
    a.limbs.assign(nbytes / 4, 0);
    le_copy<8, 32>(bin, nbytes, a.limbs.data());
    for (size_t k = 0; k < n; ++k) {
        const uint_least32_t t = a.div_mod(mod);
        str[k] = static_cast<uint_least16_t>(SubV ? (str[k] + mod - t) % mod : (str[k] + t) % mod);
    }
}

// the 192-bit block encryption for b = 2 (belt32BlockEncr of Bee2)
inline void fmt_encrypt24(const uint_least32_t* ks, unsigned char* block)
{
    uint_least32_t t[6];
    le_copy<8, 32>(block, 24, t);
    auto enc = [ks, &t](size_t a, size_t b, size_t c, size_t d) {
        uint_least32_t in[4] = { t[a], t[b], t[c], t[d] }, out[4];
        belt_encrypt(ks, in, out);
        t[a] = out[0]; t[b] = out[1]; t[c] = out[2]; t[d] = out[3];
    };
    enc(2, 3, 4, 5);
    t[2] ^= 1; t[0] ^= t[2]; t[1] ^= t[3];
    enc(4, 5, 0, 1);
    t[4] ^= 2; t[2] ^= t[4]; t[3] ^= t[5];
    enc(0, 1, 2, 3);
    t[0] ^= 3; t[4] ^= t[0]; t[5] ^= t[1];
    le_copy<32, 8>(t, 6, block);
}

class fmt_engine
{
public:
    static constexpr size_t max_count = 600;

    void init(const uint_least32_t* ks, uint_least32_t mod, cbyte_span_t iv)
    {
        if (mod < 2 || mod > 65536) throw std::invalid_argument("belt-fmt: mod must be from 2 to 65536");
        if (!iv.empty() && iv.size() != 16) throw std::invalid_argument("belt-fmt: wrong IV size");
        std::copy(ks, ks + 8, ks_);
        mod_ = mod;
        std::memset(header_, 0, sizeof(header_));
        header_[0] = static_cast<unsigned char>(mod);          // (u16)mod: 65536 becomes 0
        header_[1] = static_cast<unsigned char>(mod >> 8);
        if (!iv.empty()) std::memcpy(header_ + 4, iv.data(), 16);
    }

    uint_least32_t mod() const noexcept { return mod_; }

    // the string is checked by the caller: 2 <= n <= 600, every digit < mod
    template <bool DecryptV>
    void run(uint_least16_t* str, size_t n)
    {
        const size_t n1 = (n + 1) / 2, n2 = n / 2;
        const size_t b1 = fmt_calc_b(mod_, n1), b2 = fmt_calc_b(mod_, n2);
        unsigned char header[24];
        std::memcpy(header, header_, 24);
        header[2] = static_cast<unsigned char>(n);
        header[3] = static_cast<unsigned char>(n >> 8);
        std::memcpy(header + 20, header, 4);
        bin_.resize(8 * (b1 + 1));

        uint_least16_t* left = str;
        uint_least16_t* right = str + n1;
        auto half_step = [&](size_t i, bool first, bool subtract) {
            // first: L +/-= F_i(R); otherwise R +/-= G_i(L)
            const size_t b = first ? b2 : b1;
            unsigned char* bin = bin_.data();
            fmt_str2bin(bin, b, mod_, first ? right : left, first ? n2 : n1);
            std::memcpy(bin + 8 * b, H + 8 * i + (first ? 0 : 4), 4);
            std::memcpy(bin + 8 * b + 4, header + 8 * i + (first ? 0 : 4), 4);
            if (b == 1) encrypt_bytes(ks_, bin, bin);
            else if (b == 2) fmt_encrypt24(ks_, bin);
            else wbl_encrypt(ks_, bin, 8 * b + 8);
            if (subtract) fmt_bin2str<true>(mod_, first ? left : right, first ? n1 : n2, bin, 8 * b + 8);
            else fmt_bin2str<false>(mod_, first ? left : right, first ? n1 : n2, bin, 8 * b + 8);
        };

        if constexpr (!DecryptV) {
            for (size_t i = 0; i < 3; ++i) {
                half_step(i, true, false);
                half_step(i, false, false);
            }
        } else {
            for (size_t i = 3; i-- > 0;) {
                half_step(i, false, true);
                half_step(i, true, true);
            }
        }
        std::fill(bin_.begin(), bin_.end(), 0);
    }

private:
    uint_least32_t ks_[8];
    uint_least32_t mod_ = 0;
    unsigned char header_[24]; // mod (2) | n (2) | IV (16) | mod | n; n is set per message
    std::vector<unsigned char> bin_;
};

}

namespace dataforge {

// belt-fmt over a whole message of digits (elements of ElementT: unsigned char or uint_least16_t)
template <typename ErrorHandlerT, typename ElementT, bool DecryptV>
class belt_fmt_converter : public generic_pusher<ErrorHandlerT>
{
    template <typename SrcQrkT, typename DestQrkT>
    static auto const& cipher_quark(SrcQrkT const& src, DestQrkT const& dest)
    {
        if constexpr (DecryptV) return src; else return dest;
    }

public:
    using input_element_type = ElementT;
    using output_element_type = ElementT;

    template <typename SrcQrkT, typename DestQrkT>
    belt_fmt_converter(SrcQrkT const& src, DestQrkT const& dest)
        : generic_pusher<ErrorHandlerT>{ cipher_quark(src, dest) }
    {
        auto const& q = cipher_quark(src, dest);
        uint_least32_t ks[8];
        belt_detail::expand_key(q.key, ks, "belt-fmt");
        engine_.init(ks, q.mode.mod, q.mode.iv);
        std::fill(ks, ks + 8, 0);
        if (q.mode.mod > (uint_least32_t(1) << (8 * sizeof(ElementT)))) {
            throw std::invalid_argument("belt-fmt: mod does not fit the element type");
        }
    }

    template <CompatibleSpan<ElementT> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT&&)
    {
        for (auto v : ivals) digits_.push_back(static_cast<uint_least16_t>(static_cast<ElementT>(v)));
    }

    template <std::integral LEIT, typename ConsumerT>
    requires (sizeof(LEIT) == sizeof(ElementT))
    void push(const LEIT ival, ConsumerT&& cons)
    {
        push(std::span{ &ival, 1 }, std::forward<ConsumerT>(cons));
    }

    template <typename ConsumerT>
    void finish(ConsumerT&& cons)
    {
        if (const char* err = run(); err) {
            reset();
            this->on_error(err, *this);
            return;
        }
        cons(std::span<const ElementT>{ out_.data(), out_.size() });
        reset();
    }

    template <typename ProviderT>
    std::span<const output_element_type> pull(std::span<const input_element_type>& input, ProviderT p)
    {
        if (done_) return {};
        for (;;) {
            for (auto v : input) digits_.push_back(static_cast<uint_least16_t>(v));
            input = span_cast<const input_element_type>(p());
            if (input.empty()) break;
        }
        done_ = true;
        if (const char* err = run(); err) {
            this->on_error(err, *this);
            return {};
        }
        return { out_.data(), out_.size() };
    }

    void reset()
    {
        std::fill(digits_.begin(), digits_.end(), uint_least16_t(0));
        std::fill(out_.begin(), out_.end(), ElementT(0));
        digits_.clear();
        out_.clear();
        done_ = false;
    }

private:
    const char* run()
    {
        if (digits_.size() < 2 || digits_.size() > belt_detail::fmt_engine::max_count) {
            return "belt-fmt: the string must have from 2 to 600 digits";
        }
        const uint_least32_t mod = engine_.mod();
        for (auto d : digits_) {
            if (d >= mod) return "belt-fmt: a digit is out of range";
        }
        engine_.template run<DecryptV>(digits_.data(), digits_.size());
        out_.resize(digits_.size());
        for (size_t i = 0; i < digits_.size(); ++i) out_[i] = static_cast<ElementT>(digits_[i]); // < mod, fits
        return nullptr;
    }

    belt_detail::fmt_engine engine_;
    std::vector<uint_least16_t> digits_;
    std::vector<ElementT> out_;
    bool done_ = false;
};

}
