/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The AEAD modes built on message_cipher_converter (the whole message is buffered and transformed at
// the end): OCB (RFC 7253), SIV (RFC 5297), AES-GCM-SIV (RFC 8452) for the 128-bit block ciphers, EAX for
// the 64 and 128-bit ones.

#include <bit>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <stdexcept>
#include <vector>

#include "message_cipher.hpp"

namespace dataforge {

namespace aead_detail {

using message_cipher_detail::equal_ct;
using message_cipher_detail::wipe;

// own copies of the nonce and the AAD: the mode's spans needn't outlive the converter's construction
// (the message is transformed at its end)
struct nonce_aad
{
    std::vector<unsigned char> nonce, aad;

    void assign(cbyte_span_t n, cbyte_span_t a)
    {
        nonce.assign(n.begin(), n.end());
        aad.assign(a.begin(), a.end());
    }
};

inline void xor_block(unsigned char* a, const unsigned char* b, size_t n = 16) noexcept
{
    for (size_t i = 0; i < n; ++i) a[i] ^= b[i];
}

// doubling in GF(2^128) as in CMAC, OCB and SIV (big-endian, x^128 + x^7 + x^2 + x + 1)
inline void dbl(const unsigned char* in, unsigned char* out) noexcept
{
    const unsigned char carry = in[0] >> 7;
    for (size_t i = 0; i < 15; ++i) out[i] = static_cast<unsigned char>((in[i] << 1) | (in[i + 1] >> 7));
    out[15] = static_cast<unsigned char>((in[15] << 1) ^ (carry ? 0x87 : 0));
}

// doubling in GF(2^64) or GF(2^128) as in CMAC (x^64 + x^4 + x^3 + x + 1, x^128 + x^7 + x^2 + x + 1)
inline void dbl(const unsigned char* in, unsigned char* out, size_t bsz) noexcept
{
    const unsigned char carry = in[0] >> 7;
    for (size_t i = 0; i + 1 < bsz; ++i) out[i] = static_cast<unsigned char>((in[i] << 1) | (in[i + 1] >> 7));
    out[bsz - 1] = static_cast<unsigned char>((in[bsz - 1] << 1) ^ (carry ? (bsz == 16 ? 0x87 : 0x1b) : 0));
}

// the counter mode of EAX: the whole block (8 or 16 bytes) is a big-endian counter
template <typename CipherT>
void ctr_block(CipherT& c, const unsigned char* iv, unsigned char* p, size_t len)
{
    const size_t bsz = c.block_size();
    unsigned char ctr[16], s[16];
    std::memcpy(ctr, iv, bsz);
    for (size_t pos = 0; pos < len; pos += bsz) {
        c.encrypt_bytes(ctr, s);
        const size_t k = (std::min)(bsz, len - pos);
        xor_block(p + pos, s, k);
        for (size_t i = bsz; i-- > 0 && ++ctr[i] == 0;);
    }
}

// the counter mode of SIV: the whole block is a big-endian counter
template <typename CipherT>
void ctr128(CipherT& c, const unsigned char* iv, unsigned char* p, size_t len)
{
    unsigned char ctr[16], s[16];
    std::memcpy(ctr, iv, 16);
    for (size_t pos = 0; pos < len; pos += 16) {
        c.encrypt_bytes(ctr, s);
        const size_t k = (std::min)(size_t{ 16 }, len - pos);
        xor_block(p + pos, s, k);
        for (size_t i = 16; i-- > 0 && ++ctr[i] == 0;);
    }
}

// CMAC (OMAC1) over a cipher of 64 or 128-bit blocks, the message given in pieces
class omac
{
public:
    template <typename CipherT>
    void init(CipherT& c)
    {
        bsz_ = c.block_size();
        unsigned char l[16] = {};
        c.encrypt_bytes(l, l);
        dbl(l, k1_, bsz_);
        dbl(k1_, k2_, bsz_);
        start();
    }

    void start() noexcept
    {
        std::memset(x_, 0, 16);
        n_ = 0;
    }

    template <typename CipherT>
    void update(CipherT& c, const unsigned char* p, size_t len)
    {
        while (len) {
            if (n_ == bsz_) { // the last block is kept until more data comes
                xor_block(x_, buf_, bsz_);
                c.encrypt_bytes(x_, x_);
                n_ = 0;
            }
            const size_t k = (std::min)(bsz_ - n_, len);
            std::memcpy(buf_ + n_, p, k);
            n_ += k; p += k; len -= k;
        }
    }

    template <typename CipherT>
    void final(CipherT& c, unsigned char* out)
    {
        if (n_ == bsz_) {
            xor_block(x_, buf_, bsz_);
            xor_block(x_, k1_, bsz_);
        } else {
            buf_[n_] = 0x80;
            std::memset(buf_ + n_ + 1, 0, bsz_ - 1 - n_);
            xor_block(x_, buf_, bsz_);
            xor_block(x_, k2_, bsz_);
        }
        c.encrypt_bytes(x_, out);
        start();
    }

    template <typename CipherT>
    void mac(CipherT& c, const unsigned char* p, size_t len, unsigned char* out)
    {
        start();
        update(c, p, len);
        final(c, out);
    }

private:
    unsigned char k1_[16], k2_[16], x_[16], buf_[16];
    size_t n_ = 0, bsz_ = 16;
};

}

// ---- OCB, RFC 7253

class ocb_policy
{
public:
    static constexpr const char* name = "OCB";
    static constexpr const char* iv_reuse_error = "OCB: nonce reuse, create a new quark with a fresh nonce to encrypt another message";

    void init(ocb_mode const& m)
    {
        if (m.nonce.empty() || m.nonce.size() > 15) throw std::invalid_argument("OCB: wrong nonce size, 1 to 15 bytes expected");
        if (m.tag_size < 1 || m.tag_size > 16) throw std::invalid_argument("OCB: wrong tag size, 1 to 16 bytes expected");
        p_.assign(m.nonce, m.aad);
        tag_size_ = m.tag_size;
    }

    template <typename CipherT>
    const char* encrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        unsigned char tag[16];
        crypt<false>(c, data.data(), data.size(), tag);
        data.insert(data.end(), tag, tag + tag_size_);
        return nullptr;
    }

    template <typename CipherT>
    const char* decrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        const size_t t = tag_size_;
        if (data.size() < t) return "insufficient input data";
        const size_t plen = data.size() - t;
        unsigned char received[16], tag[16];
        std::memcpy(received, data.data() + plen, t);
        data.resize(plen);
        crypt<true>(c, data.data(), plen, tag);
        if (!aead_detail::equal_ct(tag, received, t)) {
            aead_detail::wipe(data);
            data.clear();
            return "authentication failed";
        }
        return nullptr;
    }

private:
    template <typename CipherT>
    void prepare(CipherT& c)
    {
        std::memset(lstar_, 0, 16);
        c.encrypt_bytes(lstar_, lstar_);
        aead_detail::dbl(lstar_, ldollar_);
        l_.assign(16, 0);
        aead_detail::dbl(ldollar_, l_.data());
    }

    // L_i, computed when first needed
    const unsigned char* l(size_t i)
    {
        while (l_.size() <= 16 * i) {
            const size_t k = l_.size();
            l_.resize(k + 16);
            aead_detail::dbl(l_.data() + k - 16, l_.data() + k);
        }
        return l_.data() + 16 * i;
    }

    template <typename CipherT>
    void initial_offset(CipherT& c, unsigned char* offset) const
    {
        unsigned char nb[16] = {}, ktop[16], stretch[24];
        const size_t n = p_.nonce.size();
        nb[0] = static_cast<unsigned char>(((tag_size_ * 8) % 128) << 1);
        nb[15 - n] |= 1;
        std::memcpy(nb + 16 - n, p_.nonce.data(), n);
        const unsigned bottom = nb[15] & 0x3f;
        nb[15] &= 0xc0;
        c.encrypt_bytes(nb, ktop);
        std::memcpy(stretch, ktop, 16);
        for (size_t i = 0; i < 8; ++i) stretch[16 + i] = ktop[i] ^ ktop[i + 1];
        const size_t byte = bottom / 8, bit = bottom % 8;
        for (size_t i = 0; i < 16; ++i) {
            offset[i] = static_cast<unsigned char>((stretch[byte + i] << bit) | (bit ? stretch[byte + i + 1] >> (8 - bit) : 0));
        }
    }

    template <typename CipherT>
    void hash(CipherT& c, unsigned char* sum)
    {
        unsigned char offset[16] = {}, t[16];
        std::memset(sum, 0, 16);
        const unsigned char* a = p_.aad.data();
        const size_t alen = p_.aad.size();
        size_t i = 1, pos = 0;
        for (; pos + 16 <= alen; pos += 16, ++i) {
            aead_detail::xor_block(offset, l(std::countr_zero(i)));
            std::memcpy(t, a + pos, 16);
            aead_detail::xor_block(t, offset);
            c.encrypt_bytes(t, t);
            aead_detail::xor_block(sum, t);
        }
        if (const size_t r = alen - pos; r) {
            aead_detail::xor_block(offset, lstar_);
            std::memset(t, 0, 16);
            std::memcpy(t, a + pos, r);
            t[r] = 0x80;
            aead_detail::xor_block(t, offset);
            c.encrypt_bytes(t, t);
            aead_detail::xor_block(sum, t);
        }
    }

    template <bool DecryptV, typename CipherT>
    void crypt(CipherT& c, unsigned char* p, size_t len, unsigned char* tag)
    {
        prepare(c);
        unsigned char offset[16], checksum[16] = {}, t[16];
        initial_offset(c, offset);
        size_t i = 1, pos = 0;
        for (; pos + 16 <= len; pos += 16, ++i) {
            aead_detail::xor_block(offset, l(std::countr_zero(i)));
            if constexpr (!DecryptV) aead_detail::xor_block(checksum, p + pos);
            std::memcpy(t, p + pos, 16);
            aead_detail::xor_block(t, offset);
            if constexpr (DecryptV) c.decrypt_bytes(t, t); else c.encrypt_bytes(t, t);
            aead_detail::xor_block(t, offset);
            std::memcpy(p + pos, t, 16);
            if constexpr (DecryptV) aead_detail::xor_block(checksum, p + pos);
        }
        if (const size_t r = len - pos; r) {
            aead_detail::xor_block(offset, lstar_);
            unsigned char pad[16];
            c.encrypt_bytes(offset, pad);
            if constexpr (!DecryptV) aead_detail::xor_block(checksum, p + pos, r);
            aead_detail::xor_block(p + pos, pad, r);
            if constexpr (DecryptV) aead_detail::xor_block(checksum, p + pos, r);
            checksum[r] ^= 0x80;
        }
        aead_detail::xor_block(checksum, offset);
        aead_detail::xor_block(checksum, ldollar_);
        c.encrypt_bytes(checksum, tag);
        hash(c, t);
        aead_detail::xor_block(tag, t);
    }

    aead_detail::nonce_aad p_;
    size_t tag_size_ = 16;
    unsigned char lstar_[16], ldollar_[16];
    std::vector<unsigned char> l_; // L_0, L_1, ...
};

// ---- EAX, for the 64 and 128-bit block ciphers (n = the block size: the counter, OMAC and the tag)

class eax_policy
{
public:
    static constexpr const char* name = "EAX";
    static constexpr const char* iv_reuse_error = "EAX: nonce reuse, create a new quark with a fresh nonce to encrypt another message";
    static constexpr bool allow_64 = true;

    void init(eax_mode const& m)
    {
        if (m.tag_size != eax_mode::block_tag && (m.tag_size < 1 || m.tag_size > 16)) throw std::invalid_argument("EAX: wrong tag size, 1 to 16 bytes expected");
        p_.assign(m.nonce, m.aad);
        tag_size_ = m.tag_size;
    }

    void set_block_size(size_t bsz)
    {
        if (tag_size_ == eax_mode::block_tag) tag_size_ = bsz;
        if (tag_size_ > bsz) throw std::invalid_argument("EAX: wrong tag size, 1 to 8 bytes expected for a 64-bit block cipher");
        bsz_ = bsz;
    }

    template <typename CipherT>
    const char* encrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        unsigned char n[16], tag[16];
        header(c, n, tag);
        aead_detail::ctr_block(c, n, data.data(), data.size());
        unsigned char cm[16];
        omac_t(c, 2, data.data(), data.size(), cm);
        aead_detail::xor_block(tag, cm, bsz_);
        data.insert(data.end(), tag, tag + tag_size_);
        return nullptr;
    }

    template <typename CipherT>
    const char* decrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        const size_t t = tag_size_;
        if (data.size() < t) return "insufficient input data";
        const size_t clen = data.size() - t;
        unsigned char n[16], tag[16], cm[16];
        header(c, n, tag);
        omac_t(c, 2, data.data(), clen, cm);
        aead_detail::xor_block(tag, cm, bsz_);
        if (!aead_detail::equal_ct(tag, data.data() + clen, t)) {
            aead_detail::wipe(data);
            data.clear();
            return "authentication failed";
        }
        data.resize(clen);
        aead_detail::ctr_block(c, n, data.data(), clen);
        return nullptr;
    }

private:
    // OMAC^t(M) = CMAC([t]_n || M)
    template <typename CipherT>
    void omac_t(CipherT& c, unsigned char t, const unsigned char* p, size_t len, unsigned char* out)
    {
        unsigned char b[16] = {};
        b[bsz_ - 1] = t;
        omac_.start();
        omac_.update(c, b, bsz_);
        omac_.update(c, p, len);
        omac_.final(c, out);
    }

    // n = OMAC^0(N), tag = n ^ OMAC^1(H)
    template <typename CipherT>
    void header(CipherT& c, unsigned char* n, unsigned char* tag)
    {
        omac_.init(c);
        omac_t(c, 0, p_.nonce.data(), p_.nonce.size(), n);
        omac_t(c, 1, p_.aad.data(), p_.aad.size(), tag);
        aead_detail::xor_block(tag, n, bsz_);
    }

    aead_detail::nonce_aad p_;
    size_t tag_size_ = 16, bsz_ = 16;
    aead_detail::omac omac_;
};

// ---- SIV, RFC 5297

template <class AlgoFactoryT>
class siv_policy
{
public:
    static constexpr const char* name = "SIV";

    void init(siv_mode const& m)
    {
        if (m.ad.size() > 126) throw std::invalid_argument("SIV: too many associated data components, 126 at most");
        key2_ = m.key2; // used by setup() only, during the construction
        ad_.clear();
        for (auto const& s : m.ad) ad_.emplace_back(s.begin(), s.end());
    }

    template <class F, typename QrkT>
    void setup(QrkT const& q)
    {
        if (key2_.size() != q.key.size()) throw std::invalid_argument("SIV: the two keys must be of the same size");
        ctr_ = make_block_cipher_instance<AlgoFactoryT>(q, key2_, name);
        key2_ = {};
    }

    template <typename CipherT>
    const char* encrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        unsigned char v[16];
        s2v(c, data.data(), data.size(), v);
        ctr(v, data.data(), data.size());
        data.insert(data.begin(), v, v + 16);
        return nullptr;
    }

    template <typename CipherT>
    const char* decrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        if (data.size() < 16) return "insufficient input data";
        unsigned char v[16], t[16];
        std::memcpy(v, data.data(), 16);
        data.erase(data.begin(), data.begin() + 16);
        ctr(v, data.data(), data.size());
        s2v(c, data.data(), data.size(), t);
        if (!aead_detail::equal_ct(t, v, 16)) {
            aead_detail::wipe(data);
            data.clear();
            return "authentication failed";
        }
        return nullptr;
    }

private:
    template <typename CipherT>
    void s2v(CipherT& c, const unsigned char* p, size_t len, unsigned char* v)
    {
        aead_detail::omac m;
        m.init(c);
        unsigned char d[16] = {}, t[16];
        m.mac(c, d, 16, d); // D = CMAC(zero)
        for (auto const& s : ad_) {
            aead_detail::dbl(d, d);
            m.mac(c, s.data(), s.size(), t);
            aead_detail::xor_block(d, t);
        }
        if (len >= 16) { // T = Sn xorend D
            m.start();
            m.update(c, p, len - 16);
            std::memcpy(t, p + len - 16, 16);
            aead_detail::xor_block(t, d);
            m.update(c, t, 16);
            m.final(c, v);
        } else { // T = dbl(D) xor pad(Sn)
            aead_detail::dbl(d, d);
            std::memset(t, 0, 16);
            std::memcpy(t, p, len);
            t[len] = 0x80;
            aead_detail::xor_block(d, t);
            m.mac(c, d, 16, v);
        }
    }

    void ctr(const unsigned char* v, unsigned char* p, size_t len)
    {
        unsigned char q[16];
        std::memcpy(q, v, 16);
        q[8] &= 0x7f;
        q[12] &= 0x7f;
        aead_detail::ctr128(*ctr_, q, p, len);
    }

    cbyte_span_t key2_;
    std::vector<std::vector<unsigned char>> ad_; // own copies of the components
    std::shared_ptr<block_cipher_instance<AlgoFactoryT>> ctr_;
};

// ---- AES-GCM-SIV, RFC 8452

namespace aead_detail {

// POLYVAL via GHASH (RFC 8452 Appendix A): POLYVAL(H, X...) = ByteReverse(GHASH(mulX_GHASH(ByteReverse(H)),
// ByteReverse(X)...)); the GHASH multiplication bit by bit.
class polyval
{
public:
    explicit polyval(const unsigned char* h) noexcept
    {
        load_rev(h, hh_, hl_);
        const bool lsb = hl_ & 1; // mulX_GHASH
        shr(hh_, hl_);
        if (lsb) hh_ ^= 0xe100000000000000ull;
    }

    // one 16-byte block
    void update(const unsigned char* x) noexcept
    {
        uint_least64_t xh, xl;
        load_rev(x, xh, xl);
        xh ^= yh_; xl ^= yl_;
        uint_least64_t zh = 0, zl = 0, vh = hh_, vl = hl_;
        for (int i = 0; i < 128; ++i) {
            const uint_least64_t bit = i < 64 ? (xh >> (63 - i)) & 1 : (xl >> (127 - i)) & 1;
            const uint_least64_t mask = 0 - bit;
            zh ^= vh & mask; zl ^= vl & mask;
            const bool lsb = vl & 1;
            shr(vh, vl);
            if (lsb) vh ^= 0xe100000000000000ull;
        }
        yh_ = zh; yl_ = zl;
    }

    // bytes, zero padded to a whole number of blocks
    void update_padded(const unsigned char* p, size_t len) noexcept
    {
        for (; len >= 16; p += 16, len -= 16) update(p);
        if (len) {
            unsigned char b[16] = {};
            std::memcpy(b, p, len);
            update(b);
        }
    }

    void final(unsigned char* out) const noexcept
    {
        for (size_t i = 0; i < 8; ++i) {
            out[i] = static_cast<unsigned char>(yl_ >> (8 * i));
            out[8 + i] = static_cast<unsigned char>(yh_ >> (8 * i));
        }
    }

private:
    // ByteReverse of 16 bytes, then the big-endian halves
    static void load_rev(const unsigned char* p, uint_least64_t& hi, uint_least64_t& lo) noexcept
    {
        hi = lo = 0;
        for (size_t i = 8; i-- > 0;) {
            hi = (hi << 8) | p[8 + i];
            lo = (lo << 8) | p[i];
        }
    }

    static void shr(uint_least64_t& hi, uint_least64_t& lo) noexcept
    {
        lo = (lo >> 1) | (hi << 63);
        hi >>= 1;
    }

    uint_least64_t hh_, hl_;
    uint_least64_t yh_ = 0, yl_ = 0;
};

}

template <class AlgoFactoryT>
class gcm_siv_policy
{
public:
    static constexpr const char* name = "GCM-SIV";

    void init(gcm_siv_mode const& m)
    {
        if (m.nonce.size() != 12) throw std::invalid_argument("GCM-SIV: wrong nonce size, 12 bytes expected");
        if (static_cast<uint_least64_t>(m.aad.size()) > (uint_least64_t{ 1 } << 36)) throw std::invalid_argument("GCM-SIV: the additional data is too long");
        p_.assign(m.nonce, m.aad);
    }

    template <class F, typename QrkT>
    void setup(QrkT const& q)
    {
        if (q.key.size() != 16 && q.key.size() != 32) throw std::invalid_argument("GCM-SIV: the key must be 16 or 32 bytes");
        key_size_ = q.key.size();
        // the quark is kept for the algorithm parameters; its spans (the key, the mode's nonce and AAD)
        // are not read after the construction: the instance gets the derived key
        make_ = [q](cbyte_span_t key) {
            auto qk = q;
            qk.key = key;
            return make_block_cipher_instance<AlgoFactoryT>(qk, key, name);
        };
    }

    template <typename CipherT>
    const char* encrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        if (static_cast<uint_least64_t>(data.size()) > (uint_least64_t{ 1 } << 36)) return "GCM-SIV: the message is too long";
        unsigned char auth[16], enc[32], tag[16];
        derive(c, auth, enc);
        auto ec = make_(cbyte_span_t{ enc, key_size_ });
        compute_tag(*ec, auth, data.data(), data.size(), tag);
        ctr(*ec, tag, data.data(), data.size());
        data.insert(data.end(), tag, tag + 16);
        wipe_keys(auth, enc);
        return nullptr;
    }

    template <typename CipherT>
    const char* decrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        if (data.size() < 16) return "insufficient input data";
        const size_t plen = data.size() - 16;
        if (static_cast<uint_least64_t>(plen) > (uint_least64_t{ 1 } << 36)) return "GCM-SIV: the message is too long";
        unsigned char auth[16], enc[32], received[16], tag[16];
        std::memcpy(received, data.data() + plen, 16);
        data.resize(plen);
        derive(c, auth, enc);
        auto ec = make_(cbyte_span_t{ enc, key_size_ });
        ctr(*ec, received, data.data(), plen);
        compute_tag(*ec, auth, data.data(), plen, tag);
        wipe_keys(auth, enc);
        if (!aead_detail::equal_ct(tag, received, 16)) {
            aead_detail::wipe(data);
            data.clear();
            return "authentication failed";
        }
        return nullptr;
    }

private:
    // the per-nonce keys: the first 8 bytes of E(K, le32(i) || nonce), i = 0, 1, ...
    template <typename CipherT>
    void derive(CipherT& c, unsigned char* auth, unsigned char* enc) const
    {
        unsigned char b[16], out[16];
        std::memcpy(b + 4, p_.nonce.data(), 12);
        const size_t count = 2 + key_size_ / 8;
        for (size_t i = 0; i < count; ++i) {
            b[0] = static_cast<unsigned char>(i); b[1] = b[2] = b[3] = 0;
            c.encrypt_bytes(b, out);
            std::memcpy(i < 2 ? auth + 8 * i : enc + 8 * (i - 2), out, 8);
        }
    }

    template <typename CipherT>
    void compute_tag(CipherT& ec, const unsigned char* auth, const unsigned char* p, size_t len, unsigned char* tag) const
    {
        aead_detail::polyval pv{ auth };
        pv.update_padded(p_.aad.data(), p_.aad.size());
        pv.update_padded(p, len);
        unsigned char lb[16];
        const uint_least64_t abits = static_cast<uint_least64_t>(p_.aad.size()) * 8, pbits = static_cast<uint_least64_t>(len) * 8;
        for (size_t i = 0; i < 8; ++i) {
            lb[i] = static_cast<unsigned char>(abits >> (8 * i));
            lb[8 + i] = static_cast<unsigned char>(pbits >> (8 * i));
        }
        pv.update(lb);
        unsigned char s[16];
        pv.final(s);
        aead_detail::xor_block(s, p_.nonce.data(), 12);
        s[15] &= 0x7f;
        ec.encrypt_bytes(s, tag);
    }

    // the counter: the tag with the top bit set, its first 32 bits a little-endian counter
    template <typename CipherT>
    static void ctr(CipherT& ec, const unsigned char* tag, unsigned char* p, size_t len)
    {
        unsigned char cb[16], ks[16];
        std::memcpy(cb, tag, 16);
        cb[15] |= 0x80;
        for (size_t pos = 0; pos < len; pos += 16) {
            ec.encrypt_bytes(cb, ks);
            aead_detail::xor_block(p + pos, ks, (std::min)(size_t{ 16 }, len - pos));
            for (size_t i = 0; i < 4 && ++cb[i] == 0; ++i);
        }
    }

    static void wipe_keys(unsigned char* auth, unsigned char* enc) noexcept
    {
        volatile unsigned char* a = auth;
        volatile unsigned char* e = enc;
        for (size_t i = 0; i < 16; ++i) a[i] = 0;
        for (size_t i = 0; i < 32; ++i) e[i] = 0;
    }

    aead_detail::nonce_aad p_;
    size_t key_size_ = 16;
    std::function<std::shared_ptr<block_cipher_instance<AlgoFactoryT>>(cbyte_span_t)> make_;
};

template <class AlgoFactoryT, typename ErrorHandlerT>
using ocb_encrypter = message_cipher_converter<AlgoFactoryT, ocb_policy, ErrorHandlerT, false>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using ocb_decrypter = message_cipher_converter<AlgoFactoryT, ocb_policy, ErrorHandlerT, true>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using eax_encrypter = message_cipher_converter<AlgoFactoryT, eax_policy, ErrorHandlerT, false>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using eax_decrypter = message_cipher_converter<AlgoFactoryT, eax_policy, ErrorHandlerT, true>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using siv_encrypter = message_cipher_converter<AlgoFactoryT, siv_policy<AlgoFactoryT>, ErrorHandlerT, false>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using siv_decrypter = message_cipher_converter<AlgoFactoryT, siv_policy<AlgoFactoryT>, ErrorHandlerT, true>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using gcm_siv_encrypter = message_cipher_converter<AlgoFactoryT, gcm_siv_policy<AlgoFactoryT>, ErrorHandlerT, false>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using gcm_siv_decrypter = message_cipher_converter<AlgoFactoryT, gcm_siv_policy<AlgoFactoryT>, ErrorHandlerT, true>;

}
