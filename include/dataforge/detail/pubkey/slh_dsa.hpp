/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SLH-DSA (FIPS 205): the algorithms of its sections 4 to 9 as written there (the addresses, WOTS+, XMSS, the
// hypertree, FORS, slh_keygen_internal, slh_sign_internal, slh_verify_internal) and the functions of section 11
// (SHAKE and SHA2). Not constant-time.

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "keccak_xof.hpp"
#include "random.hpp"
#include "../progress.hpp"
#include "../hashes/hmac.hpp" // take_digest
#include "../../hashes/sha2.hpp"

namespace dataforge {

// n, h, d, h' = h / d, a, k, m (FIPS 205 table 2); lg_w = 4 for all
template <unsigned N, unsigned H, unsigned D, unsigned A, unsigned K, unsigned M, bool Shake>
struct slh_dsa_params
{
    static constexpr unsigned n = N, h = H, d = D, hp = H / D, a = A, k = K, m = M;
    static constexpr bool shake = Shake;
    static constexpr unsigned lg_w = 4, w = 16;
    static constexpr unsigned len1 = 2 * N, len2 = 3, len = len1 + len2; // len2 = 3 for n = 16, 24, 32
    static constexpr size_t public_key_size = 2 * N;
    static constexpr size_t private_key_size = 4 * N;
    static constexpr size_t signature_size = N + size_t{ K } * (A + 1) * N + (size_t{ H } + size_t{ D } * len) * N;
};

#define DATAFORGE_SLH_DSA_SET(id, str, ...) \
    struct slh_dsa_##id##_t : slh_dsa_params<__VA_ARGS__> { static constexpr const char* name = "slh-dsa-" str; }; \
    inline constexpr slh_dsa_##id##_t slh_dsa_##id{};

DATAFORGE_SLH_DSA_SET(sha2_128s, "sha2-128s", 16, 63, 7, 12, 14, 30, false)
DATAFORGE_SLH_DSA_SET(sha2_128f, "sha2-128f", 16, 66, 22, 6, 33, 34, false)
DATAFORGE_SLH_DSA_SET(sha2_192s, "sha2-192s", 24, 63, 7, 14, 17, 39, false)
DATAFORGE_SLH_DSA_SET(sha2_192f, "sha2-192f", 24, 66, 22, 8, 33, 42, false)
DATAFORGE_SLH_DSA_SET(sha2_256s, "sha2-256s", 32, 64, 8, 14, 22, 47, false)
DATAFORGE_SLH_DSA_SET(sha2_256f, "sha2-256f", 32, 68, 17, 9, 35, 49, false)
DATAFORGE_SLH_DSA_SET(shake_128s, "shake-128s", 16, 63, 7, 12, 14, 30, true)
DATAFORGE_SLH_DSA_SET(shake_128f, "shake-128f", 16, 66, 22, 6, 33, 34, true)
DATAFORGE_SLH_DSA_SET(shake_192s, "shake-192s", 24, 63, 7, 14, 17, 39, true)
DATAFORGE_SLH_DSA_SET(shake_192f, "shake-192f", 24, 66, 22, 8, 33, 42, true)
DATAFORGE_SLH_DSA_SET(shake_256s, "shake-256s", 32, 64, 8, 14, 22, 47, true)
DATAFORGE_SLH_DSA_SET(shake_256f, "shake-256f", 32, 68, 17, 9, 35, 49, true)

#undef DATAFORGE_SLH_DSA_SET

namespace slh_dsa_detail {

using bytes = std::vector<unsigned char>;
using cspan = std::span<const unsigned char>;
using keccak_xof_detail::keccak;
using sha256_t = sha2_detail::sha2_impl<sha2_type::sha256>;
using sha512_t = sha2_detail::sha2_impl<sha2_type::sha512>;

template <typename P>
[[noreturn]] void fail(std::string const& what) { throw std::invalid_argument(std::string(P::name) + ": " + what); }

// ADRS (FIPS 205 4.2): layer (4 bytes), tree (12), type (4), three words (4 each), big-endian
enum : uint32_t { wots_hash = 0, wots_pk = 1, tree = 2, fors_tree = 3, fors_roots = 4, wots_prf = 5, fors_prf = 6 };

struct adrs
{
    std::array<unsigned char, 32> b{};

    void put(size_t at, uint32_t v)
    {
        b[at] = static_cast<unsigned char>(v >> 24); b[at + 1] = static_cast<unsigned char>(v >> 16);
        b[at + 2] = static_cast<unsigned char>(v >> 8); b[at + 3] = static_cast<unsigned char>(v);
    }
    uint32_t get(size_t at) const { return uint32_t{ b[at] } << 24 | uint32_t{ b[at + 1] } << 16 | uint32_t{ b[at + 2] } << 8 | b[at + 3]; }

    void layer(uint32_t l) { put(0, l); }
    void tree_address(uint64_t t)
    {
        put(4, 0);
        put(8, static_cast<uint32_t>(t >> 32));
        put(12, static_cast<uint32_t>(t));
    }
    void type_and_clear(uint32_t t) { put(16, t); std::fill(b.begin() + 20, b.end(), static_cast<unsigned char>(0)); }
    void key_pair(uint32_t i) { put(20, i); }
    uint32_t key_pair() const { return get(20); }
    void chain(uint32_t i) { put(24, i); }
    void tree_height(uint32_t z) { put(24, z); }
    void hash(uint32_t i) { put(28, i); }
    void tree_index(uint32_t i) { put(28, i); }
    uint32_t tree_index() const { return get(28); }

    // ADRSc of the SHA2 functions (11.2): ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32]
    std::array<unsigned char, 22> compressed() const
    {
        std::array<unsigned char, 22> c;
        c[0] = b[3];
        std::copy(b.begin() + 8, b.begin() + 16, c.begin() + 1);
        c[9] = b[19];
        std::copy(b.begin() + 20, b.end(), c.begin() + 10);
        return c;
    }
};

template <typename ImplT>
void take(ImplT& h, unsigned char* out, size_t n)
{
    unsigned char d[64];
    hmac_detail::take_digest(h, d);
    std::memcpy(out, d, n);
}

inline void wipe_seed(std::array<unsigned char, 32>& s) noexcept
{
    volatile unsigned char* p = s.data();
    for (size_t i = 0; i < s.size(); ++i) p[i] = 0;
}

// PRF, F, H, T_l (11.1, 11.2): keyed with PK.seed (and SK.seed for PRF); the SHA2 states after the block
// PK.seed || 0^(64 - n) (SHA-256) and PK.seed || 0^(128 - n) (SHA-512) are computed once
template <typename P, bool Shake = P::shake>
class hashes;

template <typename P>
class hashes<P, true>
{
public:
    hashes(cspan pk_seed, cspan sk_seed) : seed_{ keccak_xof_detail::shake256() }
    {
        seed_.absorb(pk_seed);
        std::copy(sk_seed.begin(), sk_seed.end(), sk_seed_.begin());
    }
    ~hashes() { wipe_seed(sk_seed_); }
    hashes(hashes const&) = default;
    hashes& operator=(hashes const&) = default;

    void prf(adrs const& a, unsigned char* out) const
    {
        keccak x{ seed_ };
        x.absorb(a.b).absorb(cspan{ sk_seed_.data(), P::n }).squeeze(out, P::n);
    }

    // F (one block of n), H (two), T_l (l blocks)
    void t(adrs const& a, const unsigned char* in, size_t size, unsigned char* out) const
    {
        keccak x{ seed_ };
        x.absorb(a.b).absorb(cspan{ in, size }).squeeze(out, P::n);
    }

private:
    keccak seed_;
    std::array<unsigned char, 32> sk_seed_{};
};

template <typename P>
class hashes<P, false>
{
    static constexpr bool big = P::n > 16; // H and T_l with SHA-512 (security categories 3 and 5)

public:
    hashes(cspan pk_seed, cspan sk_seed)
    {
        unsigned char blk[128] = {};
        std::copy(pk_seed.begin(), pk_seed.end(), blk);
        s256_.input(blk, 64);
        if constexpr (big) s512_.input(blk, 128);
        std::copy(sk_seed.begin(), sk_seed.end(), sk_seed_.begin());
    }
    ~hashes() { wipe_seed(sk_seed_); }
    hashes(hashes const&) = default;
    hashes& operator=(hashes const&) = default;

    void prf(adrs const& a, unsigned char* out) const
    {
        sha256_t h{ s256_ };
        const auto c = a.compressed();
        h.input(c.data(), c.size());
        h.input(sk_seed_.data(), P::n);
        take(h, out, P::n);
    }

    void t(adrs const& a, const unsigned char* in, size_t size, unsigned char* out) const
    {
        const auto c = a.compressed();
        if (big && size > P::n) {
            sha512_t h{ s512_ };
            h.input(c.data(), c.size());
            h.input(in, size);
            take(h, out, P::n);
        } else {
            sha256_t h{ s256_ };
            h.input(c.data(), c.size());
            h.input(in, size);
            take(h, out, P::n);
        }
    }

private:
    sha256_t s256_;
    sha512_t s512_;
    std::array<unsigned char, 32> sk_seed_{};
};

// HMAC-SHA-256 / HMAC-SHA-512 of PRF_msg for SHA2 (the key SK.prf is shorter than the block)
template <typename ImplT, size_t Block>
class hmac
{
public:
    hmac(cspan key)
    {
        unsigned char k[Block] = {};
        std::copy(key.begin(), key.end(), k);
        for (auto& c : k) c ^= 0x36;
        inner_.input(k, Block);
        for (auto& c : k) c ^= 0x36 ^ 0x5c;
        outer_.input(k, Block);
    }
    void input(cspan p) { if (!p.empty()) inner_.input(p.data(), p.size()); }
    void finish(unsigned char* out, size_t n)
    {
        unsigned char d[64];
        const size_t len = hmac_detail::take_digest(inner_, d);
        outer_.input(d, len);
        take(outer_, out, n);
    }

private:
    ImplT inner_, outer_;
};

// PRF_msg(SK.prf, opt_rand, M): R, n bytes; M given in pieces
template <typename P, bool Shake = P::shake>
class prf_msg
{
public:
    prf_msg(cspan sk_prf, cspan opt_rand) : x_{ keccak_xof_detail::shake256() } { x_.absorb(sk_prf).absorb(opt_rand); }
    void input(cspan p) { x_.absorb(p); }
    bytes finish() { return x_.squeeze(P::n); }

private:
    keccak x_;
};

template <typename P>
class prf_msg<P, false>
{
    using hmac_t = std::conditional_t<(P::n > 16), hmac<sha512_t, 128>, hmac<sha256_t, 64>>;

public:
    prf_msg(cspan sk_prf, cspan opt_rand) : h_{ sk_prf } { h_.input(opt_rand); }
    void input(cspan p) { h_.input(p); }
    bytes finish() { bytes r(P::n); h_.finish(r.data(), P::n); return r; }

private:
    hmac_t h_;
};

// H_msg(R, PK.seed, PK.root, M): m bytes; M given in pieces
template <typename P, bool Shake = P::shake>
class h_msg
{
public:
    h_msg(cspan r, cspan pk_seed, cspan pk_root) : x_{ keccak_xof_detail::shake256() } { x_.absorb(r).absorb(pk_seed).absorb(pk_root); }
    void input(cspan p) { x_.absorb(p); }
    bytes finish() { return x_.squeeze(P::m); }

private:
    keccak x_;
};

// MGF1-SHA-x(R || PK.seed || SHA-x(R || PK.seed || PK.root || M), m)
template <typename P>
class h_msg<P, false>
{
    using sha_t = std::conditional_t<(P::n > 16), sha512_t, sha256_t>;
    static constexpr size_t hlen = P::n > 16 ? 64 : 32;

public:
    h_msg(cspan r, cspan pk_seed, cspan pk_root) : prefix_(r.begin(), r.end())
    {
        prefix_.insert(prefix_.end(), pk_seed.begin(), pk_seed.end());
        h_.input(prefix_.data(), prefix_.size());
        h_.input(pk_root.data(), pk_root.size());
    }
    void input(cspan p) { if (!p.empty()) h_.input(p.data(), p.size()); }
    bytes finish()
    {
        unsigned char d[64];
        hmac_detail::take_digest(h_, d);
        prefix_.insert(prefix_.end(), d, d + hlen);
        bytes out;
        for (uint32_t c = 0; out.size() < P::m; ++c) {
            sha_t g;
            g.input(prefix_.data(), prefix_.size());
            const unsigned char cb[4] = { static_cast<unsigned char>(c >> 24), static_cast<unsigned char>(c >> 16), static_cast<unsigned char>(c >> 8), static_cast<unsigned char>(c) };
            g.input(cb, 4);
            unsigned char o[64];
            hmac_detail::take_digest(g, o);
            out.insert(out.end(), o, o + hlen);
        }
        out.resize(P::m);
        return out;
    }

private:
    bytes prefix_;
    sha_t h_;
};

// base_2b (algorithm 4): out_len integers of b bits from X, the most significant first
inline void base_2b(const unsigned char* x, unsigned b, size_t out_len, uint32_t* out)
{
    size_t in = 0;
    unsigned bits = 0;
    uint64_t total = 0;
    for (size_t i = 0; i < out_len; ++i) {
        while (bits < b) {
            total = (total << 8) | x[in++];
            bits += 8;
        }
        bits -= b;
        out[i] = static_cast<uint32_t>((total >> bits) & ((uint64_t{ 1 } << b) - 1));
    }
}

template <typename P>
class slh
{
    static constexpr unsigned n = P::n;
    using node = std::array<unsigned char, 32>; // the first n bytes

public:
    slh(cspan pk_seed, cspan sk_seed, progress_detail::reporter* pr = nullptr) : hs_{ pk_seed, sk_seed }, pr_{ pr } {}

    // the progress units: the hash calls of the leaves (len * (w - 1) for a WOTS+ public key or signature, 1 for
    // a FORS leaf); keygen computes the leaves of the top tree, a signature those of the k FORS authentication
    // paths and a WOTS+ signature and an authentication path for each of the d layers
    static constexpr uint64_t wots_units = uint64_t{ P::len } * (P::w - 1);
    static constexpr uint64_t keygen_units = (uint64_t{ 1 } << P::hp) * wots_units;
    static constexpr uint64_t sign_units = uint64_t{ P::k } * ((uint64_t{ 1 } << P::a) - 1) + uint64_t{ P::d } * (uint64_t{ 1 } << P::hp) * wots_units;

    // chain (algorithm 5)
    void chain(unsigned char* x, uint32_t i, uint32_t s, adrs& a) const
    {
        for (uint32_t j = i; j < i + s; ++j) {
            a.hash(j);
            hs_.t(a, x, n, x);
        }
    }

    // the WOTS+ message digits with the checksum (algorithm 7)
    static void wots_digits(const unsigned char* m, uint32_t* msg)
    {
        base_2b(m, P::lg_w, P::len1, msg);
        uint32_t csum = 0;
        for (unsigned i = 0; i < P::len1; ++i) csum += P::w - 1 - msg[i];
        csum <<= (8 - (P::len2 * P::lg_w) % 8) % 8;
        const unsigned char cb[2] = { static_cast<unsigned char>(csum >> 8), static_cast<unsigned char>(csum) };
        base_2b(cb, P::lg_w, P::len2, msg + P::len1);
    }

    // wots_pkGen (algorithm 6)
    void wots_pk_gen(adrs a, unsigned char* out) const
    {
        adrs sk = a;
        sk.type_and_clear(wots_prf);
        sk.key_pair(a.key_pair());
        std::array<unsigned char, P::len * 32> tmp;
        for (uint32_t i = 0; i < P::len; ++i) {
            sk.chain(i);
            unsigned char* x = tmp.data() + i * n;
            hs_.prf(sk, x);
            a.chain(i);
            chain(x, 0, P::w - 1, a);
        }
        adrs pk = a;
        pk.type_and_clear(wots_pk);
        pk.key_pair(a.key_pair());
        hs_.t(pk, tmp.data(), P::len * n, out);
    }

    // wots_sign (algorithm 7)
    void wots_sign(const unsigned char* m, adrs a, unsigned char* sig) const
    {
        uint32_t msg[P::len];
        wots_digits(m, msg);
        adrs sk = a;
        sk.type_and_clear(wots_prf);
        sk.key_pair(a.key_pair());
        for (uint32_t i = 0; i < P::len; ++i) {
            sk.chain(i);
            unsigned char* x = sig + i * n;
            hs_.prf(sk, x);
            a.chain(i);
            chain(x, 0, msg[i], a);
        }
    }

    // wots_pkFromSig (algorithm 8)
    void wots_pk_from_sig(const unsigned char* sig, const unsigned char* m, adrs a, unsigned char* out) const
    {
        uint32_t msg[P::len];
        wots_digits(m, msg);
        std::array<unsigned char, P::len * 32> tmp;
        for (uint32_t i = 0; i < P::len; ++i) {
            unsigned char* x = tmp.data() + i * n;
            std::memcpy(x, sig + i * n, n);
            a.chain(i);
            chain(x, msg[i], P::w - 1 - msg[i], a);
        }
        adrs pk = a;
        pk.type_and_clear(wots_pk);
        pk.key_pair(a.key_pair());
        hs_.t(pk, tmp.data(), P::len * n, out);
    }

    // xmss_node (algorithm 9)
    void xmss_node(uint32_t i, uint32_t z, adrs a, unsigned char* out) const
    {
        if (z == 0) {
            a.type_and_clear(wots_hash);
            a.key_pair(i);
            wots_pk_gen(a, out);
            if (pr_) pr_->advance(wots_units);
            return;
        }
        unsigned char lr[64];
        xmss_node(2 * i, z - 1, a, lr);
        xmss_node(2 * i + 1, z - 1, a, lr + n);
        a.type_and_clear(tree);
        a.tree_height(z);
        a.tree_index(i);
        hs_.t(a, lr, 2 * n, out);
    }

    // xmss_sign (algorithm 10): the WOTS+ signature and the authentication path
    void xmss_sign(const unsigned char* m, uint32_t idx, adrs a, unsigned char* sig) const
    {
        unsigned char* auth = sig + P::len * n;
        for (uint32_t j = 0; j < P::hp; ++j) xmss_node((idx >> j) ^ 1, j, a, auth + j * n);
        a.type_and_clear(wots_hash);
        a.key_pair(idx);
        wots_sign(m, a, sig);
        if (pr_) pr_->advance(wots_units);
    }

    // xmss_pkFromSig (algorithm 11)
    void xmss_pk_from_sig(uint32_t idx, const unsigned char* sig, const unsigned char* m, adrs a, unsigned char* out) const
    {
        a.type_and_clear(wots_hash);
        a.key_pair(idx);
        unsigned char nd[64];
        wots_pk_from_sig(sig, m, a, nd);
        const unsigned char* auth = sig + P::len * n;
        a.type_and_clear(tree);
        a.tree_index(idx);
        for (uint32_t k = 0; k < P::hp; ++k) {
            a.tree_height(k + 1);
            if (((idx >> k) & 1) == 0) {
                a.tree_index(a.tree_index() / 2);
                std::memcpy(nd + n, auth + k * n, n);
            } else {
                a.tree_index((a.tree_index() - 1) / 2);
                std::memcpy(nd + n, nd, n);
                std::memcpy(nd, auth + k * n, n);
            }
            hs_.t(a, nd, 2 * n, nd);
        }
        std::memcpy(out, nd, n);
    }

    static constexpr size_t xmss_sig_size = (P::len + P::hp) * n;

    // ht_sign (algorithm 12)
    void ht_sign(const unsigned char* m, uint64_t idx_tree, uint32_t idx_leaf, unsigned char* sig) const
    {
        adrs a;
        a.tree_address(idx_tree);
        xmss_sign(m, idx_leaf, a, sig);
        unsigned char root[32];
        xmss_pk_from_sig(idx_leaf, sig, m, a, root);
        for (uint32_t j = 1; j < P::d; ++j) {
            idx_leaf = static_cast<uint32_t>(idx_tree & ((uint64_t{ 1 } << P::hp) - 1));
            idx_tree >>= P::hp;
            a.layer(j);
            a.tree_address(idx_tree);
            unsigned char* s = sig + j * xmss_sig_size;
            xmss_sign(root, idx_leaf, a, s);
            if (j < P::d - 1) xmss_pk_from_sig(idx_leaf, s, root, a, root);
        }
    }

    // ht_verify (algorithm 13)
    bool ht_verify(const unsigned char* m, const unsigned char* sig, uint64_t idx_tree, uint32_t idx_leaf, const unsigned char* pk_root) const
    {
        adrs a;
        a.tree_address(idx_tree);
        unsigned char node[32];
        xmss_pk_from_sig(idx_leaf, sig, m, a, node);
        for (uint32_t j = 1; j < P::d; ++j) {
            idx_leaf = static_cast<uint32_t>(idx_tree & ((uint64_t{ 1 } << P::hp) - 1));
            idx_tree >>= P::hp;
            a.layer(j);
            a.tree_address(idx_tree);
            xmss_pk_from_sig(idx_leaf, sig + j * xmss_sig_size, node, a, node);
        }
        return std::memcmp(node, pk_root, n) == 0;
    }

    // fors_skGen (algorithm 14)
    void fors_sk_gen(adrs const& a, uint32_t idx, unsigned char* out) const
    {
        adrs sk = a;
        sk.type_and_clear(fors_prf);
        sk.key_pair(a.key_pair());
        sk.tree_index(idx);
        hs_.prf(sk, out);
    }

    // fors_node (algorithm 15)
    void fors_node(uint32_t i, uint32_t z, adrs a, unsigned char* out) const
    {
        if (z == 0) {
            unsigned char sk[32];
            fors_sk_gen(a, i, sk);
            a.tree_height(0);
            a.tree_index(i);
            hs_.t(a, sk, n, out);
            if (pr_) pr_->advance(1);
            return;
        }
        unsigned char lr[64];
        fors_node(2 * i, z - 1, a, lr);
        fors_node(2 * i + 1, z - 1, a, lr + n);
        a.tree_height(z);
        a.tree_index(i);
        hs_.t(a, lr, 2 * n, out);
    }

    static constexpr size_t fors_sig_size = size_t{ P::k } * (P::a + 1) * n;

    // fors_sign (algorithm 16)
    void fors_sign(const unsigned char* md, adrs const& a, unsigned char* sig) const
    {
        uint32_t idx[P::k];
        base_2b(md, P::a, P::k, idx);
        for (uint32_t i = 0; i < P::k; ++i) {
            unsigned char* s = sig + i * (P::a + 1) * n;
            fors_sk_gen(a, (i << P::a) + idx[i], s);
            for (uint32_t j = 0; j < P::a; ++j) {
                const uint32_t sib = (idx[i] >> j) ^ 1;
                fors_node((i << (P::a - j)) + sib, j, a, s + (j + 1) * n);
            }
        }
    }

    // fors_pkFromSig (algorithm 17)
    void fors_pk_from_sig(const unsigned char* sig, const unsigned char* md, adrs a, unsigned char* out) const
    {
        uint32_t idx[P::k];
        base_2b(md, P::a, P::k, idx);
        std::array<unsigned char, P::k * 32> roots;
        for (uint32_t i = 0; i < P::k; ++i) {
            const unsigned char* s = sig + i * (P::a + 1) * n;
            const unsigned char* auth = s + n;
            unsigned char nd[64];
            a.tree_height(0);
            a.tree_index((i << P::a) + idx[i]);
            hs_.t(a, s, n, nd);
            for (uint32_t j = 0; j < P::a; ++j) {
                a.tree_height(j + 1);
                if (((idx[i] >> j) & 1) == 0) {
                    a.tree_index(a.tree_index() / 2);
                    std::memcpy(nd + n, auth + j * n, n);
                } else {
                    a.tree_index((a.tree_index() - 1) / 2);
                    std::memcpy(nd + n, nd, n);
                    std::memcpy(nd, auth + j * n, n);
                }
                hs_.t(a, nd, 2 * n, nd);
            }
            std::memcpy(roots.data() + i * n, nd, n);
        }
        adrs pk = a;
        pk.type_and_clear(fors_roots);
        pk.key_pair(a.key_pair());
        hs_.t(pk, roots.data(), P::k * n, out);
    }

private:
    hashes<P> hs_;
    progress_detail::reporter* pr_;
};

// the split of the digest of H_msg (algorithm 19 lines 7 to 13)
template <typename P>
struct digest_parts
{
    static constexpr size_t md_size = (P::k * P::a + 7) / 8;
    static constexpr unsigned tree_bits = P::h - P::hp;
    static constexpr size_t tree_size = (tree_bits + 7) / 8;
    static constexpr size_t leaf_size = (P::hp + 7) / 8;

    const unsigned char* md;
    uint64_t idx_tree = 0;
    uint32_t idx_leaf = 0;

    explicit digest_parts(cspan digest) : md{ digest.data() }
    {
        const unsigned char* t = digest.data() + md_size;
        for (size_t i = 0; i < tree_size; ++i) idx_tree = (idx_tree << 8) | t[i];
        if constexpr (tree_bits < 64) idx_tree &= (uint64_t{ 1 } << tree_bits) - 1;
        for (size_t i = 0; i < leaf_size; ++i) idx_leaf = (idx_leaf << 8) | t[tree_size + i];
        idx_leaf &= (uint32_t{ 1 } << P::hp) - 1;
    }
};

// slh_keygen_internal (algorithm 18): SK.seed || SK.prf || PK.seed || PK.root
template <typename P>
bytes keygen(cspan sk_seed, cspan sk_prf, cspan pk_seed, progress_callback const& progress = {})
{
    progress_detail::reporter pr{ progress, slh<P>::keygen_units };
    slh<P> s{ pk_seed, sk_seed, &pr };
    adrs a;
    a.layer(P::d - 1);
    unsigned char root[32];
    s.xmss_node(0, P::hp, a, root);
    bytes sk(sk_seed.begin(), sk_seed.end());
    sk.insert(sk.end(), sk_prf.begin(), sk_prf.end());
    sk.insert(sk.end(), pk_seed.begin(), pk_seed.end());
    sk.insert(sk.end(), root, root + P::n);
    return sk;
}

template <typename P>
struct private_key
{
    cspan sk_seed, sk_prf, pk_seed, pk_root;

    explicit private_key(cspan sk)
    {
        if (sk.size() != P::private_key_size) fail<P>("wrong private key size, " + std::to_string(P::private_key_size) + " bytes expected");
        sk_seed = sk.subspan(0, P::n);
        sk_prf = sk.subspan(P::n, P::n);
        pk_seed = sk.subspan(2 * P::n, P::n);
        pk_root = sk.subspan(3 * P::n, P::n);
    }
};

// the root of the top tree of the private key is PK.root (the check of a key from outside)
template <typename P>
bool check_private(cspan sk, progress_callback const& progress = {})
{
    private_key<P> k{ sk };
    bytes r = keygen<P>(k.sk_seed, k.sk_prf, k.pk_seed, progress);
    progress_detail::wipe_guard wr{ r };
    return std::equal(r.begin() + 3 * P::n, r.end(), k.pk_root.begin());
}

// slh_sign_internal (algorithm 19) after R and the digest of H_msg
template <typename P>
bytes sign_digest(private_key<P> const& k, cspan r, cspan digest, progress_callback const& progress = {})
{
    progress_detail::reporter pr{ progress, slh<P>::sign_units };
    slh<P> s{ k.pk_seed, k.sk_seed, &pr };
    bytes sig(P::signature_size);
    std::copy(r.begin(), r.end(), sig.begin());
    const digest_parts<P> dp{ digest };
    adrs a;
    a.tree_address(dp.idx_tree);
    a.type_and_clear(fors_tree);
    a.key_pair(dp.idx_leaf);
    unsigned char* fors = sig.data() + P::n;
    s.fors_sign(dp.md, a, fors);
    unsigned char pk_fors[32];
    s.fors_pk_from_sig(fors, dp.md, a, pk_fors);
    s.ht_sign(pk_fors, dp.idx_tree, dp.idx_leaf, fors + slh<P>::fors_sig_size);
    return sig;
}

// slh_verify_internal (algorithm 20) after the digest of H_msg
template <typename P>
bool verify_digest(cspan pk, cspan sig, cspan digest)
{
    if (sig.size() != P::signature_size) return false;
    slh<P> s{ pk.subspan(0, P::n), {} };
    const digest_parts<P> dp{ digest };
    adrs a;
    a.tree_address(dp.idx_tree);
    a.type_and_clear(fors_tree);
    a.key_pair(dp.idx_leaf);
    const unsigned char* fors = sig.data() + P::n;
    unsigned char pk_fors[32];
    s.fors_pk_from_sig(fors, dp.md, a, pk_fors);
    return s.ht_verify(pk_fors, fors + slh<P>::fors_sig_size, dp.idx_tree, dp.idx_leaf, pk.data() + P::n);
}

// slh_sign_internal of M' given in pieces; addrnd: opt_rand (n bytes), or empty for the deterministic variant
// (opt_rand = PK.seed)
template <typename P>
bytes sign_internal(cspan sk, std::span<const cspan> m, cspan addrnd, progress_callback const& progress = {})
{
    const private_key<P> k{ sk };
    if (!addrnd.empty() && addrnd.size() != P::n) fail<P>("wrong additional randomness size, " + std::to_string(P::n) + " bytes expected");
    prf_msg<P> pm{ k.sk_prf, addrnd.empty() ? k.pk_seed : addrnd };
    for (cspan p : m) pm.input(p);
    const bytes r = pm.finish();
    h_msg<P> hm{ r, k.pk_seed, k.pk_root };
    for (cspan p : m) hm.input(p);
    return sign_digest<P>(k, r, hm.finish(), progress);
}

template <typename P>
bool verify_internal(cspan pk, std::span<const cspan> m, cspan sig)
{
    if (pk.size() != P::public_key_size) fail<P>("wrong public key size, " + std::to_string(P::public_key_size) + " bytes expected");
    if (sig.size() != P::signature_size) return false;
    h_msg<P> hm{ sig.subspan(0, P::n), pk.subspan(0, P::n), pk.subspan(P::n) };
    for (cspan p : m) hm.input(p);
    return verify_digest<P>(pk, sig, hm.finish());
}

}

}
