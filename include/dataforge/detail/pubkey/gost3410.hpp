/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// GOST R 34.10-2012 (RFC 7091) signature with GOST R 34.11-2012 (Streebog) and the key agreement
// VKO_GOSTR3410_2012 (RFC 7836) over the curves of TC26 / CryptoPro (RFC 7836, RFC 4357) and the test
// curves of the standard. The byte orders of RFC 9215 and the GOST libraries: keys little-endian,
// the signature BE(s) || BE(r). Not constant-time.

#include "ecdsa.hpp" // the curve tags, random_scalar, mod_n, hasher
#include "../../hashes/streebog.hpp"
#include "../../hashes/gost.hpp" // GOST R 34.11-94 (GOST R 34.10-2001)

namespace dataforge {

enum class gost_signature_format
{
    s_r, // BE(s) || BE(r): RFC 9215 (X.509, CMS), the GOST libraries (OpenSSL gost-engine, CryptoPro)
    r_s  // BE(r) || BE(s): the vector R || S of the standard read as a big-endian number
};

namespace gost_detail {

template <typename DerivedT, size_t BitsV, unsigned CofactorV>
struct curve_tag : ecdsa_detail::curve_tag<DerivedT, BitsV>
{
    static constexpr unsigned cofactor = CofactorV;
};

}

struct gost_256_test_t : gost_detail::curve_tag<gost_256_test_t, 256, 1>
{
    static constexpr const char* name = "gost256test";
    static constexpr ecc_detail::curve_params params{
        "8000000000000000000000000000000000000000000000000000000000000431",
        "7",
        "5fbff498aa938ce739b8e022fbafef40563f6e6a3472fc2a514c0ce9dae23b7e",
        "2",
        "8e2a8a0e65147d4bd6316030e16d19c85c97f0a9ca267122b96abbcea7e8fc8",
        "8000000000000000000000000000000150fe8a1892976154c59cfc193accf5b3"
    };
};
inline constexpr gost_256_test_t gost_256_test{};

struct gost_256_a_t : gost_detail::curve_tag<gost_256_a_t, 256, 4>
{
    static constexpr const char* name = "gost256a";
    static constexpr ecc_detail::curve_params params{
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd97",
        "c2173f1513981673af4892c23035a27ce25e2013bf95aa33b22c656f277e7335",
        "295f9bae7428ed9ccc20e7c359a9d41a22fccd9108e17bf7ba9337a6f8ae9513",
        "91e38443a5e82c0d880923425712b2bb658b9196932e02c78b2582fe742daa28",
        "32879423ab1a0375895786c4bb46e9565fde0b5344766740af268adb32322e5c",
        "400000000000000000000000000000000fd8cddfc87b6635c115af556c360c67"
    };
};
inline constexpr gost_256_a_t gost_256_a{};

struct gost_256_b_t : gost_detail::curve_tag<gost_256_b_t, 256, 1>
{
    static constexpr const char* name = "gost256b";
    static constexpr ecc_detail::curve_params params{
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd97",
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd94",
        "a6",
        "1",
        "8d91e471e0989cda27df505a453f2b7635294f2ddf23e3b122acc99c9e9f1e14",
        "ffffffffffffffffffffffffffffffff6c611070995ad10045841b09b761b893"
    };
};
inline constexpr gost_256_b_t gost_256_b{};

struct gost_256_c_t : gost_detail::curve_tag<gost_256_c_t, 256, 1>
{
    static constexpr const char* name = "gost256c";
    static constexpr ecc_detail::curve_params params{
        "8000000000000000000000000000000000000000000000000000000000000c99",
        "8000000000000000000000000000000000000000000000000000000000000c96",
        "3e1af419a269a5f866a7d3c25c3df80ae979259373ff2b182f49d4ce7e1bbc8b",
        "1",
        "3fa8124359f96680b83d1c3eb2c070e5c545c9858d03ecfb744bf8d717717efc",
        "800000000000000000000000000000015f700cfff1a624e5e497161bcc8a198f"
    };
};
inline constexpr gost_256_c_t gost_256_c{};

struct gost_256_d_t : gost_detail::curve_tag<gost_256_d_t, 256, 1>
{
    static constexpr const char* name = "gost256d";
    static constexpr ecc_detail::curve_params params{
        "9b9f605f5a858107ab1ec85e6b41c8aacf846e86789051d37998f7b9022d759b",
        "9b9f605f5a858107ab1ec85e6b41c8aacf846e86789051d37998f7b9022d7598",
        "805a",
        "0",
        "41ece55743711a8c3cbf3783cd08c0ee4d4dc440d4641a8f366e550dfdb3bb67",
        "9b9f605f5a858107ab1ec85e6b41c8aa582ca3511eddfb74f02f3a6598980bb9"
    };
};
inline constexpr gost_256_d_t gost_256_d{};

struct gost_512_test_t : gost_detail::curve_tag<gost_512_test_t, 512, 1>
{
    static constexpr const char* name = "gost512test";
    static constexpr ecc_detail::curve_params params{
        "4531acd1fe0023c7550d267b6b2fee80922b14b2ffb90f04d4eb7c09b5d2d15df1d852741af4704a0458047e80e4546d35b8336fac224dd81664bbf528be6373",
        "7",
        "1cff0806a31116da29d8cfa54e57eb748bc5f377e49400fdd788b649eca1ac4361834013b2ad7322480a89ca58e0cf74bc9e540c2add6897fad0a3084f302adc",
        "24d19cc64572ee30f396bf6ebbfd7a6c5213b3b3d7057cc825f91093a68cd762fd60611262cd838dc6b60aa7eee804e28bc849977fac33b4b530f1b120248a9a",
        "2bb312a43bd2ce6e0d020613c857acddcfbf061e91e5f2c3f32447c259f39b2c83ab156d77f1496bf7eb3351e1ee4e43dc1a18b91b24640b6dbb92cb1add371e",
        "4531acd1fe0023c7550d267b6b2fee80922b14b2ffb90f04d4eb7c09b5d2d15da82f2d7ecb1dbac719905c5eecc423f1d86e25edbe23c595d644aaf187e6e6df"
    };
};
inline constexpr gost_512_test_t gost_512_test{};

struct gost_512_a_t : gost_detail::curve_tag<gost_512_a_t, 512, 1>
{
    static constexpr const char* name = "gost512a";
    static constexpr ecc_detail::curve_params params{
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdc7",
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdc4",
        "e8c2505dedfc86ddc1bd0b2b6667f1da34b82574761cb0e879bd081cfd0b6265ee3cb090f30d27614cb4574010da90dd862ef9d4ebee4761503190785a71c760",
        "3",
        "7503cfe87a836ae3a61b8816e25450e6ce5e1c93acf1abc1778064fdcbefa921df1626be4fd036e93d75e6a50e3a41e98028fe5fc235f5b889a589cb5215f2a4",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff27e69532f48d89116ff22b8d4e0560609b4b38abfad2b85dcacdb1411f10b275"
    };
};
inline constexpr gost_512_a_t gost_512_a{};

struct gost_512_b_t : gost_detail::curve_tag<gost_512_b_t, 512, 1>
{
    static constexpr const char* name = "gost512b";
    static constexpr ecc_detail::curve_params params{
        "8000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000006f",
        "8000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000006c",
        "687d1b459dc841457e3e06cf6f5e2517b97c7d614af138bcbf85dc806c4b289f3e965d2db1416d217f8b276fad1ab69c50f78bee1fa3106efb8ccbc7c5140116",
        "2",
        "1a8f7eda389b094c2c071e3647a8940f3c123b697578c213be6dd9e6c8ec7335dcb228fd1edf4a39152cbcaaf8c0398828041055f94ceeec7e21340780fe41bd",
        "800000000000000000000000000000000000000000000000000000000000000149a1ec142565a545acfdb77bd9d40cfa8b996712101bea0ec6346c54374f25bd"
    };
};
inline constexpr gost_512_b_t gost_512_b{};

struct gost_512_c_t : gost_detail::curve_tag<gost_512_c_t, 512, 4>
{
    static constexpr const char* name = "gost512c";
    static constexpr ecc_detail::curve_params params{
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdc7",
        "dc9203e514a721875485a529d2c722fb187bc8980eb866644de41c68e143064546e861c0e2c9edd92ade71f46fcf50ff2ad97f951fda9f2a2eb6546f39689bd3",
        "b4c4ee28cebc6c2c8ac12952cf37f16ac7efb6a9f69f4b57ffda2e4f0de5ade038cbc2fff719d2c18de0284b8bfef3b52b8cc7a5f5bf0a3c8d2319a5312557e1",
        "e2e31edfc23de7bdebe241ce593ef5de2295b7a9cbaef021d385f7074cea043aa27272a7ae602bf2a7b9033db9ed3610c6fb85487eae97aac5bc7928c1950148",
        "f5ce40d95b5eb899abbccff5911cb8577939804d6527378b8c108c3d2090ff9be18e2d33e3021ed2ef32d85822423b6304f726aa854bae07d0396e9a9addc40f",
        "3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc98cdba46506ab004c33a9ff5147502cc8eda9e7a769a12694623cef47f023ed"
    };
};
inline constexpr gost_512_c_t gost_512_c{};

// GOST R 34.10-2001 (RFC 5832, RFC 4357): the curves CryptoPro-A, B, C (also CryptoPro-XchA = A, XchB = C) with
// the hash GOST R 34.11-94 of the CryptoPro parameters and VKO_GOSTR3410_2001
struct gost2001_a_t : gost_detail::curve_tag<gost2001_a_t, 256, 1>
{
    static constexpr const char* name = "gost2001a";
    static constexpr bool r3411_94 = true;
    static constexpr ecc_detail::curve_params params = gost_256_b_t::params;
};
inline constexpr gost2001_a_t gost2001_a{};

struct gost2001_b_t : gost_detail::curve_tag<gost2001_b_t, 256, 1>
{
    static constexpr const char* name = "gost2001b";
    static constexpr bool r3411_94 = true;
    static constexpr ecc_detail::curve_params params = gost_256_c_t::params;
};
inline constexpr gost2001_b_t gost2001_b{};

struct gost2001_c_t : gost_detail::curve_tag<gost2001_c_t, 256, 1>
{
    static constexpr const char* name = "gost2001c";
    static constexpr bool r3411_94 = true;
    static constexpr ecc_detail::curve_params params = gost_256_d_t::params;
};
inline constexpr gost2001_c_t gost2001_c{};

namespace gost_detail {

using ecdsa_detail::wipe;

template <typename TagT>
[[noreturn]] void fail(std::string const& what)
{
    throw std::invalid_argument(std::string(TagT::name) + ": " + what);
}

// the hash of the curve: Streebog-256 or 512; GOST R 34.11-94 (CryptoPro parameters) for GOST R 34.10-2001
template <typename TagT>
inline constexpr bool is_2001 = requires { TagT::r3411_94; };

template <typename TagT>
using hash_qrk_t = cvt_start_quark_t<std::conditional_t<is_2001<TagT>, decltype(gost_cpro),
    std::conditional_t<(TagT::bits > 256), decltype(streebog512), decltype(streebog256)>>>;

template <typename TagT>
hash_qrk_t<TagT> const& hash_of() noexcept
{
    if constexpr (is_2001<TagT>) return as_start(gost_cpro);
    else if constexpr (TagT::bits > 256) return as_start(streebog512);
    else return as_start(streebog256);
}

// the private key: scalar_size little-endian bytes in [1, q - 1]
template <typename TagT, typename CurveT>
typename CurveT::elem private_scalar(CurveT const& c, std::span<const unsigned char> key)
{
    using elem = typename CurveT::elem;
    if (key.size() != c.scalar_size()) fail<TagT>("wrong private key size, " + std::to_string(c.scalar_size()) + " bytes expected");
    const elem d = elem::from_le(key.data(), key.size());
    if (d.is_zero() || compare(d, c.fn().modulus()) >= 0) fail<TagT>("wrong private key, it must be in [1, q - 1]");
    return d;
}

// the public key: LE(x) || LE(y) (RFC 9215), or 04 || BE(x) || BE(y); a point of the subgroup of order q
template <typename TagT, typename CurveT>
bool decode_public(CurveT const& c, std::span<const unsigned char> key, typename CurveT::affine& p)
{
    const size_t n = c.coord_size();
    bool ok;
    if (key.size() == 2 * n) {
        std::vector<unsigned char> be(key.rbegin() + n, key.rend()); // x
        be.insert(be.end(), key.rbegin(), key.rbegin() + n);         // y
        ok = c.decode(p, be);
    } else {
        ok = key.size() == 2 * n + 1 && key[0] == 4 && c.decode(p, key);
    }
    if (ok && TagT::cofactor != 1) ok = c.mul(c.fn().modulus(), p).is_infinity();
    return ok;
}

template <typename TagT, typename CurveT>
typename CurveT::affine public_point(CurveT const& c, std::span<const unsigned char> key)
{
    typename CurveT::affine p;
    if (!decode_public<TagT>(c, key, p)) fail<TagT>("wrong public key (LE x || LE y or 04 || x || y of the subgroup expected)");
    return p;
}

template <typename CurveT>
std::vector<unsigned char> encode_public(CurveT const& c, typename CurveT::affine const& p)
{
    const size_t n = c.coord_size();
    std::vector<unsigned char> o(2 * n);
    c.fp().from_mont(p.x).to_le(o.data(), n);
    c.fp().from_mont(p.y).to_le(o.data() + n, n);
    return o;
}

// a little-endian integer modulo q (plain)
template <typename CurveT>
typename CurveT::elem reduce_le(CurveT const& c, std::span<const unsigned char> b) noexcept
{
    using elem = typename CurveT::elem;
    auto const& f = c.fn();
    elem acc = elem::zero();
    for (size_t i = b.size(); i-- > 0;) {
        for (int k = 0; k < 8; ++k) f.add(acc, acc, acc);
        f.add(acc, acc, elem::from_limb(b[i]));
    }
    return acc;
}

// e: the digest as a little-endian number modulo q, 1 instead of 0
template <typename CurveT>
typename CurveT::elem e_of(CurveT const& c, std::span<const unsigned char> digest) noexcept
{
    auto e = reduce_le(c, digest);
    if (e.is_zero()) e = CurveT::elem::from_limb(1);
    return e;
}

template <typename CurveT>
struct signature
{
    typename CurveT::elem r, s; // plain integers
};

// RFC 7091 6.1: r = x(kP) mod q, s = r d + k e mod q; k from rng (big-endian bytes)
template <typename CurveT>
signature<CurveT> sign_digest(CurveT const& c, typename CurveT::elem const& d, std::span<const unsigned char> digest, pubkey_random const& rng)
{
    using elem = typename CurveT::elem;
    auto const& fn = c.fn();
    const elem em = fn.to_mont(e_of(c, digest));
    const elem dm = fn.to_mont(d);
    for (;;) {
        const elem k = ecdsa_detail::random_scalar(c, rng);
        const auto p = c.to_affine(c.mul_base(k));
        const elem rm = fn.to_mont(c.fp().from_mont(p.x));
        if (rm.is_zero()) continue;
        elem s, t;
        fn.mul(s, rm, dm);
        fn.mul(t, fn.to_mont(k), em);
        fn.add(s, s, t);
        if (s.is_zero()) continue;
        return { fn.from_mont(rm), fn.from_mont(s) };
    }
}

// RFC 7091 6.2: v = e^-1, z1 = s v, z2 = -r v, R = x(z1 P + z2 Q) mod q
template <typename CurveT>
bool verify_digest(CurveT const& c, typename CurveT::affine const& pub, std::span<const unsigned char> digest, signature<CurveT> const& sig)
{
    using elem = typename CurveT::elem;
    auto const& fn = c.fn();
    auto in_range = [&](elem const& x) { return !x.is_zero() && compare(x, fn.modulus()) < 0; };
    if (!in_range(sig.r) || !in_range(sig.s)) return false;
    elem v, z1, z2;
    fn.inv(v, fn.to_mont(e_of(c, digest)));
    fn.mul(z1, fn.to_mont(sig.s), v);
    fn.mul(z2, fn.to_mont(sig.r), v);
    fn.neg(z2, z2);
    const auto p = c.add(c.mul_base(fn.from_mont(z1)), c.mul(fn.from_mont(z2), pub));
    if (p.is_infinity()) return false;
    return ecdsa_detail::mod_n(c, c.fp().from_mont(c.to_affine(p).x)) == sig.r;
}

template <typename CurveT>
std::vector<unsigned char> encode_signature(CurveT const& c, signature<CurveT> const& sig, gost_signature_format fmt)
{
    const size_t n = c.scalar_size();
    const size_t rpos = fmt == gost_signature_format::s_r ? n : 0;
    std::vector<unsigned char> o(2 * n);
    sig.r.to_be(o.data() + rpos, n);
    sig.s.to_be(o.data() + (n - rpos), n);
    return o;
}

template <typename CurveT>
bool decode_signature(CurveT const& c, std::span<const unsigned char> b, gost_signature_format fmt, signature<CurveT>& sig) noexcept
{
    using elem = typename CurveT::elem;
    const size_t n = c.scalar_size();
    if (b.size() != 2 * n) return false;
    const size_t rpos = fmt == gost_signature_format::s_r ? n : 0;
    sig.r = elem::from_be(b.data() + rpos, n);
    sig.s = elem::from_be(b.data() + (n - rpos), n);
    return true;
}

// VKO (RFC 7836 4.3; RFC 4357 5.2): H(K), K = (m / q UKM x mod q)(y P) as LE(x) || LE(y); H is Streebog-256 or -512
// (GOST R 34.10-2012), GOST R 34.11-94 (GOST R 34.10-2001)
template <typename TagT, typename CurveT>
std::vector<unsigned char> vko(CurveT const& c, std::span<const unsigned char> priv, std::span<const unsigned char> peer,
    std::span<const unsigned char> ukm, size_t out_bits)
{
    if (out_bits != 256 && out_bits != 512) fail<TagT>("the VKO output must be 256 or 512 bits");
    if (is_2001<TagT> && out_bits != 256) fail<TagT>("the VKO output of GOST R 34.10-2001 is 256 bits");
    auto const& fn = c.fn();
    using elem = typename CurveT::elem;
    const elem d = private_scalar<TagT>(c, priv);
    const auto q = public_point<TagT>(c, peer);
    elem u = reduce_le(c, ukm);
    if (ukm.empty() || u.is_zero()) u = elem::from_limb(1);
    elem t;
    fn.mul(t, fn.to_mont(u), fn.to_mont(d));
    fn.mul(t, t, fn.to_mont(elem::from_limb(TagT::cofactor)));
    const auto k = c.mul(fn.from_mont(t), q);
    if (k.is_infinity()) throw std::runtime_error(std::string(TagT::name) + ": the shared point is the infinity");
    auto kb = encode_public(c, c.to_affine(k));
    std::vector<unsigned char> o;
    if constexpr (is_2001<TagT>) {
        // VKO_GOSTR3410_2001 (RFC 4357 5.2): GOST R 34.11-94 of the point
        ecdsa_detail::hasher<cvt_start_quark_t<decltype(gost_cpro)>> h{ as_start(gost_cpro) };
        h.input(kb.data(), kb.size());
        o = h.digest();
    } else if (out_bits == 256) {
        ecdsa_detail::hasher<cvt_start_quark_t<decltype(streebog256)>> h{ as_start(streebog256) };
        h.input(kb.data(), kb.size());
        o = h.digest();
    } else {
        ecdsa_detail::hasher<cvt_start_quark_t<decltype(streebog512)>> h{ as_start(streebog512) };
        h.input(kb.data(), kb.size());
        o = h.digest();
    }
    wipe(kb.data(), kb.size());
    return o;
}

}

// the quarks: both hash the message (Streebog of the curve's size) as a stream
template <typename TagT>
struct gost_sign_qrk : cvt_qrk<void>
{
    cbyte_span_t key;
    gost_signature_format format;
    pubkey_random rng;
};

template <typename TagT>
struct gost_verify_qrk : cvt_qrk<void>
{
    cbyte_span_t key;
    cbyte_span_t signature;
    gost_signature_format format;
};

namespace gost_detail {

template <typename TagT>
class sign_impl
{
public:
    using curve_t = std::remove_cvref_t<decltype(TagT::template curve<>())>;
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit sign_impl(gost_sign_qrk<TagT> const& q)
        : h_{ hash_of<TagT>() }, d_{ private_scalar<TagT>(TagT::curve(), q.key) }, format_{ q.format }, rng_{ q.rng }
    {}

    ~sign_impl() { d_ = curve_t::elem::zero(); }

    size_t digest_length() const noexcept { return sig_.size(); }
    std::span<digest_word_type> digest_span() noexcept { return { sig_.data(), sig_.size() }; }
    void input(const void* data, size_t len) { h_.input(data, len); }
    void reset() { h_.reset(); }

    void finalize()
    {
        auto const& c = TagT::curve();
        const auto e = h_.digest();
        sig_ = encode_signature(c, sign_digest(c, d_, e, rng_), format_);
    }

private:
    ecdsa_detail::hasher<hash_qrk_t<TagT>> h_;
    typename curve_t::elem d_;
    gost_signature_format format_;
    pubkey_random rng_;
    std::vector<unsigned char> sig_;
};

template <typename TagT>
class verify_impl
{
public:
    using curve_t = std::remove_cvref_t<decltype(TagT::template curve<>())>;
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit verify_impl(gost_verify_qrk<TagT> const& q)
        : h_{ hash_of<TagT>() }, pub_{ public_point<TagT>(TagT::curve(), q.key) }
    {
        valid_ = decode_signature(TagT::curve(), q.signature, q.format, sig_);
    }

    size_t digest_length() const noexcept { return 0; }
    std::span<digest_word_type> digest_span() noexcept { return { dummy_, 0 }; }
    void input(const void* data, size_t len) { h_.input(data, len); }
    void reset() { h_.reset(); done_ = false; }

    // once per message (a pull may ask again for the empty output)
    void finalize()
    {
        if (done_) return;
        done_ = true;
        const auto e = h_.digest();
        if (!valid_ || !verify_digest(TagT::curve(), pub_, e, sig_)) throw signature_verification_failed("gost3410: signature verification failed");
    }

private:
    ecdsa_detail::hasher<hash_qrk_t<TagT>> h_;
    typename curve_t::affine pub_;
    signature<curve_t> sig_;
    bool valid_;
    bool done_ = false;
    unsigned char dummy_[1] = {};
};

}

template <IntegralBasedQuark<8> FromQuarkT, typename TagT>
struct cvt_resolver<FromQuarkT, gost_sign_qrk<TagT>>
{
    using type = digest_generic_pusher<gost_detail::sign_impl<TagT>>;
};

template <IntegralBasedQuark<8> FromQuarkT, typename TagT>
struct cvt_resolver<FromQuarkT, gost_verify_qrk<TagT>>
{
    using type = digest_generic_pusher<gost_detail::verify_impl<TagT>>;
};

}
