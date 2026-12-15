/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/

// The progress callbacks of the long operations (public key, PBKDF2, scrypt, Argon2, the encrypted keys): the same
// results with and without a callback, the cancellation (operation_cancelled), a foreign exception of the callback,
// the calls themselves.

#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/pubkey/slh_dsa.hpp"
#include "dataforge/pubkey/composite.hpp"
#include "dataforge/pubkey/curve25519.hpp"
#include "dataforge/pubkey/encrypted_key.hpp"
#include "dataforge/hashes/argon2.hpp"
#include "dataforge/hashes/kdf.hpp"
#include "dataforge/hashes/scrypt.hpp"
#include "dataforge/hashes/sha2.hpp"

#if __has_include(<numetron/modular.hpp>) && (defined(_MSVC_LANG) ? _MSVC_LANG : __cplusplus) > 202002L
#   define DATAFORGE_TEST_PROGRESS_BIGINT 1
#   include "dataforge/pubkey/dsa.hpp"
#   include "dataforge/pubkey/rsa.hpp"
#else
#   define DATAFORGE_TEST_PROGRESS_BIGINT 0
#endif

#include <cstdint>
#include <exception>
#include <memory>
#include <string_view>
#include <random>
#include <utility>
#include <vector>

namespace dataforge {

namespace {

// a deterministic pubkey_random: the same seed, the same bytes
pubkey_random seeded_rng(uint32_t seed)
{
    auto g = std::make_shared<std::mt19937>(seed);
    return [g](unsigned char* p, size_t n) { for (size_t i = 0; i < n; ++i) p[i] = static_cast<unsigned char>((*g)()); };
}

// derived from std::exception: no catch (std::exception const&) of the library may turn it into an error of its own
struct foreign_cancel : std::exception
{
    const char* what() const noexcept override { return "foreign cancel"; }
};

// records the calls; cancels (returns false) or throws foreign_cancel at the call number stop_at
struct recorder
{
    std::vector<std::pair<uint64_t, uint64_t>> calls;
    size_t stop_at = 0;
    bool foreign = false;

    progress_callback callback()
    {
        return [this](uint64_t done, uint64_t total) {
            calls.emplace_back(done, total);
            if (stop_at && calls.size() == stop_at) {
                if (foreign) throw foreign_cancel{};
                return false;
            }
            return true;
        };
    }
};

// the calls of a known total: done grows, ends at total
void expect_monotonic(recorder const& r, uint64_t total)
{
    ASSERT_FALSE(r.calls.empty());
    uint64_t last = 0;
    for (auto const& [done, t] : r.calls) {
        EXPECT_EQ(t, total);
        EXPECT_GT(done, last);
        last = done;
    }
    EXPECT_EQ(r.calls.back().first, total);
    EXPECT_LE(r.calls.size(), 1025u);
}

// the cancellation at the third call, and a foreign exception of the callback
template <typename F>
void expect_cancel(F&& op)
{
    recorder c;
    c.stop_at = 3;
    EXPECT_THROW(op(c.callback()), operation_cancelled);
    EXPECT_EQ(c.calls.size(), 3u);
    recorder f;
    f.stop_at = 3;
    f.foreign = true;
    EXPECT_THROW(op(f.callback()), foreign_cancel);
    EXPECT_EQ(f.calls.size(), 3u);
}

template <typename TagT>
void slh_progress(TagT const& tag)
{
    using P = slh_dsa_detail::slh<TagT>;
    const auto plain = slh_dsa_generate_private_key(tag, seeded_rng(5));
    recorder r;
    const auto priv = slh_dsa_generate_private_key(tag, seeded_rng(5), r.callback());
    EXPECT_EQ(priv, plain) << TagT::name;
    expect_monotonic(r, P::keygen_units);

    recorder rc;
    EXPECT_TRUE(slh_dsa_check_private_key(tag, priv, rc.callback()));
    expect_monotonic(rc, P::keygen_units);

    const auto msg = "the progress of a signature"_bs;
    slh_dsa_options o;
    o.deterministic = true;
    const auto sig0 = slh_dsa_sign_message(tag, priv, msg, o);
    recorder rs;
    o.progress = rs.callback();
    EXPECT_EQ(slh_dsa_sign_message(tag, priv, msg, o), sig0) << TagT::name;
    expect_monotonic(rs, P::sign_units);

    // the sign quark calls it in finish()
    recorder rq;
    o.progress = rq.callback();
    std::vector<unsigned char> sig;
    quark_push_iterator it{ int8 | slh_dsa_sign(tag, priv, o), std::back_inserter(sig) };
    it << msg;
    EXPECT_TRUE(rq.calls.empty());
    it.finish();
    EXPECT_EQ(sig, sig0);
    expect_monotonic(rq, P::sign_units);
    EXPECT_TRUE(slh_dsa_verify_message(tag, slh_dsa_public_key(tag, priv), msg, sig));

    expect_cancel([&](progress_callback cb) { (void)slh_dsa_generate_private_key(tag, seeded_rng(5), cb); });
    expect_cancel([&](progress_callback cb) {
        slh_dsa_options oc;
        oc.progress = std::move(cb);
        (void)slh_dsa_sign_message(tag, priv, msg, oc);
    });
    expect_cancel([&](progress_callback cb) {
        slh_dsa_options oc;
        oc.progress = std::move(cb);
        std::vector<unsigned char> s;
        (quark_push_iterator{ int8 | slh_dsa_sign(tag, priv, oc), std::back_inserter(s) } << msg).finish();
    });
}

}

// a KDF function: the same key with and without a callback, done to total, the cancellation
template <typename F>
void kdf_progress(F&& derive, uint64_t total)
{
    const auto plain = derive(progress_callback{});
    recorder r;
    EXPECT_EQ(derive(r.callback()), plain);
    expect_monotonic(r, total);
    expect_cancel([&](progress_callback cb) { (void)derive(cb); });
}

void kdf_tests()
{
    using namespace std::literals::string_view_literals;
    const auto pw = "password"_bs;
    const auto salt = "saltsaltsaltsalt"_bs;

    // PBKDF2: a step per iteration, 2 blocks of SHA-256
    kdf_progress([&](progress_callback cb) { return pbkdf2(sha256, pw, salt, 2000, 64, cb); }, 2 * 2000);
    // scrypt: a step per BlockMix, 2 N p
    kdf_progress([&](progress_callback cb) { return scrypt(pw, salt, 1024, 8, 2, 32, cb); }, 2 * 1024 * 2);
    // Argon2: a step per block, passes * blocks (256 KiB: 256 blocks)
    kdf_progress([&](progress_callback cb) { return argon2id(pw, salt, 2, 256, 2, 32, {}, {}, cb); }, 2 * 256);
    kdf_progress([&](progress_callback cb) { return argon2i(pw, salt, 1, 64, 1, 32, {}, {}, cb); }, 64);
    kdf_progress([&](progress_callback cb) { return argon2d(argon2_version::v10, pw, salt, 1, 64, 1, 32, {}, {}, cb); }, 64);

    // the quarks: the callback is called in finish()
    {
        auto run = [&](auto chain) {
            std::vector<unsigned char> out;
            quark_push_iterator it{ std::move(chain), std::back_inserter(out) };
            it << pw;
            it.finish();
            return out;
        };
        recorder r1, r2, r3;
        EXPECT_EQ(run(int8 | pbkdf2(sha256, salt, 2000, 64, r1.callback())), pbkdf2(sha256, pw, salt, 2000, 64));
        expect_monotonic(r1, 2 * 2000);
        EXPECT_EQ(run(int8 | scrypt(salt, 1024, 8, 2, 32, r2.callback())), scrypt(pw, salt, 1024, 8, 2, 32));
        expect_monotonic(r2, 2 * 1024 * 2);
        EXPECT_EQ(run(int8 | argon2id(salt, 2, 256, 2, 32, {}, {}, r3.callback())), argon2id(pw, salt, 2, 256, 2, 32));
        expect_monotonic(r3, 2 * 256);
        expect_cancel([&](progress_callback cb) { (void)run(int8 | pbkdf2(sha256, salt, 2000, 64, cb)); });
    }

    // the encrypted keys: pbes2_options::progress when writing, pbes2_limits::progress when reading
    const auto plain = private_key_to_der(ed25519_key, ed25519_generate_private_key(seeded_rng(7)));
    auto scheme = [&](pbes2_options o, uint64_t total, const char* name) {
        SCOPED_TRACE(name);
        o.rng = seeded_rng(8);
        const auto enc0 = encrypt_private_key(plain, "pw"sv, o);
        recorder w;
        o.rng = seeded_rng(8);
        o.progress = w.callback();
        const auto enc = encrypt_private_key(plain, "pw"sv, o);
        EXPECT_EQ(enc, enc0);
        expect_monotonic(w, total);
        recorder r;
        pbes2_limits l;
        l.progress = r.callback();
        EXPECT_EQ(decrypt_private_key(enc, "pw"sv, l), plain);
        expect_monotonic(r, total);
        // the cancellation of a read is not "wrong password"; nor is a foreign exception derived from std::exception
        expect_cancel([&](progress_callback cb) {
            pbes2_limits lc;
            lc.progress = std::move(cb);
            (void)decrypt_private_key(enc, "pw"sv, lc);
        });
        expect_cancel([&](progress_callback cb) {
            pbes2_options oc = o;
            oc.progress = std::move(cb);
            (void)encrypt_private_key(plain, "pw"sv, oc);
        });
    };
    pbes2_options o;
    o.iterations = 1000;
    scheme(o, 1000, "PBKDF2-HMAC-SHA256, AES-256-CBC: one block");
    o.prf = pbes2_prf::hmac_sha1;
    scheme(o, 2 * 1000, "PBKDF2-HMAC-SHA1, AES-256-CBC: two blocks");
    pbes2_options os;
    os.kdf = pbes2_kdf::scrypt;
    os.scrypt_n = 1024;
    os.scrypt_r = 8;
    os.scrypt_p = 1;
    scheme(os, 2 * 1024, "scrypt");
    pbes2_options ol;
    ol.iterations = 500;
    ol.legacy = pbe_legacy::sha1_3des;
    scheme(ol, 3 * 500, "PKCS#12 3DES: two blocks of the key, one of the IV");
    ol.legacy = pbe_legacy::sha1_rc4_128;
    scheme(ol, 500, "PKCS#12 RC4: no IV");
    ol.legacy = pbe_legacy::md5_des;
    scheme(ol, 500, "PBES1");
}

void progress_test()
{
    kdf_tests();

    slh_progress(slh_dsa_shake_128f);
    slh_progress(slh_dsa_sha2_128f);

#if DATAFORGE_TEST_PROGRESS_BIGINT
    // DSA: the same parameters from the same random bytes; a call per candidate and per Miller-Rabin round
    {
        const auto plain = dsa_generate_params(1024, 160, seeded_rng(1));
        recorder r;
        const auto params = dsa_generate_params(1024, 160, seeded_rng(1), r.callback());
        EXPECT_EQ(params.p, plain.p);
        EXPECT_EQ(params.q, plain.q);
        EXPECT_EQ(params.g, plain.g);
        ASSERT_GE(r.calls.size(), 129u); // at least the 64 rounds of q and of p
        for (size_t i = 0; i < r.calls.size(); ++i) EXPECT_EQ(r.calls[i], std::make_pair(uint64_t{ i + 1 }, uint64_t{ 0 }));
        expect_cancel([](progress_callback cb) { (void)dsa_generate_params(1024, 160, seeded_rng(1), cb); });
    }
    // RSA
    {
        const auto plain = rsa_generate_private_key(1024, seeded_rng(2));
        recorder r;
        EXPECT_EQ(rsa_generate_private_key(1024, seeded_rng(2), 65537, r.callback()), plain);
        ASSERT_GE(r.calls.size(), 16u); // at least a candidate and the 7 rounds for p and for q
        for (size_t i = 0; i < r.calls.size(); ++i) EXPECT_EQ(r.calls[i], std::make_pair(uint64_t{ i + 1 }, uint64_t{ 0 }));
        expect_cancel([](progress_callback cb) { (void)rsa_generate_private_key(1024, seeded_rng(2), 65537, cb); });
    }
#endif
#if DATAFORGE_COMPOSITE_RSA
    // the composite keys with RSA: the RSA part reports (the two whole 2048-bit key generations in a release build only)
    {
#ifdef NDEBUG
        const auto plain = composite_generate_private_key(mldsa44_rsa2048_pss_sha256, seeded_rng(3));
        recorder r;
        EXPECT_EQ(composite_generate_private_key(mldsa44_rsa2048_pss_sha256, seeded_rng(3), r.callback()), plain);
        EXPECT_FALSE(r.calls.empty());
#endif
        expect_cancel([](progress_callback cb) { (void)composite_generate_private_key(mlkem768_rsa2048_sha3_256, seeded_rng(4), cb); });
    }
#endif
    // the other composites do not call it
    {
        recorder r;
        const auto k = composite_generate_private_key(mldsa44_ecdsa_p256_sha256, seeded_rng(6), r.callback());
        EXPECT_EQ(k, composite_generate_private_key(mldsa44_ecdsa_p256_sha256, seeded_rng(6)));
        EXPECT_TRUE(r.calls.empty());
    }
}

}
