/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The public-key operations with the type known at run time (any_pubkey.hpp): every type of key_types() with its
// operations, through the run-time API and compared with the typed one; the message in pieces; the errors. The
// interop with OpenSSL is in test_any_pubkey_interop.cpp.
#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/pubkey/any_pubkey.hpp"

#include <set>
#include <string>
#include <string_view>
#include <vector>

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

using namespace std::literals::string_view_literals;

namespace {

using bytes = std::vector<unsigned char>;
using cspan = std::span<const unsigned char>;

#ifdef NDEBUG
constexpr bool optimized = true;
#else
constexpr bool optimized = false;
#endif

constexpr unsigned op(key_operation o) { return static_cast<unsigned>(o); }

bool needs_bigint(std::string_view a)
{
    return a == "rsa" || a == "dsa" || a == "dh" || a == "dhx" || (a.find("rsa") != std::string_view::npos);
}

// slow without optimization (or at all: RSA-3072 and 4096): not generated here
bool slow(std::string_view a)
{
    if (a.find("rsa3072") != std::string_view::npos || a.find("rsa4096") != std::string_view::npos) return true;
    if (optimized) return false;
    return (a != "rsa" && a.find("rsa") != std::string_view::npos) || (a.starts_with("slh-dsa") && a.ends_with('s'));
}

bool available(std::string_view a)
{
    return (DATAFORGE_ANY_KEY_BIGINT || !needs_bigint(a)) && !slow(a);
}

// a deterministic message of n bytes
bytes message(size_t n)
{
    bytes m(n);
    for (size_t i = 0; i < n; ++i) m[i] = static_cast<unsigned char>(i * 131 + (i >> 8) * 7 + 3);
    return m;
}

void feed(auto& s, cspan m, size_t piece)
{
    for (size_t pos = 0; pos < m.size(); pos += piece) s.update(m.subspan(pos, (std::min)(piece, m.size() - pos)));
}

bytes sign(key_info const& k, cspan m, signature_options const& o = {}, size_t piece = 4096)
{
    any_signer s = make_signer(k, o);
    feed(s, m, piece);
    return s.finish();
}

void verify(key_info const& k, cspan m, cspan sig, signature_options const& o = {}, size_t piece = 4096)
{
    any_verifier v = make_verifier(k, sig, o);
    feed(v, m, piece);
    v.finish();
}

// the verification fails with signature_verification_failed (at make_verifier or at finish)
void expect_mismatch(key_info const& k, cspan m, cspan sig, signature_options const& o = {})
{
    try {
        verify(k, m, sig, o);
        ADD_FAILURE() << k.algorithm << ": the signature verified";
    } catch (signature_verification_failed const& e) {
        EXPECT_TRUE(std::string_view{ e.what() }.ends_with("signature verification failed")) << e.what();
    } catch (std::exception const& e) {
        ADD_FAILURE() << k.algorithm << ": " << e.what();
    }
}

key_info public_only(key_info const& k)
{
    return read_public_key(public_key_to_der(k));
}

// X9.42 DH parameters (p, g, q of a DSA domain: q is not (p - 1) / 2, so the keys are "dhx")
bytes dhx_params()
{
#if DATAFORGE_ANY_KEY_BIGINT
    static const bytes params = [] {
        const key_info d = generate_private_key("dsa", { .bits = 1024, .qbits = 160 });
        ffc_detail::params_view v;
        EXPECT_TRUE(ffc_detail::parse_params_der(ffc_detail::kind::dsa, d.parameters, v));
        return ffc_detail::params_der(ffc_detail::kind::dhx, v);
    }();
    return params;
#else
    return {};
#endif
}

key_info generate(std::string_view a)
{
    key_generation_options o;
    if (a == "rsa") o.bits = optimized ? 2048 : 1024;
    if (a == "dsa") { o.bits = 1024; o.qbits = 160; }
    const bytes dhx = a == "dhx" ? dhx_params() : bytes{};
    if (a == "dhx") o.parameters = dhx;
    key_info k = generate_private_key(a, o);
    EXPECT_EQ(k.algorithm, a);
    return k;
}

// the schemes, formats and hashes of a type that signs (all hashes for P-256, RSA, DSA and ML-DSA; the default else)
std::vector<signature_options> signature_variants(std::string_view a)
{
    static const bytes ctx = { 'c', 't', 'x' };
    std::vector<signature_options> r;
    auto hashes = [&](std::span<const std::string_view> all) -> std::vector<std::string_view> {
        if (a == "p256" || a == "rsa" || a == "dsa" || a == "ml-dsa-44") return { all.begin(), all.end() };
        return { std::string_view{} };
    };
    const auto t = std::string_view{ a };
    if (t == "ed25519") {
        r.push_back({});
        r.push_back({ .scheme = "ctx", .context = ctx });
        r.push_back({ .scheme = "ph" });
        r.push_back({ .scheme = "ph", .context = ctx });
    } else if (t == "ed448") {
        r.push_back({});
        r.push_back({ .context = ctx });
        r.push_back({ .scheme = "ph", .context = ctx });
    } else if (t == "rsa") {
        for (auto h : hashes(signature_hashes(a))) {
            r.push_back({ .hash = h });
            r.push_back({ .hash = h, .scheme = "pss" });
        }
        r.push_back({ .scheme = "pss", .salt_length = 0, .deterministic = true });
        r.push_back({ .scheme = "pss", .salt_length = 7 });
    } else if (t == "sm2") {
        r.push_back({});
        r.push_back({ .format = "raw" });
        r.push_back({ .id = ctx });
    } else if (t.starts_with("gost")) {
        r.push_back({});
        r.push_back({ .format = "r_s" });
    } else if (t.starts_with("ml-dsa") || t.starts_with("slh-dsa")) {
        r.push_back({});
        r.push_back({ .context = ctx, .deterministic = true });
        for (auto h : hashes(signature_hashes(a, "hash"))) r.push_back({ .hash = h, .scheme = "hash", .context = ctx });
    } else if (t.starts_with("mldsa")) {
        r.push_back({});
        r.push_back({ .context = ctx, .deterministic = true });
    } else { // ECDSA, DSA
        for (auto h : hashes(signature_hashes(a))) {
            r.push_back({ .hash = h });
            r.push_back({ .hash = h, .format = "raw" });
        }
    }
    return r;
}

std::string describe(signature_options const& o)
{
    return "hash=" + std::string(o.hash) + " scheme=" + std::string(o.scheme) + " format=" + std::string(o.format) +
        " ctx=" + std::to_string(o.context.size()) + " det=" + std::to_string(o.deterministic);
}

// deterministic: the same signature every time
bool deterministic(std::string_view a, signature_options const& o)
{
    if (a.starts_with("gost") || a == "sm2") return false;
    if (a == "rsa") return o.scheme != "pss" || o.salt_length == 0;
    if (a.starts_with("ml-dsa") || a.starts_with("slh-dsa") || a.starts_with("mldsa")) {
        if (!o.deterministic) return false;
        return !(a.starts_with("mldsa") && (a.find("pss") != std::string_view::npos));
    }
    return true;
}

// ---- tests

void operations_test()
{
    EXPECT_EQ(key_operations("x25519"), op(key_operation::agree) | op(key_operation::encrypt) | op(key_operation::decrypt));
    EXPECT_EQ(key_operations("x448"), op(key_operation::agree));
    EXPECT_EQ(key_operations("ed25519"), op(key_operation::sign) | op(key_operation::verify));
    EXPECT_EQ(key_operations("p256"), op(key_operation::sign) | op(key_operation::verify) | op(key_operation::agree));
    EXPECT_EQ(key_operations("sm2"), op(key_operation::sign) | op(key_operation::verify) | op(key_operation::encrypt) | op(key_operation::decrypt));
    EXPECT_EQ(key_operations("gost2001a"), op(key_operation::sign) | op(key_operation::verify) | op(key_operation::agree));
    EXPECT_EQ(key_operations("ml-kem-768"), op(key_operation::encapsulate) | op(key_operation::decapsulate));
    EXPECT_EQ(key_operations("x-wing"), op(key_operation::encapsulate) | op(key_operation::decapsulate));
    EXPECT_EQ(key_operations("slh-dsa-shake-128f"), op(key_operation::sign) | op(key_operation::verify));
    EXPECT_EQ(key_operations("mldsa44-ed25519-sha512"), op(key_operation::sign) | op(key_operation::verify));
    EXPECT_EQ(key_operations("mlkem768-x25519-sha3-256"), op(key_operation::encapsulate) | op(key_operation::decapsulate));
#if DATAFORGE_ANY_KEY_BIGINT
    EXPECT_EQ(key_operations("rsa"), op(key_operation::sign) | op(key_operation::verify) | op(key_operation::encrypt) |
        op(key_operation::decrypt) | op(key_operation::encapsulate) | op(key_operation::decapsulate));
    EXPECT_EQ(key_operations("dsa"), op(key_operation::sign) | op(key_operation::verify));
    EXPECT_EQ(key_operations("dh"), op(key_operation::agree));
    EXPECT_EQ(key_operations("dhx"), op(key_operation::agree));
    EXPECT_EQ(key_operations("mldsa44-rsa2048-pss-sha256"), op(key_operation::sign) | op(key_operation::verify));
#else
    EXPECT_EQ(key_operations("rsa"), 0u);
    EXPECT_EQ(key_operations("dsa"), 0u);
    EXPECT_EQ(key_operations("mldsa44-rsa2048-pss-sha256"), 0u);
#endif
    for (auto const& t : key_types()) EXPECT_NO_THROW((void)key_operations(t.algorithm)) << t.algorithm;
    EXPECT_THROW_PREFIX((void)key_operations("p257"), "key format: an unknown key type (p257)");

    // the hashes
    EXPECT_EQ(default_signature_hash("p224"), "sha224");
    EXPECT_EQ(default_signature_hash("p256"), "sha256");
    EXPECT_EQ(default_signature_hash("brainpoolP384r1"), "sha384");
    EXPECT_EQ(default_signature_hash("p521"), "sha512");
    EXPECT_EQ(default_signature_hash("brainpoolP512r1"), "sha512");
    EXPECT_EQ(default_signature_hash("ml-dsa-65"), "sha512");
    EXPECT_EQ(default_signature_hash("slh-dsa-sha2-128f"), "sha256");
    EXPECT_EQ(default_signature_hash("slh-dsa-shake-192s"), "shake256");
    EXPECT_EQ(default_signature_hash("ed25519"), "");
    EXPECT_EQ(default_signature_hash("gost256a"), "");
    EXPECT_EQ(signature_hashes("p256").size(), 11u);
    EXPECT_TRUE(signature_hashes("ed25519").empty());
    EXPECT_TRUE(signature_hashes("ml-dsa-65").empty());
    EXPECT_EQ(signature_hashes("ml-dsa-65", "hash").size(), 12u);
    EXPECT_EQ(signature_hashes("ml-dsa-65", "hash").back(), "shake256");
    EXPECT_THROW_PREFIX((void)signature_hashes("ml-dsa-65", "pss"), "ml-dsa-65: an unknown signature scheme");
    EXPECT_THROW_PREFIX((void)signature_hashes("x25519"), "x25519: this key type does not sign");

    EXPECT_TRUE(signer_collects_message("ed25519"));
    EXPECT_TRUE(signer_collects_message("ed448", { .scheme = "ctx" }));
    EXPECT_FALSE(signer_collects_message("ed25519", { .scheme = "ph" }));
    EXPECT_TRUE(signer_collects_message("slh-dsa-shake-128f"));
    EXPECT_FALSE(signer_collects_message("slh-dsa-shake-128f", { .scheme = "hash" }));
    EXPECT_FALSE(signer_collects_message("ml-dsa-44"));
    EXPECT_FALSE(signer_collects_message("p256"));
    EXPECT_FALSE(signer_collects_message("mldsa44-ed25519-sha512"));
}

// the signature of every type that signs: every variant, with the private key and the public one, the message in
// pieces; a wrong message or signature
void signatures_test()
{
    const bytes msg = message(3000);
    for (auto const& t : key_types()) {
        const std::string_view a = t.algorithm;
        if (!(key_operations(a) & op(key_operation::sign)) || !available(a)) continue;
        SCOPED_TRACE(std::string(a));
        const key_info k = generate(a);
        const key_info p = public_only(k);
        auto variants = signature_variants(a);
        if (a.starts_with("slh-dsa") && a.ends_with('s')) variants.resize(2); // slow to sign: pure and deterministic only
        for (auto const& o : variants) {
            SCOPED_TRACE(describe(o));
            const bytes sig = sign(k, msg, o, 1000);
            verify(p, msg, sig, o, 333);
            verify(k, msg, sig, o);
            if (deterministic(a, o)) { EXPECT_EQ(sign(k, msg, o, 7), sig); }
            bytes bad = msg;
            bad[17] ^= 1;
            expect_mismatch(p, bad, sig, o);
            bytes bad_sig = sig;
            bad_sig[bad_sig.size() / 2] ^= 0x10;
            expect_mismatch(p, msg, bad_sig, o);
            expect_mismatch(p, msg, cspan{ sig }.first(sig.size() - 1), o);
            expect_mismatch(p, msg, {}, o);
        }
    }
}

// the run-time signatures are those of the typed API (or verify with it)
void typed_test()
{
    const bytes msg = message(1500);
    const bytes ctx = { 1, 2, 3 };
    {
        const key_info k = generate("p384");
        EXPECT_EQ(sign(k, msg), ecdsa_sign_message(ec_p384, k.private_key, msg, sha384));
        EXPECT_EQ(sign(k, msg, { .hash = "sha3-256", .format = "raw" }),
            ecdsa_sign_message(ec_p384, k.private_key, msg, sha3_256, ecdsa_signature_format::raw));
        EXPECT_TRUE(ecdsa_verify_message(ec_p384, k.public_key, msg, sign(k, msg, { .hash = "sha1" }), sha1));
    }
    {
        const key_info k = generate("ed25519");
        EXPECT_EQ(sign(k, msg), ed25519_sign_message(k.private_key, msg));
        EXPECT_EQ(sign(k, msg, { .scheme = "ph", .context = ctx }), ed25519_sign_message(k.private_key, msg, eddsa_variant::ph, ctx));
        EXPECT_EQ(sign(k, msg, { .scheme = "ctx", .context = ctx }), ed25519_sign_message(k.private_key, msg, eddsa_variant::ctx, ctx));
    }
    {
        const key_info k = generate("ed448");
        EXPECT_EQ(sign(k, msg, { .context = ctx }), ed448_sign_message(k.private_key, msg, eddsa_variant::pure, ctx));
        EXPECT_EQ(sign(k, msg, { .scheme = "ph" }), ed448_sign_message(k.private_key, msg, eddsa_variant::ph));
    }
    {
        const key_info k = generate("sm2");
        const cspan id = ctx;
        EXPECT_TRUE(sm2_verify_message(k.public_key, msg, sign(k, msg), sm2_default_id, sm2_signature_format::der));
        EXPECT_TRUE(sm2_verify_message(k.public_key, msg, sign(k, msg, { .format = "raw", .id = ctx }), id));
    }
    auto gost_check = [&](auto tag) {
        const key_info k = generate(decltype(tag)::name);
        EXPECT_TRUE(gost_verify_message(tag, k.public_key, msg, sign(k, msg)));
        EXPECT_TRUE(gost_verify_message(tag, k.public_key, msg, sign(k, msg, { .format = "r_s" }), gost_signature_format::r_s));
    };
    gost_check(gost_256_a);
    gost_check(gost_512_b);
    gost_check(gost2001_c);
    {
        const key_info k = generate("ml-dsa-44");
        EXPECT_EQ(sign(k, msg, { .context = ctx, .deterministic = true }),
            ml_dsa_sign_message(ml_dsa_44, k.private_key, msg, { ctx, true }));
        EXPECT_EQ(sign(k, msg, { .hash = "shake128", .scheme = "hash", .deterministic = true }),
            hash_ml_dsa_sign_message(ml_dsa_44, k.private_key, msg, shake_128(256), { {}, true }));
        EXPECT_TRUE(hash_ml_dsa_verify_message(ml_dsa_44, k.public_key, msg, sign(k, msg, { .scheme = "hash" }), sha512));
    }
    {
        const key_info k = generate("slh-dsa-shake-128f");
        EXPECT_EQ(sign(k, msg, { .deterministic = true }), slh_dsa_sign_message(slh_dsa_shake_128f, k.private_key, msg, { {}, true }));
        EXPECT_EQ(sign(k, msg, { .hash = "sha3-384", .scheme = "hash", .context = ctx, .deterministic = true }),
            hash_slh_dsa_sign_message(slh_dsa_shake_128f, k.private_key, msg, sha3_384, { ctx, true }));
    }
    {
        const key_info k = generate("mldsa44-ecdsa-p256-sha256");
        EXPECT_EQ(sign(k, msg, { .deterministic = true }),
            composite_sign_message(mldsa44_ecdsa_p256_sha256, k.private_key, msg, { {}, true }));
    }
#if DATAFORGE_ANY_KEY_BIGINT
    {
        const key_info k = generate("rsa");
        EXPECT_EQ(sign(k, msg, { .hash = "sha512" }), rsa_sign_message(k.private_key, msg, sha512));
        EXPECT_TRUE(rsa_verify_message(k.public_key, msg, sign(k, msg, { .scheme = "pss" }), sha256, { rsa_signature_scheme::pss }));
        EXPECT_TRUE(rsa_verify_message(k.public_key, msg, sign(k, msg, { .scheme = "pss", .salt_length = 5 }), sha256,
            { rsa_signature_scheme::pss, 5 }));
    }
    {
        const key_info k = generate("dsa");
        const dsa_params params = dsa_params_from_der(k.parameters);
        EXPECT_EQ(default_signature_hash(k), "sha1"); // q of 160 bits
        EXPECT_EQ(sign(k, msg), dsa_sign_message(params, k.private_key, msg, sha256));
        EXPECT_EQ(sign(k, msg, { .hash = "sha1", .format = "raw" }), dsa_sign_message(params, k.private_key, msg, sha1, dsa_signature_format::raw));
    }
#endif
}

// a message in pieces of 1, 7 and 64 KiB signs as the whole
void streaming_test()
{
    const bytes big = message(200000), small = message(10000);
    for (auto a : { "p256"sv, "ed25519"sv, "ed448"sv, "ml-dsa-65"sv, "slh-dsa-sha2-128f"sv, "mldsa65-ed25519-sha512"sv, "gost512a"sv, "sm2"sv
#if DATAFORGE_ANY_KEY_BIGINT
        , "rsa"sv, "dsa"sv
#endif
        }) {
        SCOPED_TRACE(std::string(a));
        const key_info k = generate(a);
        const key_info p = public_only(k);
        signature_options o;
        o.deterministic = a.starts_with("ml") || a.starts_with("slh");
        const bool det = deterministic(a, o);
        const bytes whole = sign(k, big, o, big.size());
        for (size_t piece : { size_t(7), size_t(65536) }) {
            const bytes s = sign(k, big, o, piece);
            if (det) { EXPECT_EQ(s, whole) << piece; }
            verify(p, big, s, o, piece);
        }
        const bytes s1 = sign(k, small, o, 1);
        if (det) { EXPECT_EQ(s1, sign(k, small, o, small.size())); }
        verify(p, small, s1, o, 1);
        verify(p, big, whole, o, 1);
    }
}

void signature_errors_test()
{
    const bytes msg = message(100);
    const key_info ed = generate("ed25519"), ec = generate("p256"), x = generate("x25519");
    const key_info ed_pub = public_only(ed);
    const bytes ctx(256, 1);
    EXPECT_THROW_PREFIX((void)make_signer(x), "x25519: this key type does not sign");
    EXPECT_THROW_PREFIX((void)make_verifier(x, msg), "x25519: this key type does not verify signatures");
    EXPECT_THROW_PREFIX((void)make_signer(ed_pub), "ed25519: a private key is needed to sign");
    EXPECT_THROW_PREFIX((void)make_signer(ed, { .hash = "sha256" }), "ed25519: the hash of this signature is fixed");
    EXPECT_THROW_PREFIX((void)make_signer(ed, { .scheme = "pss" }), "ed25519: an unknown signature scheme");
    EXPECT_THROW_PREFIX((void)make_signer(ed, { .context = ctx }), "ed25519: the context is longer than 255 bytes");
    EXPECT_THROW_PREFIX((void)make_signer(ed, { .context = msg }), "ed25519: a context needs the scheme ctx or ph");
    EXPECT_THROW_PREFIX((void)make_verifier(ed, msg, { .context = msg }), "ed25519: a context needs the scheme ctx or ph");
    EXPECT_THROW_PREFIX((void)make_signer(ec, { .hash = "md5" }), "p256: the hash md5 is not one of this signature");
    EXPECT_THROW_PREFIX((void)make_signer(ec, { .hash = "shake128" }), "p256: the hash shake128 is not one of this signature");
    EXPECT_THROW_PREFIX((void)make_signer(ec, { .format = "p1363" }), "p256: an unknown signature format");
    EXPECT_THROW_PREFIX((void)make_signer(ec, { .context = msg }), "p256: the signature takes no context");
    EXPECT_THROW_PREFIX((void)make_signer(ec, { .id = msg }), "p256: only SM2 takes a user ID");
    EXPECT_THROW_PREFIX((void)make_signer(ec, { .salt_length = 3 }), "p256: only PSS takes a salt length");
    EXPECT_THROW_PREFIX((void)make_signer(ed, { .format = "der" }), "ed25519: the key type has no signature formats");
    EXPECT_THROW_PREFIX((void)make_signer(generate("sm2"), { .deterministic = true }), "sm2: the signature is randomized");
    EXPECT_THROW_PREFIX((void)make_signer(generate("ml-dsa-44"), { .hash = "sha1", .scheme = "hash" }),
        "ml-dsa-44: the hash sha1 is not one of this signature");

    // a broken key: invalid_argument, not a failed verification
    key_info broken = public_only(ec);
    broken.public_key[10] ^= 1;
    EXPECT_THROW((void)make_verifier(broken, sign(ec, msg)), std::invalid_argument);
    try {
        (void)make_verifier(broken, sign(ec, msg));
    } catch (signature_verification_failed const&) {
        ADD_FAILURE() << "a broken key reported as a failed verification";
    } catch (...) {}
    key_info short_key = ed;
    short_key.private_key.pop_back();
    EXPECT_THROW((void)make_signer(short_key), std::invalid_argument);

    // a failed verification is a runtime_error, not an invalid_argument
    const bytes sig = sign(ed, msg);
    any_verifier v = make_verifier(ed_pub, sig);
    v.update(cspan{ msg }.first(10));
    try {
        v.finish();
        ADD_FAILURE();
    } catch (std::invalid_argument const&) {
        ADD_FAILURE() << "an invalid_argument";
    } catch (std::runtime_error const& e) {
        EXPECT_EQ(std::string_view{ e.what() }, "ed25519: signature verification failed");
        EXPECT_NE(dynamic_cast<signature_verification_failed const*>(&e), nullptr);
    }
    // the typed verifications throw it too
    EXPECT_THROW((void)push_chunked(int8 | ed25519_verify(ed.public_key, sig), cspan{ msg }.first(5), 1), signature_verification_failed);
    EXPECT_THROW((void)push_chunked(int8 | ecdsa_verify(ec_p256, ec.public_key, sig, sha256), msg, 7), signature_verification_failed);

    // a signer or verifier is used once
    any_signer s = make_signer(ed);
    s.update(msg);
    (void)s.finish();
    EXPECT_THROW(s.update(msg), std::logic_error);
    EXPECT_THROW((void)s.finish(), std::logic_error);
    EXPECT_THROW(any_verifier{}.finish(), std::logic_error);
}

void encryption_test()
{
    const bytes msg = message(40), label = { 'L' };
    {
        const key_info k = generate("sm2"), p = public_only(k);
        for (auto f : { ""sv, "c1c3c2"sv, "c1c2c3"sv, "der"sv }) {
            SCOPED_TRACE(std::string(f));
            const bytes c = public_encrypt(p, msg, { .scheme = f });
            EXPECT_EQ(private_decrypt(k, c, { .scheme = f }), msg);
            const auto tf = f == "c1c2c3" ? sm2_ciphertext_format::c1c2c3 : f == "der" ? sm2_ciphertext_format::der : sm2_ciphertext_format::c1c3c2;
            EXPECT_EQ(sm2_decrypt_message(k.private_key, c, tf), msg);
            EXPECT_EQ(private_decrypt(k, sm2_encrypt_message(k.public_key, msg, tf), { .scheme = f }), msg);
        }
        EXPECT_EQ(max_plaintext_size(p), SIZE_MAX);
        EXPECT_THROW_PREFIX((void)public_encrypt(p, msg, { .scheme = "oaep" }), "sm2: an unknown ciphertext format");
        EXPECT_THROW_PREFIX((void)public_encrypt(p, msg, { .hash = "sha256" }), "sm2: only OAEP takes a hash and a label");
        EXPECT_THROW_PREFIX((void)private_decrypt(p, msg), "sm2: a private key is needed to decrypt");
    }
    {
        const key_info k = generate("x25519"), p = public_only(k);
        const bytes c = public_encrypt(p, msg);
        EXPECT_EQ(c.size(), msg.size() + 48);
        EXPECT_EQ(private_decrypt(k, c, { .scheme = "sealed-box" }), msg);
        EXPECT_EQ(crypto_box_seal_open(c, k.public_key, k.private_key), msg);
        bytes bad = c;
        bad.back() ^= 1;
        EXPECT_THROW((void)private_decrypt(k, bad), std::runtime_error);
    }
    EXPECT_THROW_PREFIX((void)public_encrypt(generate("p256"), msg), "p256: this key type does not encrypt");
    EXPECT_THROW_PREFIX((void)private_decrypt(generate("ml-kem-512"), msg), "ml-kem-512: this key type does not decrypt");
#if DATAFORGE_ANY_KEY_BIGINT
    const key_info k = generate("rsa"), p = public_only(k);
    const size_t n = (rsa_key_bits(k.public_key) + 7) / 8;
    struct variant { encryption_options o; size_t overhead; };
    const variant vs[] = {
        { {}, 66 },
        { { .scheme = "oaep", .hash = "sha1" }, 42 },
        { { .hash = "sha384", .mgf1_hash = "sha1", .label = label }, 98 },
        { { .hash = "sha3-256", .label = label }, 66 },
        { { .scheme = "pkcs1" }, 11 },
    };
    for (auto const& v : vs) {
        SCOPED_TRACE(std::string(v.o.scheme) + " " + std::string(v.o.hash) + " " + std::string(v.o.mgf1_hash));
        const size_t max = max_plaintext_size(p, v.o);
        EXPECT_EQ(max, n - v.overhead);
        const bytes m = message(max);
        const bytes c = public_encrypt(p, m, v.o);
        EXPECT_EQ(c.size(), n);
        EXPECT_EQ(private_decrypt(k, c, v.o), m);
        bytes longer = message(max + 1);
        EXPECT_THROW((void)public_encrypt(p, longer, v.o), std::invalid_argument);
    }
    // the typed API
    EXPECT_EQ(rsa_decrypt(k.private_key, public_encrypt(p, msg, { .hash = "sha384", .mgf1_hash = "sha1", .label = label }),
        rsa_oaep(sha384, sha1, label)), msg);
    EXPECT_EQ(private_decrypt(k, rsa_encrypt(k.public_key, msg, rsa_oaep(sha256)), {}), msg);
    EXPECT_EQ(private_decrypt(k, rsa_encrypt(k.public_key, msg, rsa_pkcs1_v15_encryption), { .scheme = "pkcs1" }), msg);
    // a wrong label or hash: a decryption error
    const bytes c = public_encrypt(p, msg, { .label = label });
    EXPECT_THROW_PREFIX((void)private_decrypt(k, c), "rsa: decryption error");
    EXPECT_THROW_PREFIX((void)private_decrypt(k, c, { .hash = "sha1", .label = label }), "rsa: decryption error");
    EXPECT_THROW_PREFIX((void)public_encrypt(p, msg, { .hash = "md5" }), "rsa: the hash md5 is not one of OAEP");
    EXPECT_THROW_PREFIX((void)public_encrypt(p, msg, { .scheme = "pkcs1", .label = label }), "rsa: only OAEP takes a hash and a label");
    EXPECT_THROW_PREFIX((void)public_encrypt(p, msg, { .scheme = "pss" }), "rsa: an unknown encryption scheme");
#endif
}

void agreement_test()
{
    const bytes ukm = { 1, 2, 3, 4, 5, 6, 7, 8 };
    std::vector<std::string_view> types = { "x25519", "x448", "p224", "p256", "p521", "secp256k1", "brainpoolP256r1",
        "gost256test", "gost256a", "gost512c", "gost2001a" };
#if DATAFORGE_ANY_KEY_BIGINT
    types.push_back("dh");
    types.push_back("dhx");
#endif
    for (auto a : types) {
        SCOPED_TRACE(std::string(a));
        const key_info k1 = generate(a), k2 = generate(a);
        const bool gost_type = a.starts_with("gost");
        const agreement_options o = gost_type ? agreement_options{ ukm } : agreement_options{};
        const bytes z = agree(k1, public_only(k2), o);
        EXPECT_FALSE(z.empty());
        EXPECT_EQ(agree(k2, public_only(k1), o), z);
        EXPECT_EQ(agree(k2, k1, o), z); // the peer as a private key
        if (gost_type) {
            if (a != "gost2001a") {
                const bytes z512 = agree(k1, k2, { ukm, "vko512" });
                EXPECT_EQ(z512.size(), 64u);
                EXPECT_EQ(agree(k2, k1, { ukm, "vko512" }), z512);
            } else {
                EXPECT_THROW((void)agree(k1, k2, { ukm, "vko512" }), std::invalid_argument);
            }
            EXPECT_NE(agree(k1, k2, { { ukm.data(), 4 } }), z);
            EXPECT_THROW_PREFIX((void)agree(k1, k2, { ukm, "vko1024" }), std::string(a) + ": an unknown VKO variant");
        } else {
            EXPECT_THROW_PREFIX((void)agree(k1, k2, { ukm }), std::string(a) + ": only GOST VKO takes a UKM and a variant");
        }
        EXPECT_THROW_PREFIX((void)agree(public_only(k1), k2), std::string(a) + ": a private key is needed to agree on a key");
    }
    // the typed API
    const key_info e1 = generate("p384"), e2 = generate("p384");
    EXPECT_EQ(agree(e1, e2), ecdh(ec_p384, e1.private_key, e2.public_key));
    const key_info g1 = generate("gost512a"), g2 = generate("gost512a");
    EXPECT_EQ(agree(g1, g2, { ukm, "vko512" }), gost_vko(gost_512_a, g1.private_key, g2.public_key, ukm, 512));
    const key_info x1 = generate("x448"), x2 = generate("x448");
    const auto xz = x448(x1.private_key, x2.public_key);
    EXPECT_EQ(agree(x1, x2), bytes(xz.begin(), xz.end()));

    EXPECT_THROW_PREFIX((void)agree(generate("sm2"), generate("sm2")), "sm2: SM2 keys take the SM2 key exchange");
    EXPECT_THROW_PREFIX((void)agree(e1, generate("p256")), "p384: the peer key is of another type (p256)");
    EXPECT_THROW_PREFIX((void)agree(generate("ed25519"), generate("ed25519")), "ed25519: this key type does not agree on keys");
#if DATAFORGE_ANY_KEY_BIGINT
    const key_info d1 = generate("dh"), d2 = generate("dh"), d3 = generate_private_key("dh", { .group = "ffdhe3072" });
    EXPECT_THROW_PREFIX((void)agree(d1, d3), "dh: the peer key has other domain parameters");
    EXPECT_THROW_PREFIX((void)agree(d1, e1), "dh: the peer key is of another type (p384)");
    EXPECT_EQ(agree(d1, d2), dh_shared_secret(dh_params_from_der(d1.parameters), d1.private_key, d2.public_key));
    const key_info h1 = generate("dhx"), h2 = generate("dhx");
    EXPECT_THROW_PREFIX((void)agree(d1, h1), "dh: the peer key has other domain parameters");
    EXPECT_THROW_PREFIX((void)agree(h1, generate("dsa")), "dhx: the peer key is of another type (dsa)");
    EXPECT_EQ(agree(h1, h2), dh_shared_secret(dh_params_from_der(h1.parameters, true), h1.private_key, h2.public_key));
    // the peer as a private key without its public key (as PKCS#8 of OpenSSL): computed
    const key_info h2_read = read_private_key(private_key_to_der(h2));
    EXPECT_TRUE(h2_read.public_key.empty());
    EXPECT_EQ(agree(h1, h2_read), agree(h2, h1));
#endif
}

void kem_test()
{
    for (auto const& t : key_types()) {
        const std::string_view a = t.algorithm;
        if (!(key_operations(a) & op(key_operation::encapsulate)) || !available(a)) continue;
        SCOPED_TRACE(std::string(a));
        const key_info k = generate(a), p = public_only(k);
        const kem_result r = encapsulate(p);
        EXPECT_EQ(r.secret.size(), 32u);
        EXPECT_EQ(r.ciphertext.size(), kem_ciphertext_size(p));
        EXPECT_EQ(kem_ciphertext_size(k), kem_ciphertext_size(p));
        EXPECT_EQ(decapsulate(k, r.ciphertext), r.secret);
        const kem_result r2 = encapsulate(k); // a private key: its public key
        EXPECT_EQ(decapsulate(k, r2.ciphertext), r2.secret);
        EXPECT_NE(r2.secret, r.secret);
        EXPECT_THROW_PREFIX((void)decapsulate(p, r.ciphertext), std::string(a) + ": a private key is needed to decapsulate");
        if (a != "rsa") { EXPECT_THROW_PREFIX((void)encapsulate(p, { .hash = "sha256" }), std::string(a) + ": only RSA-KEM takes a hash and a key length"); }
    }
    // the typed API
    const key_info m = generate("ml-kem-768");
    const kem_result r = encapsulate(m);
    EXPECT_EQ(ml_kem_decapsulate(ml_kem_768, m.private_key, r.ciphertext), r.secret);
    const key_info xw = generate("x-wing");
    EXPECT_EQ(decapsulate(xw, xwing_encapsulate(xw.public_key).ciphertext).size(), 32u);
    const key_info c = generate("mlkem768-x25519-sha3-256");
    const auto ce = composite_kem_encapsulate(mlkem768_x25519_sha3_256, c.public_key);
    EXPECT_EQ(decapsulate(c, ce.ciphertext), ce.shared_secret);
    EXPECT_THROW_PREFIX((void)encapsulate(generate("p256")), "p256: this key type does not encapsulate keys");
#if DATAFORGE_ANY_KEY_BIGINT
    const key_info k = generate("rsa");
    const kem_result rr = encapsulate(k, { .hash = "sha384", .key_length = 16 });
    EXPECT_EQ(rr.secret.size(), 16u);
    EXPECT_EQ(rsa_kem_decapsulate(k.private_key, rr.ciphertext, sha384, 16), rr.secret);
    EXPECT_EQ(decapsulate(k, rr.ciphertext, { .hash = "sha384", .key_length = 16 }), rr.secret);
    EXPECT_NE(decapsulate(k, rr.ciphertext, { .key_length = 16 }), rr.secret);
    const auto te = rsa_kem_encapsulate(k.public_key, sha256, 32);
    EXPECT_EQ(decapsulate(k, te.ciphertext), te.shared_secret);
    EXPECT_THROW_PREFIX((void)encapsulate(k, { .hash = "shake128" }), "rsa: the hash shake128 is not one of RSA-KEM");
#endif
}

void rsa_slh_progress_test()
{
    const bytes msg = message(100);
    {
        const key_info k = generate("slh-dsa-shake-128f");
        uint64_t calls = 0, last = 0, total = 0;
        signature_options o{ .progress = [&](uint64_t d, uint64_t t) { ++calls; last = d; total = t; return true; } };
        verify(k, msg, sign(k, msg, o));
        EXPECT_GT(calls, 0u);
        EXPECT_EQ(last, total);
        o.progress = [](uint64_t, uint64_t) { return false; };
        any_signer s = make_signer(k, o);
        s.update(msg);
        EXPECT_THROW((void)s.finish(), operation_cancelled);
        o.scheme = "hash";
        EXPECT_THROW((void)sign(k, msg, o), operation_cancelled);
    }
#if DATAFORGE_ANY_KEY_BIGINT
    const key_info k = generate("rsa");
    std::vector<uint64_t> steps;
    auto record = [&](uint64_t d, uint64_t t) { EXPECT_EQ(t, 3u); steps.push_back(d); return true; };
    verify(k, msg, sign(k, msg, { .progress = record }));
    EXPECT_EQ(steps, (std::vector<uint64_t>{ 1, 2, 3 }));
    steps.clear();
    EXPECT_EQ(private_decrypt(k, public_encrypt(k, msg), { .progress = record }), msg);
    EXPECT_EQ(steps, (std::vector<uint64_t>{ 1, 2, 3 }));
    steps.clear();
    const kem_result r = encapsulate(k);
    EXPECT_EQ(decapsulate(k, r.ciphertext, { .progress = record }), r.secret);
    EXPECT_EQ(steps.size(), 3u);
    auto cancel_at_2 = [](uint64_t d, uint64_t) { return d < 2; };
    EXPECT_THROW((void)sign(k, msg, { .progress = cancel_at_2 }), operation_cancelled);
    EXPECT_THROW((void)private_decrypt(k, public_encrypt(k, msg, { .scheme = "pkcs1" }), { .scheme = "pkcs1", .progress = cancel_at_2 }),
        operation_cancelled);
    if (optimized) {
        const key_info c = generate("mldsa44-rsa2048-pss-sha256");
        steps.clear();
        verify(c, msg, sign(c, msg, { .progress = record }));
        EXPECT_EQ(steps.size(), 3u);
        const key_info ck = generate("mlkem768-rsa2048-sha3-256");
        const kem_result cr = encapsulate(ck);
        steps.clear();
        EXPECT_EQ(decapsulate(ck, cr.ciphertext, { .progress = record }), cr.secret);
        EXPECT_EQ(steps.size(), 3u);
    }
#endif
}

}

TEST(any_pubkey, operations) { operations_test(); }
TEST(any_pubkey, signatures) { signatures_test(); }
TEST(any_pubkey, typed) { typed_test(); }
TEST(any_pubkey, streaming) { streaming_test(); }
TEST(any_pubkey, signature_errors) { signature_errors_test(); }
TEST(any_pubkey, encryption) { encryption_test(); }
TEST(any_pubkey, agreement) { agreement_test(); }
TEST(any_pubkey, kem) { kem_test(); }
TEST(any_pubkey, progress) { rsa_slh_progress_test(); }

}

#endif
