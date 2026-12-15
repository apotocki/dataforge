/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The run-time public-key operations (any_pubkey.hpp) against other tools: the signatures, ciphertexts, shared
// secrets and encapsulations of OpenSSL 3.5 (any_pubkey_openssl.inc) and of gost-engine 3.0.2 (any_pubkey_gost_engine.inc),
// read with read_private_key / read_public_key from their PEM. The message is the 1000 bytes
// (i * 131 + (i >> 8) * 7 + 3) mod 256; the plaintext its first 32 bytes; the context and the SM2 ID "context", the
// OAEP label "label". Made by:
//     openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 (ED25519, RSA, SM2, ML-DSA-44, SLH-DSA-SHA2-128f, ...)
//     openssl dgst -sha256 -sign key.pem msg (-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest | max,
//         -sigopt distid:context)
//     openssl pkeyutl -sign -rawin -inkey key.pem -in msg (-pkeyopt instance:Ed25519ph, -pkeyopt hexcontext-string:...)
//     openssl pkeyutl -encrypt -pubin -inkey pub.pem (-pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha384
//         -pkeyopt rsa_mgf1_md:sha1 -pkeyopt rsa_oaep_label:6c6162656c)
//     openssl pkeyutl -derive -inkey b.pem -peerkey a.pub.pem (EC, X25519, X448, DH group:ffdhe2048, DHX group:dh_2048_256)
//     openssl pkeyutl -encap -pubin -inkey pub.pem -out ct -secret ss (ML-KEM-512, ML-KEM-1024)
//     openssl genpkey -engine gost -algorithm gost2012_256 -pkeyopt paramset:A; dgst -engine gost -md_gost12_256 -sign;
//         pkeyutl -engine gost -derive -pkeyopt ukmhex:0102030405060708
#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/pubkey/any_pubkey.hpp"

#include <string>
#include <string_view>
#include <vector>

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

using namespace std::literals::string_view_literals;

namespace {

using bytes = std::vector<unsigned char>;
using cspan = std::span<const unsigned char>;

struct interop_signature
{
    const char* name;
    const char* public_pem;
    std::string_view signature;
    signature_options (*options)(cspan context);
};

struct interop_encryption
{
    const char* name;
    const char* private_pem;
    std::string_view ciphertext;
    encryption_options (*options)(cspan label);
};

struct interop_agreement
{
    const char* name;
    const char* private_pem;     // ours
    const char* peer_public_pem; // theirs: the tool derived with its private key and our public key
    std::string_view secret;
};

struct interop_kem
{
    const char* name;
    const char* private_pem;
    std::string_view ciphertext, secret;
};

struct interop_gost
{
    const char* name;
    const char* private_pem;     // signed the message
    const char* peer_public_pem; // VKO of its private key with our public key, the UKM 01..08
    std::string_view signature, vko;
};

#include "any_pubkey_openssl.inc"
#include "any_pubkey_gost_engine.inc"

bytes message(size_t n)
{
    bytes m(n);
    for (size_t i = 0; i < n; ++i) m[i] = static_cast<unsigned char>(i * 131 + (i >> 8) * 7 + 3);
    return m;
}

const bytes context_bytes = { 'c', 'o', 'n', 't', 'e', 'x', 't' };
const bytes label_bytes = { 'l', 'a', 'b', 'e', 'l' };

key_info private_key_of(const char* pem) { return read_private_key(pem_decode(pem, "PRIVATE KEY")); }
key_info public_key_of(const char* pem) { return read_public_key(pem_decode(pem, "PUBLIC KEY")); }

bool available(std::string_view a)
{
    return key_operations(a) != 0; // RSA, DSA, DH: C++23 and numetron
}

void verify(key_info const& k, bytes const& msg, bytes const& sig, signature_options const& o, size_t piece)
{
    any_verifier v = make_verifier(k, sig, o);
    for (size_t pos = 0; pos < msg.size(); pos += piece) v.update(cspan{ msg }.subspan(pos, (std::min)(piece, msg.size() - pos)));
    v.finish();
}

void openssl_test()
{
    const bytes msg = message(1000), plaintext = message(32);
    for (auto const& v : openssl_signatures) {
        SCOPED_TRACE(v.name);
        const key_info k = public_key_of(v.public_pem);
        if (!available(k.algorithm)) continue;
        const signature_options o = v.options(context_bytes);
        const bytes sig = from_hex(v.signature);
        EXPECT_NO_THROW(verify(k, msg, sig, o, 1));
        EXPECT_NO_THROW(verify(k, msg, sig, o, 777));
        bytes bad = msg;
        bad.back() ^= 0x80;
        EXPECT_THROW(verify(k, bad, sig, o, 100), signature_verification_failed);
    }
    for (auto const& v : openssl_ciphertexts) {
        SCOPED_TRACE(v.name);
        const key_info k = private_key_of(v.private_pem);
        if (!available(k.algorithm)) continue;
        EXPECT_EQ(private_decrypt(k, from_hex(v.ciphertext), v.options(label_bytes)), plaintext);
    }
    for (auto const& v : openssl_agreements) {
        SCOPED_TRACE(v.name);
        const key_info ours = private_key_of(v.private_pem), theirs = public_key_of(v.peer_public_pem);
        if (!available(ours.algorithm)) continue;
        EXPECT_EQ(to_hex(agree(ours, theirs)), v.secret);
    }
    for (auto const& v : openssl_kems) {
        SCOPED_TRACE(v.name);
        const key_info k = private_key_of(v.private_pem);
        EXPECT_EQ(kem_ciphertext_size(k), v.ciphertext.size() / 2);
        EXPECT_EQ(to_hex(decapsulate(k, from_hex(v.ciphertext))), v.secret);
    }
}

void gost_engine_test()
{
    const bytes msg = message(1000), ukm = { 1, 2, 3, 4, 5, 6, 7, 8 };
    for (auto const& v : gost_engine_vectors) {
        SCOPED_TRACE(v.name);
        const key_info k = private_key_of(v.private_pem), peer = public_key_of(v.peer_public_pem);
        EXPECT_EQ(k.algorithm, v.name);
        EXPECT_NO_THROW(verify(k, msg, from_hex(v.signature), {}, 64));
        EXPECT_NO_THROW(verify(read_public_key(public_key_to_der(k)), msg, from_hex(v.signature), {}, 1));
        EXPECT_EQ(to_hex(agree(k, peer, { ukm })), v.vko);
    }
}

}

TEST(any_pubkey, openssl) { openssl_test(); }
TEST(any_pubkey, gost_engine) { gost_engine_test(); }

}

#endif
