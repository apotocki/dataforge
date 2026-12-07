/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The buffers of the keys, IVs, nonces, AAD, salts are needed only until the converter (the
// iterator) is built: every converter copies what it uses later. Here the buffers are overwritten
// and freed right after the iterator is made; the output must not change (and ASan must stay quiet).
#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/ciphers/aes.hpp"
#include "dataforge/ciphers/chacha.hpp"
#include "dataforge/ciphers/cmac.hpp"
#include "dataforge/ciphers/kuznyechik.hpp"
#include "dataforge/ciphers/gmac.hpp"
#include "dataforge/ciphers/salsa20.hpp"
#include "dataforge/ciphers/ascon.hpp"
#include "dataforge/ciphers/aegis.hpp"
#include "dataforge/hashes/ascon.hpp"
#include "dataforge/hashes/sha2.hpp"
#include "dataforge/hashes/hmac.hpp"
#include "dataforge/hashes/kdf.hpp"
#include "dataforge/hashes/kmac.hpp"
#include "dataforge/hashes/siphash.hpp"
#include "dataforge/hashes/scrypt.hpp"
#include "dataforge/hashes/argon2.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

namespace {

using buffers = std::vector<std::vector<unsigned char>>;

std::vector<unsigned char> bytes(size_t n, unsigned int mul, unsigned int add)
{
    std::vector<unsigned char> r(n);
    for (size_t i = 0; i < n; ++i) r[i] = static_cast<unsigned char>(i * mul + add);
    return r;
}

void destroy(buffers& b)
{
    for (auto& v : b) std::fill(v.begin(), v.end(), static_cast<unsigned char>(0xee));
    b.clear();
    b.shrink_to_fit();
}

// mk(b) builds the chain over the buffers b; the reference output is made with b alive
template <typename MakeT>
std::vector<unsigned char> check(MakeT mk, buffers const& params, std::span<const unsigned char> input, const char* name)
try {
    std::vector<unsigned char> expected;
    {
        buffers b = params;
        (quark_push_iterator{ mk(b), std::back_inserter(expected) } << input).finish();
    }
    { // push: the buffers go between two pushes, before finish()
        buffers b = params;
        std::vector<unsigned char> out;
        quark_push_iterator it{ mk(b), std::back_inserter(out) };
        const size_t half = input.size() / 2;
        it << input.first(half);
        destroy(b);
        it << input.subspan(half);
        it.finish();
        EXPECT_EQ(to_hex(out), to_hex(expected)) << name << " (push)";
    }
    { // pull: the buffers go before the first output
        buffers b = params;
        std::vector<unsigned char> out;
        quark_pull_iterator it{ mk(b), input };
        destroy(b);
        for (auto sp = *it; !sp.empty(); sp = *it) {
            out.insert(out.end(), sp.begin(), sp.end());
            ++it;
        }
        EXPECT_EQ(to_hex(out), to_hex(expected)) << name << " (pull)";
    }
    return expected;
} catch (std::exception const& e) {
    ADD_FAILURE() << name << ": " << e.what();
    return {};
}

// encryption and the decryption of its output
template <typename EncT, typename DecT>
void check_both(EncT enc, DecT dec, buffers const& params, std::span<const unsigned char> input, const char* name)
{
    auto ct = check(enc, params, input, name);
    auto pt = check(dec, params, ct, name);
    EXPECT_EQ(to_hex(pt), to_hex(input)) << name << " (round trip)";
}

}

void param_lifetime_test()
{
    const auto k16 = bytes(16, 3, 1), k32 = bytes(32, 5, 2), k16b = bytes(16, 7, 9);
    const auto n12 = bytes(12, 11, 4), n16 = bytes(16, 13, 5), aad = bytes(37, 17, 6);
    const auto msg = bytes(77, 19, 7);

    // the whole-message modes (they read the parameters at the end)
    check_both([](buffers const& b) { return int8 | aes(128, b[0], ccm(b[1], b[2], 8)) / int8; },
               [](buffers const& b) { return int8 / aes(128, b[0], ccm(b[1], b[2], 8)) | int8; },
               { k16, n12, aad }, msg, "CCM");
    check_both([](buffers const& b) { return int8 | aes(128, b[0], ocb(b[1], b[2], 12)) / int8; },
               [](buffers const& b) { return int8 / aes(128, b[0], ocb(b[1], b[2], 12)) | int8; },
               { k16, n12, aad }, msg, "OCB");
    check_both([](buffers const& b) { return int8 | aes(128, b[0], eax(b[1], b[2])) / int8; },
               [](buffers const& b) { return int8 / aes(128, b[0], eax(b[1], b[2])) | int8; },
               { k16, n16, aad }, msg, "EAX");
    check_both([](buffers const& b) { return int8 | aes(128, b[0], siv(b[1], { b[2], b[3] })) / int8; },
               [](buffers const& b) { return int8 / aes(128, b[0], siv(b[1], { b[2], b[3] })) | int8; },
               { k16, k16b, aad, n16 }, msg, "SIV");
    check_both([](buffers const& b) { return int8 | aes(128, b[0], gcm_siv(b[1], b[2])) / int8; },
               [](buffers const& b) { return int8 / aes(128, b[0], gcm_siv(b[1], b[2])) | int8; },
               { k32, n12, aad }, msg, "GCM-SIV");
    check_both([](buffers const& b) { return int8 | aes(128, b[0], kw()) / int8; },
               [](buffers const& b) { return int8 / aes(128, b[0], kw()) | int8; },
               { k16 }, bytes(32, 1, 0), "KW");

    check_both([](buffers const& b) { return int8 | xsalsa20_poly1305(b[0], b[1]) / int8; },
               [](buffers const& b) { return int8 / xsalsa20_poly1305(b[0], b[1]) | int8; },
               { k32, bytes(24, 23, 8) }, msg, "XSalsa20-Poly1305");

    // the streaming modes
    check_both([](buffers const& b) { return int8 | ascon_aead128(b[0], b[1], b[2]) / int8; },
               [](buffers const& b) { return int8 / ascon_aead128(b[0], b[1], b[2]) | int8; },
               { k16, n16, aad }, msg, "Ascon-AEAD128");
    check_both([](buffers const& b) { return int8 | aegis128l(b[0], b[1], b[2]) / int8; },
               [](buffers const& b) { return int8 / aegis128l(b[0], b[1], b[2]) | int8; },
               { k16, n16, aad }, msg, "AEGIS-128L");
    check_both([](buffers const& b) { return int8 | aegis256(b[0], b[1], b[2], 16) / int8; },
               [](buffers const& b) { return int8 / aegis256(b[0], b[1], b[2], 16) | int8; },
               { k32, bytes(32, 29, 3), aad }, msg, "AEGIS-256");
    check_both([](buffers const& b) { return int8 | aes(128, b[0], gcm(b[1], b[2])) / int8; },
               [](buffers const& b) { return int8 / aes(128, b[0], gcm(b[1], b[2])) | int8; },
               { k16, n12, aad }, msg, "GCM");
    check_both([](buffers const& b) { return int8 | kuznyechik(b[0], mgm(b[1], b[2])) / int8; },
               [](buffers const& b) { return int8 / kuznyechik(b[0], mgm(b[1], b[2])) | int8; },
               { k32, bytes(16, 1, 0), aad }, msg, "MGM");
    check_both([](buffers const& b) { return int8 | chacha20_poly1305(b[0], b[1], b[2]) / int8; },
               [](buffers const& b) { return int8 / chacha20_poly1305(b[0], b[1], b[2]) | int8; },
               { k32, n12, aad }, msg, "ChaCha20-Poly1305");
    check_both([](buffers const& b) { return int8 | aes(128, b[0], cbc(b[1], padding_type::pkcs)) / int8; },
               [](buffers const& b) { return int8 / aes(128, b[0], cbc(b[1], padding_type::pkcs)) | int8; },
               { k16, n16 }, msg, "CBC");
    check_both([](buffers const& b) { return int8 | aes(128, b[0], cbc(b[1], padding_type::cs1)) / int8; },
               [](buffers const& b) { return int8 / aes(128, b[0], cbc(b[1], padding_type::cs1)) | int8; },
               { k16, n16 }, msg, "CBC-CS1");
    check_both([](buffers const& b) { return int8 | aes(128, b[0], xts(b[1], 5)) / int8; },
               [](buffers const& b) { return int8 / aes(128, b[0], xts(b[1], 5)) | int8; },
               { k16, k16b }, msg, "XTS");

    // MACs and key derivation
    check([](buffers const& b) { return int8 | cmac(aes(128, b[0])); }, { k16 }, msg, "CMAC");
    check([](buffers const& b) { return int8 | hmac(sha256, b[0]); }, { k32 }, msg, "HMAC");
    check([](buffers const& b) { return int8 | gmac(aes(128, b[0]), b[1]); }, { k16, n12 }, msg, "GMAC");
    check([](buffers const& b) { return int8 | ascon_cxof128(40, b[0]); }, { aad }, msg, "Ascon-CXOF128");
    check([](buffers const& b) { return int8 | pbkdf2(sha256, b[0], 3, 40); }, { n16 }, msg, "PBKDF2");
    check([](buffers const& b) { return int8 | hkdf(sha256, b[0], b[1], 50); }, { n16, aad }, msg, "HKDF");
    check([](buffers const& b) { return int8 | hkdf_expand(sha256, b[0], 50); }, { aad }, k32, "HKDF-Expand");
    check([](buffers const& b) { return int8 | siphash(b[0]); }, { k16 }, msg, "SipHash");
    check([](buffers const& b) { return int8 | kmac256(b[0], 40, b[1]); }, { k32, aad }, msg, "KMAC");
    check([](buffers const& b) { return int8 | scrypt(b[0], 16, 2, 2, 40); }, { n16 }, msg, "scrypt");
    check([](buffers const& b) { return int8 | argon2id(b[0], 2, 16, 2, 40, b[1], b[2]); }, { n16, k32, aad }, msg, "Argon2id");
}

}

#endif
