/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// crypto_box and the sealed boxes of NaCl / libsodium, against libsodium (PyNaCl 1.6.2)
#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/pubkey/crypto_box.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

namespace {

// libsodium: crypto_box_seed_keypair of the seeds 00..1f and 20..3f, crypto_box_beforenm(pk_b, sk_a),
// crypto_box_easy of the messages m_i = (7 i + 1) mod 256 of 0, 1, 64, 131 bytes, a crypto_box_seal to pk_b
constexpr std::string_view sk_a = "3d94eea49c580aef816935762be049559d6d1440dede12e6a125f1841fff8e6f";
constexpr std::string_view pk_a = "4701d08488451f545a409fb58ae3e58581ca40ac3f7f114698cd71deac73ca01";
constexpr std::string_view sk_b = "887af58a36202e05c4c1cfec5bf6c61fad66bca851536004074b31f1b56e4ac9";
constexpr std::string_view pk_b = "5730800ab340fcb18ce5111eda9d705f91388b41e4544cbd103ba5942db2233e";
constexpr std::string_view shared = "7b91597e6a0dbe2acd34f13f7fe345f782c93b043f275a80e5f810b60fa6ba12";
constexpr std::string_view nonce_hex = "6465666768696a6b6c6d6e6f707172737475767778797a7b";

struct box_vector { size_t n; std::string_view box; };
const box_vector boxes[] = {
    { 0, "24adf964d8117a2fd46f1e5109732e73" },
    { 1, "0d21fce92b5500cb148f181753c6af9958" },
    { 64, "7fb4ca81bccef38d8295413dc719769f589150b52ba08ccb2eda07bcf8232b7acf042fdc65849e62060e0ee85733990a57a7f56d54b7736ca28fbbcdeea912f0f55b199b843bd341216e1c5e40e7b6eb" },
    { 131, "2e3c95c6f862fdea87730084fb13119c589150b52ba08ccb2eda07bcf8232b7acf042fdc65849e62060e0ee85733990a57a7f56d54b7736ca28fbbcdeea912f0f55b199b843bd341216e1c5e40e7b6eb"
           "51be8758b44d3cadedfb8c8465d34760548477b4a001673d0d4ff8ff529f70093534148bdcf9513c1a8b3361380f19712d12dc4bdeee650ea5a652d619ed9874451191" },
};
constexpr std::string_view sealed_by_libsodium =
    "cad3dbb52ca0fbff9a9d406fb2bbe722b068578ec861462399f452c7e4654e111aaa7455819a48f2ec2eff94a95ff5383a6daf8a03d901761713669dde86";

std::vector<unsigned char> message(size_t n)
{
    std::vector<unsigned char> m(n);
    for (size_t i = 0; i < n; ++i) m[i] = static_cast<unsigned char>(i * 7 + 1);
    return m;
}

std::vector<unsigned char> seq(unsigned char first)
{
    std::vector<unsigned char> s(32);
    for (size_t i = 0; i < s.size(); ++i) s[i] = static_cast<unsigned char>(first + i);
    return s;
}

}

void crypto_box_test()
{
    const auto ska = from_hex(sk_a), pka = from_hex(pk_a), skb = from_hex(sk_b), pkb = from_hex(pk_b), nonce = from_hex(nonce_hex);
    EXPECT_EQ(to_hex(crypto_box_seed_keypair(seq(0))), sk_a);
    EXPECT_EQ(to_hex(crypto_box_seed_keypair(seq(32))), sk_b);
    EXPECT_EQ(to_hex(x25519_public_key(ska)), pk_a);
    EXPECT_EQ(to_hex(x25519_public_key(skb)), pk_b);
    EXPECT_EQ(to_hex(crypto_box_beforenm(pkb, ska)), shared);
    EXPECT_EQ(to_hex(crypto_box_beforenm(pka, skb)), shared);
    const auto k = crypto_box_beforenm(pkb, ska);
    for (auto const& v : boxes) {
        const auto m = message(v.n);
        EXPECT_EQ(to_hex(crypto_box_easy(m, nonce, pkb, ska)), v.box) << v.n;
        EXPECT_EQ(crypto_box_open_easy(from_hex(v.box), nonce, pka, skb), m) << v.n;
        // the shared key with the secretbox quark: the same box as a stream
        EXPECT_EQ(push_chunked(int8 | xsalsa20_poly1305(k, nonce) / int8, m, 5), v.box) << v.n;
    }

    // sealed boxes: libsodium's opened here; ours open (and are different each time)
    EXPECT_EQ(crypto_box_seal_open(from_hex(sealed_by_libsodium), pkb, skb), std::vector<unsigned char>({ 's', 'e', 'a', 'l', 'e', 'd', ' ', 'f', 'o', 'r', ' ', 'b', 'o', 'b' }));
    const auto m = message(40);
    const auto s1 = crypto_box_seal(m, pkb), s2 = crypto_box_seal(m, pkb);
    EXPECT_EQ(s1.size(), 48 + m.size());
    EXPECT_NE(s1, s2);
    EXPECT_EQ(crypto_box_seal_open(s1, pkb, skb), m);

    // errors
    auto bad = from_hex(boxes[2].box);
    bad[20] ^= 1;
    EXPECT_THROW_PREFIX((void)crypto_box_open_easy(bad, nonce, pka, skb), "crypto_box: authentication failed");
    EXPECT_THROW_PREFIX((void)crypto_box_open_easy(from_hex(boxes[2].box), nonce, pkb, skb), "crypto_box: authentication failed"); // another key
    EXPECT_THROW_PREFIX((void)crypto_box_seal_open(s1, pkb, ska), "crypto_box: authentication failed");
    EXPECT_THROW_PREFIX((void)crypto_box_easy(m, std::span{ nonce }.first(23), pkb, ska), "crypto_box: wrong nonce size, 24 bytes expected");
    EXPECT_THROW_PREFIX((void)crypto_box_open_easy(std::span{ s1 }.first(15), nonce, pka, skb), "crypto_box: the box is shorter than its tag");
    EXPECT_THROW_PREFIX((void)crypto_box_seal_open(std::span{ s1 }.first(47), pkb, skb), "crypto_box: the sealed box is shorter than 48 bytes");
    EXPECT_THROW_PREFIX((void)crypto_box_seed_keypair(std::span{ ska }.first(31)), "crypto_box: wrong seed size, 32 bytes expected");
    EXPECT_THROW_PREFIX((void)crypto_box_easy(m, nonce, std::vector<unsigned char>(32, 0), ska), "x25519: the shared secret is zero");
}

}

#endif
