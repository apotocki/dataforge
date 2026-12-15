/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The keys with the type known at run time (any_key.hpp): every type generated, written in every form, read back,
// described; the kinds of the containers. The interop with OpenSSL is checked by the tests of each type
// (test_keys.cpp, test_rsa.cpp, test_ffc.cpp, test_ml.cpp, test_slh.cpp), the schemes of the encrypted keys by
// test_pbe.cpp.
#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/pubkey/any_key.hpp"
#include "dataforge/pubkey/encrypted_key.hpp"

#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

using namespace std::literals::string_view_literals;

namespace {

using bytes = std::vector<unsigned char>;

#ifdef NDEBUG
constexpr bool optimized = true;
#else
constexpr bool optimized = false;
#endif

// RFC 6979 A.2.2: DSA 2048/256
constexpr std::string_view dsa_p = "9db6fb5951b66bb6fe1e140f1d2ce5502374161fd6538df1648218642f0b5c48c8f7a41aadfa187324b87674fa1822b00f1ecf8136943d7c55757264e5a1a44ffe012e9936e00c1d3e9310b01c7d179805d3058b2a9f4bb6f9716bfe6117c6b5b3cc4d9be341104ad4a80ad6c94e005f4b993e14f091eb51743bf33050c38de235567e1b34c3d6a5c0ceaa1a0f368213c3d19843d0b4b09dcb9fc72d39c8de41f1bf14d4bb4563ca28371621cad3324b6a2d392145bebfac748805236f5ca2fe92b871cd8f9c36d3292b5509ca8caa77a2adfc7bfd77dda6f71125a7456fea153e433256a2261c6a06ed3693797e7995fad5aabbcfbe3eda2741e375404ae25b";
constexpr std::string_view dsa_q = "f2c3119374ce76c9356990b465374a17f23f9ed35089bd969f61c6dde9998c1f";
constexpr std::string_view dsa_g = "5c7ff6b06f8f143fe8288433493e4769c4d988ace5be25a0e24809670716c613d7b0cee6932f8faa7c44d2cb24523da53fbe4f6ec3595892d1aa58c4328a06c46a15662e7eaa703a1decf8bbb2d05dbe2eb956c142a338661d10461c0d135472085057f3494309ffa73c611f78b32adbb5740c361c9f35be90997db2014e2ef5aa61782f52abeb8bd6432c4dd097bc5423b285dafb60dc364e8161f4a2a35aca3a10b1c4d203cc76a470a33afdcbdd92959859abd8b56e1725252d78eac66e71ba9ae3f1dd2487199874393cd4d832186800654760e1e34c09e4d155179f9ec0dc4473f996bdce6eed1cabed8b6f116f7ad9cf505df0f998e34ab27514b0ffe7";
constexpr std::string_view dsa_x = "69c7548c21d0dfea6b9a51c9ead4e27c33d3b3f180316e5bcab92c933f0e4dbc";
constexpr std::string_view dsa_y = "667098c654426c78d7f8201eac6c203ef030d43605032c2f1fa937e5237dbd949f34a0a2564fe126dc8b715c5141802ce0979c8246463c40e6b6bdaa2513fa611728716c2e4fd53bc95b89e69949d96512e873b9c8f8dfd499cc312882561adecb31f658e934c0c197f2c4d96b05cbad67381e7b768891e4da3843d24d94cdfb5126e9b8bf21e8358ee0e0a30ef13fd6a664c0dce3731f7fb49a4845a4fd8254687972a2d382599c9bac4e0ed7998193078913032558134976410b89d2c171d123ac35fd977219597aa7d15c1a9a428e59194f75c721ebcbcfae44696a499afa74e04299f132026601638cb87ab79190d4a0986315da8eec6561c938996beadf";

bytes ffc_params(ffc_detail::kind k, std::string_view g)
{
    const bytes p = from_hex(dsa_p), q = from_hex(dsa_q), gg = from_hex(g);
    ffc_detail::params_view v;
    v.p = p;
    v.q = k == ffc_detail::kind::dh ? std::span<const unsigned char>{} : std::span<const unsigned char>{ q };
    v.g = gg;
    return ffc_detail::params_der(k, v);
}

key_type_info const& type_of(std::string_view algorithm)
{
    for (auto const& t : key_types()) {
        if (t.algorithm == algorithm) return t;
    }
    throw std::logic_error("no type " + std::string(algorithm));
}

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

void types_test()
{
    std::set<std::string_view> names;
    for (auto const& t : key_types()) {
        EXPECT_TRUE(names.insert(t.algorithm).second) << t.algorithm;
        EXPECT_FALSE(t.display.empty());
        EXPECT_FALSE(t.family.empty());
    }
    // the types of keys.hpp and DSA, DH, DHX: no more, no less
    std::vector<std::string_view> tag_names;
    std::apply([&](auto... tags) { (tag_names.push_back(decltype(tags)::name), ...); }, keys_detail::all_key_types{});
    for (auto n : tag_names) EXPECT_TRUE(names.contains(n)) << n;
    EXPECT_EQ(names.size(), std::tuple_size_v<keys_detail::all_key_types> + 3);
    for (auto n : { "dsa"sv, "dh"sv, "dhx"sv }) EXPECT_TRUE(names.contains(n));
    EXPECT_EQ(key_types().front().algorithm, "x25519");
    EXPECT_EQ(type_of("p256").display, "P-256");
    EXPECT_EQ(type_of("ml-dsa-65").family, "ML-DSA");
    EXPECT_EQ(type_of("x-wing").family, "X-Wing");
    EXPECT_EQ(type_of("mlkem768-x25519-sha3-256").family, "Composite");
}

// a generated key through every form
void check_key(key_info const& k)
{
    SCOPED_TRACE(k.algorithm);
    auto const& type = type_of(k.algorithm);
    ASSERT_FALSE(k.private_key.empty());
    ASSERT_FALSE(k.public_key.empty());

    // PKCS#8: read_private_key gives the same key
    const bytes pkcs8 = private_key_to_der(k);
    EXPECT_EQ(detect_key_container(pkcs8), key_container::pkcs8);
    const key_info r = read_private_key(pkcs8);
    EXPECT_EQ(r.algorithm, k.algorithm);
    EXPECT_EQ(r.private_key, k.private_key);
    EXPECT_EQ(r.parameters, k.parameters);
    if (type.family != "FFC") EXPECT_EQ(r.public_key, k.public_key);
    else EXPECT_TRUE(r.public_key.empty()); // PKCS#8 of OpenSSL carries no y
    EXPECT_EQ(private_key_to_der(r), pkcs8);

    // SubjectPublicKeyInfo: of the generated key, of the read one (its public key computed), of the public key
    const bytes spki = public_key_to_der(k);
    EXPECT_EQ(detect_key_container(spki), key_container::spki);
    EXPECT_EQ(public_key_to_der(r), spki);
    const key_info p = read_public_key(spki);
    EXPECT_EQ(p.algorithm, k.algorithm);
    EXPECT_EQ(p.public_key, k.public_key);
    EXPECT_EQ(p.parameters, k.parameters);
    EXPECT_EQ(public_key_to_der(p), spki);
    EXPECT_THROW_PREFIX((void)private_key_to_der(p), k.algorithm + ": not a private key");

    // the traditional form
    const bool ec = type.family == "EC" || type.family == "SM2";
    if (ec || k.algorithm == "rsa" || k.algorithm == "dsa") {
        const bytes t = traditional_private_key_to_der(k);
        EXPECT_EQ(traditional_pem_label(k), ec ? "EC PRIVATE KEY" : k.algorithm == "rsa" ? "RSA PRIVATE KEY" : "DSA PRIVATE KEY");
        EXPECT_EQ(detect_key_container(t), ec ? key_container::sec1 : k.algorithm == "rsa" ? key_container::pkcs1_private : key_container::dsa_traditional);
        const key_info b = read_private_key(t);
        EXPECT_EQ(b.algorithm, k.algorithm);
        EXPECT_EQ(b.private_key, k.private_key);
        EXPECT_EQ(b.public_key, k.public_key);
        EXPECT_EQ(private_key_to_der(b), pkcs8);
        EXPECT_EQ(traditional_private_key_to_der(r), t);
    } else {
        EXPECT_THROW_PREFIX((void)traditional_private_key_to_der(k), k.algorithm + ": no traditional form of the private key");
        EXPECT_THROW_PREFIX((void)traditional_pem_label(k), k.algorithm + ": no traditional form of the private key");
    }

    // the description: the public components first, the same as those of the public key
    const key_details d = describe_key(k);
    EXPECT_FALSE(d.display.empty());
    ASSERT_FALSE(d.components.empty());
    size_t n_public = 0;
    while (n_public < d.components.size() && !d.components[n_public].secret) ++n_public;
    EXPECT_GT(n_public, 0u);
    EXPECT_LT(n_public, d.components.size());
    for (size_t i = n_public; i < d.components.size(); ++i) EXPECT_TRUE(d.components[i].secret) << d.components[i].name;
    const key_details dp = describe_key(p);
    EXPECT_EQ(dp.display, d.display);
    EXPECT_EQ(dp.bits, d.bits);
    ASSERT_EQ(dp.components.size(), n_public);
    for (size_t i = 0; i < n_public; ++i) {
        EXPECT_EQ(dp.components[i].name, d.components[i].name);
        EXPECT_EQ(dp.components[i].value, d.components[i].value);
        EXPECT_FALSE(dp.components[i].value.empty());
    }

    // encrypted
    const bytes enc = encrypt_private_key(pkcs8, "pw"sv, { .iterations = 3 });
    EXPECT_EQ(detect_key_container(enc), key_container::encrypted_pkcs8);
    EXPECT_EQ(read_encrypted_key_scheme(enc).options.iterations, 3u);
    EXPECT_EQ(read_private_key(decrypt_private_key(enc, "pw"sv)).private_key, k.private_key);
}

void generate_test()
{
    const bytes dhx = ffc_params(ffc_detail::kind::dhx, dsa_g); // the DSA parameters as X9.42 DH
    for (auto const& t : key_types()) {
        const std::string a(t.algorithm);
        SCOPED_TRACE(a);
        key_generation_options o;
        if (a == "rsa") o.bits = optimized ? 2048 : 1024;
        if (a == "dsa") { o.bits = 1024; o.qbits = 160; }
        if (a == "dhx") o.parameters = dhx;
        if (!DATAFORGE_ANY_KEY_BIGINT && needs_bigint(a)) {
            EXPECT_THROW_PREFIX((void)generate_private_key(a, o), a + ": the generation needs C++23 and numetron");
            continue;
        }
        if (slow(a)) continue;
        const key_info k = generate_private_key(a, o);
        EXPECT_EQ(k.algorithm, a);
        check_key(k);
    }
    EXPECT_THROW_PREFIX((void)generate_private_key("p257"), "key format: an unknown key type (p257)");
#if DATAFORGE_ANY_KEY_BIGINT
    // DSA of given parameters; DH of the groups, by name and size; RSA by size
    const bytes dsa = ffc_params(ffc_detail::kind::dsa, dsa_g);
    key_info k = generate_private_key("dsa", { .parameters = dsa });
    EXPECT_EQ(k.parameters, dsa);
    EXPECT_EQ(k.private_key.size(), 32u);
    EXPECT_EQ(describe_key(k).display, "DSA 2048/256");
    check_key(k);
    k = generate_private_key("dh", { .group = "ffdhe3072" });
    EXPECT_EQ(describe_key(k).display, "DH ffdhe3072");
    EXPECT_EQ(k.public_key.size(), 384u);
    k = generate_private_key("dh", { .bits = 4096 });
    EXPECT_EQ(describe_key(k).display, "DH ffdhe4096");
    EXPECT_EQ(generate_private_key("dh").parameters, generate_private_key("dh", { .group = "ffdhe2048" }).parameters);
    // DHX of a group is written as PKCS#3 (as OpenSSL does)
    EXPECT_EQ(generate_private_key("dhx", { .group = "ffdhe2048" }).algorithm, "dh");
    EXPECT_THROW_PREFIX((void)generate_private_key("dh", { .group = "ffdhe1024" }), "dh: an unknown group");
    EXPECT_THROW_PREFIX((void)generate_private_key("dsa", { .bits = 2048, .qbits = 160 }), "dsa: (L, N) must be");
    EXPECT_THROW_PREFIX((void)generate_private_key("dsa", { .group = "ffdhe2048" }), "dsa: no named groups");
    // the progress of RSA; a cancellation passes
    size_t calls = 0;
    k = generate_private_key("rsa", { .bits = 1024, .progress = [&](uint64_t, uint64_t) { ++calls; return true; } });
    EXPECT_GT(calls, 0u);
    EXPECT_EQ(describe_key(k).display, "RSA 1024 bits");
    EXPECT_THROW((void)generate_private_key("rsa", { .bits = 1024, .progress = [](uint64_t, uint64_t) { return false; } }), operation_cancelled);
#endif
    // the progress of SLH-DSA
    size_t calls_slh = 0;
    (void)generate_private_key("slh-dsa-shake-128f", { .progress = [&](uint64_t, uint64_t) { ++calls_slh; return true; } });
    EXPECT_GT(calls_slh, 0u);
}

std::vector<unsigned char> component(key_details const& d, std::string_view name)
{
    for (auto const& c : d.components) {
        if (c.name == name) return c.value;
    }
    ADD_FAILURE() << "no component " << name;
    return {};
}

void describe_test()
{
    // RSA (2048 bits when optimized)
#if DATAFORGE_ANY_KEY_BIGINT
    {
        const size_t bits = optimized ? 2048 : 1024;
        const key_details d = describe_key(generate_private_key("rsa", { .bits = bits }));
        EXPECT_EQ(d.display, "RSA " + std::to_string(bits) + " bits");
        EXPECT_EQ(d.bits, bits);
        ASSERT_EQ(d.components.size(), 8u);
        const char* names[] = { "n", "e", "d", "p", "q", "dp", "dq", "qinv" };
        for (size_t i = 0; i < 8; ++i) {
            EXPECT_EQ(d.components[i].name, names[i]);
            EXPECT_EQ(d.components[i].secret, i >= 2);
        }
        EXPECT_EQ(component(d, "n").size(), bits / 8);
        EXPECT_EQ(to_hex(component(d, "e")), "010001");
        EXPECT_EQ(component(d, "p").size(), bits / 16);
        EXPECT_EQ(component(d, "q").size(), bits / 16);
    }
#endif
    {
        const key_details d = describe_key(generate_private_key("p384"));
        EXPECT_EQ(d.display, "P-384");
        EXPECT_EQ(d.bits, 384u);
        ASSERT_EQ(d.components.size(), 2u);
        EXPECT_EQ(d.components[0].name, "point");
        EXPECT_EQ(d.components[0].value.size(), 97u);
        EXPECT_EQ(d.components[0].value[0], 4);
        EXPECT_EQ(d.components[1].name, "d");
        EXPECT_EQ(d.components[1].value.size(), 48u);
        EXPECT_TRUE(d.components[1].secret);
    }
    {
        // DSA 2048/256 of RFC 6979 as read_private_key gives it from PKCS#8 (without y)
        key_info k;
        k.algorithm = "dsa";
        k.private_key = from_hex(dsa_x);
        k.parameters = ffc_params(ffc_detail::kind::dsa, dsa_g);
        const key_details d = describe_key(k);
        EXPECT_EQ(d.display, "DSA 2048/256");
        EXPECT_EQ(d.bits, 2048u);
        EXPECT_EQ(to_hex(component(d, "p")), dsa_p);
        EXPECT_EQ(to_hex(component(d, "q")), dsa_q);
        EXPECT_EQ(to_hex(component(d, "g")), dsa_g);
        EXPECT_EQ(to_hex(component(d, "x")), dsa_x);
#if DATAFORGE_ANY_KEY_BIGINT
        EXPECT_EQ(to_hex(component(d, "y")), dsa_y); // computed
        ASSERT_EQ(d.components.size(), 5u);
        k.public_key = from_hex(dsa_y);
        EXPECT_EQ(public_key_to_der(k), public_key_to_der(read_public_key(public_key_to_der(k))));
#else
        ASSERT_EQ(d.components.size(), 4u);
        EXPECT_THROW_PREFIX((void)public_key_to_der(k), "dsa: the public key is not in the key");
        k.public_key = from_hex(dsa_y);
        EXPECT_EQ(to_hex(component(describe_key(k), "y")), dsa_y);
#endif
        EXPECT_TRUE(d.components.back().secret);
    }
    {
        const key_info k = generate_private_key("ml-dsa-65");
        const key_details d = describe_key(k);
        EXPECT_EQ(d.display, "ML-DSA-65");
        EXPECT_EQ(d.bits, 0u);
        ASSERT_EQ(d.components.size(), 3u);
        EXPECT_EQ(d.components[0].name, "pk");
        EXPECT_EQ(d.components[0].value.size(), 1952u);
        EXPECT_EQ(component(d, "seed"), k.private_key);
        EXPECT_EQ(component(d, "sk").size(), 4032u);
        // an expanded key: no seed
        key_info e = k;
        e.private_key = ml_dsa_expanded_private_key(ml_dsa_65, k.private_key);
        const key_details de = describe_key(e);
        EXPECT_EQ(de.components.size(), 2u);
        EXPECT_EQ(component(de, "sk"), e.private_key);
    }
    {
        // GOST: the big-endian numbers
        const key_info k = generate_private_key("gost512a");
        const key_details d = describe_key(k);
        EXPECT_EQ(d.display, "GOST R 34.10-2012 512 TC26-A");
        EXPECT_EQ(d.bits, 512u);
        const bytes dd = component(d, "d");
        EXPECT_TRUE(std::equal(dd.begin(), dd.end(), k.private_key.rbegin()));
        EXPECT_EQ(component(d, "x").size(), 64u);
    }
    {
        const key_details d = describe_key(generate_private_key("slh-dsa-sha2-128f"));
        EXPECT_EQ(d.display, "SLH-DSA-SHA2-128f");
        const char* names[] = { "PK.seed", "PK.root", "SK.seed", "SK.prf" };
        ASSERT_EQ(d.components.size(), 4u);
        for (size_t i = 0; i < 4; ++i) EXPECT_EQ(d.components[i].name, names[i]);
    }
    key_info none;
    none.algorithm = "p256";
    EXPECT_THROW_PREFIX((void)describe_key(none), "p256: no key");
    none.algorithm = "nothing";
    none.public_key = { 1 };
    EXPECT_THROW_PREFIX((void)describe_key(none), "key format: an unknown key type (nothing)");
}

void containers_test()
{
    using der_detail::der_sequence;
    const bytes dsa = ffc_params(ffc_detail::kind::dsa, dsa_g);
    EXPECT_EQ(detect_key_container(dsa), key_container::dsa_params);
    EXPECT_EQ(detect_key_container(ffc_params(ffc_detail::kind::dhx, dsa_g)), key_container::dh_params);
    EXPECT_EQ(detect_key_container(ffc_params(ffc_detail::kind::dhx, "02")), key_container::dh_params);
    EXPECT_EQ(detect_key_container(ffc_params(ffc_detail::kind::dh, "02")), key_container::dh_params);
    EXPECT_EQ(detect_key_container(ffc_params(ffc_detail::kind::dh, "05")), key_container::pkcs1_public); // {odd, odd}: as RSA
    // an RSAPublicKey; a multi-prime RSAPrivateKey
    bytes c;
    const bytes n = from_hex(dsa_p), e = { 1, 0, 1 };
    der_detail::der_integer(c, n.data(), n.size());
    der_detail::der_integer(c, e.data(), e.size());
    EXPECT_EQ(detect_key_container(der_sequence(c)), key_container::pkcs1_public);
    c.clear();
    der_detail::der_small_integer(c, 1);
    for (int i = 0; i < 9; ++i) der_detail::der_integer(c, n.data(), n.size());
    EXPECT_EQ(detect_key_container(der_sequence(c)), key_container::pkcs1_private);
    // SM9: PKCS#8 of an SM9 OID, a master public key
    c.clear();
    der_detail::der_small_integer(c, 0);
    const bytes alg = der_sequence(der_detail::der_oid("1.2.156.10197.1.302.1"));
    c.insert(c.end(), alg.begin(), alg.end());
    der_detail::der_octets(c, e.data(), e.size());
    EXPECT_EQ(detect_key_container(der_sequence(c)), key_container::sm9);
    c.clear();
    der_detail::der_bit_string(c, n.data(), 65);
    EXPECT_EQ(detect_key_container(der_sequence(c)), key_container::sm9);
    // not keys
    EXPECT_EQ(detect_key_container(bytes{}), key_container::unknown);
    EXPECT_EQ(detect_key_container(bytes{ 0x30, 0x00 }), key_container::unknown);
    EXPECT_EQ(detect_key_container(bytes{ 0x04, 0x01, 0x00 }), key_container::unknown);
    EXPECT_EQ(detect_key_container(der_detail::der_oid("1.2.840.10045.3.1.7")), key_container::unknown); // ECParameters
    bytes trailing = dsa;
    trailing.push_back(0);
    EXPECT_EQ(detect_key_container(trailing), key_container::unknown);
}

}

void any_key_test()
{
    types_test();
    generate_test();
    describe_test();
    containers_test();
}

}

#endif
