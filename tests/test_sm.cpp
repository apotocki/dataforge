/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The SM family (Chinese GM/T standards): SM3, ZUC, SM2, SM9
#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/hashes/sm3.hpp"
#include "dataforge/hashes/hmac.hpp"
#include "dataforge/ciphers/zuc.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

using namespace std::literals::string_view_literals;

namespace {

struct sm3_vector { size_t len; const char* hash; };

// SM3 of i % 251 for the lengths (Python hashlib, OpenSSL)
const sm3_vector sm3_vectors[] = {
    { 0, "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b" },
    { 1, "2daef60e7a0b8f5e024c81cd2ab3109f2b4f155cf83adeb2ae5532f74a157fdf" },
    { 2, "d8aabbef65e6196ae1106fddf48cdd0fd6eee7ff54cd678f209b4914426b0221" },
    { 3, "d18c17ef9f985ba361f06b599a1ec3cae9bd5de6967cac33944e5f8b67b6dcc2" },
    { 55, "a79cf9dcee3404abf7f769698201647fd9d3ff61d629d0f58bb4b5579a427db8" },
    { 56, "62f7363b15f4de76dd925c493b9d6d00d4ba0ef2a1f334c1d0f13b293aeb40d1" },
    { 57, "441f67cc31781dd2986fc612b92dfade871d81357f2487f5c86d94a8c6778d82" },
    { 63, "6165e4cbb15cde01c6226e0015a47f710f8f8e1f2c296700033bb34d9212109c" },
    { 64, "93566f236d157aae078d1ddb5cebdbba1520b5142e22a8915564345ba2ae1d63" },
    { 65, "c886e6814be748285a10b28ae62ddacd85db830cd2cf3a2bfa2f729c15f63618" },
    { 119, "8f3ea392a89a7119982d6634660db1a95f35d68267a2235e3255998a857f4fbf" },
    { 120, "6babee35e6a1515af9d6255109c24f3c08897829422c6225d235fd4c8527e9ec" },
    { 127, "bca3436d828517a6a6893a9e309e06e7b7b29c6e3f78b4814b23efe149962980" },
    { 128, "a9e7985473ca09df1510d83b572f72375430756c4a661b00724afeb8b75dd0a5" },
    { 129, "2783a0e9b3767a694f90027806e392ae959d919baed7ceca40c7c8077711cb7b" },
    { 200, "137c8be9a568df1f999ea75e042359e582990c708027d61f20489a368bf5ced5" },
    { 1000, "b38fc481302b502c3f2f6608d060c47c5b6bd8fd65e148b7cd3af4988245f48a" },
};
// SM3 of one million "a": see sm3_test
// HMAC-SM3 of i % 251 (100 bytes) with the key j % 256 of the lengths
const sm3_vector hmac_sm3_vectors[] = {
    { 0, "99e3b2b578d86c76b82d4a1e21367185afaf4bdf4eecaccebb718b5e47bc582c" },
    { 1, "99e3b2b578d86c76b82d4a1e21367185afaf4bdf4eecaccebb718b5e47bc582c" },
    { 16, "7ae38a32325e9ccf286a2d8a4e52426759a12f2c8a182023550a04eedb3f551e" },
    { 32, "b674ae1a7415234d47df758ee651f81fa74c60e75a5694c3e97de5ac082372b0" },
    { 63, "758c982f50b6b4b16a688e57eb21dfc5103e698d632f79917736b03d9f43fbca" },
    { 64, "4dc4d86ed637c898ce59914a7b69ee5014ded624cd79d05d49365bf6b513752f" },
    { 65, "d993e9f3eb9b1c0bd057dd6bd89431d45ba0fafb649a6ee6ef634a0587e3d6af" },
    { 100, "6da61565eeddcaa04e19c111f1afa4bcad8ee74871722f230538f7208afb52c6" },
    { 200, "ac99f7d64eec27a9555d0dcceb623a2fdcc5367945918b11e7e398237623db04" },
};

struct eea3_vector { const char* key; uint_least32_t count; unsigned bearer, direction; size_t bits; const char* pt; const char* ct; };
struct eia3_vector { const char* key; uint_least32_t count; unsigned bearer, direction; size_t bits; const char* msg; const char* mac; };

// GM/T 0001.2-2012 and GM/T 0001.3-2012 (the GmSSL tests); the messages are whole bytes, the
// trailing bits of the last byte beyond the length are zero
const eea3_vector eea3_vectors[] = {
    { "173d14ba5003731d7a60049470f00a29", 0x66035492, 0x0f, 0, 193,
      "6cf65340735552ab0c9752fa6f9025fe0bd675d9005875b200",
      "a6c85fc66afb8533aafc2518dfe784940ee1e4b030238cc800" },
    { "e5bd3ea0eb55ade866c6ac58bd54302a", 0x56823, 0x18, 1, 800,
      "14a8ef693d678507bbe7270a7f67ff5006c3525b9807e467c4e56000ba338f5d429559036751822246c80d3b38f07f4b"
      "e2d8ff5805f5132229bde93bbbdcaf382bf1ee972fbf9977bada8945847a2a6c9ad34a667554e04d1f7fa2c33241bd8f"
      "01ba220d",
      "131d43e0dea1be5c5a1bfd971d852cbf712d7b4f57961fea3208afa8bca433f456ad09c7417e58bc69cf8866d1353f74"
      "865e80781d202dfb3ecff7fcbc3b190fe82a204ed0e350fc0f6f2613b2f2bca6df5a473a57a4a00d985ebad880d6f238"
      "64a07b01" },
    { "e13fed21b46e4e7ec31253b2bb17b3e0", 0x2738cdaa, 0x1a, 0, 4019,
      "8d74e20d54894e06d3cb13cb3933065e8674be62adb1c72b3a646965ab63cb7b7854dfdc27e84929f49c64b872a490b1"
      "3f957b64827e71f41fbd4269a42c97f824537027f86e9f4ad82d1df451690fdd98b6d03f3a0ebe3a312d6b840ba5a182"
      "0b2a2c9709c090d245ed267cf845ae41fa975d3333ac3009fd40eba9eb5b885714b768b697138baf21380eca49f644d4"
      "8689e4215760b906739f0d2b3f091133ca15d981cbe401baf72d05ace05cccb2d297f4ef6a5f58d91246cfa77215b892"
      "ab441d5278452795ccb7f5d79057a1c4f77f80d46db2033cb79bedf8e60551ce10c667f62a97abafabbcd6772018df96"
      "a282ea737ce2cb331211f60d5354ce78f9918d9c206ca042c9b62387dd709604a50af16d8d35a8906be484cf2e74a928"
      "9940364353249b27b4c9ae29eddfc7da6418791a4e7baa0660fa64511f2d685cc3a5ff70e0d2b74292e3b8a0cd6b04b1"
      "c790b8ead2703708540dea2fc09c3da770f65449c84d817a4f551055e19ab85018a0028b71a144d96791e9a357793350"
      "4eee0060340c69d274e1bf9d805dcbcc1a6faa976800b6ff2b671dc463652fa8a33ee50974c1c21be01eabb216743026"
      "9d72ee511c9dde30797c9a25d86ce74f5b961be5fdfb6807814039e7137636bd1d7fa9e09efd2007505906a5ac45dfde"
      "ed7757bbee745749c29633350bee0ea6f409df45801600",
      "94eaa4aa30a57137ddf09b97b25618a20a13e2f10fa5bf8161a879cc2ae797a6b4cf2d9df31debb9905ccfec97de605d"
      "21c61ab8531b7f3c9da5f03931f8a0642de48211f5f52ffea10f392a047669985da454a28f080961a6c2b62daa17f33c"
      "d60a4971f48d2d909394a55f48117ace43d708e6b77d3dc46d8bc017d4d1abb77b7428c042b06f2f99d8d07c9879d996"
      "00127a31985f1099bbd7d6c1519ede8f5eeb4a610b349ac01ea2350691756bd105c974a53eddb35d1d4100b012e522ab"
      "41f4c5f2fde76b59cb8b96d885cfe4080d1328a0d636cc0edc05800b76acca8fef672084d1f52a8bbd8e0993320992c7"
      "ffbae17c408441e0ee883fc8a8b05e22f5ff7f8d1b48c74c468c467a028f09fd7ce91109a570a2d5c4d5f4fa18c5dd3e"
      "4562afe24ef771901f59af645898acef088abae07e92d52eb2de55045bb1b7c4164ef2d7a6cac15eeb926d7ea2f08b66"
      "e1f759f3aee44614725aa3c7482b30844c143ff87b53f1e583c501257dddd096b81268daa303f17234c2333541f0bb8e"
      "190648c5807c866d7193228609adb948686f7de294a802cc38f7fe5208f5ea3196d0167b9bdd02f0d2a5221ca508f893"
      "af5c4b4bb9f4f520fd84289b3dbe7e61497a7e2a584037ea637b6981127174af57b471df4b2768fd79c1540fb3edf2ea"
      "22cb69bec0cf8d933d9c6fdd645e850591cca3d62c0cc0" },
};
const eia3_vector eia3_vectors[] = {
    { "00000000000000000000000000000000", 0x0, 0, 0, 1,
      "00",
      "c8a9595e" },
    { "c9e6cec4607c72db000aefa88385ab0a", 0xa94059da, 0x0a, 1, 577,
      "983b41d47d780c9e1ad11d7eb70391b1de0b35da2dc62f83e7b78d6306ca0ea07e941b7be91348f9fcb170e2217fecd9"
      "7f9f68adb16e5d7d21e569d280ed775cebde3f4093c5388100",
      "fae8ff0b" },
    { "6b8b08ee79e0b5982d6d128ea9f220cb", 0x561eb2dd, 0x1c, 0, 5670,
      "5bad724710ba1c56d5a315f8d40f6e093780be8e8de07b6992432018e08ed96a5734af8bad8a575d3a1f162f85045cc7"
      "70925571d9f5b94e454a77c16e72936bf016ae157499f0543b5d52caa6dbeab697d2bb73e41b8075dce79b4b86044f66"
      "1d4485a543dd78606e0419e8059859d3cb2b67ce0977603f81ff839e331859544cfbc8d00fef1a4c8510fb547d6b06c6"
      "11ef44f1bce107cfa45a06aab360152b28dc1ebe6f7fe09b0516f9a5b02a1bd84bb0181e2e89e19bd8125930d178682f"
      "3862dc51b636f04e720c47c3ce51ad70d94b9b2255fbae906549f499f8c6d39947ed5e5df8e2def113253e7b08d0a76b"
      "6bfc68c812f375c79b8fe5fd85976aa6d46b4a2339d8ae5147f680fbe70f978b38effd7b2f7866a22554e193a94e98a6"
      "8b74bd25bb2b3f5fb0a5fd59887f9ab68159b7178d5b7b677cb546bf41eadca216fc10850128f8bdef5c8d89f96afa4f"
      "a8b54885565ed838a950fee5f1c3b0a4f6fb71e54dfd169e82cecc7266c850e67c5ef0ba960f5214060e71eb172a75fc"
      "1486835cbea6534465b055c96a72e4105224182325d830414b40214daa8091d2e0fb010ae15c6de90850973bdf1e423b"
      "e148a237b87a0c9f34d4b47605b803d743a86a90399a4af396d3a1200a62f3d9507962e8e5bee6d3da2bb3f7237664ac"
      "7a292823900bc63503b29e80d63f6067bf8e1716ac25beba350deb62a99fe03185eb4f69937ecd387941fda544ba67db"
      "0911774938b01827bcc69c92b3f772a9d2859ef003398b1f6bbad7b574f7989a1d10b2df798e0dbf30d6587464d24878"
      "cd00c0eaee8a1a0cc753a27979e11b41db1de3d5038afaf49f5c682c3748d8a3a9ec54e6a371275f1683510f8e4f9093"
      "8f9ab6e134c2cfdf4841cba88e0cff2b0bcc8e6adcb71109b5198fecf1bb7e5c531aca50a56a8a3b6de59862d41fa113"
      "d9cd957808f08571d9a4bb792af271f6cc6dbb8dc7ec36e36be1ed308164c31c7c0afc541c",
      "0ca12792" },
};

std::vector<unsigned char> pattern(size_t n, unsigned mod = 251)
{
    std::vector<unsigned char> r(n);
    for (size_t i = 0; i < n; ++i) r[i] = static_cast<unsigned char>(i % mod);
    return r;
}

// a long message in uneven chunks: the same as at once
template <typename MakeT>
void check_chunks(MakeT mk, const char* name)
{
    SCOPED_TRACE(name);
    std::vector<unsigned char> msg(1000);
    for (size_t i = 0; i < msg.size(); ++i) msg[i] = static_cast<unsigned char>(i * 11 + 3);
    const auto whole = push_chunked(int8 | mk() / int8, msg, msg.size());
    EXPECT_EQ(push_chunked(int8 | mk() / int8, msg, 7), whole);
    EXPECT_EQ(push_chunked(int8 | mk() / int8, msg, 65), whole);
    EXPECT_EQ(push_chunked(int8 / mk() | int8, from_hex(whole), 13), to_hex(msg));
}

// the EIA3 / ZUC MAC of a message of nbits bits through the implementation
std::string zuc_mac_bits(zuc_mac_qrk const& q, std::span<const unsigned char> msg, size_t nbits)
{
    zuc_mac_impl impl{ q };
    impl.input(msg.data(), nbits / 8);
    if (nbits % 8) impl.finalize_bits(msg[nbits / 8], static_cast<unsigned>(nbits % 8));
    else impl.finalize();
    std::string r;
    for (auto w : impl.digest_span()) {
        char buf[9];
        std::snprintf(buf, sizeof buf, "%08x", static_cast<unsigned>(w));
        r += buf;
    }
    return r;
}

}

void sm3_test()
{
    // GB/T 32905-2016 appendix A
    DATAFORGE_TEST(int8 | sm3 | base16l, "abc"sv, "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"sv);
    DATAFORGE_TEST(int8 | sm3 | base16l, "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd"sv,
        "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"sv);

    for (auto const& v : sm3_vectors) {
        SCOPED_TRACE(v.len);
        const auto msg = pattern(v.len);
        EXPECT_EQ(push_chunked(int8 | sm3, msg, msg.size() + 1), v.hash);
        EXPECT_EQ(push_chunked(int8 | sm3, msg, 7), v.hash);
    }
    {
        const std::vector<unsigned char> a(1000000, 'a');
        EXPECT_EQ(push_chunked(int8 | sm3, a, 4093), "c8aaf89429554029e231941a2acc0ad61ff2a5acd8fadd25847a3a732b3b02c3");
    }

    // HMAC-SM3 (Python hmac over OpenSSL SM3)
    const auto msg = pattern(100);
    for (auto const& v : hmac_sm3_vectors) {
        SCOPED_TRACE(v.len);
        const auto key = pattern(v.len, 256);
        EXPECT_EQ(push_chunked(int8 | hmac(sm3, key), msg, 9), v.hash);
    }
}

void zuc_test()
{
    // ZUC-128: GM/T 0001.1-2012 appendix A (the first two keystream words)
    const std::vector<unsigned char> zeros(80);
    const std::span<const unsigned char> z8{ zeros.data(), 8 };
    EXPECT_EQ(push_chunked(int8 | zuc(from_hex("00000000000000000000000000000000"), from_hex("00000000000000000000000000000000")) / int8, z8, 8), "27bede74018082da");
    EXPECT_EQ(push_chunked(int8 | zuc(from_hex("ffffffffffffffffffffffffffffffff"), from_hex("ffffffffffffffffffffffffffffffff")) / int8, z8, 8), "0657cfa07096398b");
    EXPECT_EQ(push_chunked(int8 | zuc(from_hex("3d4c4be96a82fdaeb58f641db17b455b"), from_hex("84319aa8de6915ca1f6bda6bfbd8c766")) / int8, z8, 3), "14f1c2723279c419");

    // ZUC-256: the ZUC-256 paper (2018), 20 keystream words; the IV in 25 and in 23 bytes
    const auto k0 = from_hex("0000000000000000000000000000000000000000000000000000000000000000");
    const auto k1 = from_hex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    const auto iv0 = from_hex("00000000000000000000000000000000000000000000000000");
    const auto iv1 = from_hex("ffffffffffffffffffffffffffffffffff3f3f3f3f3f3f3f3f");
    const auto iv0p = from_hex("0000000000000000000000000000000000000000000000");
    const auto iv1p = from_hex("ffffffffffffffffffffffffffffffffffffffffffffff");
    const char* ks256_0 = "58d03ad62e032ce2dafc683a39bdcb0352a2bc67f1b7de74163ce3a101ef55589639d75b95fa681b"
        "7f090df756391ccc903b7612744d544c17bc3fad8b163b0821787c0b97775bb84943c6bbe8ad8afd";
    const char* ks256_1 = "3356cbaed1a1c18b6baa4ffe343f777c9e15128f251ab65b949f7b26ef7157f296dd2fa9df95e3ee"
        "7a5be02ec32ba585505af316c2f9ded27cdbd935e441ce1115fd0a80bb7aef6768989416b8fac8c2";
    EXPECT_EQ(push_chunked(int8 | zuc(k0, iv0) / int8, zeros, 80), ks256_0);
    EXPECT_EQ(push_chunked(int8 | zuc(k1, iv1) / int8, zeros, 11), ks256_1);
    EXPECT_EQ(push_chunked(int8 | zuc(k0, iv0p) / int8, zeros, 80), ks256_0);
    EXPECT_EQ(push_chunked(int8 | zuc(k1, iv1p) / int8, zeros, 80), ks256_1);

    // 128-EEA3
    for (auto const& v : eea3_vectors) {
        SCOPED_TRACE(v.bits);
        const auto key = from_hex(v.key);
        const auto pt = from_hex(v.pt);
        auto ct = from_hex(push_chunked(int8 | eea3(key, v.count, v.bearer, v.direction) / int8, pt, 17));
        if (v.bits % 8) ct.back() &= static_cast<unsigned char>(0xff00u >> (v.bits % 8));
        EXPECT_EQ(to_hex(ct), v.ct);
        auto back = from_hex(push_chunked(int8 / eea3(key, v.count, v.bearer, v.direction) | int8, from_hex(v.ct), 5));
        if (v.bits % 8) back.back() &= static_cast<unsigned char>(0xff00u >> (v.bits % 8));
        EXPECT_EQ(to_hex(back), v.pt);
    }

    // 128-EIA3 (the bit lengths through the implementation)
    for (auto const& v : eia3_vectors) {
        SCOPED_TRACE(v.bits);
        const auto key = from_hex(v.key);
        zuc_mac_qrk q{ key, {}, 4 };
        q.derived = true;
        q.count = v.count;
        q.bearer = v.bearer;
        q.direction = v.direction;
        EXPECT_EQ(zuc_mac_bits(q, from_hex(v.msg), v.bits), v.mac);
    }
    {
        // the quark: whole bytes, the same as the implementation
        const auto key = from_hex("c9e6cec4607c72db000aefa88385ab0a");
        const auto msg = pattern(203);
        for (size_t n : { 0, 1, 3, 4, 5, 64, 203 }) {
            SCOPED_TRACE(n);
            zuc_mac_qrk q{ key, {}, 4 };
            q.derived = true;
            q.count = 0xa94059da;
            q.bearer = 0x0a;
            q.direction = 1;
            const std::span<const unsigned char> m{ msg.data(), n };
            EXPECT_EQ(push_chunked(int8 | eia3(key, 0xa94059da, 0x0a, 1), m, 3), zuc_mac_bits(q, m, 8 * n));
        }
    }

    // ZUC-256 MAC: the ZUC-256 paper; 400 zero bits, 4000 bits of 0x11
    const std::vector<unsigned char> m400(50), m4000(500, 0x11);
    struct { const std::vector<unsigned char>* k; const std::vector<unsigned char>* iv; const std::vector<unsigned char>* m; const char* t32; const char* t64; const char* t128; } macs[] = {
        { &k0, &iv0, &m400,  "9b972a74", "673e54990034d38c", "d85e54bbcb9600967084c952a1654b26" },
        { &k0, &iv0, &m4000, "8754f5cf", "130dc225e72240cc", "df1e8307b31cc62beca1ac6f8190c22f" },
        { &k1, &iv1, &m400,  "1f3079b4", "8c71394d39957725", "a35bb274b567c48b28319f111af34fbd" },
        { &k1, &iv1p, &m4000, "5c7c8b88", "ea1dee544bb6223b", "3a83b554be408ca5494124ed9d473205" },
    };
    for (auto const& v : macs) {
        SCOPED_TRACE(v.m->size());
        EXPECT_EQ(push_chunked(int8 | zuc_mac(*v.k, *v.iv), *v.m, 50), v.t32);
        EXPECT_EQ(push_chunked(int8 | zuc_mac(*v.k, *v.iv, 8), *v.m, 7), v.t64);
        EXPECT_EQ(push_chunked(int8 | zuc_mac(*v.k, *v.iv, 16), *v.m, 500), v.t128);
    }

    // ZUC-128 MAC with a raw IV is EIA3
    {
        const auto key = from_hex("6b8b08ee79e0b5982d6d128ea9f220cb");
        unsigned char iv[16];
        zuc_detail::eia3_iv(0x561eb2dd, 0x1c, 0, iv);
        const auto msg = pattern(77);
        EXPECT_EQ(push_chunked(int8 | zuc_mac(key, std::span<const unsigned char>{ iv }), msg, 5),
            push_chunked(int8 | eia3(key, 0x561eb2dd, 0x1c, 0), msg, 77));
    }

    const auto k16 = from_hex("000102030405060708090a0b0c0d0e0f");
    check_chunks([&] { return zuc(k16, k16); }, "ZUC-128");
    check_chunks([&] { return zuc(k1, iv1); }, "ZUC-256");
    check_chunks([&] { return eea3(k16, 0x12345678, 3, 1); }, "EEA3");

    const auto msg = pattern(10);
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | zuc(from_hex("0011"), k16) / int8, msg, 4), "zuc: wrong key size, 16 (ZUC-128) or 32 bytes (ZUC-256) expected");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | zuc(k16, iv0) / int8, msg, 4), "zuc: wrong IV size, 16 bytes expected for a 16-byte key");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | zuc(k0, k16) / int8, msg, 4), "zuc: wrong IV size, 16 bytes (ZUC-128) or 25 or 23 bytes (ZUC-256) expected");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | zuc(k0, from_hex("ffffffffffffffffffffffffffffffffff3f3f3f3f3f3f3f40")) / int8, msg, 4), "zuc: wrong IV, the bytes 17..24");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | eea3(k0, 1, 0, 0) / int8, msg, 4), "zuc: wrong key size, 16 bytes expected");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | eea3(k16, 1, 32, 0) / int8, msg, 4), "zuc: wrong bearer, 5 bits expected");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | eea3(k16, 1, 0, 2) / int8, msg, 4), "zuc: wrong direction, 0 or 1 expected");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | zuc_mac(k16, k16, 8), msg, 4), "zuc_mac: wrong tag size, 4 bytes expected for ZUC-128 (EIA3)");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | zuc_mac(k0, iv0, 12), msg, 4), "zuc_mac: wrong tag size, 4, 8 or 16 bytes expected for ZUC-256");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | eia3(k16, 1, 0, 5), msg, 4), "zuc_mac: wrong direction, 0 or 1 expected");

    // an encrypter encrypts one message
    {
        std::vector<unsigned char> out;
        quark_push_iterator it{ int8 | zuc(k16, k16) / int8, std::back_inserter(out) };
        it << std::span<const unsigned char>{ msg };
        it.finish();
        EXPECT_THROW_PREFIX(it << std::span<const unsigned char>{ msg }, "zuc: key or IV reuse");
    }
}

}

#endif

// SM2
#include "dataforge/pubkey/sm2.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

namespace {

struct field_vector { const char* a; const char* b; const char* sum; const char* diff; const char* prod; const char* inv; };
struct point_vector { const char* k; const char* xy; };
struct sign_vector { const char* d; const char* k; const char* id; size_t len; const char* msg; const char* sig; };
struct encrypt_vector { const char* d; const char* k; const char* msg; const char* ct; };

// generated by gen_sm2.py: the Python reference (checked against the examples of the standard and
// OpenSSL; OpenSSL verified the signatures) and the outputs of OpenSSL
const char* const ossl_priv = "103c76783adeefc22c57c8b1fb85c59ed55a4015d5133549d42898472a9dbb57";
const char* const ossl_pub = "04761630390b6d1740d5af1ddd10ff4184b71c65b62a8186c5dc14f67d62bd0ea5884535a9a2b2bd9daf2d3ffe073cc1"
    "986e2f71fe28985ea02d4107e4f548c795";
const char* const ossl_msg = "The quick brown fox jumps over the lazy dog";
const char* const ossl_sig_default = "3044022063469c7c0daa2510466d3ffe5771d82dcf23eef5eb0c187193df951e42e3b0f702207cdb6571eb08d16b3169"
    "2dd189c03332e684f5a2aa4ffb9c32e4d435d76328e4";
const char* const ossl_sig_alice = "304402202991b59e4b5fd176788515d9db4a61b444c6aa6b325863accbe05fcbbc15ce7f02207d5a1a35dc07b8114c4f"
    "fd1d1387b9caf7a8331035fbaa683feecf1af750f3ce";
const char* const ossl_ct = "308195022100eb7d5bfaea909ff2471f549a0f1a47ff78c57d418a76c233c720b593071b11eb022100fa818d2c5fcd57"
    "3963dd7b54a9c0b0e3aeb220be649d0a1a3f4459cdf98bae4d0420310c3a3af571a61bce94979d132503ffba3aaa5447"
    "b64e84c82b14f89621fd3c042b8322275c66eecaa5f5a13e539144c80e48d7fdf4e6ca8b5757ccfa06779359e343294f"
    "3e18cafbdd0c01a2";
// sm2p256v1 field: a, b, a + b, a - b, a b, a^-1 (mod p)
const field_vector field_vectors[] = {
    { "0000000000000000000000000000000000000000000000000000000000000001", "fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffe",
      "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000002",
      "fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffe", "0000000000000000000000000000000000000000000000000000000000000001" },
    { "0000000000000000000000000000000000000000000000000000000000000002", "284a6869e2db9437e6279ef0196fe94848dd59b74ddfcaf0f9efa36f45261838",
      "284a6869e2db9437e6279ef0196fe94848dd59b74ddfcaf0f9efa36f4526183a", "d7b597951d246bc819d8610fe69016b7b722a647b220351006105c90bad9e7c9",
      "5094d0d3c5b7286fcc4f3de032dfd29091bab36e9bbf95e1f3df46de8a4c3070", "7fffffff7fffffffffffffffffffffffffffffff800000008000000000000000" },
    { "fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffe", "a5f9816c9dec91d58a9bc33ea37e32547cb48d35f21d6adba5806089b04c5d4c",
      "a5f9816c9dec91d58a9bc33ea37e32547cb48d35f21d6adba5806089b04c5d4b", "5a067e9262136e2a75643cc15c81cdab834b72c90de295255a7f9f764fb3a2b2",
      "5a067e9262136e2a75643cc15c81cdab834b72c90de295255a7f9f764fb3a2b3", "fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffe" },
    { "fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffd", "fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffe",
      "fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffc", "fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffe",
      "0000000000000000000000000000000000000000000000000000000000000002", "7fffffff7fffffffffffffffffffffffffffffff800000007fffffffffffffff" },
    { "0000000000000000000000000000000000000000ffffffff0000000000000000", "3b5e672e76df49aabe5266b75dd32c5f217f76ff154fc5420362a313c96f3dbb",
      "3b5e672e76df49aabe5266b75dd32c5f217f7700154fc5410362a313c96f3dbb", "c4a198d08920b65541ad9948a22cd3a0de808900eab03abdfc9d5cec3690c244",
      "5dd32c5ec3ac4aa02f2eb5712993c04e0d7fb7b3b39cc2bc76df49aabe5266b7", "000000000000000000000000ffffffffffffffffffffffffffffffffffffffff" },
    { "0000000000000000000000000000000000000000000000008000000000000000", "955482734b75497a605dccf6d1975effeac0b34e7e1585bbda52b02fbdbaa6cc",
      "955482734b75497a605dccf6d1975effeac0b34e7e1585bc5a52b02fbdbaa6cc", "6aab7d8bb48ab6859fa233092e68a100153f4cb081ea7a45a5ad4fd042455933",
      "2093cc7268cbaf7ff56059a789b5041792e3fcd4ee786d6f4aaa4139f064e5f7", "0000000000000001fffffffdfffffffffffffffffffffffffffffffe00000002" },
    { "a8f283126eeef1ea7dc9b949c78133208c8c662b6ef54fac825390e71920c43b", "fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffe",
      "a8f283126eeef1ea7dc9b949c78133208c8c662b6ef54fac825390e71920c43a", "a8f283126eeef1ea7dc9b949c78133208c8c662b6ef54fac825390e71920c43c",
      "570d7cec91110e15823646b6387eccdf737399d3910ab0547dac6f18e6df3bc4", "57ba663ffd6721858fa27e7b10f083e6c13ef2a823dcfd023ff47e884725c627" },
    { "cb7589f51741e16218470d6993d6e6e84f9f8f4b55076541db1b3029445b3e5f", "2dbebc92a73e0e69bcefbf5bb87954edc4a14d578f2c800eaa502ad1ec5caf9a",
      "f9344687be7fefcbd536ccc54c503bd61440dca2e433e550856b5afb30b7edf9", "9db6cd627003d2f85b574e0ddb5d91fa8afe41f3c5dae53330cb055757fe8ec5",
      "a6b9923d86ec61de28245815fa6a1686c69c7fcd259766b18ea6d38e21792539", "9f13ff4750507eb70d8f9b8e603327c653704e61702f751223d50996194f4103" },
    { "24a6b92cea8ea4c520e46692ee8613fba087b3e76053421c57c6e9c610ee7cdd", "eb00441b1a527e66018c4eb33d2f5697e7a459e696b2a7329ed9cc45d2d9499b",
      "0fa6fd4904e1232b2270b5462bb56a93882c0dcef705e94df6a0b60be3c7c679", "39a67510d03c265f1f5817dfb156bd63b8e359ffc9a09aeab8ed1d803e153341",
      "ccf416b9a08ef9703e321da38f374f4c628f8fe8c6162edc8c89da6b01808314", "57c6d4cd35ac7aed4dfbb9f3bd381098085e8b0481170d3f4797efa7b496bf15" },
    { "ffc7717b6c7c0e1968227074294110431ddad5204295da581a2fd17803209c3e", "fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffe",
      "ffc7717b6c7c0e1968227074294110431ddad5204295da581a2fd17803209c3d", "ffc7717b6c7c0e1968227074294110431ddad5204295da581a2fd17803209c3f",
      "00388e839383f1e697dd8f8bd6beefbce2252adebd6a25a8e5d02e87fcdf63c1", "1b1ef664593ae0e2bb2830510f1dc29d8c53137750a545fc21da463a3c0f80e0" },
    { "85963a9e827cc501eb606204b2df7f5c42ba9989c431c8cbc50e365a9c54b226", "22f83465590f76150998bb7188fcba75e18a02ebc4c2798fa788c143f7b03356",
      "a88e6f03db8c3b16f4f91d763bdc39d224449c7588f4425b6c96f79e9404e57c", "629e0639296d4eece1c7a69329e2c4e66130969dff6f4f3c1d857516a4a47ed0",
      "344c03521febb3ba16aacd3a24af81fb07b2e2cbcb068e9b450195f26b0b9c02", "88c91429039a1cb013b94d2aab529f52b5388dc14c7b4b8ff08d9f1150ddc905" },
    { "723cab96675abddf6b9c59b5fcb839ceb2aa5bcd44c5054a3fa8fc385a0ba01c", "bf1c5dd3d6f1a3f3d7c8e72e5a3c25da35da98b6329bbc55ca60a9daa91e9317",
      "3159096b3e4c61d3436540e456f45fa8e884f4847760c19f0a09a613032a3334", "b3204dc1906919eb93d37287a27c13f47ccfc316122948f57548525db0ed0d04",
      "ef880662eb9e7befc0cf4fe11b6e8774b72542be858bcb244351ac4e73ca23d5", "ba27bb138f2b95c648b2abcb2f004f6d44a6d42f98ce4b85c0c785cf015704e5" },
};
// k G on sm2p256v1
const point_vector base_vectors[] = {
    { "0000000000000000000000000000000000000000000000000000000000000001",
      "32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7bc3736a2f4f6779c59bdcee36b692153"
      "d0a9877cc62a474002df32e52139f0a0" },
    { "0000000000000000000000000000000000000000000000000000000000000002",
      "56cefd60d7c87c000d58ef57fa73ba4d9c0dfa08c08a7331495c2e1da3f2bd5231b7e7e6cc8189f668535ce0f8eaf1bd"
      "6de84c182f6c8e716f780d3a970a23c3" },
    { "0000000000000000000000000000000000000000000000000000000000000003",
      "a97f7cd4b3c993b4be2daa8cdb41e24ca13f6bd945302244e26918f1d0509ebf530b5dd88c688ef5ccc5cec08a72150f"
      "7c400ee5cd045292aaacdd037458f6e6" },
    { "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54122",
      "32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c743c8c95c0b098863a642311c9496deac"
      "2f56788239d5b8c0fd20cd1adec60f5f" },
    { "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54121",
      "56cefd60d7c87c000d58ef57fa73ba4d9c0dfa08c08a7331495c2e1da3f2bd52ce481818337e760997aca31f07150e42"
      "9217b3e6d093718f9087f2c568f5dc3c" },
    { "8000000000000000000000000000000000000000000000000000000000003039",
      "ee8c3f75a6725f1845ee0e642923129f7dfd2278b5a13656adc0c6486a99db7e12ff17a33754b54552456ad8edbb577b"
      "5abd98726533beca8fcfe7facdab4f99" },
    { "46b97d54fd36648141b95662f0845ffb5cc98b75f00ae2da15b7c0d614a99421",
      "a2232907f2b09750957a3a8fecda6b570a565d212e49a0cffb0312a6964de9449fe42fbc0f83f8e5ee375cfc28d286b6"
      "aea398a800f8fe0278bcc3fa2b7843a3" },
    { "5ec3e3f9f77e739375660d97d2c6bd1e446deda2d4a2638c7ceb8d96474a67ba",
      "2e02741891b4e7013a1d5e360501ddcf6d77293c592cfcd8984aa03040da52988a8c05bb0dc2966da57986fe81ec60ef"
      "78071d40e96abf05339e85f055d473e3" },
    { "8c13efcc214b2c3ed9746f742d74f8f6b0fd672effe7987373663f9339d6c609",
      "e024f8347896f481010c9c8684ed905365f13d2c7ad41669b4447da748415a1283f42fc908ea087edb47d8cd7205dffa"
      "ee3e93eb95b5b7e43a08955355e5a18b" },
    { "e216679eaed728d5df92a73c80b6799c84caaa5c8287739116c9c7ce51436964",
      "c9a180dac4eb88ba1e2ebe0979bcac5a802d38d54a3a7284d736cfb6dee8ffc1ceb64bdc2604669ecbf7c2a7f447c487"
      "2a1c8e1296eddabcb6b021c330d686aa" },
    { "a8aa2f2f7c5f5dc852132bbe3576f366d47985d6fff0dc32562184e0b2b49baf",
      "f09077618ab9eac8e26fd7f9c74859784bdaccbc9a154c4c409894e74d67531ffb282c35f49a7b996d538686684a5a5e"
      "5e79b0d7bc53e712810f32591d092248" },
    { "8260a6f80c2a6c669cd9a70a3e25266eccb9426b629c33b8630845a854df2fe1",
      "6fc3cb781c92a18a2a7f3c27a6cf9ab0dc0c51eafffd0babae9a6c7752769f74980c99986a2f27ee9588b8b43e090ba1"
      "389e5e1554166f20e07f642c62cecc98" },
};
// signatures with the given k (the Python reference; verified by OpenSSL)
const sign_vector sign_vectors[] = {
    { "b09da2eebbed62d9b80e6f8fbfe31930215b4fa1a8c9db073607cd194fce23e6", "cdd1796eb6955559c38237767dba03f39bd76eca38bcbfa4add6f7493c9bec10",
      "1234567812345678", 0,
      "",
      "a8488459229e2dec7960a35dfc980147721e880767419c72dea9e16a77b0629944801e1d2a866408c06504f4870c0ec6"
      "bff35d586ff5fe0c0f803c710d2948d5" },
    { "50d011f9ed9ce06cb831b0d84da3014a444524623e16cb5c9476dd564580df2c", "5e5a2fb6a83e59ae3e982efe5b8a456c6a50209bba6f2c2e4961777d075b1da8",
      "ALICE123@YAHOO.COM", 1,
      "ff",
      "6dbc1bf4cd6491eb3e63d6116bd2a0d6afee49ea6647cd036b8447e6dc8aa816f78e46f3a7d9261e87d31e9a32198193"
      "6b5f63eb6355c95d43ec6c61a8ac2dbe" },
    { "9709214b3f6ae414d977020fd3d7a4334a2321deef6158ee00dd50e642fdd2d6", "3897011fb5a0366e94090bbaef9d13bc09cafd22f2dd545799540b2b3e71df01",
      "", 14,
      "5f0cbb9f6fa677de2d87c6ba506c",
      "d50a22996dabab848178e8e029da3e5f3e529684c6d946720e84f02d958cf5416aa70c14b18f6b5bee53ecb5ddca475f"
      "4c28adc8686cbf0cd0284ab656057adf" },
    { "b05c9243e85c34fe35ad5e234a74f3c38a7fe92737cce18040aa69b753dd6682", "d3a7e5697639ce47edaca1cf33fcf1e5811aeeb66541e0a7ddc2e24b7aed7045",
      "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 64,
      "90f7a4fcc114dbec4d587dce763f2adba534aabdec551cf52332ef9dbc1e0a9811b1480a848d7f9afadf7307804e7f18"
      "0fc0b91c88575ded8fc99a798e640346",
      "159f7640c1502c93c33f56aff9e42fb988cb34a85938a09b4bb5c585949c490ad3c50b5922333406bc63a52046233c1e"
      "a4e1f3641a7f92f11e3277ae3147ed0a" },
    { "300e0b16539c821d9a7815948e47bdf225755b880fe457771f5698dd77c9ef1b", "537f2fe2be8c91f60e367a2fad748d13b53e2a3abce4fe3466b5b19a2322a6d5",
      "1234567812345678", 100,
      "27cd803408cc94f1efc9a225edc6ac5a1df21be53829f7aa9da61dc28af98aff3d000c8e808ef9e162c889023473a012"
      "7360e0d3710cc3e835bfbdde93591fc3271fc2d6b34ddd895dff92461041aa01200a5814578f3eda8b77075d178b30a3"
      "5a6218e4",
      "e70a75fa93a638381b8b455f28a97a1680979aaabd085f9c8a09d0e8e2cc73429f921610926f0e1775fceb89dc00e095"
      "123fe3e13c6dda2e7b4fc45e8ededd85" },
    { "9bc0557798082f1cd1b21b2dc6677ec1cbf4b3fc9bbe107f9ab275a1bedb76b1", "07d6b5b12244f8e37a475f192442f145a6ed4090bf40249d3b6e82240d275e33",
      "id", 1000,
      "9709d1cd141581ba9ec4cfc45073415f8d0bf1584c301d44ec7581283602189e8a4a1141c8866712cad5c545c67850b4"
      "0f17e1c4f06ca8923aa7b5d5a906be5e24376530934e14917ed0a7ebe26405fa0bb4ddc74afa92384c93f9eeef6a3c13"
      "89b7f524b8181e4402e0980078b56122defd097e3939ff83174fd6b15f768278c009c6586bc81687e3ef775fcccfbd0a"
      "bdd10cfd98c4d8890e28f22cb0326a85b6d4e88785c3c25eb65b8d8e3cb10fd281449872c090ebfb881401b4eb5ca91b"
      "6a9a937d5aeb3eed0555c15cea05382a439b2d000d514132f0b7083d96d8f88a249c61c469da10e01f920fc1bdfd17a9"
      "f4907764268afde66c4d866b085823141a78ca348694758b70f22aeba530f084c598a802bb0532d8b33c4460d448a0a8"
      "05a989a5c2a07569d9265ba2a743f620598806dbfc30fe6110d27c0a56bd71da99d7a75962d7b8768042dda20505dd18"
      "0ef44036f11617740c2a32e7978b8f9d09cbd6ac37f626df5d4deb2a9bed0cc4eb78918f8359488c9f38d23e146c06c6"
      "c2e2dff5172fc5d8635f2aa00c95cea7236d669f1a8a1ef5f8d2aca90bd8cc7b2c9a311e7ec95a979e30051cc22866f8"
      "a67cc7f4e19ed96f8eeadf15b2e04810ecc96c3d804f89a19a074615f532c7ae244946b39111f9b78a8ecaa0d0f7d79f"
      "d8abd51620ef27b8891494520b70a541eb5cf995d0ab55a14b618daa9c4d3b1f0eb20e0d98709c090343984aeb13b9aa"
      "9d74e35e987f27c3d3ab38084e7ebadae24a55c5df8379f50756a45968080b26ad11872be0bbd0c2835bfb5ccf97e6fb"
      "a3581d64d49bf6db34f3722c58306630921ac7c43892287301e23d964d7783deacbad4acefc1ae1b9faddef1c82d5c11"
      "75f7693d215cf707059d3a517e4e2fa5d6e4921b256777c8ac403e4e07765324ec8ecb72d73cfd145a23dd47c9b4f922"
      "f3b6c31397ce083ca4c2a1aaf51860be1809853c01f680f5edbe78359639ac118f9c216b526ce80b866af715357ee762"
      "04077a8df8d93d6fc4e04a6cab28ac308f34048a9dc99d49b2721671123747ef3893fcb79e915ef6a1c49024504996a6"
      "7f2e3cc5f0cb648e0e365f2c965ae55c80d1eebf0f705875e2990cf34126ac0ae9ec302c296b3713c522fffe8250d128"
      "eae770cfd4d60af31c460a9d41a60cc846585933ae194e8516537e8dd4180cb1abe7330806e63b0099f84ca3165f65cc"
      "b322bb6a0a800fd418a82d53020839132ea61af44e7ba9b7b25e88ed738eef69a042f796af63cfcec35c6c255dc8a126"
      "5db0923776a63a680b213888c5e459f07aff2111c744389fbb829747406ff087d1c9f3681374561b857017f1a6e9dfb2"
      "f9fb44babd03a021dc9e243e7dd8b07344d8ddce1a164848e1e4a8bbb3e9033b4bae4057085d8a93",
      "ec2315def3a42654d7696a29c49731bfbc90357859c81a0928a95829984c2ed9ae60c594a0bbecf429509640433f685f"
      "07b3425614a0cc9bf9ce63ca966706aa" },
};
// encryption with the given k (C1 || C3 || C2)
const encrypt_vector encrypt_vectors[] = {
    { "5057077ec805ef6cdb4cb5f810a07e4d05d1f9b5c9d6ad39fa4486fe2b782a75", "15ed3ecf0c54dc70307d0921dccb5a0be79be1d34d380c226b1abb75dffaef88",
      "",
      "043f22d1c99e36c64a31b42a8c1df5db0f7b0fbc38bc5b81fd7619a76cb1b85f9c83052b0f2b107504982ab0eb4f5da7"
      "0047eea65466b772595e2a9a758688ba1fca0b3d6802cb1feaf2f4f03c5d00a227f7178c9c6e9678307b5863dc712e1d"
      "ce" },
    { "74fe2293f148b725bceb2e223ef7ea730f9a1eed6bc44e3555d32575c8a29069", "fdf155877c2c94ae31252618e709ea0717b3c113133705e708de6ae572a05296",
      "04",
      "04badaca20103b31e56dd91ef8ea72d9e2002b8b578f4d1d99e01f3c03a2d09cdfe4a96239432f2ca70c982c1850bed5"
      "0c8a35db679ac20cb38769d1b59e38ed931a06f8f962a1687f4bcfcd632f36e461e49af3258fc4afdcfafeade63dab33"
      "7b7e" },
    { "6e11223b839879086d179644b4914ddb665d187954c40ef3fa901658f9938e99", "bb9ee50c2a5b1b0220647e7354ad1d048b07c40021476c14476501cd3496ebf2",
      "a2b8480930081766557ce1e50c9ae1c3ea15ebd4e52f729b8bf51c21f1e7ba",
      "049666c591f728ff8d58c5b7e890d43c50cb3384c1ebbd9125026cd4e54d8eca21fcaeb62bb8126abb7d0ddb5559fdf4"
      "78420c27a0a0c9c5bde434abc7a201b82185aab6ab0c19a686a063852bb9a184c47333df94b68ccb04174a567eadb35f"
      "d6a744c5684a24275f1bcc69034880b406b5f4263739e2a54f5d3c1c6c94f250" },
    { "37eff304b209627dce0998297ce23d090728dfad12906bffca93cef73f727b83", "3cae4aac46f5b41577619d79800ae6e48494695e3ed6e9f21d3e5377d074de79",
      "911bc4d00df3f07c71410cad150befc57233259d187fadacda0606a1dcc2bd50",
      "04d4852640f37a485c4041d79304641f8824103c148e19f49a0f258d603391de883f038e364283bde85520a413e41a43"
      "7468ce724d1e970466f01d4acd5ae057ce0be295484c855633e5ae65c5560c70e592b2dbc59f6cf30108707bf2bfeab9"
      "6f67f114464c1aa9d2fab2140dfe0ebc044783f019000398cca62822072eb8a5aa" },
    { "ee1dc03b63039a4647d072bedeb313d79cf50a5782af75026731de97d480bf8b", "6af0d34775f8e5011c9744fe81c77ee93d8f3db0dee9dd3b9f558b9b74cfaf1b",
      "5e41dd9d286a05a8a0217360824a4bb886813e98199486478bcfd057d031e44f69",
      "04f307f91da982ad6b126ace7ecbcd836bdb04e4c2df5c42a467d444f980f522857816f6c80d230e23931e7480d6fd14"
      "29a234d2771262b99b4dd8a1af59c1bc1a260537c46a20e543617c04b85d8d852aeb4ec2b2ed82cfeb6a3aa5b759a408"
      "23666afa8d719125c0af1d5a96919b9ff2e60d4373d17f929b163d27bea0ec6af528" },
    { "99cdf7a945b49a0b039ed12b4d95e50de6479086a64dffa7abbc5848f45b7619", "c4eeab793e05c6dd617d5377d9d2ab9042a9e83125feca509cc589cdf8c3c319",
      "90ef6d3cb279b5f16f6e41c770b6733b884c9b1cfb08e340bdc44f0a620b622ae7bb474f92657263470302dacf7d4f5d"
      "7179cd0f5097abb044903a6e8577c0ee7c0de2a2d7908957bebc27f1b201549c45f33929105ae4a1256dcb88556777a6"
      "78c2660a",
      "046f3364495be1e6b64a23df76da38a80a2ae933f1f9b59dfb141f1584599995f9cdc1c1bb989722e9cc095c8c4cd8f2"
      "82298888fa5f4cf2974a05a7bbc78abd93480c9294fe0d350d081ef02db7cb2aca4cf6fe0537bb50f21f3f8727a07aad"
      "d53f5788ebf6dbee50798b43a98e988a69a02ccc3a28c1e099d5fbd9828c2c9f4655d791841d3bf6d6f7ae6c263fea6b"
      "1588507435eb30edff1a4c44ade0a56b46261befb63366ba64deb0476c35f89dda452b79b6bd3cd774dda6f1a308943c"
      "389ab358c5" },
};
// key exchange on sm2p256v1: dA, rA, dB, rB, K (48 bytes), SB, SA
const char* const kex_vector[] = { "50a3a907f4210f7479b8a74e67d22d80b3b2f170c48676e0f0d0c23d31918f5a", "1e523f2a1e2051636e00b8778754b198fe2b1e7b3167fddb1c6c00ce4080c72e", "ff280b07644e147f382f46424684517b78c88a9df6f7e6cdddaa3ba1d2b60f68", "1ebe420a4b970dcf7b3eb7cb6103abd5fee9ad210e84020de9bc8093047dde76",
    "de3134b550a38c99150f9175a308f1ecf019480eb7735d55d480ba76604b590e7a953e4c4a8f56660e97ad5ecee00d49",
    "26a0a0841c9d65e9a5d7e234ad4e6e241e6c2f5ccde12e41ba3fb63f2d417646", "b9ede3215074cb90a3ad808fd1dfaf228348bdd7933766dc0ee54e956f8def43" };

// the 256-bit test curve of the examples in GB/T 32918 (draft-shen-sm2-ecdsa-02)
const ecc_detail::curve_params test_curve_params = {
    "8542D69E 4C044F18 E8B92435 BF6FF7DE 45728391 5C45517D 722EDB8B 08F1DFC3",
    "787968B4 FA32C3FD 2417842E 73BBFEFF 2F3C848B 6831D7E0 EC65228B 3937E498",
    "63E4C6D3 B23B0C84 9CF84241 484BFE48 F61D59A5 B16BA06E 6E12D1DA 27C5249A",
    "421DEBD6 1B62EAB6 746434EB C3CC315E 32220B3B ADD50BDC 4C4E6C14 7FEDD43D",
    "0680512B CBB42C07 D47349D2 153B70C4 E5D7FDFC BFA36EA1 A85841B9 E46E09A2",
    "8542D69E 4C044F18 E8B92435 BF6FF7DD 29772063 0485628D 5AE74EE7 C32E79B7"
};

// the random generator that gives these bytes (a fixed k or r)
sm2_random fixed_random(std::string_view hex)
{
    auto k = from_hex(hex);
    return [k](unsigned char* p, size_t n) {
        ASSERT_EQ(n, k.size());
        std::memcpy(p, k.data(), n);
    };
}

std::vector<unsigned char> bytes_of(std::string_view s)
{
    return { s.begin(), s.end() };
}

template <typename CurveT>
std::string hex_of(CurveT const& c, typename CurveT::elem const& x) // x in the Montgomery form of fp
{
    unsigned char b[32];
    c.fp().to_bytes(b, x);
    return to_hex(std::span<const unsigned char>{ b });
}

template <typename CurveT>
std::string hex_plain(typename CurveT::elem const& x)
{
    unsigned char b[32];
    x.to_be(b);
    return to_hex(std::span<const unsigned char>{ b });
}

template <typename CurveT>
std::string point_hex(CurveT const& c, typename CurveT::jacobian const& p)
{
    const auto a = c.to_affine(p);
    return hex_of(c, a.x) + hex_of(c, a.y);
}

// the field and the point multiplication with LimbT limbs
template <typename LimbT>
void check_arithmetic()
{
    SCOPED_TRACE(8 * sizeof(LimbT));
    auto const& c = sm2_detail::curve<LimbT>();
    using curve_t = std::remove_cvref_t<decltype(c)>;
    using elem = typename curve_t::elem;
    auto const& fp = c.fp();
    auto load = [&](const char* h) { return fp.to_mont(elem::from_hex(h)); };
    for (auto const& v : field_vectors) {
        const elem a = load(v.a), b = load(v.b);
        elem r;
        fp.add(r, a, b); EXPECT_EQ(hex_of(c, r), v.sum);
        fp.sub(r, a, b); EXPECT_EQ(hex_of(c, r), v.diff);
        fp.mul(r, a, b); EXPECT_EQ(hex_of(c, r), v.prod);
        fp.inv(r, a); EXPECT_EQ(hex_of(c, r), v.inv);
        elem sq, root, nroot;
        fp.sqr(sq, a);
        ASSERT_TRUE(fp.sqrt(root, sq));
        fp.neg(nroot, root);
        EXPECT_TRUE(root == a || nroot == a);
    }
    {
        // a non-residue has no root: -1 for p = 3 mod 4
        elem m1, r;
        fp.neg(m1, fp.one());
        EXPECT_FALSE(fp.sqrt(r, m1));
    }
    for (auto const& v : base_vectors) {
        SCOPED_TRACE(v.k);
        const elem k = elem::from_hex(v.k);
        EXPECT_EQ(point_hex(c, c.mul_base(k)), v.xy);
    }
    // n G = O, (n - 1) G + G = O, 2 G = G + G
    EXPECT_TRUE(c.mul_base(c.fn().modulus()).is_infinity());
    elem nm1;
    ecc_detail::sub(nm1, c.fn().modulus(), elem::from_limb(1));
    const auto g = c.to_jacobian(c.g());
    EXPECT_TRUE(c.add(c.mul_base(nm1), g).is_infinity());
    EXPECT_EQ(point_hex(c, c.add(g, g)), point_hex(c, c.dbl(g)));
    EXPECT_EQ(point_hex(c, c.add(c.dbl(g), c.negate(g))), point_hex(c, g));
    EXPECT_TRUE(c.on_curve(c.g()));
}

// the examples of the standard on its test curve
template <typename LimbT>
void check_standard_examples()
{
    SCOPED_TRACE(8 * sizeof(LimbT));
    const sm2_detail::curve_type<LimbT> c{ test_curve_params };
    using curve_t = sm2_detail::curve_type<LimbT>;
    using elem = typename curve_t::elem;
    const auto alice = bytes_of("ALICE123@YAHOO.COM"), bill = bytes_of("BILL456@YAHOO.COM");

    // signature (appendix A.2)
    const elem d = elem::from_hex("128B2FA8 BD433C6C 068C8D80 3DFF7979 2A519A55 171B1B65 0C23661D 15897263");
    const auto pub = sm2_detail::public_of(c, d);
    EXPECT_EQ(hex_of(c, pub.x) + hex_of(c, pub.y), "0ae4c7798aa0f119471bee11825be46202bb79e2a5844495e97c04ff4df2548a"
        "7c0240f88f1cd4e16352a73c17b7f16f07353e53a176d684a9fe0c6bb798e857");
    const auto z = sm2_detail::za(c, alice, pub);
    EXPECT_EQ(to_hex(z), "f4a38489e32b45b6f876e3ac2168ca392362dc8f23459c1d1146fc3dbfb7bc9a");
    sm3_detail::sm3_impl h;
    h.input(z.data(), z.size());
    h.input("message digest", 14);
    unsigned char e[32];
    sm2_detail::sm3_digest(h, e);
    EXPECT_EQ(to_hex(std::span<const unsigned char>{ e }), "b524f552cd82b8b028476e005c377fb19a87e6fc682d48bb5d42e3d9b9effe76");
    const auto sig = sm2_detail::sign_digest(c, d, e, fixed_random("6CB28D99385C175C94F94E934817663FC176D925DD72B727260DBAAE1FB2F96F"));
    EXPECT_EQ(hex_plain<curve_t>(sig.r), "40f1ec59f793d9f49e09dcef49130d4194f79fb1eed2caa55bacdb49c4e755d1");
    EXPECT_EQ(hex_plain<curve_t>(sig.s), "6fc6dac32c5d5cf10c77dfb20f7c2eb667a457872fb09ec56327a67ec7deebe7");
    EXPECT_TRUE(sm2_detail::verify_digest(c, pub, e, sig));
    e[0] ^= 1;
    EXPECT_FALSE(sm2_detail::verify_digest(c, pub, e, sig));

    // encryption (appendix C.2), C1 || C2 || C3
    const elem db = elem::from_hex("1649AB77 A00637BD 5E2EFE28 3FBF3535 34AA7F7C B89463F2 08DDBC29 20BB0DA0");
    const auto pb = sm2_detail::public_of(c, db);
    const auto msg = bytes_of("encryption standard");
    const auto ct = sm2_detail::encrypt(c, pb, msg, sm2_ciphertext_format::c1c2c3,
        fixed_random("4C62EEFD6ECFC2B95B92FD6C3D9575148AFA17425546D49018E5388D49DD7B4F"));
    EXPECT_EQ(to_hex(ct), "04245c26fb68b1ddddb12c4b6bf9f2b6d5fe60a383b0d18d1c4144abf17f6252e776cb9264c2a7e88e52b19903fdc473"
        "78f605e36811f5c07423a24b84400f01b8650053a89b41c418b0c3aad00d886c002864679c3d7360c30156fab7c80a02"
        "76712da9d8094a634b766d3a285e07480653426d");
    EXPECT_EQ(sm2_detail::decrypt(c, db, ct, sm2_ciphertext_format::c1c2c3), msg);

    // key exchange (appendix B.2)
    const elem da = elem::from_hex("6FCBA2EF 9AE0AB90 2BC3BDE3 FF915D44 BA4CC78F 88E2F8E7 F8996D3B 8CCEEDEE");
    const elem dbk = elem::from_hex("5E35D7D3 F3C54DBA C72E6181 9E730B01 9A84208C A3A35E4C 2E353DFC CB2A3B53");
    const elem ra = elem::from_hex("83A2C9C8 B96E5AF7 0BD480B4 72409A9A 327257F1 EBB73F5B 073354B2 48668563");
    const elem rb = elem::from_hex("33FE2194 0342161C 55619C4A 0C060293 D543C80A F19748CE 176D8347 7DE71C80");
    const auto pa = sm2_detail::public_of(c, da), pbk = sm2_detail::public_of(c, dbk);
    const auto pra = sm2_detail::public_of(c, ra), prb = sm2_detail::public_of(c, rb);
    const auto kb = sm2_detail::key_exchange(c, false, dbk, pbk, bill, rb, prb, pa, alice, pra, 16);
    const auto ka = sm2_detail::key_exchange(c, true, da, pa, alice, ra, pra, pbk, bill, prb, 16);
    EXPECT_EQ(to_hex(kb.key), "55b0ac62a6b927ba23703832c853ded4");
    EXPECT_EQ(to_hex(ka.key), "55b0ac62a6b927ba23703832c853ded4");
    EXPECT_EQ(to_hex(kb.confirmation), "284c8f198f141b502e81250f1581c7e9eeb4ca6990f9e02df388b45471f5bc5c"); // SB
    EXPECT_EQ(to_hex(ka.expected_confirmation), "284c8f198f141b502e81250f1581c7e9eeb4ca6990f9e02df388b45471f5bc5c"); // S1
    EXPECT_EQ(to_hex(ka.confirmation), "23444daf8ed7534366cb901c84b3bdbb63504f4065c1116c91a4c00697e6cf7a"); // SA
    EXPECT_EQ(to_hex(kb.expected_confirmation), "23444daf8ed7534366cb901c84b3bdbb63504f4065c1116c91a4c00697e6cf7a"); // S2
}

}

void sm2_test()
{
    check_arithmetic<std::uint32_t>();
    check_arithmetic<std::uint64_t>();
    check_standard_examples<std::uint32_t>();
    check_standard_examples<std::uint64_t>();

    // signatures with a given k: the quark, the functions
    for (auto const& v : sign_vectors) {
        SCOPED_TRACE(v.len);
        const auto d = from_hex(v.d);
        const auto msg = from_hex(v.msg);
        const auto id = bytes_of(v.id);
        const auto pub = sm2_public_key(d);
        EXPECT_EQ(push_chunked(int8 | sm2_sign(d, id, sm2_signature_format::raw, fixed_random(v.k)), msg, 7), v.sig);
        EXPECT_EQ(to_hex(sm2_sign_message(d, msg, id, sm2_signature_format::raw, fixed_random(v.k))), v.sig);
        const auto sig = from_hex(v.sig);
        EXPECT_TRUE(sm2_verify_message(pub, msg, sig, id));
        EXPECT_EQ(push_chunked(int8 | sm2_verify(pub, sig, id), msg, 5), "");
        auto bad = sig;
        bad[40] ^= 0x10;
        EXPECT_FALSE(sm2_verify_message(pub, msg, bad, id));
        EXPECT_THROW_PREFIX((void)push_chunked(int8 | sm2_verify(pub, bad, id), msg, 5), "sm2: signature verification failed");
        // DER
        const auto der = from_hex(push_chunked(int8 | sm2_sign(d, id, sm2_signature_format::der, fixed_random(v.k)), msg, 64));
        EXPECT_TRUE(sm2_verify_message(pub, msg, der, id, sm2_signature_format::der));
        EXPECT_FALSE(sm2_verify_message(pub, msg, der, id)); // not raw
    }

    // encryption with a given k
    for (auto const& v : encrypt_vectors) {
        const auto d = from_hex(v.d);
        const auto msg = from_hex(v.msg);
        SCOPED_TRACE(msg.size());
        const auto pub = sm2_public_key(d);
        EXPECT_EQ(push_chunked(int8 | sm2_encrypt(pub, sm2_ciphertext_format::c1c3c2, fixed_random(v.k)), msg, 9), v.ct);
        EXPECT_EQ(to_hex(sm2_encrypt_message(pub, msg, sm2_ciphertext_format::c1c3c2, fixed_random(v.k))), v.ct);
        EXPECT_EQ(push_chunked(int8 | sm2_decrypt(d), from_hex(v.ct), 11), v.msg);
        EXPECT_EQ(to_hex(sm2_decrypt_message(d, from_hex(v.ct))), v.msg);
    }

    // OpenSSL: its signatures (DER, the default ID and another), its ciphertext (DER)
    {
        const auto priv = from_hex(ossl_priv);
        const auto pub = from_hex(ossl_pub);
        EXPECT_EQ(to_hex(sm2_public_key(priv)), ossl_pub);
        const auto msg = bytes_of(ossl_msg);
        EXPECT_TRUE(sm2_verify_message(pub, msg, from_hex(ossl_sig_default), sm2_default_id, sm2_signature_format::der));
        EXPECT_TRUE(sm2_verify_message(pub, msg, from_hex(ossl_sig_alice), "ALICE123@YAHOO.COM", sm2_signature_format::der));
        EXPECT_FALSE(sm2_verify_message(pub, msg, from_hex(ossl_sig_alice), sm2_default_id, sm2_signature_format::der));
        EXPECT_EQ(push_chunked(int8 | sm2_verify(pub, from_hex(ossl_sig_default), sm2_default_id, sm2_signature_format::der), msg, 3), "");
        EXPECT_EQ(sm2_decrypt_message(priv, from_hex(ossl_ct), sm2_ciphertext_format::der), msg);
        EXPECT_EQ(push_chunked(int8 | sm2_decrypt(priv, sm2_ciphertext_format::der), from_hex(ossl_ct), 10), to_hex(msg));
    }

    // key exchange on sm2p256v1 with given ephemeral keys
    {
        const auto da = from_hex(kex_vector[0]), db = from_hex(kex_vector[2]);
        sm2_key_exchange a{ da, "ALICE123@YAHOO.COM", true, fixed_random(kex_vector[1]) };
        sm2_key_exchange b{ db, "BILL456@YAHOO.COM", false, fixed_random(kex_vector[3]) };
        const auto ka = a.compute(sm2_public_key(db), "BILL456@YAHOO.COM", b.ephemeral_key(), 48);
        const auto kb = b.compute(sm2_public_key(da), "ALICE123@YAHOO.COM", a.ephemeral_key(), 48);
        EXPECT_EQ(to_hex(ka.key), kex_vector[4]);
        EXPECT_EQ(to_hex(kb.key), kex_vector[4]);
        EXPECT_EQ(to_hex(kb.confirmation), kex_vector[5]);
        EXPECT_EQ(ka.expected_confirmation, kb.confirmation);
        EXPECT_EQ(to_hex(ka.confirmation), kex_vector[6]);
        EXPECT_EQ(kb.expected_confirmation, ka.confirmation);
    }

    // the same with the ephemeral private keys given explicitly
    {
        const auto da = from_hex(kex_vector[0]), db = from_hex(kex_vector[2]);
        sm2_key_exchange a{ da, "ALICE123@YAHOO.COM", true, sm2_ephemeral_key, from_hex(kex_vector[1]) };
        sm2_key_exchange b{ db, "BILL456@YAHOO.COM", false, sm2_ephemeral_key, from_hex(kex_vector[3]) };
        const auto ka = a.compute(sm2_public_key(db), "BILL456@YAHOO.COM", b.ephemeral_key(), 48);
        const auto kb = b.compute(sm2_public_key(da), "ALICE123@YAHOO.COM", a.ephemeral_key(), 48);
        EXPECT_EQ(to_hex(ka.key), kex_vector[4]);
        EXPECT_EQ(to_hex(kb.key), kex_vector[4]);
        EXPECT_EQ(to_hex(kb.confirmation), kex_vector[5]);
        EXPECT_EQ(ka.expected_confirmation, kb.confirmation);
        EXPECT_EQ(to_hex(ka.confirmation), kex_vector[6]);
        EXPECT_EQ(kb.expected_confirmation, ka.confirmation);
        // the same R as the replayed generator
        sm2_key_exchange ar{ da, "ALICE123@YAHOO.COM", true, fixed_random(kex_vector[1]) };
        EXPECT_EQ(a.ephemeral_key(), ar.ephemeral_key());

        // r in [1, n - 1]
        const char* n = "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123";
        const char* nm1 = "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54122";
        const std::string one(63, '0');
        EXPECT_NO_THROW((sm2_key_exchange{ da, "A", true, sm2_ephemeral_key, from_hex(nm1) }));
        EXPECT_NO_THROW((sm2_key_exchange{ da, "A", true, sm2_ephemeral_key, from_hex(one + "1") }));
        EXPECT_THROW_PREFIX((sm2_key_exchange{ da, "A", true, sm2_ephemeral_key, from_hex(one + "0") }), "sm2: wrong ephemeral private key");
        EXPECT_THROW_PREFIX((sm2_key_exchange{ da, "A", true, sm2_ephemeral_key, from_hex(n) }), "sm2: wrong ephemeral private key");
        EXPECT_THROW_PREFIX((sm2_key_exchange{ da, "A", true, sm2_ephemeral_key, from_hex(std::string(64, 'f')) }), "sm2: wrong ephemeral private key");
        EXPECT_THROW_PREFIX((sm2_key_exchange{ da, "A", true, sm2_ephemeral_key, from_hex(std::string(62, '1')) }), "sm2: wrong ephemeral private key"); // 31 bytes
    }

    // random keys: round trips in all the formats, the pull iterator
    for (int i = 0; i < 4; ++i) {
        const auto priv = sm2_generate_private_key();
        const auto pub = sm2_public_key(priv);
        std::vector<unsigned char> msg(37 * i + 3);
        for (size_t j = 0; j < msg.size(); ++j) msg[j] = static_cast<unsigned char>(j * 7 + i);
        for (auto fmt : { sm2_signature_format::raw, sm2_signature_format::der }) {
            const auto sig = sm2_sign_message(priv, msg, sm2_default_id, fmt);
            EXPECT_TRUE(sm2_verify_message(pub, msg, sig, sm2_default_id, fmt));
            EXPECT_TRUE(sm2_verify_message(std::span{ pub }.subspan(1), msg, sig, sm2_default_id, fmt)); // x || y
        }
        for (auto fmt : { sm2_ciphertext_format::c1c3c2, sm2_ciphertext_format::c1c2c3, sm2_ciphertext_format::der }) {
            const auto ct = sm2_encrypt_message(pub, msg, fmt);
            EXPECT_EQ(sm2_decrypt_message(priv, ct, fmt), msg);
            std::vector<unsigned char> out;
            quark_pull_iterator it{ int8 | sm2_decrypt(priv, fmt), std::span<const unsigned char>{ ct } };
            for (auto sp = *it; !sp.empty(); sp = *(++it)) out.insert(out.end(), sp.begin(), sp.end());
            EXPECT_EQ(out, msg);
        }
        {
            std::vector<unsigned char> sig;
            quark_pull_iterator it{ int8 | sm2_sign(priv), std::span<const unsigned char>{ msg } };
            for (auto sp = *it; !sp.empty(); sp = *(++it)) sig.insert(sig.end(), sp.begin(), sp.end());
            EXPECT_TRUE(sm2_verify_message(pub, msg, sig));
        }
    }

    // a compressed public key
    {
        const auto priv = from_hex(ossl_priv);
        const auto pub = sm2_public_key(priv);
        std::vector<unsigned char> comp(pub.begin(), pub.begin() + 33);
        comp[0] = static_cast<unsigned char>(2 | (pub[64] & 1));
        EXPECT_EQ(to_hex(sm2_public_key(priv)), to_hex(std::span<const unsigned char>{ pub }));
        EXPECT_TRUE(sm2_verify_message(comp, bytes_of(ossl_msg), from_hex(ossl_sig_default), sm2_default_id, sm2_signature_format::der));
        comp[0] ^= 1;
        EXPECT_FALSE(sm2_verify_message(comp, bytes_of(ossl_msg), from_hex(ossl_sig_default), sm2_default_id, sm2_signature_format::der));
    }

    // errors
    const auto priv = from_hex(ossl_priv);
    const auto pub = from_hex(ossl_pub);
    const auto msg = bytes_of("abc");
    const auto n = from_hex("fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123");
    auto nm1 = n;
    nm1.back() -= 1;
    const std::vector<unsigned char> zero(32);
    EXPECT_THROW_PREFIX((void)sm2_public_key(msg), "sm2: wrong private key size, 32 bytes expected");
    EXPECT_THROW_PREFIX((void)sm2_public_key(zero), "sm2: wrong private key, it must be in [1, n - 2]");
    EXPECT_THROW_PREFIX((void)sm2_public_key(nm1), "sm2: wrong private key, it must be in [1, n - 2]");
    auto badpub = pub;
    badpub[64] ^= 1;
    EXPECT_THROW_PREFIX((void)sm2_verify_message(badpub, msg, zero), "sm2: wrong public key");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | sm2_encrypt(badpub), msg, 3), "sm2: wrong public key");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | sm2_sign(zero), msg, 3), "sm2: wrong private key");
    EXPECT_FALSE(sm2_verify_message(pub, msg, zero));                         // a wrong size
    EXPECT_FALSE(sm2_verify_message(pub, msg, std::vector<unsigned char>(64))); // r = s = 0
    {
        std::vector<unsigned char> rs(n.begin(), n.end());
        rs.insert(rs.end(), n.begin(), n.end());
        EXPECT_FALSE(sm2_verify_message(pub, msg, rs));                       // r = s = n
    }
    {
        auto ct = sm2_encrypt_message(pub, msg);
        ct.back() ^= 1;
        EXPECT_THROW_PREFIX((void)sm2_decrypt_message(priv, ct), "sm2: decryption failed");
        ct.back() ^= 1;
        ct[64] ^= 1;
        EXPECT_THROW_PREFIX((void)sm2_decrypt_message(priv, ct), "sm2: wrong ciphertext, C1 is not a point on the curve");
        EXPECT_THROW_PREFIX((void)sm2_decrypt_message(priv, std::span{ ct }.first(96)), "sm2: malformed ciphertext");
        EXPECT_THROW_PREFIX((void)sm2_decrypt_message(priv, ct, sm2_ciphertext_format::der), "sm2: malformed ciphertext");
    }
    EXPECT_THROW_PREFIX((void)sm2_sign_message(priv, msg, std::vector<char>(8192, 'x')), "sm2: the ID is too long, at most 8191 bytes");
}

}

#endif

// SM9
#include "dataforge/pubkey/sm9.hpp"
#include "dataforge/pubkey/sm9_keys.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

namespace {

// GM/T 0044 examples: e(P1, Ppubs) and e(RA, deB) (the GmSSL tests)
const char* const sm9_ppubs =
    "9F64080B3084F733E48AFF4B41B565011CE0711C5E392CFB0AB1B6791B94C408"
    "29DBA116152D1F786CE843ED24A3B573414D2177386A92DD8F14D65696EA5E32"
    "69850938ABEA0112B57329F447E3A0CBAD3E2FDB1A77F335E89E1408D0EF1C25"
    "41E00A53DDA532DA1A7CE027B7A46F741006E85F5CDFF0730E75C05FB4E3216D";
const char* const sm9_pairing1 =
    "4e378fb5561cd0668f906b731ac58fee25738edf09cadc7a29c0abc0177aea6d28b3404a61908f5d6198815c99af1990c8af38655930058c28c21bb539ce0000"
    "38bffe40a22d529a0c66124b2c308dac9229912656f62b4facfced408e02380fa01f2c8bee81769609462c69c96aa923fd863e209d3ce26dd889b55e2e3873db"
    "67e0e0c2eed7a6993dce28fe9aa2ef56834307860839677f96685f2b44d0911f5a1ae172102efd95df7338dbc577c66d8d6c15e0a0158c7507228efb078f42a6"
    "1604a3fcfa9783e667ce9fcb1062c2a5c6685c316dda62de0548baa6ba30038b93634f44fa13af76169f3cc8fbea880adaff8475d5fd28a75deb83c44362b439"
    "b3129a75d31d17194675a1bc56947920898fbf390a5bf5d931ce6cbb3340f66d4c744e69c4a2e1c8ed72f796d151a17ce2325b943260fc460b9f73cb57c9014b"
    "84b87422330d7936eaba1109fa5a7a7181ee16f2438b0aeb2f38fd5f7554e57aaab9f06a4eeba4323a7833db202e4e35639d93fa3305af73f0f071d7d284fcfb";
const char* const sm9_ra =
    "7CBA5B19069EE66AA79D490413D11846B9BA76DD22567F809CF23B6D964BB265A9760C99CB6F706343FED05637085864958D6C90902ABA7D405FBEDF7B781599";
const char* const sm9_deb =
    "74CCC3AC9C383C60AF083972B96D05C75F12C8907D128A17ADAFBAB8C5A4ACF701092FF4DE89362670C21711B6DBE52DCD5F8E40C6654B3DECE573C2AB3D29B2"
    "44B0294AA04290E1524FF3E3DA8CFD432BB64DE3A8040B5B88D1B5FC86A4EBC18CFC48FB4FF37F1E27727464F3C34E2153861AD08E972D1625FC1A7BD18D5539";
const char* const sm9_pairing2 =
    "28542FB6954C84BE6A5F2988A31CB6817BA0781966FA83D9673A9577D3C0C1345E27C19FC02ED9AE37F5BB7BE9C03C2B87DE027539CCF03E6B7D36DE4AB45CD1"
    "A1ABFCD30C57DB0F1A838E3A8F2BF823479C978BD137230506EA6249C891049E3497477913AB89F5E2960F382B1B5C8EE09DE0FA498BA95C4409D630D343DA40"
    "4FEC93472DA33A4DB6599095C0CF895E3A7B993EE5E4EBE3B9AB7D7D5FF2A3D1647BA154C3E8E185DFC33657C1F128D480F3F7E3F16801208029E19434C733BB"
    "73F21693C66FC23724DB26380C526223C705DAF6BA18B763A68623C86A632B050F63A071A6D62EA45B59A1942DFF5335D1A232C9C5664FAD5D6AF54C11418B0D"
    "8C8E9D8D905780D50E779067F2C4B1C8F83A8B59D735BB52AF35F56730BDE5AC861CCD9978617267CE4AD9789F77739E62F2E57B48C2FF26D2E90A79A1D86B93"
    "9B1CA08F64712E33AEDA3F44BD6CB633E0F722211E344D73EC9BBEBC921427656BA584CE742A2A3AB41C15D3EF94EDEB8EF74A2BDCDAAECC09ABA567981F6437";

std::string lower(std::string s)
{
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// a fixed r of fewer than 32 bytes, left-padded with zeros
sm9_random fixed_scalar(std::string_view hex)
{
    std::string h(64 - hex.size(), '0');
    h += hex;
    return fixed_random(h);
}

// the random generator that gives these parts in turn (a scalar, then an IV); the parts not asked for stay
sm9_random sequence_random(std::initializer_list<std::string_view> hex)
{
    auto parts = std::make_shared<std::vector<std::vector<unsigned char>>>();
    for (auto h : hex) parts->push_back(from_hex(h));
    auto pos = std::make_shared<size_t>(0);
    return [parts, pos](unsigned char* p, size_t n) {
        ASSERT_LT(*pos, parts->size());
        auto const& k = (*parts)[(*pos)++];
        ASSERT_EQ(n, k.size());
        std::memcpy(p, k.data(), n);
    };
}

struct sm9_block_vector { sm9_encryption_mode mode; const char* msg; const char* c3c2; };

// C3 || C2 of the encryption with SM4, the K1 || K2 and C1 of Appendix D; the IV 000102..0f (CBC, OFB,
// CFB). SM4-ECB of "Chinese IBE standard" is the block cipher example of the standard (gmsm); the rest
// are OpenSSL's SM4 with C3 = SM3(C2 || K2)
const sm9_block_vector sm9_block_vectors[] = {
    { sm9_encryption_mode::sm4_ecb, "Chinese IBE standard",
        "fd3c98dd92c44c68332675a370cceede31e0c5cd209c257601149d12b394a2bee05b6fac6f11b965268c994f00dba7a8bb00fd60583546cbdf4649250863f10a" },
    { sm9_encryption_mode::sm4_cbc, "Chinese IBE standard",
        "5631ea9b20ad406ece57d08f3a49c65ed81751951ada78ed9b1db620db415bd9000102030405060708090a0b0c0d0e0f839d668857d1c3b79adde8ca4bf79d8a34e8528db43f1d08578b245275a39892" },
    { sm9_encryption_mode::sm4_ofb, "Chinese IBE standard",
        "008cf6d676935f123ada08e6f3582c7362b2c4cdbe9c3064fb6f0faee6d8940d000102030405060708090a0b0c0d0e0f168acc24a9226a61a882034ec7bf94b02d08b8ea" },
    { sm9_encryption_mode::sm4_cfb, "Chinese IBE standard",
        "c7e1850fd8222585d2210c6adcabe8ed3a3b187850a7e7d24383e62958adb148000102030405060708090a0b0c0d0e0f168acc24a9226a61a882034ec7bf94b059fb766b" },
    { sm9_encryption_mode::sm4_ecb, "Chinese IBE standard, 32 bytes!!",
        "deaf072f642c24e1cc17d23aa2deac9c8c4734963a0d39daf9aed8612cfd1e35e05b6fac6f11b965268c994f00dba7a89b33afa253115322fb7cf0cd7028199cbf77b70bbe299991dc7edef23c0a2142" },
    { sm9_encryption_mode::sm4_cbc, "Chinese IBE standard, 32 bytes!!",
        "6a66abb259229bfc88fd33eb97108f9e41d545fc3a1b5b78cfc53cf984c4076e000102030405060708090a0b0c0d0e0f839d668857d1c3b79adde8ca4bf79d8a2da315014952fbd790b3c19930c8a07d2241c2d44cd2f85b098ca703575f94a4" },
    { sm9_encryption_mode::sm4_ofb, "Chinese IBE standard, 32 bytes!!",
        "cf39fa2fc4203e971f3ed2c7bf134fdaa9aefe3908458372d0acc14bf71121db000102030405060708090a0b0c0d0e0f168acc24a9226a61a882034ec7bf94b02d08b8ea58a1cd39c3be1e92adcdb992" },
    { sm9_encryption_mode::sm4_cfb, "Chinese IBE standard, 32 bytes!!",
        "59191943e0c24c8233f8d8a2cffeb48e890d6fad8aaa35b4f51f6f78842e9b51000102030405060708090a0b0c0d0e0f168acc24a9226a61a882034ec7bf94b059fb766bb220c46e6c2d2951b68ad03a" },
    { sm9_encryption_mode::sm4_ecb, "",
        "d0f97d783aa967f5635c69fb21ae54ed9cd21b6fd1979ec7d4eb9718a4e536bcbf77b70bbe299991dc7edef23c0a2142" },
    { sm9_encryption_mode::sm4_cbc, "",
        "d3f9b267ce974d67a4b680568d4764c937bcac05caaeba168764b437ad0ba5c2000102030405060708090a0b0c0d0e0f0ec610d0bbce63bbea379186af588716" },
    { sm9_encryption_mode::sm4_ofb, "",
        "a3223991274f68edcb2cefc8461098f9f8a91ea50e999076269e2dd7135bf5f2000102030405060708090a0b0c0d0e0f" },
};

template <typename LimbT>
void check_sm9_pairing()
{
    SCOPED_TRACE(8 * sizeof(LimbT));
    auto const& e = sm9_detail::engine<LimbT>();
    using engine_t = std::remove_cvref_t<decltype(e)>;
    typename engine_t::g2_affine q;
    ASSERT_TRUE(e.g2_decode(q, from_hex(sm9_ppubs)));
    ASSERT_TRUE(e.g2_on_curve(e.p2()));
    unsigned char buf[384];
    e.fp12_to_bytes(buf, e.pairing(e.g1().g(), q));
    EXPECT_EQ(to_hex(std::span<const unsigned char>{ buf }), sm9_pairing1);

    typename engine_t::curve_t::affine ra;
    ASSERT_TRUE(e.g1().decode(ra, from_hex(sm9_ra)));
    ASSERT_TRUE(e.g2_decode(q, from_hex(sm9_deb)));
    e.fp12_to_bytes(buf, e.pairing(ra, q));
    EXPECT_EQ(to_hex(std::span<const unsigned char>{ buf }), lower(sm9_pairing2));

    // bilinearity: e(aP, bQ) = e(P, Q)^(ab)
    using elem = typename engine_t::elem;
    const elem a = elem::from_hex("1234567890abcdef1234567890abcdef"), b = elem::from_hex("fedcba0987654321");
    const auto ap = e.g1().to_affine(e.g1().mul_base(a));
    const auto bq = e.g2_mul_affine(b, e.p2());
    elem ab;
    e.fn().mul(ab, e.fn().to_mont(a), e.fn().to_mont(b));
    const auto lhs = e.pairing(ap, bq);
    const auto rhs = e.fp12_pow(e.pairing(e.g1().g(), e.p2()), e.fn().from_mont(ab));
    EXPECT_TRUE(engine_t::fp12_eq(lhs, rhs));
    // n Q = O in G2, the inverse in Fp12
    EXPECT_TRUE(engine_t::g2_is_infinity(e.g2_mul(e.fn().modulus(), e.g2_to_jacobian(e.p2()))));
    EXPECT_TRUE(engine_t::fp12_eq(e.fp12_mul(lhs, e.fp12_inv(lhs)), e.fp12_one()));
}

}

void sm9_test()
{
    check_sm9_pairing<std::uint64_t>();
    check_sm9_pairing<std::uint32_t>();

    // GB/T 38635.2 (GM/T 0044) Appendix A: signature
    {
        const auto ks = from_hex("000130E78459D78545CB54C587E02CF480CE0B66340F319F348A1D5B1F2DC5F4");
        const auto ppubs = sm9_sign_master_public_key(ks);
        EXPECT_EQ(to_hex(std::span{ ppubs }.subspan(1)), lower(sm9_ppubs));
        const auto ds = sm9_sign_user_key(ks, "Alice");
        EXPECT_EQ(to_hex(ds), "04a5702f05cf1315305e2d6eb64b0deb923db1a0bcf0caff90523ac8754aa6982078559a844411f9825c109f5ee3f52d720dd01785392a727bb1556952b2b013d3");
        const auto msg = bytes_of("Chinese IBS standard");
        const char* sig = "823c4b21e4bd2dfe1ed92c606653e996668563152fc33f55d7bfbb9bd9705adb"
            "0473bf96923ce58b6ad0e13e9643a406d8eb98417c50ef1b29cef9adb48b6d598c856712f1c2e0968ab7769f42a99586aed139d5b8b3e15891827cc2aced9baa05";
        const auto r = "033c8616b06704813203dfd00965022ed15975c662337aed648835dc4b1cbe";
        EXPECT_EQ(push_chunked(int8 | sm9_sign(ds, ppubs, sm9_signature_format::raw, fixed_scalar(r)), msg, 7), sig);
        EXPECT_EQ(to_hex(sm9_sign_message(ds, ppubs, msg, sm9_signature_format::raw, fixed_scalar(r))), sig);
        EXPECT_TRUE(sm9_verify_message(ppubs, "Alice", msg, from_hex(sig)));
        EXPECT_EQ(push_chunked(int8 | sm9_verify(ppubs, "Alice", from_hex(sig)), msg, 5), "");
        EXPECT_FALSE(sm9_verify_message(ppubs, "Alicf", msg, from_hex(sig)));
        EXPECT_FALSE(sm9_verify_message(ppubs, "Alice", bytes_of("Chinese IBS standarD"), from_hex(sig)));
        EXPECT_THROW_PREFIX((void)push_chunked(int8 | sm9_verify(ppubs, "Bob", from_hex(sig)), msg, 5), "sm9: signature verification failed");
        const auto der = sm9_sign_message(ds, ppubs, msg, sm9_signature_format::der, fixed_scalar(r));
        EXPECT_TRUE(sm9_verify_message(ppubs, "Alice", msg, der, sm9_hid_sign, sm9_signature_format::der));
        EXPECT_FALSE(sm9_verify_message(ppubs, "Alice", msg, der));
    }

    // Appendix B: key exchange
    {
        const auto ke = from_hex("0002E65B0762D042F51F0D23542B13ED8CFA2E9A0E7206361E013A283905E31F");
        const auto ppube = sm9_encrypt_master_public_key(ke);
        const auto da = sm9_exchange_user_key(ke, "Alice"), db = sm9_exchange_user_key(ke, "Bob");
        sm9_key_exchange a{ da, ppube, "Alice", "Bob", true, sm9_hid_exchange, fixed_scalar("5879DD1D51E175946F23B1B41E93BA31C584AE59A426EC1046A4D03B06C8") };
        sm9_key_exchange b{ db, ppube, "Bob", "Alice", false, sm9_hid_exchange, fixed_scalar("018B98C44BEF9F8537FB7D071B2C928B3BC65BD3D69E1EEE213564905634FE") };
        EXPECT_EQ(to_hex(a.ephemeral_key()), "04" + lower(sm9_ra));
        const auto kb = b.compute(a.ephemeral_key(), 16);
        const auto ka = a.compute(b.ephemeral_key(), 16);
        EXPECT_EQ(to_hex(kb.key), "c5c13a8f59a97cdeae64f16a2272a9e7");
        EXPECT_EQ(to_hex(ka.key), "c5c13a8f59a97cdeae64f16a2272a9e7");
        EXPECT_EQ(to_hex(kb.confirmation), "3bb4bcee8139c960b4d6566db1e0d5f0b2767680e5e1bf934103e6c66e40ffee"); // SB
        EXPECT_EQ(ka.expected_confirmation, kb.confirmation);
        EXPECT_EQ(to_hex(ka.confirmation), "195d1b7256ba7e0e67c71202a25f8c94ff8241702c2f55d613ae1c6b98215172"); // SA
        EXPECT_EQ(kb.expected_confirmation, ka.confirmation);
    }

    // the same with the ephemeral private keys given explicitly
    {
        const auto ke = from_hex("0002e65b0762d042f51f0d23542b13ed8cfa2e9a0e7206361e013a283905e31f");
        const auto ppube = sm9_encrypt_master_public_key(ke);
        const auto da = sm9_exchange_user_key(ke, "Alice"), db = sm9_exchange_user_key(ke, "Bob");
        const auto ra = from_hex("00005879dd1d51e175946f23b1b41e93ba31c584ae59a426ec1046a4d03b06c8");
        const auto rb = from_hex("00018b98c44bef9f8537fb7d071b2c928b3bc65bd3d69e1eee213564905634fe");
        sm9_key_exchange a{ da, ppube, "Alice", "Bob", true, sm9_ephemeral_key, ra };
        sm9_key_exchange b{ db, ppube, "Bob", "Alice", false, sm9_ephemeral_key, rb, sm9_hid_exchange };
        EXPECT_EQ(to_hex(a.ephemeral_key()), "04" + lower(sm9_ra));
        const auto kb = b.compute(a.ephemeral_key(), 16);
        const auto ka = a.compute(b.ephemeral_key(), 16);
        EXPECT_EQ(to_hex(kb.key), "c5c13a8f59a97cdeae64f16a2272a9e7");
        EXPECT_EQ(to_hex(ka.key), "c5c13a8f59a97cdeae64f16a2272a9e7");
        EXPECT_EQ(to_hex(kb.confirmation), "3bb4bcee8139c960b4d6566db1e0d5f0b2767680e5e1bf934103e6c66e40ffee"); // SB
        EXPECT_EQ(ka.expected_confirmation, kb.confirmation);
        EXPECT_EQ(to_hex(ka.confirmation), "195d1b7256ba7e0e67c71202a25f8c94ff8241702c2f55d613ae1c6b98215172"); // SA
        EXPECT_EQ(kb.expected_confirmation, ka.confirmation);

        // r in [1, N - 1]
        const char* n = "b640000002a3a6f1d603ab4ff58ec74449f2934b18ea8beee56ee19cd69ecf25";
        const char* nm1 = "b640000002a3a6f1d603ab4ff58ec74449f2934b18ea8beee56ee19cd69ecf24";
        const std::string zeros(63, '0');
        EXPECT_NO_THROW((sm9_key_exchange{ da, ppube, "Alice", "Bob", true, sm9_ephemeral_key, from_hex(nm1) }));
        EXPECT_NO_THROW((sm9_key_exchange{ da, ppube, "Alice", "Bob", true, sm9_ephemeral_key, from_hex(zeros + "1") }));
        EXPECT_THROW_PREFIX((sm9_key_exchange{ da, ppube, "Alice", "Bob", true, sm9_ephemeral_key, from_hex(zeros + "0") }), "sm9: wrong ephemeral private key");
        EXPECT_THROW_PREFIX((sm9_key_exchange{ da, ppube, "Alice", "Bob", true, sm9_ephemeral_key, from_hex(n) }), "sm9: wrong ephemeral private key");
        EXPECT_THROW_PREFIX((sm9_key_exchange{ da, ppube, "Alice", "Bob", true, sm9_ephemeral_key, from_hex(std::string(64, 'f')) }), "sm9: wrong ephemeral private key");
        EXPECT_THROW_PREFIX((sm9_key_exchange{ da, ppube, "Alice", "Bob", true, sm9_ephemeral_key, from_hex(std::string(62, '1')) }), "sm9: wrong ephemeral private key"); // 31 bytes
    }

    // Appendix C: key encapsulation
    const auto ke = from_hex("0001EDEE3778F441F8DEA3D9FA0ACC4E07EE36C93F9A08618AF4AD85CEDE1C22");
    const auto ppube = sm9_encrypt_master_public_key(ke);
    const auto de = sm9_encrypt_user_key(ke, "Bob");
    {
        EXPECT_EQ(to_hex(ppube), "04787ed7b8a51f3ab84e0a66003f32da5c720b17eca7137d39abc66e3c80a892ff769de61791e5adc4b9ff85a31354900b202871279a8c49dc3f220f644c57a7b1");
        EXPECT_EQ(to_hex(de), "0494736acd2c8c8796cc4785e938301a139a059d3537b6414140b2d31eecf41683115bae85f5d8bc6c3dbd9e5342979acccf3c2f4f28420b1cb4f8c0b59a19b158"
            "7aa5e47570da7600cd760a0cf7beaf71c447f3844753fe74fa7ba92ca7d3b55f27538a62e7f7bfb51dce08704796d94c9d56734f119ea44732b50e31cdeb75c1");
        const auto w = sm9_wrap_key(ppube, "Bob", 32, sm9_hid_encrypt, fixed_scalar("74015F8489C01EF4270456F9E6475BFB602BDE7F33FD482AB4E3684A6722"));
        EXPECT_EQ(to_hex(w.ciphertext), "1edee2c3f465914491de44cefb2cb434ab02c308d9dc5e2067b4fed5aaac8a0f1c9b4c435eca35ab83bb734174c0f78fde81a53374aff3b3602bbc5e37be9a4c");
        EXPECT_EQ(to_hex(w.key), "4ff5cf86d2ad40c8f4bac98d76abdbde0c0e2f0a829d3f911ef5b2bce0695480");
        EXPECT_EQ(to_hex(sm9_unwrap_key(de, "Bob", w.ciphertext, 32)), to_hex(w.key));
    }

    // Appendix D: encryption (the KDF stream)
    {
        const auto msg = bytes_of("Chinese IBE standard");
        const char* ct = "2445471164490618e1ee20528ff1d545b0f14c8bcaa44544f03dab5dac07d8ff42ffca97d57cddc05ea405f2e586feb3a6930715532b8000759f13059ed59ac0"
            "ba672387bcd6de5016a158a52bb2e7fc429197bcab70b25afee37a2b9db9f3671b5f5b0e951489682f3e64e1378cdd5da9513b1c";
        const auto r = fixed_scalar("AAC0541779C8FC45E3E2CB25C12B5D2576B2129AE8BB5EE2CBE5EC9E785C");
        EXPECT_EQ(push_chunked(int8 | sm9_encrypt(ppube, "Bob", sm9_hid_encrypt, r), msg, 6), ct);
        EXPECT_EQ(to_hex(sm9_encrypt_message(ppube, "Bob", msg, sm9_hid_encrypt, r)), ct);
        EXPECT_EQ(sm9_decrypt_message(de, "Bob", from_hex(ct)), msg);
        EXPECT_EQ(push_chunked(int8 | sm9_decrypt(de, "Bob"), from_hex(ct), 13), to_hex(msg));
        auto bad = from_hex(ct);
        bad.back() ^= 1;
        EXPECT_THROW_PREFIX((void)sm9_decrypt_message(de, "Bob", bad), "sm9: decryption failed");
        EXPECT_THROW_PREFIX((void)sm9_decrypt_message(sm9_encrypt_user_key(ke, "Alice"), "Bob", from_hex(ct)), "sm9: decryption failed");
        bad = from_hex(ct);
        bad[63] ^= 1;
        EXPECT_THROW_PREFIX((void)sm9_decrypt_message(de, "Bob", bad), "sm9: wrong ciphertext, C1 is not a point of G1");
        EXPECT_THROW_PREFIX((void)sm9_decrypt_message(de, "Bob", std::span{ bad }.first(90)), "sm9: malformed ciphertext");
    }

    // Appendix D with SM4
    {
        const std::string c1 = "2445471164490618e1ee20528ff1d545b0f14c8bcaa44544f03dab5dac07d8ff42ffca97d57cddc05ea405f2e586feb3a6930715532b8000759f13059ed59ac0";
        const auto rng = [] { return sequence_random({ "0000AAC0541779C8FC45E3E2CB25C12B5D2576B2129AE8BB5EE2CBE5EC9E785C", "000102030405060708090a0b0c0d0e0f" }); };
        for (auto const& v : sm9_block_vectors) {
            SCOPED_TRACE(v.msg);
            SCOPED_TRACE(static_cast<int>(v.mode));
            const auto msg = bytes_of(v.msg);
            const std::string ct = c1 + v.c3c2;
            EXPECT_EQ(push_chunked(int8 | sm9_encrypt(ppube, "Bob", v.mode, sm9_hid_encrypt, rng()), msg, 6), ct);
            EXPECT_EQ(to_hex(sm9_encrypt_message(ppube, "Bob", msg, v.mode, sm9_hid_encrypt, rng())), ct);
            EXPECT_EQ(sm9_decrypt_message(de, "Bob", from_hex(ct), v.mode), msg);
            EXPECT_EQ(push_chunked(int8 | sm9_decrypt(de, "Bob", v.mode), from_hex(ct), 13), to_hex(msg));
            // the stream mode takes another K1 and K2, but for a C2 of 16 bytes (K1 || K2 is then the same:
            // the mode is not authenticated)
            if (ct.size() != 2 * (96 + 16)) {
                EXPECT_THROW_PREFIX((void)sm9_decrypt_message(de, "Bob", from_hex(ct)), "sm9: decryption failed");
            } else {
                EXPECT_NE(sm9_decrypt_message(de, "Bob", from_hex(ct)), msg);
            }
        }
        // the C3 of the block modes is the same for a C2: the ECB ciphertext as CBC has a wrong padding
        const auto ecb = from_hex(c1 + sm9_block_vectors[0].c3c2);
        EXPECT_THROW_PREFIX((void)sm9_decrypt_message(de, "Bob", ecb, sm9_encryption_mode::sm4_cbc), "sm9: decryption failed");
        auto bad = ecb;
        bad.back() ^= 1;
        EXPECT_THROW_PREFIX((void)sm9_decrypt_message(de, "Bob", bad, sm9_encryption_mode::sm4_ecb), "sm9: decryption failed");
        EXPECT_THROW_PREFIX((void)sm9_decrypt_message(de, "Bob", std::span{ ecb }.first(96 + 31), sm9_encryption_mode::sm4_ecb), "sm9: malformed ciphertext");
        EXPECT_THROW_PREFIX((void)sm9_decrypt_message(de, "Bob", std::span{ ecb }.first(96 + 16), sm9_encryption_mode::sm4_cbc), "sm9: malformed ciphertext");
        EXPECT_THROW_PREFIX((void)sm9_decrypt_message(de, "Bob", std::span{ ecb }.first(96 + 15), sm9_encryption_mode::sm4_ofb), "sm9: malformed ciphertext");
        EXPECT_THROW_PREFIX((void)sm9_decrypt_message(de, "Bob", std::span{ ecb }.first(96), sm9_encryption_mode::sm4_ecb), "sm9: malformed ciphertext");
        const auto unknown = static_cast<sm9_encryption_mode>(3);
        EXPECT_THROW_PREFIX((void)sm9_encrypt_message(ppube, "Bob", ecb, unknown), "sm9: unknown encryption mode");
        EXPECT_THROW_PREFIX((void)sm9_decrypt_message(de, "Bob", ecb, unknown), "sm9: unknown encryption mode");
        EXPECT_THROW_PREFIX((void)push_chunked(int8 | sm9_encrypt(ppube, "Bob", unknown), ecb, 5), "sm9: unknown encryption mode");
        EXPECT_THROW_PREFIX((void)push_chunked(int8 | sm9_decrypt(de, "Bob", unknown), ecb, 5), "sm9: unknown encryption mode");
    }

    // random keys: round trips, the pull iterator
    {
        const auto ks = sm9_generate_master_key();
        const auto ppubs = sm9_sign_master_public_key(ks);
        const auto ds = sm9_sign_user_key(ks, "user@example.com");
        const auto ke2 = sm9_generate_master_key();
        const auto ppube2 = sm9_encrypt_master_public_key(ke2);
        const auto de2 = sm9_encrypt_user_key(ke2, "user@example.com");
        for (size_t len : { 0, 1, 100 }) {
            SCOPED_TRACE(len);
            std::vector<unsigned char> msg(len);
            for (size_t j = 0; j < len; ++j) msg[j] = static_cast<unsigned char>(j * 13 + 1);
            const auto sig = sm9_sign_message(ds, ppubs, msg);
            EXPECT_TRUE(sm9_verify_message(ppubs, "user@example.com", msg, sig));
            const auto ct = sm9_encrypt_message(ppube2, "user@example.com", msg);
            EXPECT_EQ(ct.size(), 96 + len);
            std::vector<unsigned char> out;
            quark_pull_iterator it{ int8 | sm9_decrypt(de2, "user@example.com"), std::span<const unsigned char>{ ct } };
            for (auto sp = *it; !sp.empty(); sp = *(++it)) out.insert(out.end(), sp.begin(), sp.end());
            EXPECT_EQ(out, msg);
            for (auto mode : { sm9_encryption_mode::sm4_ecb, sm9_encryption_mode::sm4_cbc, sm9_encryption_mode::sm4_ofb, sm9_encryption_mode::sm4_cfb }) {
                SCOPED_TRACE(static_cast<int>(mode));
                const auto bct = sm9_encrypt_message(ppube2, "user@example.com", msg, mode);
                const size_t c2len = mode == sm9_encryption_mode::sm4_ecb ? (len / 16 + 1) * 16
                    : mode == sm9_encryption_mode::sm4_cbc ? (len / 16 + 2) * 16 : 16 + len;
                EXPECT_EQ(bct.size(), 96 + c2len);
                EXPECT_EQ(sm9_decrypt_message(de2, "user@example.com", bct, mode), msg);
                out.clear();
                quark_pull_iterator bit{ int8 | sm9_decrypt(de2, "user@example.com", mode), std::span<const unsigned char>{ bct } };
                for (auto sp = *bit; !sp.empty(); sp = *(++bit)) out.insert(out.end(), sp.begin(), sp.end());
                EXPECT_EQ(out, msg);
            }
        }
        const auto w = sm9_wrap_key(ppube2, "user@example.com", 48);
        EXPECT_EQ(sm9_unwrap_key(de2, "user@example.com", w.ciphertext, 48), w.key);
        const auto xa = sm9_exchange_user_key(ke2, "A"), xb = sm9_exchange_user_key(ke2, "B");
        sm9_key_exchange a{ xa, ppube2, "A", "B", true }, b{ xb, ppube2, "B", "A", false };
        const auto ka = a.compute(b.ephemeral_key(), 20), kb = b.compute(a.ephemeral_key(), 20);
        EXPECT_EQ(ka.key, kb.key);
        EXPECT_EQ(ka.expected_confirmation, kb.confirmation);
        EXPECT_EQ(kb.expected_confirmation, ka.confirmation);
    }

    // errors
    const auto msg = bytes_of("abc");
    const std::vector<unsigned char> zero(32);
    const auto n = from_hex("b640000002a3a6f1d603ab4ff58ec74449f2934b18ea8beee56ee19cd69ecf25");
    EXPECT_THROW_PREFIX((void)sm9_sign_master_public_key(msg), "sm9: wrong master key size, 32 bytes expected");
    EXPECT_THROW_PREFIX((void)sm9_sign_master_public_key(zero), "sm9: wrong master key, it must be in [1, n - 1]");
    EXPECT_THROW_PREFIX((void)sm9_encrypt_master_public_key(n), "sm9: wrong master key, it must be in [1, n - 1]");
    auto badpub = ppube;
    badpub[64] ^= 1;
    EXPECT_THROW_PREFIX((void)sm9_encrypt_message(badpub, "Bob", msg), "sm9: wrong master public key");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | sm9_encrypt(badpub, "Bob"), msg, 3), "sm9: wrong master public key");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | sm9_decrypt(ppube, "Bob"), msg, 3), "sm9: wrong private key");
    EXPECT_THROW_PREFIX((void)sm9_sign_message(de, ppube, msg), "sm9: wrong private key");
    EXPECT_FALSE(sm9_verify_message(sm9_sign_master_public_key(ke), "Bob", msg, zero));
    EXPECT_THROW_PREFIX((void)sm9_wrap_key(ppube, "Bob", 0), "sm9: the key size must be positive");
}


namespace {

// GmSSL 3.1 (master of 2026-12-15): gmssl sm9setup / sm9keygen with the passwords P@ssw0rd (master keys) and
// 123456 (user keys, IDs Alice and Bob), sm9encrypt of "Secret text" to Bob, sm9sign of it by Alice
const char* const gmssl_sign_msk =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIIBNjBhBgkqhkiG9w0BBQ0wVDA0BgkqhkiG9w0BBQwwJwQQk2Oqglu09Wr0NqFz\n"
    "Y4DkVAIDAQAAAgEQMAsGCSqBHM9VAYMRAjAcBggqgRzPVQFoAgQQU1H6NlP3qbJ+\n"
    "zfEmbkWLoASB0M/Ztd5O9GsKxt4TtkpH0DccY9z86x5Oqh1pa1wjTKs8fDCGwnh4\n"
    "c6p9cgOnJEJoU47vfcmWHOUEmfCttkSPsA9mMzN+kj3MuBUWypuD4rD8Yrd76U8l\n"
    "zPWheRqg88QcGmjykF5VGeW5bZf5Rvs4fhMSruvATQ54WwXLZlMcc2STf/mIgHgj\n"
    "AXKezb5ogEofHr+bgHgCbM1BGi/OV562dBsAXSyrb700DjnpESk68NjFPUCubGE/\n"
    "MA3psuxndoV5juCMjvYxItPqIYwXWbWhGPQ=\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n";
const char* const gmssl_sign_mpk =
    "-----BEGIN SM9 SIGN MASTER PUBLIC KEY-----\n"
    "MIGFA4GCAARzHSPK4tb2+FTrikJ5wxcdrcdtwzGRh//mJ6nqDKhYc0oj5MIVg+OL\n"
    "aOxg+9CcmGWGv9snTZpdWKxCLJvPI4ZuQQ7/EikWJGPqLmZgj+P/n8cr9QiXQtH+\n"
    "xoZ/wkBA2e94QR1VL3AfkW7e9J1n+APfkoK3cRd8Tgd/MmsjV7Kw6w==\n"
    "-----END SM9 SIGN MASTER PUBLIC KEY-----\n";
const char* const gmssl_sign_key =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIIBVjBhBgkqhkiG9w0BBQ0wVDA0BgkqhkiG9w0BBQwwJwQQHPAn+WQ+dRywYOWW\n"
    "3y49YwIDAQAAAgEQMAsGCSqBHM9VAYMRAjAcBggqgRzPVQFoAgQQos2hWdIq/KmY\n"
    "gejxx+Y3RQSB8MbfOM7yXV0MvgDOwB+Smr0ezAVaU3lgv+CpbirMiEejoj7XvqZR\n"
    "L6jxr/I5XFsc1aLjWMVXejFhwuKGj1Le9/drjeyqKdZCgq80LUZ838uM01S29leu\n"
    "JIknUd+vIECOD7dCdHzzBFm0DPM+YQ2eC3aFRcFfm0hj0M/aEQai0UXQpb030eb0\n"
    "HReKMsN+M2yQiV/507dxW8y7zzDTTQqGOwYzbye2nwwiojLYDPA3s3+fRcHW/ImR\n"
    "Q9qeqpEa8feqBkU4yx2c2TeOhyumn3MtCSGJ8o/LrGYdnhntSUia1wnzc7ehk0bx\n"
    "YJWqr6s+ScG+mQ==\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n";
const char* const gmssl_enc_msk =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIH2MGEGCSqGSIb3DQEFDTBUMDQGCSqGSIb3DQEFDDAnBBCwnZWvaYlJzFuQVS8N\n"
    "XPOMAgMBAAACARAwCwYJKoEcz1UBgxECMBwGCCqBHM9VAWgCBBAFVitGVrnBJODR\n"
    "Yz1DndLDBIGQHQdjqBppoU2QO4+e52LPaF3JWt29FqyATe3S3E1KPpSrZOGCTfFS\n"
    "hyCAYA/FMVMwl7t97uE3VpLHQjRn7OOxq8eNu9HMD1OCLyIvnCHDeFyJmiAAvI/5\n"
    "PkegRG9J74vr4kBHWfq4OleKtoT78IBe+p72kw4i4WqisfsS3ywFq8C4uBI/qaNo\n"
    "hkc0/vdd+Drt\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n";
const char* const gmssl_enc_mpk =
    "-----BEGIN SM9 ENC MASTER PUBLIC KEY-----\n"
    "MEQDQgAEJTHGVxGZgnh8LLhxqgHm3EOaULhH16W0ZS84E2N2CJE7rVFttqbs9Y6k\n"
    "B1ReCuqCCrSmKpFg50ZBk1EI3lwl3g==\n"
    "-----END SM9 ENC MASTER PUBLIC KEY-----\n";
const char* const gmssl_enc_key =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIIBVjBhBgkqhkiG9w0BBQ0wVDA0BgkqhkiG9w0BBQwwJwQQfFX+a7s6kf1M2G9u\n"
    "I2ubpQIDAQAAAgEQMAsGCSqBHM9VAYMRAjAcBggqgRzPVQFoAgQQrKjfbAn/YMLb\n"
    "5PoZXdewegSB8Ayd3ZyK2Z036yn+9pN3swU4yxS77+i1MgUSGuEaSg+uoTN9xJRG\n"
    "5WyHaAI20ROh82nFiOACfbU4lX8Qan3lhvU+AyKqtn1KdMSMaIULWzfY3H8ygGpg\n"
    "iu7mIrcL/fL/5veQYDcM3ucx+1qpO0LKspwpqJjZoqIgUnWDje5mMpZfyAlVzNpd\n"
    "uax1VrwA71LX8YYD5neeh+dzaXHZ02EPYoodOznuP90ak/fKQeiQs+NhVyfxebTc\n"
    "MPV5eSYaGDnU7sFZJ8F1ci7w9PPv+RnfYAdklEXp1kSiDhW7emFPtATCOKcGhKD5\n"
    "fuA4yJMQe8g1CQ==\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n";
const char* const gmssl_sm9_ct =
    "30760201000342000474bb2b8ae31c5291f8c789f21af343554d399b63b3d54592007816458c5ab4dc4b6465e4d1c5db"
    "f07cb988f74f5279baae1c579f50bd3384b01fdeae41fa6835042097bbec6a6979f75933f2068f5320424c61975a9139"
    "ba0b4f746dd6d28fb02465040bf5a8baf7a2ee4070814140";
const char* const gmssl_sm9_sig =
    "30660420b01d1cf14a68e4cbcc568ee2176cc0587a7ce81485370ad5abf98490cec6d94e034200043e65f70a4670cb07"
    "f417bf649ba1b4a874e43c7b43aa021d477fd76993b089ca1da2f1fb1c03629820ba2dea8bc335c1378d54f926165d32"
    "7443497ab54931f6";
// a PKCS#8 of the algorithm and parameters (the DER of their elements) over the private key
std::vector<unsigned char> sm9_pkcs8(std::string_view alg_hex, std::vector<unsigned char> const& inner)
{
    std::vector<unsigned char> c = from_hex("020100");
    const auto alg = from_hex(alg_hex);
    c.push_back(0x30);
    der_detail::der_length(c, alg.size());
    c.insert(c.end(), alg.begin(), alg.end());
    der_detail::der_octets(c, inner.data(), inner.size());
    return der_detail::der_sequence(c);
}

}

void sm9_formats_test()
{
    const auto msg = bytes_of("Secret text");

    // the keys of GmSSL
    const auto smk = sm9_private_key_from_pem(gmssl_sign_msk, "P@ssw0rd"sv);
    const auto emk = sm9_private_key_from_pem(gmssl_enc_msk, "P@ssw0rd"sv);
    const auto suk = sm9_private_key_from_pem(gmssl_sign_key, "123456"sv);
    const auto euk = sm9_private_key_from_pem(gmssl_enc_key, "123456"sv);
    EXPECT_EQ(smk.kind, sm9_key_kind::sign_master);
    EXPECT_EQ(emk.kind, sm9_key_kind::encrypt_master);
    EXPECT_EQ(suk.kind, sm9_key_kind::sign_user);
    EXPECT_EQ(euk.kind, sm9_key_kind::encrypt_user);
    const auto ppubs = sm9_master_public_key_from_pem(gmssl_sign_mpk);
    const auto ppube = sm9_master_public_key_from_pem(gmssl_enc_mpk);
    ASSERT_EQ(ppubs.size(), 129u);
    ASSERT_EQ(ppube.size(), 65u);
    EXPECT_EQ(smk.master_public_key, ppubs);
    EXPECT_EQ(emk.master_public_key, ppube);
    EXPECT_EQ(suk.master_public_key, ppubs);
    EXPECT_EQ(euk.master_public_key, ppube);
    EXPECT_EQ(to_hex(suk.key), to_hex(sm9_sign_user_key(smk.key, "Alice")));
    EXPECT_EQ(to_hex(euk.key), to_hex(sm9_encrypt_user_key(emk.key, "Bob")));
    // our master public keys: the same text
    EXPECT_EQ(sm9_master_public_key_to_pem(ppubs), gmssl_sign_mpk);
    EXPECT_EQ(sm9_master_public_key_to_pem(ppube), gmssl_enc_mpk);

    // its signature (DER) and ciphertext (SM9Cipher, C3 = HMAC-SM3)
    EXPECT_TRUE(sm9_verify_message(ppubs, "Alice", msg, from_hex(gmssl_sm9_sig), sm9_hid_sign, sm9_signature_format::der));
    EXPECT_EQ(push_chunked(int8 | sm9_verify(ppubs, "Alice", from_hex(gmssl_sm9_sig), sm9_hid_sign, sm9_signature_format::der), msg, 4), "");
    EXPECT_FALSE(sm9_verify_message(ppubs, "Bob", msg, from_hex(gmssl_sm9_sig), sm9_hid_sign, sm9_signature_format::der));
    const auto ct = from_hex(gmssl_sm9_ct);
    EXPECT_EQ(sm9_decrypt_message(euk.key, "Bob", ct, sm9_ciphertext_format::der), msg);
    EXPECT_EQ(from_hex(push_chunked(int8 | sm9_decrypt(euk.key, "Bob", sm9_ciphertext_format::der), ct, 9)), msg);
    {
        // C3 is HMAC-SM3(K2, C2)
        sm9_encryption_mode mode;
        const auto raw = sm9_detail::cipher_from_der(ct, mode);
        EXPECT_EQ(mode, sm9_encryption_mode::stream);
        EXPECT_EQ(sm9_decrypt_message(euk.key, "Bob", raw), msg);
        sm9_detail::g1_affine c1;
        ASSERT_TRUE(sm9_detail::engine().g1().decode(c1, std::span{ raw }.first(64)));
        const auto k = sm9_detail::decapsulate(sm9_detail::g2_point(euk.key, "key"), bytes_of("Bob"), c1, msg.size() + 32);
        const auto c2 = std::span{ raw }.subspan(96);
        const auto mac = push_chunked(int8 | hmac(sm3, std::span{ k }.subspan(msg.size())), c2, 5);
        EXPECT_EQ(mac, to_hex(std::span{ raw }.subspan(64, 32)));
        EXPECT_EQ(sm9_detail::cipher_to_der(raw, mode), ct);
        auto bad = ct;
        bad.back() ^= 1;
        EXPECT_THROW_PREFIX((void)sm9_decrypt_message(euk.key, "Bob", bad, sm9_ciphertext_format::der), "sm9: decryption failed");
        bad = ct;
        bad[4] = 3; // EnType
        EXPECT_THROW_PREFIX((void)sm9_decrypt_message(euk.key, "Bob", bad, sm9_ciphertext_format::der), "sm9: unknown encryption mode");
        EXPECT_THROW_PREFIX((void)sm9_decrypt_message(euk.key, "Bob", raw, sm9_ciphertext_format::der), "sm9: malformed ciphertext (SM9Cipher expected)");
        EXPECT_THROW_PREFIX((void)sm9_decrypt_message(euk.key, "Bob", ct), "sm9: wrong ciphertext, C1 is not a point of G1");
    }

    // our ciphertexts: both C3 variants, both forms, all modes
    const sm9_encryption_mode modes[] = { sm9_encryption_mode::stream, sm9_encryption_mode::sm4_ecb, sm9_encryption_mode::sm4_cbc,
        sm9_encryption_mode::sm4_ofb, sm9_encryption_mode::sm4_cfb };
    for (auto mode : modes) {
        for (auto mac : { sm9_mac::sm3, sm9_mac::hmac_sm3 }) {
            const sm9_encryption_options der_o{ .mode = mode, .format = sm9_ciphertext_format::der, .mac = mac };
            const auto d = sm9_encrypt_message(ppube, "Bob", msg, der_o);
            EXPECT_EQ(d[0], 0x30);
            EXPECT_EQ(sm9_decrypt_message(euk.key, "Bob", d, sm9_ciphertext_format::der), msg);
            const auto q = from_hex(push_chunked(int8 | sm9_encrypt(ppube, "Bob", der_o), msg, 3));
            EXPECT_EQ(from_hex(push_chunked(int8 | sm9_decrypt(euk.key, "Bob", sm9_ciphertext_format::der), q, 7)), msg);
            const auto r = sm9_encrypt_message(ppube, "Bob", msg, sm9_encryption_options{ .mode = mode, .mac = mac });
            EXPECT_EQ(sm9_decrypt_message(euk.key, "Bob", r, mode), msg);
            sm9_encryption_mode m2;
            EXPECT_EQ(sm9_detail::cipher_to_der(sm9_detail::cipher_from_der(d, m2), mode), d);
            EXPECT_EQ(m2, mode);
        }
    }
    // the same random numbers: the variants differ in C3 only, the forms hold the same parts
    {
        const auto r = "033c8616b06704813203dfd00965022ed15975c662337aed648835dc4b1cbe";
        const auto a = sm9_encrypt_message(ppube, "Bob", msg, sm9_encryption_options{}, fixed_scalar(r));
        const auto b = sm9_encrypt_message(ppube, "Bob", msg, sm9_encryption_options{ .mac = sm9_mac::hmac_sm3 }, fixed_scalar(r));
        const auto c = sm9_encrypt_message(ppube, "Bob", msg, sm9_encryption_options{ .format = sm9_ciphertext_format::der, .mac = sm9_mac::hmac_sm3 }, fixed_scalar(r));
        EXPECT_EQ(to_hex(std::span{ a }.first(64)), to_hex(std::span{ b }.first(64)));
        EXPECT_EQ(to_hex(std::span{ a }.subspan(96)), to_hex(std::span{ b }.subspan(96)));
        EXPECT_NE(to_hex(std::span{ a }.subspan(64, 32)), to_hex(std::span{ b }.subspan(64, 32)));
        EXPECT_EQ(sm9_detail::cipher_to_der(b, sm9_encryption_mode::stream), c);
    }

    // our keys: GmSSL's texts read back the same keys; a fresh setup
    auto fast = sm9_pbes2_options();
    fast.iterations = 1000;
    for (auto const& k : { smk, emk }) {
        const auto der = sm9_master_key_to_der(k.kind, k.key);
        const auto back = sm9_private_key_from_der(der);
        EXPECT_EQ(back.kind, k.kind);
        EXPECT_EQ(back.key, k.key);
        EXPECT_EQ(back.master_public_key, k.master_public_key);
        const auto e = sm9_private_key_from_pem(sm9_master_key_to_pem(k.kind, k.key, "pw"sv, fast), "pw"sv);
        EXPECT_EQ(e.key, k.key);
        EXPECT_EQ(sm9_private_key_from_pem(sm9_master_key_to_pem(k.kind, k.key)).key, k.key);
    }
    for (auto const& k : { suk, euk }) {
        const auto back = sm9_private_key_from_der(sm9_user_key_to_der(k.key, k.master_public_key));
        EXPECT_EQ(back.kind, k.kind);
        EXPECT_EQ(back.key, k.key);
        EXPECT_EQ(back.master_public_key, k.master_public_key);
        const auto e = sm9_private_key_from_pem(sm9_user_key_to_pem(k.key, k.master_public_key, "pw"sv, fast), "pw"sv);
        EXPECT_EQ(e.key, k.key);
        EXPECT_EQ(sm9_private_key_from_pem(sm9_user_key_to_pem(k.key, k.master_public_key)).master_public_key, k.master_public_key);
    }
    {
        const auto ks = sm9_generate_master_key();
        const auto pem = sm9_master_key_to_pem(sm9_key_kind::sign_master, ks, "secret"sv, fast);
        EXPECT_NE(pem.find("ENCRYPTED PRIVATE KEY"), std::string::npos);
        // the PRF as GmSSL writes it: SEQUENCE { the OID 1.2.156.10197.1.401.2 }, no NULL
        EXPECT_NE(to_hex(pem_decode(pem, "ENCRYPTED PRIVATE KEY")).find("300b06092a811ccf5501831102"), std::string::npos);
        const auto k = sm9_private_key_from_pem(pem, "secret"sv);
        EXPECT_EQ(to_hex(k.key), to_hex(ks));
        EXPECT_EQ(to_hex(k.master_public_key), to_hex(sm9_sign_master_public_key(ks)));
        EXPECT_THROW_PREFIX((void)sm9_private_key_from_pem(pem, "Secret"sv), "encrypted key: wrong password or damaged data");
        // the exchange keys are written as encryption keys
        const auto ke = sm9_generate_master_key();
        const auto x = sm9_private_key_from_der(sm9_user_key_to_der(sm9_exchange_user_key(ke, "A"), sm9_encrypt_master_public_key(ke)));
        EXPECT_EQ(x.kind, sm9_key_kind::encrypt_user);
    }

    // the forms of gmsm: NULL parameters, the bare INTEGER and BIT STRING inside, a bare BIT STRING as the master public key
    {
        std::vector<unsigned char> inner;
        der_detail::der_bit_string(inner, euk.key.data(), euk.key.size());
        auto k = sm9_private_key_from_der(sm9_pkcs8("06092a811ccf5501822e03" "0500", inner));
        EXPECT_EQ(k.kind, sm9_key_kind::encrypt_user);
        EXPECT_EQ(k.key, euk.key);
        EXPECT_TRUE(k.master_public_key.empty());
        std::vector<unsigned char> m;
        der_detail::der_integer(m, smk.key.data(), smk.key.size());
        k = sm9_private_key_from_der(sm9_pkcs8("06082a811ccf5501822e" "06092a811ccf5501822e01", m));
        EXPECT_EQ(k.kind, sm9_key_kind::sign_master);
        EXPECT_EQ(k.master_public_key, ppubs);
        std::vector<unsigned char> b;
        der_detail::der_bit_string(b, ppube.data(), ppube.size());
        EXPECT_EQ(sm9_master_public_key_from_der(b), ppube);
        // a master key with another master public key
        std::vector<unsigned char> c;
        der_detail::der_integer(c, emk.key.data(), emk.key.size());
        auto other = sm9_encrypt_master_public_key(sm9_generate_master_key());
        der_detail::der_bit_string(c, other.data(), other.size());
        EXPECT_THROW_PREFIX((void)sm9_private_key_from_der(sm9_pkcs8("06082a811ccf5501822e" "06092a811ccf5501822e03", der_detail::der_sequence(c))),
            "sm9: the master public key does not match the master key");
        EXPECT_THROW_PREFIX((void)sm9_private_key_from_der(sm9_pkcs8("06082a811ccf5501822e" "06092a811ccf5501822e02", m)),
            "sm9: wrong master key (the parameters sm9sign or sm9encrypt expected)");
    }

    // errors
    EXPECT_THROW_PREFIX((void)sm9_master_key_to_der(sm9_key_kind::sign_user, smk.key), "sm9: a master key kind expected");
    EXPECT_THROW_PREFIX((void)sm9_user_key_to_der(smk.key, ppubs), "sm9: wrong private key size (65 bytes ds or 129 bytes de expected)");
    EXPECT_THROW_PREFIX((void)sm9_user_key_to_der(suk.key, ppube), "sm9: wrong master public key");
    EXPECT_THROW_PREFIX((void)sm9_master_public_key_to_der(msg), "sm9: wrong master public key size (65 or 129 bytes expected)");
    EXPECT_THROW_PREFIX((void)sm9_private_key_from_der(private_key_to_der(ed25519_key, std::vector<unsigned char>(32, 1))),
        "sm9: not an SM9 key (sm9, sm9sign or sm9encrypt expected)");
    std::string swapped = gmssl_enc_mpk;
    swapped.replace(swapped.find("ENC"), 3, "SIGN");
    swapped.replace(swapped.rfind("ENC"), 3, "SIGN");
    EXPECT_THROW_PREFIX((void)sm9_master_public_key_from_pem(swapped), "sm9: the master public key does not fit its PEM label");
    EXPECT_THROW_PREFIX((void)sm9_master_public_key_from_pem(gmssl_enc_key), "sm9: no \"SM9 SIGN MASTER PUBLIC KEY\"");
    EXPECT_THROW_PREFIX((void)sm9_encrypt_message(ppube, "Bob", msg, sm9_encryption_options{ .mac = static_cast<sm9_mac>(5) }), "sm9: unknown C3 variant");
    EXPECT_THROW_PREFIX((void)sm9_encrypt_message(ppube, "Bob", msg, sm9_encryption_options{ .format = static_cast<sm9_ciphertext_format>(5) }), "sm9: unknown ciphertext format");
}

}

#endif
