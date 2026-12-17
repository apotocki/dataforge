/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// GOST R 34.10-2012 and 2001: signature and VKO
#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/pubkey/gost3410.hpp"
#include "dataforge/pubkey/keys.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

namespace {

enum class gost_curve_id { gost_256_test, gost_256_a, gost_256_b, gost_256_c, gost_256_d, gost_512_test, gost_512_a, gost_512_b, gost_512_c };

template <typename F>
void with_gost_curve(gost_curve_id id, F&& f)
{
    switch (id) {
    case gost_curve_id::gost_256_test: f(gost_256_test); break;
    case gost_curve_id::gost_256_a: f(gost_256_a); break;
    case gost_curve_id::gost_256_b: f(gost_256_b); break;
    case gost_curve_id::gost_256_c: f(gost_256_c); break;
    case gost_curve_id::gost_256_d: f(gost_256_d); break;
    case gost_curve_id::gost_512_test: f(gost_512_test); break;
    case gost_curve_id::gost_512_a: f(gost_512_a); break;
    case gost_curve_id::gost_512_b: f(gost_512_b); break;
    case gost_curve_id::gost_512_c: f(gost_512_c); break;
    }
}

struct gost_ref_vector { gost_curve_id curve; const char* d; const char* q; const char* digest; const char* k; const char* sig; };
struct gost_cert_vector { gost_curve_id curve; const char* what; const char* d; const char* q; const char* tbs; const char* sig; };

// the random generator that gives these bytes
pubkey_random fixed_k(std::string_view hex)
{
    auto k = from_hex(hex);
    return [k](unsigned char* p, size_t n) {
        ASSERT_EQ(n, k.size());
        std::memcpy(p, k.data(), n);
    };
}

// a reference of GOST R 34.10-2012 (Python; it reproduces the example of RFC 7091): the key d (LE),
// Q (LE x || LE y), the digest (its LE value is e), k (BE, as the random generator gives it), BE s || BE r
const gost_ref_vector gost_ref_vectors[] = {
    { gost_curve_id::gost_256_test, "1e0e61e9564a6f44d10682cb2401d7cf5c438a0eff0054773b32857de8bf5939",
        "b1797671ffe151b0087bc6f1f4528a3b3d69d3ac206876ff60c8874da178f86746759420d02a167b80e0043e91e59b67497cee7372630c5b445097f91611ea29",
        "4b60f8b854545243897ee3bf109e5f9b45d8bbe47ddfbba7c8cb8bc1f92419ba", "37684e8b1928ff949b1d121224c3b4f77b2725a6bf5c2390c018255e19b3a8d8",
        "7de02cb5b5d8b5c138154ea9240f8d6f2b593dad54c4d88bd8d6ffa7de08410d29bb7c5a92534ba39ae2acc6c0d1fa6d3423420e859859fbb8bbfe3a086afa87" },
    { gost_curve_id::gost_256_a, "6b6a1fb0c39dda3e5261e972c065d7a9326ff21e4b1223613cc34483d52ef00d",
        "b5334321b1465f3014162a4b65c95bbf5727e431f89bcb0a552436b18b2011e8b4c70f0e097148129ded179105ad99a9dcab575bbe5b36bb604d3971aa6da195",
        "d5e7e6347259a82e3eb641eb91dca3a790618f0b0c07bd9431a2e59da9a0d38d", "06947865917c50058137473fd8c4f1e70e5e5b82adac8bf11ad514c1f0c16951",
        "2f85ff8732ba37c263a72eac90876d0dbfbd8a5bb3137339fc9287ae40fad0760d4e7ecfc156d52a59f482060be52cc522de888165cec3b1f561d55a2cbc8c08" },
    { gost_curve_id::gost_256_b, "97aa25108c0a1526f8a59447a9ddb1934ce6ad3c956fd48c656bc537faf2ddb8",
        "d0e91f1f25cd0808d2036e6326a07d8b851885dff5580fe87c3baaa194a3968097b5c05a2175454d03388f583c5a088a2d63bd7b27ba1657679a9320eaf4131d",
        "a8fbe35d0ee91a0ff30efdff4333274eb651e8ceea7374dc974d9ec626479c38", "5580aa084c016ab11d775c0e82a5a2a0ce99f0c6d663267e279958269ac7d1fe",
        "b08a6686bbee2192efc152403ae8d8434dcdf32eddc7defff6897d681087a60daa28160cbdd5cd2002a621fd43d094f1e8b67ef872dda8ec6c92bfb87a9cd185" },
    { gost_curve_id::gost_256_c, "e0de049a3eebd9bc5aedc6e34b8921bc4501cd199a8e06ec03f52d422922db69",
        "8ceb0999e10f138a0e9574e5a62a8f227a96ab1a08815a794e3a04b6ecd0fc786dd65a86b0dcd331631c82ea7074ec3a087a465cdfb8a163a53a8d73c2ac0208",
        "b0d2a491067a4dd0a8a618936c9dced7940398640ecfd435f54785c4414221dd", "4f390e2f42407368c440a2a907c0a56148d5069bb79ac74e86679f5190ae497f",
        "115559422cc81730c68bf57d3b7685d63c356640910ed9ca0aaebbe76fe06a77498e273b55d50ccc1627be7a875623aefa59fbd2d0345fc16720a0efa8bf7727" },
    { gost_curve_id::gost_256_d, "941b479a7245b1436897194474bd9d1ddb0fb0221e00fa5f59431a6d787fbf84",
        "333ae1eefeffae2e7cc02c8e50b13ec15c2b2b38dd3a3f32f1aee9af526c5c1714e1e796ce351ad9c2976e1df18903711b38cc9929f648d5c8e25652d64f9661",
        "bb0b6283fc64c20b31f2f66cee38ea0063c8682a3dbb1d771248701608803cd2", "2ab26163f22da333551f0699b9a762e8f2c2c9335ea4a00e1578a71319916d63",
        "093eb5db6d6f85e7531b16427e51fe37507acd944b1164aa1a63f8153807ba848ea526732453ac1266c300e5d3afa7b70d010eaf56c2d50f0ba1d20e84458342" },
    { gost_curve_id::gost_512_test, "000b21a235ba3866c9f5176642400b659a8a5d58c10c170c045e2ee1b099e3d75aa2d7218681b5c64b5b336aaec8f8d8f952e645f82097715756376d108f7c0b",
        "5b77827c69f147313e30c09f1562d0671e8e518fa2a852bfd2d98740e3b1c4a1e54524c512f9f21b1b1eff1f448fad8fbf0f84a1b9d5d5fdbfe0b5f4e2114a33dd6c69652efb002f86b90b8df11f30d5767b80447c004ce3503ab13f901402434cf8d13b318eec1e7cd987e1648cbe8ea6c235cda24f59eca58a08753305b701",
        "5d881e4dc89619f150cab9de425ad42eac4fbad83e295c385599e61169ab1c3ebc3f52ff8aa89fd505f0f068d8d86291cfa17db95ece17547a26c545da287bca", "0ecf9744be554a6d2bc5a3982175ec91d7b2c4a862477d36a637cadaee750d34776a50a57ace6821e6f406c171a2e6cdbeb8adb58a76961b1c0da2ae75f95798",
        "42aaa626585539297cc63e136f6752ebd30a141779091f4fa5fcccf10095fc43596e968d9b203f8a1d32e2e912e0c8d69e0a16a88cacf78447ea22450cb993b213da2465e0ae6f96240b8ff1956a4575832b2aed28c196fb4c29ccdf3da564f1780929b2e14f186e7aee1bab3cd617c3b829a09629b1d1c692c405cc92be3944" },
    { gost_curve_id::gost_512_a, "1f0d2571ba2be359fcdf2c3c4c142d8d59564fc2ce2e5c3a3c984061babfa66fa7849b9ddb1fd892bd538567114e608199bc552e1a9b5596ee414ebb4ea675d0",
        "7f91c6ed5a8eb9c388bb6856de2e33357fc57a97e1fc00f2ebf7f8a5098fa727172ad131b40c415b23b88463aa879d23381c0ebbd59f456679f73a5cde7f715cebab4cfc8985c4b690bc91abcc8eb7a1f85752bfd500f54b615ca2d1caad3e1fd8077a488800d64c708dc50a6ec12c57ebfc31ca33e9d84271a538079569ccc9",
        "786dbb060d0edc2b468fd796c5a946bb1f6cbb6e510c7e80af579c986da32182c631de584f6a70037883daf9d040e5c9bac0849e8b78fc2a9d9046e8da2c17cb", "356cde0bde7519e4e3b573bc334bf48ff6567c02ce20549a4c71deeb39f8f1a05c61264af63e3289f3143f53b357744ce67e99284bdce82ae1a03babf2188873",
        "53634b1db2ce2d451f16da7e8992159c2cace38471293eab94f494cab6c39f62d3999f9dfe7df863af105ead4390271d224c4f890da3008b9217d09e879ebb88023542643a66d4c14d9e7d057087b7044bbc0140e05e56a392d5517b9135ee0fb07d07496cfa0d4c2640e4b100b590397d6062c4f253e896f35ac119b8eac921" },
    { gost_curve_id::gost_512_b, "5d27327cb5e0667b25d53d855616ef115538b3ddeb7406fe38a6f73334e3bb8d7a0ddb5f402fea5926e4cc24434df7f502e1f4855352bd7a1964a6581515d954",
        "2726d0becf9d639fb553a2ba32007ce95c9bc5ec6555ea0b8a00937da57d095d21a6ab631225855c03e94f5220166d406b852e9b51f7c2e2107823e13a1925073be487dcec4c06b6b251f2eb99574ac42b7a65415bfe05bb87c785c9e2aa565648981b22dece834795f600ed811fee5c51d29034ea395dbd44a901ad96c3745a",
        "49bdde0b36081f5bf9c850741077e4f2fd422ccfe0b7655440fc0b720f8852f325b9ca2021c18da6d55a7e064fa04cfb9ae885b2c42ec540a2f4ae8826f8b51d", "7e1af2f48c80c1a055be740b17ce8bfcb729a81f81a41cc78afcf916d630e1d6369c3c1e933bce448ade9ab17ac77371fe39bf48ba107c437d310d2dfde71c59",
        "043d5cadef87e949c2c4690f1106633684dc611db04b194b5587ecea1c106cfec9430512813a6682bc310a25aa274486f68c15e65c544beddb33f9c12f7ba8d85364677c981fce8593490e95a1f8c1c965772475d22ecf9598695b816c42d227b0e771802c39361f9cf2398a83e447fd5bdfd9081b63a03ed5bc15266a74af83" },
    { gost_curve_id::gost_512_c, "64527c55f39930d553963bc5e377ca4195351f381bfd557b8590d93af6341edfd86afb5b470ac8fdc14a3c1b762212cac2ef3d0c05d30c0f66b55b3cd41e0719",
        "8d261f162a3a7bf77582f57ce41103b6c06b47bc1d26df6079c3269ab1c37d197af0a1bee8b8f074b908b1e09fb67d0f56b830fd2ea1d476ca332c09daad53302fd32cedd045f1fd898795dce3fd9a4b12031e17955ea0af868ac649f55b85c757c430f2be3f4990a55493d55ad660ab89c32fa3c3e437807ef704e15ffa4278",
        "f21f876e0260ef3a4473162311d5a0f3da8b8d3c10d5ea2b97d9486bc9ef88769bbc3bd67e614e463377b2bffd4c96e71c17632d66dc9bbb8345181ecd322b9c", "0651b0b40cb41c485c53a4ef997cf46ebafae499737473f9bba1ca9cdf73c386a4589f1b6c9f5ecd6b9b080683b0c95411173737aded7ea931418b0ada16b597",
        "1a237001d9cb0537b41a5d341d09d195d89708f52cafa9068c54a62634997ec095e796ab59996bbef15308b8982e7fc5b26c32c07054e74cb80bc60e730ac2dc09d11d6eb7095d651a684cf314f0194068c524cd99fd4357ee20ebf7eacf1374cf8b3a92d22ed7ee26e872e7bb84b799b1d80cbf8fc2d388e1d5e5711b129e05" },
};

// RFC 9215 appendix D: the to-be-signed part, the public key of the example (LE x || LE y), BE s || BE r
const gost_cert_vector gost_cert_vectors[] = {
    { gost_curve_id::gost_256_test, "certificate request", "283bec9198ce191dee7e39491f96601bc1729ad39d35ed10beb99b78de9a927a",
        "0bd86fe5d8db89668f789b4e1dba8585c5508b45ec5b59d8906ddb70e2492b7fda77ff871a10fbdf2766d293c5d164afbb3c7b973a41c885d11d70d689b4f126",
        "30818102010030123110300e060355040313074578616d706c653066301f06082a85030701010101301306072a85030202230006082a8503070101020203430004400bd86fe5d8db89668f789b4e1dba8585c5508b45ec5b59d8906ddb70e2492b7fda77ff871a10fbdf2766d293c5d164afbb3c7b973a41c885d11d70d689b4f126a000",
        "6aaab38e35d4aaa517940301799122d855484f579f4cbb96d63cdfdf3acc432a41aa28d2f1ab148280cd9ed56feda41974053554a42767b83ad043fd39dc0493" },
    { gost_curve_id::gost_256_test, "certificate", "283bec9198ce191dee7e39491f96601bc1729ad39d35ed10beb99b78de9a927a",
        "0bd86fe5d8db89668f789b4e1dba8585c5508b45ec5b59d8906ddb70e2492b7fda77ff871a10fbdf2766d293c5d164afbb3c7b973a41c885d11d70d689b4f126",
        "3081dba00302010202010a300a06082a8503070101030230123110300e060355040313074578616d706c653020170d3031303130313030303030305a180f32303530313233313030303030305a30123110300e060355040313074578616d706c653066301f06082a85030701010101301306072a85030202230006082a8503070101020203430004400bd86fe5d8db89668f789b4e1dba8585c5508b45ec5b59d8906ddb70e2492b7fda77ff871a10fbdf2766d293c5d164afbb3c7b973a41c885d11d70d689b4f126a3133011300f0603551d130101ff040530030101ff",
        "4d53f012fe081776507d4d9bb81f00efdb4eefd4ab83bac4bacf735173cfa81c41aa28d2f1ab148280cd9ed56feda41974053554a42767b83ad043fd39dc0493" },
    { gost_curve_id::gost_256_test, "x509 crl", "283bec9198ce191dee7e39491f96601bc1729ad39d35ed10beb99b78de9a927a",
        "0bd86fe5d8db89668f789b4e1dba8585c5508b45ec5b59d8906ddb70e2492b7fda77ff871a10fbdf2766d293c5d164afbb3c7b973a41c885d11d70d689b4f126",
        "3041020101300a06082a8503070101030230123110300e060355040313074578616d706c65170d3134303130313030303030305a170d3134303130323030303030305a",
        "42bf392a14d3ebe957af3e46cb50bf5f4221a003ad3d172753c94a9c37a31d2041aa28d2f1ab148280cd9ed56feda41974053554a42767b83ad043fd39dc0493" },
    { gost_curve_id::gost_256_a, "certificate request", "c12eb625431f045cb818be803fc8870bc1729ad39d35ed10beb99b78de9a923a",
        "742795d4bee884ddf2850fec03ea3faf1844e01d9da60b645093a55e26dfc39978f596cf4d4d0c6cf1d18943d94493d16b9ec0a16d512d2e127cc4691a6318e2",
        "307902010030123110300e060355040313074578616d706c65305e301706082a85030701010101300b06092a85030701020101010343000440742795d4bee884ddf2850fec03ea3faf1844e01d9da60b645093a55e26dfc39978f596cf4d4d0c6cf1d18943d94493d16b9ec0a16d512d2e127cc4691a6318e2a000",
        "1bdc2a1317679b66232f63ea16ff7c64ccaab9ad855fc6e18091661db79d48121d0e1da5be347c6f1b5256c7aeac200ad64ac77a6f5b3a0e097318e7ae6ee769" },
    { gost_curve_id::gost_256_a, "certificate", "c12eb625431f045cb818be803fc8870bc1729ad39d35ed10beb99b78de9a923a",
        "742795d4bee884ddf2850fec03ea3faf1844e01d9da60b645093a55e26dfc39978f596cf4d4d0c6cf1d18943d94493d16b9ec0a16d512d2e127cc4691a6318e2",
        "3081d3a00302010202010a300a06082a8503070101030230123110300e060355040313074578616d706c653020170d3031303130313030303030305a180f32303530313233313030303030305a30123110300e060355040313074578616d706c65305e301706082a85030701010101300b06092a85030701020101010343000440742795d4bee884ddf2850fec03ea3faf1844e01d9da60b645093a55e26dfc39978f596cf4d4d0c6cf1d18943d94493d16b9ec0a16d512d2e127cc4691a6318e2a3133011300f0603551d130101ff040530030101ff",
        "140b4da9124b09cb0d5ce928ee874273a310129492ec0e29369e3b791248578c1d0e1da5be347c6f1b5256c7aeac200ad64ac77a6f5b3a0e097318e7ae6ee769" },
    { gost_curve_id::gost_256_a, "x509 crl", "c12eb625431f045cb818be803fc8870bc1729ad39d35ed10beb99b78de9a923a",
        "742795d4bee884ddf2850fec03ea3faf1844e01d9da60b645093a55e26dfc39978f596cf4d4d0c6cf1d18943d94493d16b9ec0a16d512d2e127cc4691a6318e2",
        "3041020101300a06082a8503070101030230123110300e060355040313074578616d706c65170d3134303130313030303030305a170d3134303130323030303030305a",
        "14bd68087c3b903c7aa28b07feb2e7bd6fe0963f563267359f5cd8eab45059ad1d0e1da5be347c6f1b5256c7aeac200ad64ac77a6f5b3a0e097318e7ae6ee769" },
    { gost_curve_id::gost_512_test, "certificate request", "d48da11f826729c6dfaa18fd7b6b63a214277e82d2da223356a000223b12e87220108b508e50e70e70694651e8a09130c9d75677d43609a41b24aead8a04a60b",
        "e1ef30d52c6133ddd99d1d5c41455cf7df4d8b4c925bbc69af1433d15658515add2146850c325c5b81c133be655aa8c4d440e7b98a8d59487b0c7696bcc55d11ecbe7736a9ec357ff2fd39931f4e114cb8cda359270ac7f0e7ff43d9419419ea61fd2ab77f5d9f63523d3b50a04f63e2a0cf51b7c13adc21560f0bd40cc9c737",
        "3081bc02010030123110300e060355040313074578616d706c653081a0301706082a85030701010102300b06092a850307010201020003818400048180e1ef30d52c6133ddd99d1d5c41455cf7df4d8b4c925bbc69af1433d15658515add2146850c325c5b81c133be655aa8c4d440e7b98a8d59487b0c7696bcc55d11ecbe7736a9ec357ff2fd39931f4e114cb8cda359270ac7f0e7ff43d9419419ea61fd2ab77f5d9f63523d3b50a04f63e2a0cf51b7c13adc21560f0bd40cc9c737a000",
        "433b1d6ce40a51f1e5737eb16aa2c683829a405b9d9127e21260fc9d6ac05d87bf24e26c45278a5c2192a75ba94993abd6074e7ff1bf03fd2f5397afa1d945582f86fa60a081091a23dd795e1e3c689ee512a3c82ee0dcc2643c78eea8fcacd35492558486b20f1c9ec197c90699850260c93bcbcd9c5c3317e19344e173ae36" },
    { gost_curve_id::gost_512_test, "certificate", "d48da11f826729c6dfaa18fd7b6b63a214277e82d2da223356a000223b12e87220108b508e50e70e70694651e8a09130c9d75677d43609a41b24aead8a04a60b",
        "e1ef30d52c6133ddd99d1d5c41455cf7df4d8b4c925bbc69af1433d15658515add2146850c325c5b81c133be655aa8c4d440e7b98a8d59487b0c7696bcc55d11ecbe7736a9ec357ff2fd39931f4e114cb8cda359270ac7f0e7ff43d9419419ea61fd2ab77f5d9f63523d3b50a04f63e2a0cf51b7c13adc21560f0bd40cc9c737",
        "30820116a00302010202010b300a06082a8503070101030330123110300e060355040313074578616d706c653020170d3031303130313030303030305a180f32303530313233313030303030305a30123110300e060355040313074578616d706c653081a0301706082a85030701010102300b06092a850307010201020003818400048180e1ef30d52c6133ddd99d1d5c41455cf7df4d8b4c925bbc69af1433d15658515add2146850c325c5b81c133be655aa8c4d440e7b98a8d59487b0c7696bcc55d11ecbe7736a9ec357ff2fd39931f4e114cb8cda359270ac7f0e7ff43d9419419ea61fd2ab77f5d9f63523d3b50a04f63e2a0cf51b7c13adc21560f0bd40cc9c737a3133011300f0603551d130101ff040530030101ff",
        "415703d892f1a5f3f68c4353189a7ee207b80b5631ef9d49529a4d6b542c2cfa15aa2eacf11f470fde7d954856903c35fd8f955ef300d95c77534a724a0eee702f86fa60a081091a23dd795e1e3c689ee512a3c82ee0dcc2643c78eea8fcacd35492558486b20f1c9ec197c90699850260c93bcbcd9c5c3317e19344e173ae36" },
    { gost_curve_id::gost_512_test, "x509 crl", "d48da11f826729c6dfaa18fd7b6b63a214277e82d2da223356a000223b12e87220108b508e50e70e70694651e8a09130c9d75677d43609a41b24aead8a04a60b",
        "e1ef30d52c6133ddd99d1d5c41455cf7df4d8b4c925bbc69af1433d15658515add2146850c325c5b81c133be655aa8c4d440e7b98a8d59487b0c7696bcc55d11ecbe7736a9ec357ff2fd39931f4e114cb8cda359270ac7f0e7ff43d9419419ea61fd2ab77f5d9f63523d3b50a04f63e2a0cf51b7c13adc21560f0bd40cc9c737",
        "3041020101300a06082a8503070101030330123110300e060355040313074578616d706c65170d3134303130313030303030305a170d3134303130323030303030305a",
        "3a13fb7aecdb5560eef6137cfc5dd64691732ebfb3690a1fc0c7e8a4eeea08307d648d4dc0986c46a87b3fbe4c7af42ea34359c795954ca39ff3abbed9051f4d2f86fa60a081091a23dd795e1e3c689ee512a3c82ee0dcc2643c78eea8fcacd35492558486b20f1c9ec197c90699850260c93bcbcd9c5c3317e19344e173ae36" },
};

// RFC 7836 B 7), 8): VKO on id-tc26-gost-3410-12-512-paramSetA
const char* const vko_ukm = "1d80603c8544c727";
const char* const vko_xa = "c990ecd972fce84ec4db022778f50fcac726f46708384b8d458304962d7147f8c2db41cef22c90b102f2968404f9b9be6d47c79692d81826b32b8daca43cb667";
const char* const vko_pa = "aab0eda4abff21208d18799fb9a8556654ba783070eba10cb9abb253ec56dcf5d3ccba6192e464e6e5bcb6dea137792f2431f6c897eb1b3c0cc14327b1adc0a7914613a3074e363aedb204d38d3563971bd8758e878c9db11403721b48002d38461f92472d40ea92f9958c0ffa4c93756401b97f89fdbe0b5e46e4a4631cdb5a";
const char* const vko_xb = "48c859f7b6f11585887cc05ec6ef1390cfea739b1a18c0d4662293ef63b79e3b8014070b44918590b4b996acfea4edfbbbcccc8c06edd8bf5bda92a51392d0db";
const char* const vko_pb = "192fe183b9713a077253c72c8735de2ea42a3dbc66ea317838b65fa32523cd5efca974eda7c863f4954d1147f1f2b25c395fce1c129175e876d132e94ed5a65104883b414c9b592ec4dc84826f07d0b6d9006dda176ce48c391e3f97d102e03bb598bf132a228a45f7201aba08fc524a2d77e43a362ab022ad4028f75bde3b79";
const char* const vko_kek256 = "c9a9a77320e2cc559ed72dce6f47e2192ccea95fa648670582c054c0ef36c221";
const char* const vko_kek512 = "79f002a96940ce7bde3259a52e015297adaad84597a0d205b50e3e1719f97bfa7ee1d2661fa9979a5aa235b558a7e6d9f88f982dd63fc35a8ec0dd5e242d3bdf";

// gost-engine 3.0.2 (OpenSSL 3.5): GOST R 34.10-2001 keys of the sets A, B, C, XchA, XchB (genpkey -algorithm gost2001),
// their signatures of "hello" with GOST R 34.11-94 (dgst -md_gost94), and VKO_GOSTR3410_2001 of its key A with ours
// (pkeyutl -derive, ukm 01..08)
struct gost2001_vector { const char* set; const char* priv_pem; const char* pub_pem; std::string_view sig; };
const gost2001_vector gost2001_vectors[] = {
    { "A",
    "-----BEGIN PRIVATE KEY-----\n"
    "MEMCAQAwHAYGKoUDAgITMBIGByqFAwICIwEGByqFAwICHgEEIPN5s1m5OkLy8dQh\n"
    "z7Fbfaj/lZlwRE5wM1Afk8efUu4J\n"
    "-----END PRIVATE KEY-----\n",
    "-----BEGIN PUBLIC KEY-----\n"
    "MGMwHAYGKoUDAgITMBIGByqFAwICIwEGByqFAwICHgEDQwAEQKkLlFrvd3xR3cIY\n"
    "QP85lC6i5Geo7Aun0Q9jbfTJ0taDA7Goglv5k0Is3z4JnfwYqmbbvndtgS1ukiee\n"
    "SWGmrSs=\n"
    "-----END PUBLIC KEY-----\n",
        "f4c8bf6f1a123ee056ed91fe54ee1cc08edff6726cf50f76be48f7349ce95ea9741480b7d50da5edeefc75fbcee4d1b34b4253e64347a07210acaee1e6f230d6" },
    { "B",
    "-----BEGIN PRIVATE KEY-----\n"
    "MEMCAQAwHAYGKoUDAgITMBIGByqFAwICIwIGByqFAwICHgEEILFItz3PbFECb3y+\n"
    "O5dWWnHIUjsTcdGs1ihHPMk1jyoX\n"
    "-----END PRIVATE KEY-----\n",
    "-----BEGIN PUBLIC KEY-----\n"
    "MGMwHAYGKoUDAgITMBIGByqFAwICIwIGByqFAwICHgEDQwAEQFxk4mp23uEmqtAH\n"
    "1jBqlAYpsp5OONrdcCeT1faRyslvGRzbc8cFRSlFoH6/aTb/RJqH36DgYN4rGKEF\n"
    "Ukb65nE=\n"
    "-----END PUBLIC KEY-----\n",
        "079bcbf6f81c48504380a0c543c6d08fee9d9194ed83141cbf6a0c052c84d7c15c70910c96efc0f8d74c35e28aa50a3c8038faa981aa83b5214f282e081124aa" },
    { "C",
    "-----BEGIN PRIVATE KEY-----\n"
    "MEMCAQAwHAYGKoUDAgITMBIGByqFAwICIwMGByqFAwICHgEEIJYbm3vurVe+1wSI\n"
    "YswnKgiZey03hyF3mbKfjVdV6Box\n"
    "-----END PRIVATE KEY-----\n",
    "-----BEGIN PUBLIC KEY-----\n"
    "MGMwHAYGKoUDAgITMBIGByqFAwICIwMGByqFAwICHgEDQwAEQBZevmmrJ/vidCXc\n"
    "UfxpNTEqgf/IaLF4agQnmpk5VaZQ+iTOBS3/cPJE5emMBmdbncqFVBaDai0pMW/3\n"
    "LZAEMzM=\n"
    "-----END PUBLIC KEY-----\n",
        "8f4dd1c90e8db580e57669d581f1a283b2377fcd4feb22f7f4291d0e184dab8f50602a2619247ee613e6145ef7b2c366d81e3d8157b0149065e54b3edbf53381" },
    { "XA",
    "-----BEGIN PRIVATE KEY-----\n"
    "MEMCAQAwHAYGKoUDAgITMBIGByqFAwICJAAGByqFAwICHgEEIOmT02vrunCDCgK3\n"
    "rTZFVdsnyXkyx6rOM/zxO7CkkLvn\n"
    "-----END PRIVATE KEY-----\n",
    "-----BEGIN PUBLIC KEY-----\n"
    "MGMwHAYGKoUDAgITMBIGByqFAwICJAAGByqFAwICHgEDQwAEQDlwm+iikhGhPiSF\n"
    "wl/yeOUYvBIlP2CQeX1IYfjy830t0VoSXwAuEm/8iF9/xW/76K+kb2fIeBkaC2Nb\n"
    "TcrvQVE=\n"
    "-----END PUBLIC KEY-----\n",
        "e0ca9a09b6b15df7224227202e68aaccce485df583e3dedc764908480e3fe192bf9265bb7899e870541a257b207e66bf10821e4a88feac6f2e1118e15130e6eb" },
    { "XB",
    "-----BEGIN PRIVATE KEY-----\n"
    "MEMCAQAwHAYGKoUDAgITMBIGByqFAwICJAEGByqFAwICHgEEIJIgtaJ6+fE5UGdQ\n"
    "2jKJuaULC6iV/9aqzeXOas7/jTVX\n"
    "-----END PRIVATE KEY-----\n",
    "-----BEGIN PUBLIC KEY-----\n"
    "MGMwHAYGKoUDAgITMBIGByqFAwICJAEGByqFAwICHgEDQwAEQEXVOSXpGITSZVqB\n"
    "fRny84U5MjTNMnhzHOQke2mC8GVnZKoH1PENRxXB+VPHYwDMeOWiKiltnFsTV2zN\n"
    "1rPMo44=\n"
    "-----END PUBLIC KEY-----\n",
        "8e7903fa1cb0c6003a9a188c9f5056c45abec1a3a2f6fdfd012334d6ad0aaa8597835f4a5927ba61f0a5606e6a0599fb02ef12b7ec8348a1d18afbc8e4ae9dce" },
};
const char gost2001_our_a_pem[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MEMCAQAwHAYGKoUDAgITMBIGByqFAwICIwEGByqFAwICHgEEIHznAeKcGkhw60ej\n"
    "c+5N6YGf4HR/a1lt+gF3RMomtl4v\n"
    "-----END PRIVATE KEY-----\n";
constexpr std::string_view gost2001_vko_a = "70c95a8d970ac87062cfde727981158bcf18190e2fc154c26f0df6e10528987e";

// KEG of gost-engine (pkeyutl -derive with a 32-byte UKM: its key, our public key) against ours (our key, its public key)
struct keg_vector { const char* our_priv; const char* their_pub; std::string_view keg1, keg0; };
const keg_vector keg_vectors[] = {
    {
    "-----BEGIN PRIVATE KEY-----\n"
    "MD4CAQAwFwYIKoUDBwEBAQEwCwYJKoUDBwECAQEBBCBgZ/dF0hm9cJdoIuZDp845\n"
    "dKBWUrBSesfClYigtiUDEA==\n"
    "-----END PRIVATE KEY-----\n",
    "-----BEGIN PUBLIC KEY-----\n"
    "MF4wFwYIKoUDBwEBAQEwCwYJKoUDBwECAQEBA0MABEAv0cuUkKwNjq8WsBacHHoP\n"
    "RNq4lzjGwv8R2Ipl3krlOa789Q3GFKZmc9yFArsgmT8oykkDzJk1ygljt7/ae1u+\n"
    "-----END PUBLIC KEY-----\n",
        "cff81844f1590a1c2e7b586ad442de556cc17a324e70758663211b162ff819e465fb606fa795d6617b70692024b4586b13c5ab20ca18035f92da5062eb456e59",
        "114d62aeb19976dd34503a762682b4ff6c0d4a2cafbacf6d27286460ffb9da53b052f110e599d8093764070023ee7930c7308d72dc729cbb89cc90d1cd2f8fa6" },
    {
    "-----BEGIN PRIVATE KEY-----\n"
    "MF4CAQAwFwYIKoUDBwEBAQIwCwYJKoUDBwECAQIBBEA9qCbAwBJi61iVk31H561W\n"
    "B6YF2rtUgaoQ9gEXtHkYl/EhtsOk6Z6OSH+prkmeF1rFCk8LnZv9fzUy1y22lD5s\n"
    "-----END PRIVATE KEY-----\n",
    "-----BEGIN PUBLIC KEY-----\n"
    "MIGqMCEGCCqFAwcBAQECMBUGCSqFAwcBAgECAQYIKoUDBwEBAgMDgYQABIGAeIpp\n"
    "9NQCz0tWSjPpV+N5021RFIlQl/3/A0BrRPr9DeSR1tjQt9LGRLdqmZEu833LFCau\n"
    "LiKzucIt5gDI0dY/XPpEmRVeG9Yy82pK4RjUqiXZZNPcZ4HVwIRFWT2Fdp0i4jGn\n"
    "2at1EcqZuFrxFEeGpsssiWZ64jRCpv38OHAE7B4=\n"
    "-----END PUBLIC KEY-----\n",
        "8e80197d337f743826afe12f2962caf21d30fa47bbdd2823d4e529c5c369235d25de0bc3949476fd896b8e78e6872ed0991c3b8b1d1a648e37c0340850942a88",
        "5adee5507af286fb223084953b161c6c3d8d30ce5309f32eaf08e7dbbadc54c5d8ff2494d0673805d9a6bcb8017f4fdab4dea7c443945f7f26409f1358dd8fef" },
};

}

void gost3410_test()
{
    // RFC 7091 7: e, k and the signature of the standard's example
    {
        const auto d = from_hex("283bec9198ce191dee7e39491f96601bc1729ad39d35ed10beb99b78de9a927a"); // LE
        const auto q = gost_public_key(gost_256_test, d);
        EXPECT_EQ(to_hex(q), "0bd86fe5d8db89668f789b4e1dba8585c5508b45ec5b59d8906ddb70e2492b7fda77ff871a10fbdf2766d293c5d164afbb3c7b973a41c885d11d70d689b4f126");
        const auto e = from_hex("e53e042b67e6ec678e2e02b12a0352ce1fc6eee0529cc088119ad872b3c1fb2d"); // LE of e
        const char* rs = "41aa28d2f1ab148280cd9ed56feda41974053554a42767b83ad043fd39dc0493"
            "01456c64ba4642a1653c235a98a60249bcd6d3f746b631df928014f6c5bf9c40";
        const auto k = fixed_k("77105c9b20bcd3122823c8cf6fcc7b956de33814e95b7fe64fed924594dceab3");
        EXPECT_EQ(to_hex(gost_sign_digest(gost_256_test, d, e, gost_signature_format::r_s, k)), rs);
        EXPECT_TRUE(gost_verify_digest(gost_256_test, q, e, from_hex(rs), gost_signature_format::r_s));
        EXPECT_FALSE(gost_verify_digest(gost_256_test, q, e, from_hex(rs)));
        // s || r
        const std::string sr = std::string(rs + 64) + std::string(rs, 64);
        EXPECT_EQ(to_hex(gost_sign_digest(gost_256_test, d, e, gost_signature_format::s_r, k)), sr);
        EXPECT_TRUE(gost_verify_digest(gost_256_test, q, e, from_hex(sr)));
    }
    // the reference on every curve, both limb types
    for (auto const& v : gost_ref_vectors) {
        SCOPED_TRACE(v.sig);
        with_gost_curve(v.curve, [&](auto const& tag) {
            using tag_t = std::remove_cvref_t<decltype(tag)>;
            const auto d = from_hex(v.d), dig = from_hex(v.digest), sig = from_hex(v.sig);
            EXPECT_EQ(to_hex(gost_public_key(tag, d)), v.q);
            EXPECT_EQ(to_hex(gost_sign_digest(tag, d, dig, gost_signature_format::s_r, fixed_k(v.k))), v.sig);
            EXPECT_TRUE(gost_verify_digest(tag, from_hex(v.q), dig, sig));
            auto dig2 = dig;
            dig2[0] ^= 1;
            EXPECT_FALSE(gost_verify_digest(tag, from_hex(v.q), dig2, sig));
            auto const& c32 = tag_t::template curve<std::uint32_t>();
            using elem32 = typename std::remove_cvref_t<decltype(c32)>::elem;
            const auto s32 = gost_detail::sign_digest(c32, elem32::from_le(d.data(), d.size()), dig, fixed_k(v.k));
            EXPECT_EQ(to_hex(gost_detail::encode_signature(c32, s32, gost_signature_format::s_r)), v.sig);
            EXPECT_TRUE(gost_detail::verify_digest(c32, gost_detail::public_point<tag_t>(c32, from_hex(v.q)), dig, s32));
            // a round trip through the quarks with a random key
            const auto k = gost_generate_private_key(tag);
            const auto pub = gost_public_key(tag, k);
            const auto msg = from_hex(v.digest);
            const auto s = from_hex(push_chunked(int8 | gost_sign(tag, k), msg, 7));
            EXPECT_EQ(push_chunked(int8 | gost_verify(tag, pub, s), msg, 5), "");
            EXPECT_TRUE(gost_verify_message(tag, pub, msg, s));
            EXPECT_THROW_PREFIX((void)push_chunked(int8 | gost_verify(tag, pub, s), dig2, 5), "gost3410: signature verification failed");
            const auto s2 = gost_sign_message(tag, k, msg, gost_signature_format::r_s);
            EXPECT_TRUE(gost_verify_message(tag, pub, msg, s2, gost_signature_format::r_s));
            // 04 || BE(x) || BE(y)
            const size_t n = pub.size() / 2;
            std::vector<unsigned char> sec1{ 4 };
            sec1.insert(sec1.end(), pub.rend() - n, pub.rend());
            sec1.insert(sec1.end(), pub.rbegin(), pub.rbegin() + n);
            EXPECT_TRUE(gost_verify_message(tag, sec1, msg, s));
        });
    }
    // RFC 9215 appendix D: the certificate requests, certificates and CRLs of the examples
    for (auto const& v : gost_cert_vectors) {
        SCOPED_TRACE(v.what);
        with_gost_curve(v.curve, [&](auto const& tag) {
            const auto tbs = from_hex(v.tbs), sig = from_hex(v.sig);
            EXPECT_EQ(to_hex(gost_public_key(tag, from_hex(v.d))), v.q);
            EXPECT_TRUE(gost_verify_message(tag, from_hex(v.q), tbs, sig));
            EXPECT_EQ(push_chunked(int8 | gost_verify(tag, from_hex(v.q), sig), tbs, 33), "");
            auto bad = tbs;
            bad.back() ^= 1;
            EXPECT_FALSE(gost_verify_message(tag, from_hex(v.q), bad, sig));
        });
    }
    // VKO (RFC 7836)
    {
        const auto xa = from_hex(vko_xa), xb = from_hex(vko_xb), ukm = from_hex(vko_ukm);
        EXPECT_EQ(to_hex(gost_public_key(gost_512_a, xa)), vko_pa);
        EXPECT_EQ(to_hex(gost_public_key(gost_512_a, xb)), vko_pb);
        EXPECT_EQ(to_hex(gost_vko(gost_512_a, xa, from_hex(vko_pb), ukm)), vko_kek256);
        EXPECT_EQ(to_hex(gost_vko(gost_512_a, xb, from_hex(vko_pa), ukm)), vko_kek256);
        EXPECT_EQ(to_hex(gost_vko(gost_512_a, xa, from_hex(vko_pb), ukm, 512)), vko_kek512);
        EXPECT_EQ(to_hex(gost_vko(gost_512_a, xb, from_hex(vko_pa), ukm, 512)), vko_kek512);
        // a cofactor-4 curve with random keys
        const auto a = gost_generate_private_key(gost_256_a), b = gost_generate_private_key(gost_256_a);
        EXPECT_EQ(gost_vko(gost_256_a, a, gost_public_key(gost_256_a, b), ukm), gost_vko(gost_256_a, b, gost_public_key(gost_256_a, a), ukm));
        EXPECT_THROW_PREFIX((void)gost_vko(gost_512_a, xa, from_hex(vko_pb), ukm, 128), "gost512a: the VKO output must be 256 or 512 bits");
    }
    // errors
    {
        const auto d = from_hex(gost_ref_vectors[1].d), q = from_hex(gost_ref_vectors[1].q); // gost_256_a
        EXPECT_THROW_PREFIX((void)gost_public_key(gost_256_a, std::span{ d }.first(31)), "gost256a: wrong private key size, 32 bytes expected");
        EXPECT_THROW_PREFIX((void)gost_public_key(gost_256_a, std::vector<unsigned char>(32)), "gost256a: wrong private key, it must be in [1, q - 1]");
        EXPECT_THROW_PREFIX((void)gost_public_key(gost_512_b, d), "gost512b: wrong private key size, 64 bytes expected");
        auto badq = q;
        badq[0] ^= 1;
        EXPECT_THROW_PREFIX((void)gost_verify_message(gost_256_a, badq, d, std::vector<unsigned char>(64)), "gost256a: wrong public key");
        EXPECT_THROW_PREFIX((void)push_chunked(int8 | gost_verify(gost_256_a, badq, std::vector<unsigned char>(64)), d, 5), "gost256a: wrong public key");
        EXPECT_FALSE(gost_verify_message(gost_256_a, q, d, std::vector<unsigned char>(63)));
        EXPECT_FALSE(gost_verify_message(gost_256_a, q, d, std::vector<unsigned char>(64)));
        // a point of order 2 (x = the root of x^3 + ax + b, y = 0) is not in the subgroup of a cofactor-4 curve:
        // found by trying, absent if the cubic has no root; the multiple 4 Q check is covered by the RFC 9215 key
    }

    // GOST R 34.10-2001 (GOST R 34.11-94) against gost-engine: its keys (XchA, XchB read as A, C), signatures, VKO
    const std::vector<unsigned char> hello{ 'h', 'e', 'l', 'l', 'o' };
    for (auto const& v : gost2001_vectors) {
        SCOPED_TRACE(v.set);
        auto check = [&](auto tag) {
            const auto priv = private_key_from_pem(tag, v.priv_pem);
            const auto pub = public_key_from_pem(tag, v.pub_pem);
            EXPECT_EQ(gost_public_key(tag, priv), pub);
            EXPECT_TRUE(gost_verify_message(tag, pub, hello, from_hex(v.sig)));
            EXPECT_EQ(push_chunked(int8 | gost_verify(tag, pub, from_hex(v.sig)), hello, 2), "");
            if (std::string_view{ v.set }.size() == 1) { EXPECT_EQ(private_key_to_pem(tag, priv), v.priv_pem); } // the same text
            const auto s = gost_sign_message(tag, priv, hello);
            EXPECT_TRUE(gost_verify_message(tag, pub, hello, s));
            EXPECT_EQ(read_private_key(pem_decode(v.priv_pem, "PRIVATE KEY")).algorithm, decltype(tag)::name);
        };
        const std::string_view set{ v.set };
        if (set == "A" || set == "XA") check(gost2001_a);
        else if (set == "B") check(gost2001_b);
        else check(gost2001_c);
    }
    {
        const auto ours = private_key_from_pem(gost2001_a, gost2001_our_a_pem);
        const auto theirs = public_key_from_pem(gost2001_a, gost2001_vectors[0].pub_pem);
        EXPECT_EQ(to_hex(gost_vko(gost2001_a, ours, theirs, from_hex("0102030405060708"))), gost2001_vko_a);
        // the 2012 key of the same curve signs with Streebog: another signature, and the 2001 OID is another key type
        EXPECT_FALSE(gost_verify_message(gost_256_b, gost_public_key(gost_256_b, ours), hello, gost_sign_message(gost2001_a, ours, hello)));
        EXPECT_THROW_PREFIX((void)gost_vko(gost2001_a, ours, theirs, from_hex("01"), 512), "gost2001a: the VKO output of GOST R 34.10-2001 is 256 bits");
        EXPECT_THROW_PREFIX((void)private_key_from_pem(gost_256_b, gost2001_our_a_pem), "gost256b: the key is of another type (gost2001a)");
    }

    // KEG (R 1323565.1.020-2018) against gost-engine: a UKM and one whose first 16 bytes are zero
    {
        const auto u1 = from_hex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
        const auto u0 = from_hex("00000000000000000000000000000000a1a2a3a4a5a6a7a8b1b2b3b4b5b6b7b8");
        const auto p256 = private_key_from_pem(gost_256_a, keg_vectors[0].our_priv);
        const auto q256 = public_key_from_pem(gost_256_a, keg_vectors[0].their_pub);
        EXPECT_EQ(to_hex(gost_keg(gost_256_a, p256, q256, u1)), keg_vectors[0].keg1);
        EXPECT_EQ(to_hex(gost_keg(gost_256_a, p256, q256, u0)), keg_vectors[0].keg0);
        const auto p512 = private_key_from_pem(gost_512_a, keg_vectors[1].our_priv);
        const auto q512 = public_key_from_pem(gost_512_a, keg_vectors[1].their_pub);
        EXPECT_EQ(to_hex(gost_keg(gost_512_a, p512, q512, u1)), keg_vectors[1].keg1);
        EXPECT_EQ(to_hex(gost_keg(gost_512_a, p512, q512, u0)), keg_vectors[1].keg0);
        EXPECT_THROW_PREFIX((void)gost_keg(gost_256_a, p256, q256, std::span{ u1 }.first(31)), "gost256a: the UKM of KEG must be 32 bytes");
    }
}

}

#endif
