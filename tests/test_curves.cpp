/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// Curve25519 and Curve448: X25519, X448 (RFC 7748), Ed25519, Ed25519ctx, Ed25519ph, Ed448, Ed448ph (RFC 8032)
#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/pubkey/curve25519.hpp"
#include "dataforge/pubkey/curve448.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

namespace {

struct eddsa_vector { eddsa_variant variant; const char* sk; const char* pk; const char* msg; const char* ctx; const char* sig; };

// RFC 8032 section 7
const eddsa_vector ed25519_vectors[] = {
    { eddsa_variant::pure, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe2465514143"
        "8e7a100b" },
    { eddsa_variant::pure, "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d2916"
        "12bb0c00" },
    { eddsa_variant::pure, "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027bece"
        "ea1ec40a" },
    { eddsa_variant::pure, "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5", "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
        "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf"
        "73be84d879de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d658675fc6ea534e0810a4432826bf58c941efb65d57a338b"
        "bd2e26640f89ffbc1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a579116ec6dad2b3b310da9"
        "03401aa62100ab5d1a36553e06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbefefd75499da96bd68a8a97b928a8bbc10"
        "3b6621fcde2beca1231d206be6cd9ec7aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed185ce81bd84359d44254d9562"
        "9e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24554119a831a9aad6"
        "079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f27088d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e694"
        "85bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b0707e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128ba"
        "b27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51addd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2"
        "af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb751fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301"
        "651339e22904cc8c42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8ca61783aacec57fb3d1f92b0fe2fd1a85f672451"
        "7b65e614ad6808d6f6ee34dff7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08d78ff4ef5d63653a65040cf9bfd4aca7"
        "984a74d37145986780fc0b16ac451649de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e488acba6b965610b5480109c8"
        "b17b80e1b7b750dfc7598d5d5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e6aed3fb0f9cd71a4"
        "3dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5fb93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b50d334ba7"
        "7c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d"
        "b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00"
        "a0b9d0",
        "",
        "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a970"
        "4a188a03" },
    { eddsa_variant::pure, "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42", "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94f"
        "a54ca49f",
        "",
        "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef117"
        "7331a704" },
    { eddsa_variant::ctx, "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6", "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
        "f726936d19c800494e3fdaff20b276a8",
        "666f6f",
        "55a4cc2f70a54e04288c5f4cd1e45a7bb520b36292911876cada7323198dd87a8b36950b95130022907a7fb7c4e9b2d5f6cca685a587b4b21f4b888e"
        "4e7edb0d" },
    { eddsa_variant::ctx, "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6", "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
        "f726936d19c800494e3fdaff20b276a8",
        "626172",
        "fc60d5872fc46b3aa69f8b5b4351d5808f92bcc044606db097abab6dbcb1aee3216c48e8b3b66431b5b186d1d28f8ee15a5ca2df6668346291c2043d"
        "4eb3e90d" },
    { eddsa_variant::ctx, "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6", "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
        "508e9e6882b979fea900f62adceaca35",
        "666f6f",
        "8b70c1cc8310e1de20ac53ce28ae6e7207f33c3295e03bb5c0732a1d20dc64908922a8b052cf99b7c4fe107a5abb5b2c4085ae75890d02df26269d89"
        "45f84b0b" },
    { eddsa_variant::ctx, "ab9c2853ce297ddab85c993b3ae14bcad39b2c682beabc27d6d4eb20711d6560", "0f1d1274943b91415889152e893d80e93275a1fc0b65fd71b4b0dda10ad7d772",
        "f726936d19c800494e3fdaff20b276a8",
        "666f6f",
        "21655b5f1aa965996b3f97b3c849eafba922a0a62992f73b3d1b73106a84ad85e9b86a7b6005ea868337ff2d20a7f5fbd4cd10b0be49a68da2b2e0dc"
        "0ad8960f" },
    { eddsa_variant::ph, "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42", "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        "616263",
        "",
        "98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae4131f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a"
        "26083406" },
};

const eddsa_vector ed448_vectors[] = {
    { eddsa_variant::pure, "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b", "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
        "",
        "",
        "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d20"
        "28d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600" },
    { eddsa_variant::pure, "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e", "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
        "03",
        "",
        "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbc"
        "c0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00" },
    { eddsa_variant::pure, "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e", "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
        "03",
        "666f6f",
        "d4f8f6131770dd46f40867d6fd5d5055de43541f8c5e35abbcd001b32a89f7d2151f7647f11d8ca2ae279fb842d607217fce6e042f6815ea000c8574"
        "1de5c8da1144a6a1aba7f96de42505d7a7298524fda538fccbbb754f578c1cad10d54d0d5428407e85dcbc98a49155c13764e66c3c00" },
    { eddsa_variant::pure, "cd23d24f714274e744343237b93290f511f6425f98e64459ff203e8985083ffdf60500553abc0e05cd02184bdb89c4ccd67e187951267eb328", "dcea9e78f35a1bf3499a831b10b86c90aac01cd84b67a0109b55a36e9328b1e365fce161d71ce7131a543ea4cb5f7e9f1d8b00696447001400",
        "0c3e544074ec63b0265e0c",
        "",
        "1f0a8888ce25e8d458a21130879b840a9089d999aaba039eaf3e3afa090a09d389dba82c4ff2ae8ac5cdfb7c55e94d5d961a29fe0109941e00b8dbde"
        "ea6d3b051068df7254c0cdc129cbe62db2dc957dbb47b51fd3f213fb8698f064774250a5028961c9bf8ffd973fe5d5c206492b140e00" },
    { eddsa_variant::pure, "258cdd4ada32ed9c9ff54e63756ae582fb8fab2ac721f2c8e676a72768513d939f63dddb55609133f29adf86ec9929dccb52c1c5fd2ff7e21b", "3ba16da0c6f2cc1f30187740756f5e798d6bc5fc015d7c63cc9510ee3fd44adc24d8e968b6e46e6f94d19b945361726bd75e149ef09817f580",
        "64a65f3cdedcdd66811e2915",
        "",
        "7eeeab7c4e50fb799b418ee5e3197ff6bf15d43a14c34389b59dd1a7b1b85b4ae90438aca634bea45e3a2695f1270f07fdcdf7c62b8efeaf00b45c2c"
        "96ba457eb1a8bf075a3db28e5c24f6b923ed4ad747c3c9e03c7079efb87cb110d3a99861e72003cbae6d6b8b827e4e6c143064ff3c00" },
    { eddsa_variant::pure, "7ef4e84544236752fbb56b8f31a23a10e42814f5f55ca037cdcc11c64c9a3b2949c1bb60700314611732a6c2fea98eebc0266a11a93970100e", "b3da079b0aa493a5772029f0467baebee5a8112d9d3a22532361da294f7bb3815c5dc59e176b4d9f381ca0938e13c6c07b174be65dfa578e80",
        "64a65f3cdedcdd66811e2915e7",
        "",
        "6a12066f55331b6c22acd5d5bfc5d71228fbda80ae8dec26bdd306743c5027cb4890810c162c027468675ecf645a83176c0d7323a2ccde2d80efe5a1"
        "268e8aca1d6fbc194d3f77c44986eb4ab4177919ad8bec33eb47bbb5fc6e28196fd1caf56b4e7e0ba5519234d047155ac727a1053100" },
    { eddsa_variant::pure, "d65df341ad13e008567688baedda8e9dcdc17dc024974ea5b4227b6530e339bff21f99e68ca6968f3cca6dfe0fb9f4fab4fa135d5542ea3f01", "df9705f58edbab802c7f8363cfe5560ab1c6132c20a9f1dd163483a26f8ac53a39d6808bf4a1dfbd261b099bb03b3fb50906cb28bd8a081f00",
        "bd0f6a3747cd561bdddf4640a332461a4a30a12a434cd0bf40d766d9c6d458e5512204a30c17d1f50b5079631f64eb3112182da3005835461113718d"
        "1a5ef944",
        "",
        "554bc2480860b49eab8532d2a533b7d578ef473eeb58c98bb2d0e1ce488a98b18dfde9b9b90775e67f47d4a1c3482058efc9f40d2ca033a0801b63d4"
        "5b3b722ef552bad3b4ccb667da350192b61c508cf7b6b5adadc2c8d9a446ef003fb05cba5f30e88e36ec2703b349ca229c2670833900" },
    { eddsa_variant::pure, "2ec5fe3c17045abdb136a5e6a913e32ab75ae68b53d2fc149b77e504132d37569b7e766ba74a19bd6162343a21c8590aa9cebca9014c636df5", "79756f014dcfe2079f5dd9e718be4171e2ef2486a08f25186f6bff43a9936b9bfe12402b08ae65798a3d81e22e9ec80e7690862ef3d4ed3a00",
        "15777532b0bdd0d1389f636c5f6b9ba734c90af572877e2d272dd078aa1e567cfa80e12928bb542330e8409f3174504107ecd5efac61ae7504dabe2a"
        "602ede89e5cca6257a7c77e27a702b3ae39fc769fc54f2395ae6a1178cab4738e543072fc1c177fe71e92e25bf03e4ecb72f47b64d0465aaea4c7fad"
        "372536c8ba516a6039c3c2a39f0e4d832be432dfa9a706a6e5c7e19f397964ca4258002f7c0541b590316dbc5622b6b2a6fe7a4abffd96105eca76ea"
        "7b98816af0748c10df048ce012d901015a51f189f3888145c03650aa23ce894c3bd889e030d565071c59f409a9981b51878fd6fc110624dcbcde0bf7"
        "a69ccce38fabdf86f3bef6044819de11",
        "",
        "c650ddbb0601c19ca11439e1640dd931f43c518ea5bea70d3dcde5f4191fe53f00cf966546b72bcc7d58be2b9badef28743954e3a44a23f880e8d4f1"
        "cfce2d7a61452d26da05896f0a50da66a239a8a188b6d825b3305ad77b73fbac0836ecc60987fd08527c1a8e80d5823e65cafe2a3d00" },
    { eddsa_variant::pure, "872d093780f5d3730df7c212664b37b8a0f24f56810daa8382cd4fa3f77634ec44dc54f1c2ed9bea86fafb7632d8be199ea165f5ad55dd9ce8", "a81b2e8a70a5ac94ffdbcc9badfc3feb0801f258578bb114ad44ece1ec0e799da08effb81c5d685c0c56f64eecaef8cdf11cc38737838cf400",
        "6ddf802e1aae4986935f7f981ba3f0351d6273c0a0c22c9c0e8339168e675412a3debfaf435ed651558007db4384b650fcc07e3b586a27a4f7a00ac8"
        "a6fec2cd86ae4bf1570c41e6a40c931db27b2faa15a8cedd52cff7362c4e6e23daec0fbc3a79b6806e316efcc7b68119bf46bc76a26067a53f296daf"
        "dbdc11c77f7777e972660cf4b6a9b369a6665f02e0cc9b6edfad136b4fabe723d2813db3136cfde9b6d044322fee2947952e031b73ab5c603349b307"
        "bdc27bc6cb8b8bbd7bd323219b8033a581b59eadebb09b3c4f3d2277d4f0343624acc817804728b25ab797172b4c5c21a22f9c7839d64300232eb66e"
        "53f31c723fa37fe387c7d3e50bdf9813a30e5bb12cf4cd930c40cfb4e1fc622592a49588794494d56d24ea4b40c89fc0596cc9ebb961c8cb10adde97"
        "6a5d602b1c3f85b9b9a001ed3c6a4d3b1437f52096cd1956d042a597d561a596ecd3d1735a8d570ea0ec27225a2c4aaff26306d1526c1af3ca6d9cf5"
        "a2c98f47e1c46db9a33234cfd4d81f2c98538a09ebe76998d0d8fd25997c7d255c6d66ece6fa56f11144950f027795e653008f4bd7ca2dee85d8e90f"
        "3dc315130ce2a00375a318c7c3d97be2c8ce5b6db41a6254ff264fa6155baee3b0773c0f497c573f19bb4f4240281f0b1f4f7be857a4e59d416c06b4"
        "c50fa09e1810ddc6b1467baeac5a3668d11b6ecaa901440016f389f80acc4db977025e7f5924388c7e340a732e554440e76570f8dd71b7d640b3450d"
        "1fd5f0410a18f9a3494f707c717b79b4bf75c98400b096b21653b5d217cf3565c9597456f70703497a078763829bc01bb1cbc8fa04eadc9a6e3f6699"
        "587a9e75c94e5bab0036e0b2e711392cff0047d0d6b05bd2a588bc109718954259f1d86678a579a3120f19cfb2963f177aeb70f2d4844826262e51b8"
        "0271272068ef5b3856fa8535aa2a88b2d41f2a0e2fda7624c2850272ac4a2f561f8f2f7a318bfd5caf9696149e4ac824ad3460538fdc25421beec2cc"
        "6818162d06bbed0c40a387192349db67a118bada6cd5ab0140ee273204f628aad1c135f770279a651e24d8c14d75a6059d76b96a6fd857def5e0b354"
        "b27ab937a5815d16b5fae407ff18222c6d1ed263be68c95f32d908bd895cd76207ae726487567f9a67dad79abec316f683b17f2d02bf07e0ac8b5bc6"
        "162cf94697b3c27cd1fea49b27f23ba2901871962506520c392da8b6ad0d99f7013fbc06c2c17a569500c8a7696481c1cd33e9b14e40b82e79a5f5db"
        "82571ba97bae3ad3e0479515bb0e2b0f3bfcd1fd33034efc6245eddd7ee2086ddae2600d8ca73e214e8c2b0bdb2b047c6a464a562ed77b73d2d841c4"
        "b34973551257713b753632efba348169abc90a68f42611a40126d7cb21b58695568186f7e569d2ff0f9e745d0487dd2eb997cafc5abf9dd102e62ff6"
        "6cba87",
        "",
        "e301345a41a39a4d72fff8df69c98075a0cc082b802fc9b2b6bc503f926b65bddf7f4c8f1cb49f6396afc8a70abe6d8aef0db478d4c6b2970076c6a0"
        "484fe76d76b3a97625d79f1ce240e7c576750d295528286f719b413de9ada3e8eb78ed573603ce30d8bb761785dc30dbc320869e1a00" },
    { eddsa_variant::ph, "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42ef7822e0d5104127dc05d6dbefde69e3ab2cec7c867c6e2c49", "259b71c19f83ef77a7abd26524cbdb3161b590a48f7d17de3ee0ba9c52beb743c09428a131d6b1b57303d90d8132c276d5ed3d5d01c0f53880",
        "616263",
        "",
        "822f6901f7480f3d5f562c592994d9693602875614483256505600bbc281ae381f54d6bce2ea911574932f52a4e6cadd78769375ec3ffd1b801a0d9b"
        "3f4030cd433964b6457ea39476511214f97469b57dd32dbc560a9a94d00bff07620464a3ad203df7dc7ce360c3cd3696d9d9fab90f00" },
    { eddsa_variant::ph, "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42ef7822e0d5104127dc05d6dbefde69e3ab2cec7c867c6e2c49", "259b71c19f83ef77a7abd26524cbdb3161b590a48f7d17de3ee0ba9c52beb743c09428a131d6b1b57303d90d8132c276d5ed3d5d01c0f53880",
        "616263",
        "666f6f",
        "c32299d46ec8ff02b54540982814dce9a05812f81962b649d528095916a2aa481065b1580423ef927ecf0af5888f90da0f6a9a85ad5dc3f280d91224"
        "ba9911a3653d00e484e2ce232521481c8658df304bb7745a73514cdb9bf3e15784ab71284f8d0704a608c54a6b62d97beb511d132100" },
};


struct ossl_sig_vector { const char* sk; const char* pk; const char* msg; const char* sig; };
struct ossl_dh_vector { const char* a; const char* pa; const char* b; const char* shared; };

// OpenSSL 3.5 (pkeyutl -sign -rawin, pkeyutl -derive) with random keys and messages
const ossl_sig_vector ed25519_openssl[] = {
    { "2a04853c676297f49960af089e606d3f5ebaed8958ee04100851e410f3f575e9", "bdb8e9c5fb746e72b54a66dd008897d8c05e801ffe17f51c93c6ece20a154702", "b4",
        "70104e3bb61efba1ac5b3c6cd912075616b002e29f693afecc66762055a7c7b809cace7b23344bb0913ff418d1a7f7f7ffa3fd47363a156cb2c6c014debdad0c" },
    { "693e84556d48b57f9f5a160b9d111fe1922c13fb47ac76808f60cd2c3d84e640", "c8dcc46a6d82c4a22553433669637639842d5e1350a239a808c2f2da5d6de12a", "45c613a42d",
        "005a80d8dbaed5b6758c3b0599d9e81442a929241d40a230edb9111ae2bf945e2df509e2ff4a70e9d54eab5b629db3881db95253d385612f3920c67f326bb305" },
    { "df63a9025192753fe88988698039e5571078be15ec8a191f9fe75a66746bf147", "bab28cfa2eac6ed20a6a2ce43b91d68655911728ed59f5998a2295b6cd9b78b2", "a470437fe3e5e2022afe697829040f9abf3e6b02b4fbb3016e864bac693563a9d52672dcb0e1f6e275a19d8b8104ebf76f108d13aa4b074e19b63ed3b2b73e9df58b7c7fb7a4dc25ce5f423378120aab991e6ff98935a3ee0bb04f3bd4e3d28c5a3f8e3013a8b36d3cb207a6404313dbd32184de28293a4bedfb2184a5f5556fb0f6df819bf1f2df76d2b13efca0ad49fa6281bb3a9da00e25f9d362f8a2f95213838d6093ce33627edd601aad0ffe1a316afcd6b0c4ba11dc0b57ebf08bf7647111f7367afc9bc2",
        "cc4013d74291c98d4e79d9aac87da4734a3d9c0fa7c09f4631fe9a75a9a044d84f68398126de1c8f5f44c743beb2079ce3f57199b88d39c8e8a4908e3f105103" },
};

const ossl_sig_vector ed448_openssl[] = {
    { "26cb1392b09ef19ea38f3fce92ed54f8f6529393343f7dd16f829ac805d63cbc03b61eab90d56dadc00e19ea4c9ac4042e931067238d67f1a0", "cbe251e097e5e80d896bfeee8b46adbfc8520e2cfd7cf5608684f1520b1969ac75f704485ae9f825a9341ffbe1b71457cd449b266961224280", "18",
        "da87c856bd3c74991c88257095f2542da3a222a6b08a9b244cb1dbc8e110f93ace535973b9331002732ea3c1cb9244f9ae32c58a8622fe10801668e32ec4a64b2d984832dbce9b57e2510a8c0aa0c98691ca41b1cd0e916cc29016b29857bff1a921ebd22ed91f70b47d1f8c6b344acf3e00" },
    { "488847b2d5cc9801368223447b66f2799f8383cc272f24e9cf6bebda90fccb11710f99cb0668234e173bf005e33adaa1bb14a5c6dc33ac6e4a", "0fd500e1d7bfc9862710f659c96df7bb61c58e3a0d295a972d0a70759497f7ab81f8558c373586d4155604209a8c0f83272cbb34848ce12580", "2b62ed4635",
        "a9cec31a2e78a26c05f45744405e03ea34db14e912e4704f95d4d1d459adcddd173d1c2056c6c6507e2ea359cdba6e3634ba4b7b3b97109b005b44845524096674eeeb74f01d8bb456c2e931a7dd7ded4a8b9484a872c4dd31b89747dc21d72b17bca30c4db0e1db00a59e897bb0b9e02c00" },
    { "22b11ac1e765e12414f0af21e04f88cdad66d0f2d4723b846133a95b09366f30dcf3df94e96e8beb2910b481320fc1eb0c3ef095284878a46d", "4ffbc77cc57b587574ca12a9328959b6d7e4c17f3168a4711902d46fdb4540e4f92b7aec34af0ab4d897a88cd53b2131e7b65eab90d5d90500", "d7a984c26ddd0749a5f4bc1a887aa61fc19cd064a88dd1f449466a2ec9066051f1e384c1e600e1c72c903c02f69bc95c0134b00b5a92d954970d7a32e05a44d5c9f0ae68c752fd5a51047c021588aa4a9b78c2d13240d2fc177b7f9d93dd78ed4905faa6a6babaf69896cc176a472bb4f6902e79df88b81f44cc7e2fdb2382b4db52f6190d5b88abdd2b9d2782055bbc139cd135f83c2adad2f4c568845b8d947770626a382609d8e02990c70ec105e4347e90b8432fe195d0cd3c76c030d31af90dc9f377086c3a",
        "ef8105692f10f04f88ea035ff526458206808f52e493547de23b2fb3cf026015961c52513e329fb283d13fbff53d4ea55507ff78c4c5407d80f75416a181130b10b33eb6439a5a5c36129fa0648562b59a7a91138165012bfecfd07409ef91c4c3c62bb816a5f9eadca3204c621a00da3900" },
};

const ossl_dh_vector x25519_openssl[] = {
    { "b517b28fc6459bbb657ac8d567da0b35c40b641e383e8b66a1986d8c6baf9746", "b190a08866fb241f7a4c6e231e3ba4e4de979f3357f56676f3a66c51dfca624f", "46f3ac80f3263ee67b5fa0af006ee11c1aa179a1a4c2625cd10ad53a3535f6d6", "fbe6c0ca49da51865254b12f576476982ca4842db063ab08ed8d32de915ffb59" },
    { "0ac2aaf5edbf7089a332d857a6db0c2fceef97f22876c07327de98f686bcca7a", "b39ff037bc13b91c37964d05d4140595401c4a9563c6248c6c6c998fc7392139", "1d37a454cf63d65c9f64f72a132acb033e67eaa0ea6b093a2817ba944d3e0468", "626b084e718a71679009093af9dd73b5c7cdc6e0608ae5998d983289767ed118" },
    { "b1a932ffcaccf087a19e2c6800bf14d7f954532e7e2861618de4721d51bfe554", "cee41acfa93c14506b0788139c6bd0510973277c06bcd417e5762f7326a54771", "7eea6f0a91bbe73dd6a67caa987daf03b93015b87ab9a053f9246fb1038f61a8", "dab4fd99db529048c775b942382df73e37cb22fd6d2f5d29fe15c7ad08299620" },
};

const ossl_dh_vector x448_openssl[] = {
    { "231b5ab3bb0a2127822755def448055251742e3ee1d6e5d6d1a0e4ef71b2c22b2b8172146fd64a8857cb39aa1399506524ad19b0caf67e72", "a8bffd348221aef5664c35260b158b1e800265507ffa3d3eb19918012d72fa3598274d5755829d0c92164c480b70efcdc6156e6a88a7e3b9", "25791487e7dbe68eb16275f9899d413f3c46e3e2519f5dabe6e63db2f27232652fc5b9ab2dadd394e918a05a526dede38fd849d4ba072d60", "8f7a6e30d152754d16e36be909021140cdee2d973fc88ead31155d2bcae420a7d72f6ce987dcfc0503db123230f6b21dd65d161f9672b84a" },
    { "dfd6c0f56e39eb3e66a4dd572a323d297d6f711ff4d88b8b8d5d1a353a58793a637ceba0c15a085293d75245606666cd373e61d925547083", "fb0fa9b49a31c859640e2a72b44d81a90734ad6e0e10146b919ab219b47b21fba388f590c8ca327cac5e72d598bd718c6b2dd93dcf9de12a", "dd59df9700d748fc0ec7b5b28221ab42e3bc78e90820d90bde030284634bd127876b322ea71e3396dfbf1b092a6867c7df2fe38b65234c7c", "7150ae83a7a1bc4990215bc2aa1a6ff755a815e20363b38fee200686eb8f9f57b519c3cce1f3c4883ee7778fb86b8546f63646cd027e0933" },
    { "4c4b82d3ed439c23f2d0de1d0ca0fba1047f70659619e8848e3d3de7f87077157c2e9d3b4165794437ca5d234cc336597f7fb5e24abb77b0", "066c3f9d9790325f210440429a6bbb8436f40a9a3538ff32694ac8f2770e9dec76cf0dccab448edcc254d6a967294b72e2b1e21e65ffda6c", "016f731ad9f3f1fca15001e5f9d1980aab7d849dde64cb40189d4a8121a58731ae8a41c550c3ed4a42c446b7683a4a4cf96d27105a021bc8", "ec412df8c3acd056fa77c73e40087d1134e5803c1fd0da81a0ce370be3cbd04dbbea5109aba749eac8507e254a43d5f94a7022222496d3b7" },
};


struct x_vector { const char* k; const char* u; const char* out; };

// RFC 7748 section 5.2
const x_vector x25519_vectors[] = {
    { "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552" },
    { "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957" },
};

const x_vector x448_vectors[] = {
    { "3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3",
        "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086",
        "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239fe14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f" },
    { "203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c538345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f",
        "0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db",
        "884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d" },
};

// X25519 / X448 through the detail function with the limb type
template <typename LimbT, size_t SzV>
std::string x_fn(std::span<const unsigned char> k, std::span<const unsigned char> u)
{
    if constexpr (SzV == 32) return to_hex(eddsa_detail::x25519<LimbT>(k, u));
    else return to_hex(eddsa_detail::x448<LimbT>(k, u));
}

template <typename LimbT, size_t SzV>
void check_x(std::span<const x_vector> vectors, const char* iter1, const char* iter1000)
{
    for (auto const& v : vectors) {
        EXPECT_EQ((x_fn<LimbT, SzV>(from_hex(v.k), from_hex(v.u))), v.out);
    }
    // k = u = the base point; k, u = X(k, u), k; 1000 iterations take long in a debug build
#ifdef NDEBUG
    constexpr int iterations = 1000;
#else
    constexpr int iterations = 1;
#endif
    std::vector<unsigned char> k(SzV), u(SzV);
    k[0] = u[0] = SzV == 32 ? 9 : 5;
    for (int i = 1; i <= iterations; ++i) {
        auto r = from_hex(x_fn<LimbT, SzV>(k, u));
        u = k;
        k = r;
        if (i == 1) { EXPECT_EQ(to_hex(k), iter1); }
    }
    if (iterations == 1000) { EXPECT_EQ(to_hex(k), iter1000); }
}

// the RFC 8032 vectors with the limb type: the public key, the signature, the verification
template <typename TraitsT, typename LimbT>
void check_eddsa_vectors(std::span<const eddsa_vector> vectors)
{
    for (auto const& v : vectors) {
        SCOPED_TRACE(v.sig);
        const auto sk = from_hex(v.sk), msg = from_hex(v.msg), ctx = from_hex(v.ctx), sig = from_hex(v.sig);
        const auto k = eddsa_detail::expand<TraitsT, LimbT>(sk);
        EXPECT_EQ(to_hex(k.pub), v.pk);
        EXPECT_EQ(to_hex(eddsa_detail::sign<TraitsT, LimbT>(k, v.variant, ctx, msg)), v.sig);
        EXPECT_TRUE((eddsa_detail::verify<TraitsT, LimbT>(from_hex(v.pk), sig, v.variant, ctx, msg)));
        auto bad = sig;
        bad[3] ^= 1;
        EXPECT_FALSE((eddsa_detail::verify<TraitsT, LimbT>(from_hex(v.pk), bad, v.variant, ctx, msg)));
    }
}

// the quarks (push, chunked; pull) and the corner cases
template <typename TraitsT>
void check_eddsa_quarks(std::span<const eddsa_vector> vectors, std::span<const ossl_sig_vector> ossl)
{
    using sign_q = eddsa_sign_qrk<TraitsT>;
    using verify_q = eddsa_verify_qrk<TraitsT>;
    const std::string name = TraitsT::name;
    for (auto const& v : vectors) {
        SCOPED_TRACE(v.sig);
        const auto sk = from_hex(v.sk), pk = from_hex(v.pk), msg = from_hex(v.msg), ctx = from_hex(v.ctx), sig = from_hex(v.sig);
        EXPECT_EQ(push_chunked(int8 | sign_q{ {}, sk, ctx, v.variant } / int8, msg, 7), v.sig);
        EXPECT_EQ(push_chunked(int8 | verify_q{ {}, pk, sig, ctx, v.variant } / int8, msg, 5), "");
        std::vector<unsigned char> out;
        quark_pull_iterator it{ int8 | sign_q{ {}, sk, ctx, v.variant } / int8, std::span<const unsigned char>{ msg } };
        for (auto sp = *it; !sp.empty(); sp = *(++it)) out.insert(out.end(), sp.begin(), sp.end());
        EXPECT_EQ(to_hex(out), v.sig);
        // another variant or context
        const auto other = v.variant == eddsa_variant::ph ? eddsa_variant::ctx : eddsa_variant::ph;
        EXPECT_FALSE(eddsa_detail::verify<TraitsT>(pk, sig, other, ctx, msg));
        auto msg2 = msg;
        msg2.push_back(0);
        EXPECT_THROW_PREFIX((void)push_chunked(int8 | verify_q{ {}, pk, sig, ctx, v.variant } / int8, msg2, 5), name + ": signature verification failed");
    }
    for (auto const& v : ossl) {
        SCOPED_TRACE(v.sig);
        const auto sk = from_hex(v.sk), msg = from_hex(v.msg);
        const auto k = eddsa_detail::expand<TraitsT>(sk);
        EXPECT_EQ(to_hex(k.pub), v.pk);
        EXPECT_EQ(push_chunked(int8 | sign_q{ {}, sk, {}, eddsa_variant::pure } / int8, msg, 64), v.sig);
        EXPECT_TRUE(eddsa_detail::verify<TraitsT>(from_hex(v.pk), from_hex(v.sig), eddsa_variant::pure, {}, msg));
    }

    constexpr size_t b = TraitsT::key_size;
    const auto& v0 = vectors[0];
    const auto sk = from_hex(v0.sk), pk = from_hex(v0.pk), msg = from_hex(v0.msg), sig = from_hex(v0.sig);
    // S >= L
    auto bad = sig;
    bad[2 * b - 2] = 0xff;
    EXPECT_FALSE(eddsa_detail::verify<TraitsT>(pk, bad, v0.variant, {}, msg));
    if constexpr (b == 57) {
        bad = sig;
        bad[2 * b - 1] = 1;
        EXPECT_FALSE(eddsa_detail::verify<TraitsT>(pk, bad, v0.variant, {}, msg));
    }
    // a non-canonical y in A and R; a wrong size of the signature
    std::vector<unsigned char> noncanon(b, 0xff);
    noncanon[b - 1] = b == 32 ? 0x7f : 0;
    EXPECT_FALSE(eddsa_detail::verify<TraitsT>(noncanon, sig, v0.variant, {}, msg));
    bad = sig;
    std::copy(noncanon.begin(), noncanon.end(), bad.begin());
    EXPECT_FALSE(eddsa_detail::verify<TraitsT>(pk, bad, v0.variant, {}, msg));
    EXPECT_FALSE(eddsa_detail::verify<TraitsT>(pk, std::span{ sig }.first(2 * b - 1), v0.variant, {}, msg));
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | verify_q{ {}, pk, std::span{ sig }.first(10), {}, v0.variant } / int8, msg, 5),
        name + ": signature verification failed");
    // the parameters
    const std::vector<unsigned char> long_ctx(256, 1);
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | sign_q{ {}, sk, long_ctx, eddsa_variant::ph } / int8, msg, 5), name + ": the context is longer than 255 bytes");
    EXPECT_THROW_PREFIX((void)eddsa_detail::verify<TraitsT>(pk, sig, eddsa_variant::ph, long_ctx, msg), name + ": the context is longer than 255 bytes");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | sign_q{ {}, std::span{ sk }.first(b - 1), {}, eddsa_variant::pure } / int8, msg, 5),
        name + ": wrong private key size, " + std::to_string(b) + " bytes expected");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | verify_q{ {}, std::span{ pk }.first(b - 1), sig, {}, eddsa_variant::pure } / int8, msg, 5),
        name + ": wrong public key size, " + std::to_string(b) + " bytes expected");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | sign_q{ {}, sk, {}, static_cast<eddsa_variant>(5) } / int8, msg, 5), name + ": unknown variant");
}

}

void curve25519_test()
{
    // X25519 (RFC 7748 5.2), both limb types
    const char* it1 = "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079";
    const char* it1000 = "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51";
    check_x<std::uint64_t, 32>(x25519_vectors, it1, it1000);
    check_x<std::uint32_t, 32>(x25519_vectors, it1, it1000);
    // the key agreement (RFC 7748 6.1)
    {
        const auto a = from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        const auto b = from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        const auto pa = x25519_public_key(a), pb = x25519_public_key(b);
        EXPECT_EQ(to_hex(pa), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        EXPECT_EQ(to_hex(pb), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        EXPECT_EQ(to_hex(x25519(a, pb)), "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        EXPECT_EQ(to_hex(x25519(b, pa)), "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    }
    for (auto const& v : x25519_openssl) {
        const auto a = from_hex(v.a), b = from_hex(v.b);
        EXPECT_EQ(to_hex(x25519_public_key(a)), v.pa);
        EXPECT_EQ(to_hex(x25519(a, x25519_public_key(b))), v.shared);
        EXPECT_EQ(to_hex(x25519(b, x25519_public_key(a))), v.shared);
    }
    {
        const auto a = x25519_generate_private_key(), b = x25519_generate_private_key();
        EXPECT_EQ(x25519(a, x25519_public_key(b)), x25519(b, x25519_public_key(a)));
        const std::vector<unsigned char> zero(32), u1(32, 0);
        EXPECT_THROW_PREFIX((void)x25519(a, zero), "x25519: the shared secret is zero");
        EXPECT_THROW_PREFIX((void)x25519(std::span{ a }.first(31), zero), "x25519: wrong private key size, 32 bytes expected");
        EXPECT_THROW_PREFIX((void)x25519(a, std::span{ zero }.first(31)), "x25519: wrong public key size, 32 bytes expected");
        EXPECT_THROW_PREFIX((void)x25519_public_key(std::span{ a }.first(31)), "x25519: wrong private key size, 32 bytes expected");
    }

    // Ed25519, Ed25519ctx, Ed25519ph
    check_eddsa_vectors<eddsa_detail::ed25519_traits, std::uint64_t>(ed25519_vectors);
    check_eddsa_vectors<eddsa_detail::ed25519_traits, std::uint32_t>(ed25519_vectors);
    check_eddsa_quarks<eddsa_detail::ed25519_traits>(ed25519_vectors, ed25519_openssl);
    {
        // the public functions
        const auto& v = ed25519_vectors[5]; // Ed25519ctx
        const auto sk = from_hex(v.sk), msg = from_hex(v.msg), ctx = from_hex(v.ctx);
        EXPECT_EQ(to_hex(ed25519_public_key(sk)), v.pk);
        EXPECT_EQ(push_chunked(int8 | ed25519_sign(sk, eddsa_variant::ctx, ctx), msg, 3), v.sig);
        EXPECT_EQ(to_hex(ed25519_sign_message(sk, msg, eddsa_variant::ctx, ctx)), v.sig);
        EXPECT_TRUE(ed25519_verify_message(from_hex(v.pk), msg, from_hex(v.sig), eddsa_variant::ctx, ctx));
        EXPECT_FALSE(ed25519_verify_message(from_hex(v.pk), msg, from_hex(v.sig)));
        EXPECT_EQ(push_chunked(int8 | ed25519_verify(from_hex(v.pk), from_hex(v.sig), eddsa_variant::ctx, ctx), msg, 3), "");
        EXPECT_THROW_PREFIX((void)ed25519_sign_message(sk, msg, eddsa_variant::pure, ctx), "ed25519: a context needs eddsa_variant::ctx or eddsa_variant::ph");
        const auto k = ed25519_generate_private_key();
        const auto pub = ed25519_public_key(k);
        for (size_t len : { 0, 1, 1000 }) {
            const std::vector<unsigned char> m(len, 0x5a);
            const auto sig = ed25519_sign_message(k, m);
            EXPECT_EQ(sig.size(), 64u);
            EXPECT_TRUE(ed25519_verify_message(pub, m, sig));
            EXPECT_EQ(push_chunked(int8 | ed25519_verify(pub, sig), m, 100), "");
        }
    }
}

void curve448_test()
{
    // X448 (RFC 7748 5.2), both limb types
    const char* it1 = "3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113";
    const char* it1000 = "aa3b4749d55b9daf1e5b00288826c467274ce3ebbdd5c17b975e09d4af6c67cf10d087202db88286e2b79fceea3ec353ef54faa26e219f38";
    check_x<std::uint64_t, 56>(x448_vectors, it1, it1000);
    check_x<std::uint32_t, 56>(x448_vectors, it1, it1000);
    // the key agreement (RFC 7748 6.2)
    {
        const auto a = from_hex("9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b");
        const auto b = from_hex("1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d");
        const auto pa = x448_public_key(a), pb = x448_public_key(b);
        EXPECT_EQ(to_hex(pa), "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0");
        EXPECT_EQ(to_hex(pb), "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609");
        const char* k = "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d";
        EXPECT_EQ(to_hex(x448(a, pb)), k);
        EXPECT_EQ(to_hex(x448(b, pa)), k);
    }
    for (auto const& v : x448_openssl) {
        const auto a = from_hex(v.a), b = from_hex(v.b);
        EXPECT_EQ(to_hex(x448_public_key(a)), v.pa);
        EXPECT_EQ(to_hex(x448(a, x448_public_key(b))), v.shared);
    }
    {
        const auto a = x448_generate_private_key(), b = x448_generate_private_key();
        EXPECT_EQ(x448(a, x448_public_key(b)), x448(b, x448_public_key(a)));
        const std::vector<unsigned char> zero(56);
        EXPECT_THROW_PREFIX((void)x448(a, zero), "x448: the shared secret is zero");
        EXPECT_THROW_PREFIX((void)x448(a, std::span{ zero }.first(32)), "x448: wrong public key size, 56 bytes expected");
    }

    // Ed448, Ed448ph
    check_eddsa_vectors<eddsa_detail::ed448_traits, std::uint64_t>(ed448_vectors);
    check_eddsa_vectors<eddsa_detail::ed448_traits, std::uint32_t>(ed448_vectors);
    check_eddsa_quarks<eddsa_detail::ed448_traits>(ed448_vectors, ed448_openssl);
    {
        const auto& v = ed448_vectors[2]; // with a context
        const auto sk = from_hex(v.sk), msg = from_hex(v.msg), ctx = from_hex(v.ctx);
        EXPECT_EQ(to_hex(ed448_public_key(sk)), v.pk);
        EXPECT_EQ(push_chunked(int8 | ed448_sign(sk, eddsa_variant::pure, ctx), msg, 3), v.sig);
        EXPECT_EQ(to_hex(ed448_sign_message(sk, msg, eddsa_variant::pure, ctx)), v.sig);
        EXPECT_EQ(to_hex(ed448_sign_message(sk, msg, eddsa_variant::ctx, ctx)), v.sig); // ctx is pure for Ed448
        EXPECT_TRUE(ed448_verify_message(from_hex(v.pk), msg, from_hex(v.sig), eddsa_variant::pure, ctx));
        EXPECT_FALSE(ed448_verify_message(from_hex(v.pk), msg, from_hex(v.sig)));
        EXPECT_EQ(push_chunked(int8 | ed448_verify(from_hex(v.pk), from_hex(v.sig), eddsa_variant::pure, ctx), msg, 3), "");
        const auto k = ed448_generate_private_key();
        const auto pub = ed448_public_key(k);
        for (size_t len : { 0, 1, 1000 }) {
            const std::vector<unsigned char> m(len, 0xa5);
            const auto sig = ed448_sign_message(k, m, eddsa_variant::ph);
            EXPECT_EQ(sig.size(), 114u);
            EXPECT_TRUE(ed448_verify_message(pub, m, sig, eddsa_variant::ph));
            EXPECT_EQ(push_chunked(int8 | ed448_verify(pub, sig, eddsa_variant::ph), m, 100), "");
        }
    }
}

}

#endif
