/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// Reading RAR 5 archives made by RAR 7.20 for Linux (the archives are in test_rar_vectors.inc), TZ=UTC,
// all files dated 2020-05-17 13:45:30 UTC:
//   basic.rar      `rar a -m3 basic.rar text.txt empty.txt sub/small.txt`
//   stored.rar     `rar a -r -m0 stored.rar empty.txt sub`: sub/small.txt, sub/rgb.raw and the directory sub
//   solid_b2.rar   `rar a -s -m5 -htb solid_b2.rar text.txt text2.txt`: a solid stream, BLAKE2sp hashes
//   filters.rar    `rar a -m3 -mcD+ -mcE+ filters.rar prog.x64 sub/rgb.raw`: the E8 and delta filters
//   meta.rar       `rar a -m3 -ol -z<comment> -ts+ -ow -htb meta.rar link.txt sub/small.txt`: an archive
//                  comment, a symbolic link, high precision times, the owner, BLAKE2sp hashes
//   vol.part1.rar, vol.part2.rar   `rar a -m3 -s -v5k vol.rar text.txt prog.x64`: prog.x64 is split
// Encrypted, the password "Secret" (tweaked checksums and the password check value, as RAR writes by default):
//   enc_p.rar      `rar a -m3 -pSecret enc_p.rar text.txt sub/small.txt`
//   enc_hp.rar     `rar a -s -m5 -htb -hpSecret -z<comment> enc_hp.rar text.txt text2.txt`: encrypted headers
//   enc_vol.part1.rar, enc_vol.part2.rar   `rar a -m3 -pSecret -v5k enc_vol.rar text.txt prog.x64`
//   enc_utf.rar    `rar a -m3 -p<UTF-8 password> enc_utf.rar sub/small.txt`
// Made by a script (rar never chose the ARM filter, even for ARM executables), checked with unrar 7.20:
//   arm.rar, arm_v1.rar   arm.bin (arm_code(): 6000 bytes, a BL instruction in every fourth word) as
//                  literals and matches, in blocks of 2000 bytes, with ARM filters over 0-999, 1503-3202 (crossing
//                  a block) and 4000-5999; the algorithm version 0, and 1 (the distance table of 80 slots)
// RAR 7.20 for Windows:
//   stm.part1.rar ... stm.part4.rar   `rar a -os -m3 -v1k stm.rar host.txt`: host.txt ("stream host\n") with the
//                  NTFS stream host.txt:data (stm_text()), the stream split between the four volumes
// The files: text.txt (11483 bytes of words), text2.txt (7017 bytes, parts of text.txt), sub/small.txt
// ("hello, rar\n"), empty.txt, sub/rgb.raw (5000 RGB triples: i*3, i*5+7, i/3 mod 256), prog.x64 (12065
// bytes: an ELF x86-64 header and code with E8 / E9 calls), link.txt (a link to sub/small.txt). The
// expected CRC32 and BLAKE2sp values are those listed by `unrar lt`. Checked when the reader was written
// (2026-12-19): the files extracted from these and from larger archives (methods 0-5, solid, dictionaries
// of 128 KiB to 256 MiB, x86 executables, multi-volume and solid multi-volume sets, a self-extracting
// archive) equal those of `unrar x`; 6000 damaged archives under ASan / UBSan gave errors only.
#include "test_common.hpp"

#include <string>
#include <string_view>
#include <vector>

#include "dataforge/compression/rar.hpp"
#include "dataforge/hashes/blake2sp.hpp"
#include "dataforge/base_xx/base16.hpp"
#include "dataforge/base_xx/base64.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

namespace {

#include "test_rar_vectors.inc"

std::string from_b64(std::string_view b64)
{
    std::string out;
    auto it = quark_push_iterator(base64 | int8, std::back_inserter(out));
    it << std::span{ b64.data(), b64.size() };
    it.finish();
    return out;
}

struct read_entry
{
    rar_entry entry;
    std::string data;
    bool ended = false;
};

struct read_archive
{
    rar_archive_header header;
    std::vector<read_entry> entries;   // the files and the services, in order
    std::string events;                // A archive begin, V volume begin, B entry, S service, D data, E end, Z archive end
    uint64_t volumes = 0;              // the volumes after the first
};

struct collector
{
    read_archive* r;

    void operator()(rar_archive_begin e) const { r->header = e.header; r->events += 'A'; }
    void operator()(rar_volume_begin e) const { EXPECT_EQ(e.header.volume_number, ++r->volumes); r->events += 'V'; }
    void operator()(rar_entry_begin e) const { r->entries.push_back({ e.entry, {}, false }); r->events += 'B'; }
    void operator()(rar_service_begin e) const { r->entries.push_back({ e.entry, {}, false }); r->events += 'S'; }
    void operator()(std::span<const unsigned char> s) const
    {
        r->entries.back().data.append(reinterpret_cast<const char*>(s.data()), s.size());
        if (r->events.back() != 'D') r->events += 'D';
    }
    void operator()(rar_entry_end e) const
    {
        EXPECT_EQ(e.entry.name, r->entries.back().entry.name);
        r->entries.back().ended = true;
        r->events += 'E';
    }
    void operator()(rar_service_end e) const
    {
        EXPECT_EQ(e.entry.name, r->entries.back().entry.name);
        r->entries.back().ended = true;
        r->events += 'E';
    }
    void operator()(rar_archive_end) const { r->events += 'Z'; }
};

// reads the archive given in portions of `portion` bytes
read_archive read(std::string const& a, size_t portion, uint64_t max_dictionary = uint64_t{ 1 } << 32, std::string_view password = {})
{
    read_archive r;
    auto it = quark_push_iterator(rar(password, max_dictionary) | int8, collector{ &r });
    for (size_t i = 0; i < a.size(); i += portion) {
        it << std::span{ a.data() + i, (std::min)(portion, a.size() - i) };
    }
    it.finish();
    return r;
}

std::string read_error(std::string const& a, uint64_t max_dictionary = uint64_t{ 1 } << 32, std::string_view password = {})
{
    try {
        read(a, a.size(), max_dictionary, password);
    } catch (std::exception const& e) {
        return e.what();
    }
    return "no error";
}

uint32_t crc_of(std::string const& s)
{
    return arj_detail::crc32_of(std::span{ reinterpret_cast<const unsigned char*>(s.data()), s.size() });
}

std::string blake2sp_hex(std::string const& s)
{
    std::string out;
    (quark_push_iterator{ int8 | blake2sp() | base16l, std::back_inserter(out) } << std::span{ s.data(), s.size() }).finish();
    return out;
}

std::string rgb_raw()
{
    std::string s;
    for (unsigned i = 0; i < 5000; ++i) {
        s += static_cast<char>((i * 3) & 0xff);
        s += static_cast<char>((i * 5 + 7) & 0xff);
        s += static_cast<char>((i / 3) & 0xff);
    }
    return s;
}

// the content of arm.bin: words of a linear congruential generator, every fourth one a BL instruction
std::string arm_code()
{
    std::string s;
    uint32_t x = 1;
    for (uint32_t i = 0; i < 1500; ++i) {
        x = x * 1103515245u + 12345u;
        uint32_t w = x;
        if (i % 4 == 1) {
            w = 0xEB000000u | ((i * 40503u) & 0xFFFFFFu);
        } else if (i % 4 == 3) {
            w = i % 8 == 3 ? 0u : 0x5A5A5A5Au;
        } else if ((w >> 24) == 0xEB) {
            w ^= 0x01000000u;
        }
        for (int k = 0; k < 4; ++k) s += static_cast<char>((w >> (8 * k)) & 0xff);
    }
    return s;
}

// the NTFS stream of stm.rar: 700 lines of 8 hexadecimal digits of a linear congruential generator
std::string stm_text()
{
    std::string s;
    uint32_t x = 1;
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 700; ++i) {
        x = x * 69069u + 1u;
        for (int k = 7; k >= 0; --k) s += hex[(x >> (4 * k)) & 15];
        s += '\n';
    }
    return s;
}

constexpr uint64_t file_time = 1589723130; // 2020-05-17 13:45:30 UTC

read_entry const* find(read_archive const& r, std::string_view name)
{
    for (auto const& e : r.entries) {
        if (e.entry.name == name) return &e;
    }
    ADD_FAILURE() << "no entry " << name;
    return nullptr;
}

}

void rar_test()
{
    const std::string basic = from_b64(rar_basic_b64);
    for (size_t portion : { size_t{ 1 }, size_t{ 7 }, size_t{ 1000 }, basic.size() }) {
        auto r = read(basic, portion);
        EXPECT_EQ(r.events, "ABDEBEBDEZ") << "portion " << portion;
        ASSERT_EQ(r.entries.size(), 3u);
        auto const& t = r.entries[0];
        EXPECT_EQ(t.entry.name, "text.txt");
        EXPECT_EQ(t.entry.method, 3u);
        EXPECT_EQ(t.entry.unpacked_size, 11483u);
        EXPECT_EQ(t.data.size(), 11483u);
        EXPECT_EQ(crc_of(t.data), 0x3ADFEA7Cu);
        EXPECT_EQ(t.entry.crc32, 0x3ADFEA7Cu);
        EXPECT_EQ(t.entry.host_os, rar_host_os::unix_os);
        ASSERT_TRUE(t.entry.modified.has_value());
        EXPECT_EQ(t.entry.modified->unix_ns(), static_cast<int64_t>(file_time * 1000000000ULL));
        EXPECT_EQ(r.entries[1].entry.name, "empty.txt");
        EXPECT_EQ(r.entries[1].entry.unpacked_size, 0u);
        EXPECT_TRUE(r.entries[1].data.empty());
        EXPECT_EQ(r.entries[2].entry.name, "sub/small.txt");
        EXPECT_EQ(r.entries[2].data, "hello, rar\n");
        EXPECT_EQ(r.entries[2].entry.method, 0u); // stored: too small to compress
        for (auto const& e : r.entries) EXPECT_TRUE(e.ended);
    }

    // the bytes before the signature are skipped (a self-extracting archive)
    {
        std::string sfx(3000, 'x');
        sfx += "MZ Rar!";
        auto r = read(sfx + basic, 512);
        EXPECT_EQ(r.events, "ABDEBEBDEZ");
    }

    // stored, a directory
    {
        auto r = read(from_b64(rar_stored_b64), 100);
        EXPECT_EQ(r.events, "ABEBDEBDEBEZ");
        ASSERT_EQ(r.entries.size(), 4u);
        auto const* rgb = find(r, "sub/rgb.raw");
        if (rgb) {
            EXPECT_EQ(rgb->entry.method, 0u);
            EXPECT_EQ(rgb->data, rgb_raw());
        }
        auto const* dir = find(r, "sub");
        if (dir) {
            EXPECT_TRUE(dir->entry.directory);
            EXPECT_TRUE(dir->data.empty());
        }
    }

    // a solid stream, BLAKE2sp
    {
        auto r = read(from_b64(rar_solid_b2_b64), 333);
        EXPECT_EQ(r.events, "ABDEBDEZ");
        ASSERT_EQ(r.entries.size(), 2u);
        EXPECT_FALSE(r.entries[0].entry.solid);
        EXPECT_TRUE(r.entries[1].entry.solid);
        EXPECT_EQ(r.entries[0].entry.method, 5u);
        EXPECT_EQ(r.entries[0].entry.dictionary_size, uint64_t{ 1 } << 20);
        EXPECT_FALSE(r.entries[0].entry.crc32.has_value());
        EXPECT_TRUE(r.entries[0].entry.blake2sp.has_value());
        EXPECT_EQ(blake2sp_hex(r.entries[0].data), "ec0fef29589b94364acfc0d874b5fb36678c1b3bfec8afdbeb5a074c087e9688");
        EXPECT_EQ(blake2sp_hex(r.entries[1].data), "2c4d977fd500c0e1d5bab4d3518895a86079f59d8ae95923f9f1652273d3ef08");
        EXPECT_EQ(r.entries[1].data.size(), 7017u);
        EXPECT_EQ(r.entries[1].data.substr(0, 5000), r.entries[0].data.substr(0, 5000));
    }

    // the E8 and delta filters
    {
        auto r = read(from_b64(rar_filters_b64), 4096);
        EXPECT_EQ(r.events, "ABDEBDEZ");
        ASSERT_EQ(r.entries.size(), 2u);
        EXPECT_EQ(r.entries[0].entry.name, "prog.x64");
        EXPECT_EQ(r.entries[0].data.size(), 12065u);
        EXPECT_EQ(crc_of(r.entries[0].data), 0x45FF14CFu);
        EXPECT_EQ(r.entries[1].data, rgb_raw());
    }

    // the archive comment, a symbolic link, times, the owner
    {
        auto r = read(from_b64(rar_meta_b64), 50);
        EXPECT_EQ(r.events, "ASDEBEBDEZ");
        ASSERT_EQ(r.entries.size(), 3u);
        EXPECT_EQ(r.entries[0].entry.name, "CMT");
        EXPECT_EQ(r.entries[0].data, "a comment of the test archive\n");
        auto const& link = r.entries[1].entry;
        EXPECT_EQ(link.name, "link.txt");
        EXPECT_EQ(link.redirection, rar_redirection::unix_symlink);
        EXPECT_EQ(link.redirection_target, "sub/small.txt");
        ASSERT_TRUE(link.unix_owner.has_value());
        EXPECT_TRUE(link.unix_owner->user.has_value());
        auto const& small = r.entries[2];
        EXPECT_EQ(small.data, "hello, rar\n");
        EXPECT_EQ(blake2sp_hex(small.data), "91af9b9ada31bc32c2ca42749cfcf393ef8f2e85fac3f9fbdad940a6edd5e369");
        ASSERT_TRUE(small.entry.modified.has_value());
        EXPECT_EQ(small.entry.modified->fmt, rar_time::format::unix_nanoseconds);
        EXPECT_EQ(small.entry.modified->unix_ns(), static_cast<int64_t>(file_time * 1000000000ULL));
    }

    // a multi-volume set: the volumes one after another, prog.x64 split between them (its first block is
    // in both volumes: its data come after the second begins)
    const std::string part1 = from_b64(rar_vol_part1_b64), part2 = from_b64(rar_vol_part2_b64);
    for (size_t portion : { size_t{ 1 }, size_t{ 999 }, part1.size() + part2.size() }) {
        auto r = read(part1 + part2, portion);
        EXPECT_EQ(r.events, "ABDEBVDEZ") << "portion " << portion;
        ASSERT_EQ(r.entries.size(), 2u);
        EXPECT_EQ(crc_of(r.entries[0].data), 0x3ADFEA7Cu);
        EXPECT_EQ(r.entries[1].entry.name, "prog.x64");
        EXPECT_TRUE(r.entries[1].entry.solid);
        EXPECT_EQ(r.entries[1].data.size(), 12065u);
        EXPECT_EQ(crc_of(r.entries[1].data), 0x45FF14CFu);
    }
    EXPECT_EQ(read_error(part1), "rar: unexpected end of the archive");
    EXPECT_EQ(read_error(part2), "rar: a continued entry without its first part");
    EXPECT_EQ(read_error(part2 + part1), "rar: a continued entry without its first part");
    EXPECT_EQ(read_error(part1 + part1), "rar: the volumes are out of order");

    // the ARM filter; the algorithm version 1 of RAR 7
    for (auto b64 : { rar_arm_b64, rar_arm_v1_b64 }) {
        auto r = read(from_b64(b64), 500);
        EXPECT_EQ(r.events, "ABDEZ");
        ASSERT_EQ(r.entries.size(), 1u);
        auto const& e = r.entries[0];
        EXPECT_EQ(e.entry.name, "arm.bin");
        EXPECT_EQ(e.entry.algorithm_version, b64 == rar_arm_b64 ? 0u : 1u);
        EXPECT_EQ(e.entry.dictionary_size, uint64_t{ 8 } << 20);
        EXPECT_EQ(e.data, arm_code());
    }

    // a service header (an NTFS stream) split between four volumes
    {
        std::string stm;
        for (auto b64 : { rar_stm_part1_b64, rar_stm_part2_b64, rar_stm_part3_b64, rar_stm_part4_b64 }) stm += from_b64(b64);
        for (size_t portion : { size_t{ 1 }, size_t{ 777 }, stm.size() }) {
            auto r = read(stm, portion);
            EXPECT_EQ(r.events, "ABDESVVVDEZ") << "portion " << portion;
            ASSERT_EQ(r.entries.size(), 2u);
            EXPECT_EQ(r.entries[0].entry.name, "host.txt");
            EXPECT_EQ(r.entries[0].data, "stream host\n");
            auto const& s = r.entries[1];
            EXPECT_EQ(s.entry.name, "STM");
            EXPECT_EQ(std::string(s.entry.service_data.begin(), s.entry.service_data.end()), ":data");
            EXPECT_EQ(s.entry.unpacked_size, 6300u);
            EXPECT_EQ(s.data, stm_text());
            EXPECT_TRUE(s.ended);
        }
        const std::string p1 = from_b64(rar_stm_part1_b64);
        EXPECT_EQ(read_error(p1 + from_b64(rar_stm_part2_b64)), "rar: unexpected end of the archive");
        EXPECT_EQ(read_error(stm.substr(p1.size())), "rar: a continued service header without its first part");
    }

    // errors
    {
        std::string a = basic;
        a[15] ^= 1; // in the main archive header
        EXPECT_EQ(read_error(a), "rar: header CRC error");
    }
    {
        std::string a = basic;
        a[a.size() / 2] ^= 0x10; // in the compressed data of text.txt
        EXPECT_TRUE(read_error(a).starts_with("rar: ")) << read_error(a);
    }
    EXPECT_EQ(read_error(basic.substr(0, basic.size() - 10)), "rar: unexpected end of the archive");
    EXPECT_EQ(read_error(basic.substr(0, 200)), "rar: unexpected end of the archive");
    EXPECT_EQ(read_error("no archive here"), "rar: unexpected end of the archive");
    EXPECT_EQ(read_error(std::string("Rar!\x1a\x07\x00\xcf\x90\x73\x00\x00\x0d\x00\x00\x00\x00\x00\x00\x00", 20)),
        "rar: RAR 1.5-4.x archives are not supported");
    // the dictionary of 128 KiB of text.txt above a bound of 64 KiB
    EXPECT_EQ(read_error(basic, 65536), "rar: the dictionary of the entry exceeds the allowed size");
    EXPECT_EQ(read(basic, basic.size(), 131072).events, "ABDEBEBDEZ");
}

void rar_encryption_test()
{
    constexpr uint64_t no_limit = uint64_t{ 1 } << 32;

    // encrypted entries: the data, the tweaked checksums, the password check
    const std::string p = from_b64(rar_enc_p_b64);
    for (size_t portion : { size_t{ 1 }, size_t{ 100 }, p.size() }) {
        auto r = read(p, portion, no_limit, "Secret");
        EXPECT_EQ(r.events, "ABDEBDEZ") << "portion " << portion;
        ASSERT_EQ(r.entries.size(), 2u);
        auto const& t = r.entries[0];
        EXPECT_TRUE(t.entry.encrypted);
        ASSERT_TRUE(t.entry.encryption.has_value());
        EXPECT_TRUE(t.entry.encryption->tweaked_checksums);
        EXPECT_EQ(t.entry.encryption->kdf_log2, 15u);
        EXPECT_TRUE(t.entry.encryption->check.has_value());
        EXPECT_EQ(crc_of(t.data), 0x3ADFEA7Cu);
        EXPECT_NE(t.entry.crc32, 0x3ADFEA7Cu); // tweaked
        EXPECT_EQ(r.entries[1].data, "hello, rar\n");
    }
    EXPECT_EQ(read_error(p, no_limit, "secret"), "rar: wrong password");
    EXPECT_EQ(read_error(p), "rar: the archive is encrypted: a password is required");

    // encrypted headers, a solid stream, BLAKE2sp, the comment
    {
        const std::string a = from_b64(rar_enc_hp_b64);
        auto r = read(a, 77, no_limit, "Secret");
        EXPECT_TRUE(r.header.encrypted_headers);
        EXPECT_EQ(r.events, "ASDEBDEBDEZ");
        ASSERT_EQ(r.entries.size(), 3u);
        // padded by RAR to the AES block (and so counted in its size and CRC): the text ends at the zero
        auto const& cmt = r.entries[0].data;
        EXPECT_EQ(cmt.size(), 32u);
        EXPECT_EQ(cmt.substr(0, cmt.find('\0')), "a comment of the test archive\n");
        EXPECT_EQ(blake2sp_hex(r.entries[1].data), "ec0fef29589b94364acfc0d874b5fb36678c1b3bfec8afdbeb5a074c087e9688");
        EXPECT_EQ(blake2sp_hex(r.entries[2].data), "2c4d977fd500c0e1d5bab4d3518895a86079f59d8ae95923f9f1652273d3ef08");
        EXPECT_TRUE(r.entries[2].entry.solid);
        EXPECT_EQ(read_error(a, no_limit, "wrong"), "rar: wrong password");
        EXPECT_EQ(read_error(a), "rar: the archive is encrypted: a password is required");
        std::string damaged = a;
        damaged[a.size() / 2] ^= 4;
        EXPECT_TRUE(read_error(damaged, no_limit, "Secret").starts_with("rar: ")) << read_error(damaged, no_limit, "Secret");
    }

    // a split encrypted entry: one CBC stream cut between the volumes
    {
        const std::string v = from_b64(rar_enc_vol_part1_b64) + from_b64(rar_enc_vol_part2_b64);
        for (size_t portion : { size_t{ 1 }, size_t{ 1000 }, v.size() }) {
            auto r = read(v, portion, no_limit, "Secret");
            EXPECT_EQ(r.events, "ABDEBVDEZ") << "portion " << portion;
            ASSERT_EQ(r.entries.size(), 2u);
            EXPECT_EQ(crc_of(r.entries[0].data), 0x3ADFEA7Cu);
            EXPECT_EQ(crc_of(r.entries[1].data), 0x45FF14CFu);
        }
    }

    // a UTF-8 password
    {
        const std::string a = from_b64(rar_enc_utf_b64);
        auto r = read(a, a.size(), no_limit, "p\xc3\xa4ssw\xc3\xb6rd\xe5\xaf\x86\xe7\xa0\x81");
        EXPECT_EQ(r.events, "ABDEZ");
        ASSERT_EQ(r.entries.size(), 1u);
        EXPECT_EQ(r.entries[0].data, "hello, rar\n");
        EXPECT_EQ(read_error(a, no_limit, "Secret"), "rar: wrong password");
    }

    // the password is copied when the iterator is made
    {
        std::string pw = "Secret";
        read_archive r;
        auto it = quark_push_iterator(rar(pw) | int8, collector{ &r });
        pw.assign(pw.size(), 'x');
        it << std::span{ p.data(), p.size() };
        it.finish();
        EXPECT_EQ(r.events, "ABDEBDEZ");
    }
}

}

#endif // DATAFORGE_TEST_FULL_SUITE
