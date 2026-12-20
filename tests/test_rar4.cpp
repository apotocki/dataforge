/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// Reading archives of the RAR 1.5-4.x format (RAR 2.9 compression) made by RAR 6.24 for Linux (the archives are
// in test_rar4_vectors.inc; made by tools/rar/make_vectors.sh with RAR6 set), TZ=UTC, the files dated
// 2020-05-17 13:45:30 UTC (the files of the RAR 5 vectors, see test_rar.cpp, and audio.raw, ünï文.txt):
//   r4_basic       `rar a -ma4 -m3 text.txt empty.txt sub/small.txt`
//   r4_stored      `-r -m0 -x*.raw empty.txt sub`: the directory sub
//   r4_solid       `-s -m5 text.txt text2.txt`
//   r4_x86, r4_rgb, r4_audio, r4_delta   `-mcE+ prog.x64`, `-mcC+ sub/rgb.raw`, `-mc4a+ audio.raw`,
//                  `-mc3d+ sub/rgb.raw`: the standard filters of the RAR VM (run natively)
//   r4_ppm         `-mct+ text.txt`: PPMd var.H; r4_ppm_solid `-s -mc8:1t+ text.txt text2.txt`
//   r4_meta        `-ol -z<comment> -ts+ link.txt sub/small.txt ünï文.txt`: the comment (a CMT service header),
//                  a symbolic link (its target is its data), the extended times, a Unicode name
//   r4_vol.part1/2 `-s -v5k text.txt prog.x64`: prog.x64 split between the volumes
//   r4_enc_p       `-pSecret text.txt sub/small.txt`: AES-128, the KDF of RAR 3
//   r4_enc_hp      `-hpSecret -z<comment> text.txt`: the headers encrypted
//   r4_enc_long    `-p<49 characters> sub/small.txt`: the in-place SHA-1 of RAR 3 changes the KDF
// The expected CRC32 values are those listed by `unrar lt`. Checked when the reader was written (2026-12-20):
// the files extracted from these and from larger archives (tools/rar/make_corpus4.sh: methods 0-5, solid,
// dictionaries of 64 KiB to 4 MiB, all the filters, PPMd with filters and solid, volumes, SFX, -p, -hp, long
// and UTF-8 passwords) equal those of `unrar x`; 5000 damaged archives under ASan / UBSan gave errors only.
#include "test_common.hpp"

#include <string>
#include <string_view>
#include <vector>

#include "dataforge/compression/rar.hpp"
#include "dataforge/base_xx/base64.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

namespace {

#include "test_rar4_vectors.inc"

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
    std::vector<read_entry> entries;
    std::string events;     // A archive begin, V volume begin, B entry, S service, D data, E end, Z archive end
    uint64_t volumes = 0;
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

read_archive read(std::string const& a, size_t portion, std::string_view password = {})
{
    read_archive r;
    auto it = quark_push_iterator(rar(password) | int8, collector{ &r });
    for (size_t i = 0; i < a.size(); i += portion) {
        it << std::span{ a.data() + i, (std::min)(portion, a.size() - i) };
    }
    it.finish();
    return r;
}

std::string read_error(std::string const& a, std::string_view password = {})
{
    try {
        read(a, a.size(), password);
    } catch (std::exception const& e) {
        return e.what();
    }
    return "no error";
}

uint32_t crc_of(std::string const& s)
{
    return arj_detail::crc32_of(std::span{ reinterpret_cast<const unsigned char*>(s.data()), s.size() });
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

read_entry const* find(read_archive const& r, std::string_view name)
{
    for (auto const& e : r.entries) {
        if (e.entry.name == name) return &e;
    }
    ADD_FAILURE() << "no entry " << name;
    return nullptr;
}

constexpr uint32_t text_crc = 0x3ADFEA7Cu, text2_crc = 0xBF81D482u, prog_crc = 0x45FF14CFu;
constexpr int64_t file_time_ns = 1589723130LL * 1000000000LL; // 2020-05-17 13:45:30 (local = UTC)

}

void rar4_test()
{
    // a compressed and two stored files, in portions of any size
    const std::string basic = from_b64(rar4_basic_b64);
    for (size_t portion : { size_t{ 1 }, size_t{ 7 }, size_t{ 1000 }, basic.size() }) {
        auto r = read(basic, portion);
        EXPECT_EQ(r.events, "ABDEBEBDEZ") << "portion " << portion;
        EXPECT_EQ(r.header.format, 4u);
        ASSERT_EQ(r.entries.size(), 3u);
        auto const& t = r.entries[0].entry;
        EXPECT_EQ(t.name, "text.txt");
        EXPECT_EQ(t.method, 3u);
        EXPECT_EQ(t.unpack_version, 29u);
        EXPECT_EQ(t.host_os, rar_host_os::unix_os);
        EXPECT_EQ(t.unpacked_size, 11483u);
        EXPECT_EQ(t.crc32, text_crc);
        EXPECT_EQ(crc_of(r.entries[0].data), text_crc);
        ASSERT_TRUE(t.modified.has_value());
        EXPECT_EQ(t.modified->fmt, rar_time::format::local_nanoseconds);
        EXPECT_EQ(t.modified->unix_ns(), file_time_ns);
        EXPECT_EQ(r.entries[1].entry.name, "empty.txt");
        EXPECT_TRUE(r.entries[1].data.empty());
        EXPECT_EQ(r.entries[2].entry.name, "sub/small.txt");
        EXPECT_EQ(r.entries[2].data, "hello, rar\n");
        for (auto const& e : r.entries) EXPECT_TRUE(e.ended);
    }

    // stored, a directory
    {
        auto r = read(from_b64(rar4_stored_b64), 50);
        EXPECT_EQ(r.events, "ABEBDEBEZ");
        auto const* dir = find(r, "sub");
        if (dir) { EXPECT_TRUE(dir->entry.directory); }
        auto const* small = find(r, "sub/small.txt");
        if (small) { EXPECT_EQ(small->data, "hello, rar\n"); }
    }

    // a solid stream: LZ, and PPMd
    for (auto b64 : { rar4_solid_b64, rar4_ppm_solid_b64 }) {
        auto r = read(from_b64(b64), 333);
        EXPECT_EQ(r.events, "ABDEBDEZ");
        ASSERT_EQ(r.entries.size(), 2u);
        EXPECT_FALSE(r.entries[0].entry.solid);
        EXPECT_TRUE(r.entries[1].entry.solid);
        EXPECT_EQ(crc_of(r.entries[0].data), text_crc);
        EXPECT_EQ(crc_of(r.entries[1].data), text2_crc);
        EXPECT_EQ(r.header.flags & rar_archive_flags::solid, rar_archive_flags::solid);
    }

    // PPMd
    {
        auto r = read(from_b64(rar4_ppm_b64), 100);
        EXPECT_EQ(r.events, "ABDEZ");
        ASSERT_EQ(r.entries.size(), 1u);
        EXPECT_EQ(crc_of(r.entries[0].data), text_crc);
    }

    // the filters: x86, RGB, audio, delta
    {
        auto r = read(from_b64(rar4_x86_b64), 4096);
        ASSERT_EQ(r.entries.size(), 1u);
        EXPECT_EQ(r.entries[0].data.size(), 12065u);
        EXPECT_EQ(crc_of(r.entries[0].data), prog_crc);
    }
    for (auto b64 : { rar4_rgb_b64, rar4_delta_b64 }) {
        auto r = read(from_b64(b64), 100);
        ASSERT_EQ(r.entries.size(), 1u);
        EXPECT_EQ(r.entries[0].data, rgb_raw());
    }
    {
        auto r = read(from_b64(rar4_audio_b64), 100);
        ASSERT_EQ(r.entries.size(), 1u);
        std::string a;
        for (int i = 0; i < 2000; ++i) {
            const int16_t v[2] = { static_cast<int16_t>(((i * 37) % 2000) * 8 - 8000), static_cast<int16_t>(((i * 53) % 1500) * 10 - 7500) };
            for (int16_t x : v) {
                a += static_cast<char>(x & 0xff);
                a += static_cast<char>((x >> 8) & 0xff);
            }
        }
        EXPECT_EQ(r.entries[0].data, a);
        EXPECT_EQ(crc_of(a), 0x92C18172u);
    }

    // the comment, a symbolic link, the extended times, a Unicode name
    {
        auto r = read(from_b64(rar4_meta_b64), 10);
        EXPECT_EQ(r.events, "ASDEBEBDEBDEZ");
        ASSERT_EQ(r.entries.size(), 4u);
        EXPECT_EQ(r.entries[0].entry.name, "CMT");
        EXPECT_EQ(r.entries[0].data, "a comment of the test archive\n");
        auto const& link = r.entries[1].entry;
        EXPECT_EQ(link.name, "link.txt");
        EXPECT_EQ(link.redirection, rar_redirection::unix_symlink);
        EXPECT_EQ(link.redirection_target, "sub/small.txt");
        EXPECT_TRUE(r.entries[1].data.empty());
        auto const& small = r.entries[2];
        EXPECT_EQ(small.data, "hello, rar\n");
        ASSERT_TRUE(small.entry.modified.has_value());
        EXPECT_EQ(small.entry.modified->unix_ns(), file_time_ns);
        EXPECT_EQ(r.entries[3].entry.name, "\xc3\xbcn\xc3\xaf\xe6\x96\x87.txt");
        EXPECT_EQ(r.entries[3].data, "unicode name\n");
    }

    // a multi-volume set: prog.x64 split between the volumes
    const std::string part1 = from_b64(rar4_vol_part1_b64), part2 = from_b64(rar4_vol_part2_b64);
    for (size_t portion : { size_t{ 1 }, size_t{ 999 }, part1.size() + part2.size() }) {
        auto r = read(part1 + part2, portion);
        EXPECT_EQ(r.events, "ABDEBVDEZ") << "portion " << portion;
        ASSERT_EQ(r.entries.size(), 2u);
        EXPECT_EQ(crc_of(r.entries[0].data), text_crc);
        EXPECT_EQ(r.entries[1].entry.name, "prog.x64");
        EXPECT_EQ(crc_of(r.entries[1].data), prog_crc);
    }
    EXPECT_EQ(read_error(part1), "rar: unexpected end of the archive");
    EXPECT_EQ(read_error(part2), "rar: a continued entry without its first part");

    // errors
    {
        std::string a = basic;
        a[16] ^= 1; // in the main archive header
        EXPECT_EQ(read_error(a), "rar: header CRC error");
    }
    {
        std::string a = basic;
        a[a.size() / 2] ^= 0x10; // in the compressed data of text.txt
        EXPECT_TRUE(read_error(a).starts_with("rar: ")) << read_error(a);
    }
    EXPECT_EQ(read_error(basic.substr(0, basic.size() - 30)), "rar: unexpected end of the archive");
}

void rar4_encryption_test()
{
    // encrypted files: AES-128 with the key of the KDF of RAR 3
    {
        auto r = read(from_b64(rar4_enc_p_b64), 77, "Secret");
        EXPECT_EQ(r.events, "ABDEBDEZ");
        ASSERT_EQ(r.entries.size(), 2u);
        EXPECT_EQ(crc_of(r.entries[0].data), text_crc);
        EXPECT_EQ(r.entries[1].data, "hello, rar\n");
        auto const& e = r.entries[0].entry;
        EXPECT_TRUE(e.encrypted);
        ASSERT_TRUE(e.encryption.has_value());
        EXPECT_EQ(e.encryption->version, 3u);
    }
    const std::string p = from_b64(rar4_enc_p_b64);
    EXPECT_EQ(read_error(p), "rar: the archive is encrypted: a password is required");
    EXPECT_EQ(read_error(p, "secret"), "rar: bad encrypted data or CRC (a wrong password?)");

    // the headers encrypted: the comment, then the file
    {
        auto r = read(from_b64(rar4_enc_hp_b64), 100, "Secret");
        EXPECT_EQ(r.events, "ASDEBDEZ");
        EXPECT_TRUE(r.header.encrypted_headers);
        ASSERT_EQ(r.entries.size(), 2u);
        EXPECT_EQ(r.entries[0].entry.name, "CMT");
        // rar pads the encrypted comment to the AES block and stores the size and the CRC of the padded data
        EXPECT_EQ(r.entries[0].data, std::string("a comment of the test archive\n\0\0", 32));
        EXPECT_EQ(crc_of(r.entries[1].data), text_crc);
    }
    const std::string hp = from_b64(rar4_enc_hp_b64);
    EXPECT_EQ(read_error(hp), "rar: the archive is encrypted: a password is required");
    EXPECT_EQ(read_error(hp, "Secre"), "rar: bad encrypted header (a wrong password?)");

    // a long password: the in-place SHA-1 of RAR 3
    {
        auto r = read(from_b64(rar4_enc_long_b64), 50, "a password longer than thirty characters, to see");
        ASSERT_EQ(r.entries.size(), 1u);
        EXPECT_EQ(r.entries[0].data, "hello, rar\n");
    }
}

}

#endif // DATAFORGE_TEST_FULL_SUITE
