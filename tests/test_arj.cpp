/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// Reading ARJ archives made by Open-Source ARJ 3.10.22 (the archives are in test_arj_vectors.inc):
//   small.arj    `arj a -m1 -r -a1`: hello.txt ("hello, arj\n"), empty.txt, sub/a.txt ("a\n") and the
//                directories emptydir and sub (the small files are stored, method 0)
//   garbled.arj  `arj a -m1 -gsecret hello.txt`: an encrypted entry
//   t1.arj       `arj a -m1 text.txt`, text16(70000): two Huffman blocks
//   t2..t4.arj   `arj a -mN text.txt`, text4(66000)
// Writing: the archives written are read back; that ARJ 3.10 and 7-Zip read them (`arj t`, `arj x`,
// `7z t`, `7z x`, methods 0-4, the data sets of arj_write_test) was checked on Linux when the encoder
// was written (2026-12-16).
// The texts are words picked by a linear congruential generator (below), longer than the 26624-byte
// window. All files are dated 2020-05-17 13:45:30 UTC; the archives were made on UNIX, so the times
// are UNIX times.
#include "test_common.hpp"

#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "dataforge/compression/arj.hpp"
#include "dataforge/base_xx/base64.hpp"
#include "dataforge/basic/linearize.hpp"
#include "dataforge/basic/ostream_sink.hpp"

#include <sstream>

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

namespace {

#include "test_arj_vectors.inc"

std::string from_b64(std::string_view b64)
{
    std::string out;
    auto it = quark_push_iterator(base64 | int8, std::back_inserter(out));
    it << std::span{ b64.data(), b64.size() };
    it.finish();
    return out;
}

// words picked by x = x * 1103515245 + 12345 (mod 2^32), word (x >> 16) % nwords, separated by a space,
// every 11th by a new line
std::string make_text(size_t nwords, size_t size)
{
    static const char* const words[] = { "alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta",
        "iota", "kappa", "lambda", "mu", "nu", "xi", "omicron", "pi" };
    std::string out;
    uint32_t x = 1;
    size_t n = 0;
    while (out.size() < size) {
        x = x * 1103515245u + 12345u;
        out += words[(x >> 16) % nwords];
        ++n;
        out += (n % 11 == 0) ? '\n' : ' ';
    }
    out.resize(size);
    return out;
}

struct read_entry
{
    arj_entry entry;
    std::string data;
    bool ended = false;
};

struct read_archive
{
    arj_archive_header header;
    std::vector<read_entry> entries;
    std::string events; // A archive begin, B entry begin, D data, E entry end, Z archive end
};

struct collector
{
    read_archive* r;

    void operator()(arj_archive_begin e) const { r->header = e.header; r->events += 'A'; }
    void operator()(arj_entry_begin e) const { r->entries.push_back({ e.entry, {}, false }); r->events += 'B'; }
    void operator()(std::span<const unsigned char> s) const
    {
        r->entries.back().data.append(reinterpret_cast<const char*>(s.data()), s.size());
        if (r->events.back() != 'D') r->events += 'D';
    }
    void operator()(arj_entry_end e) const
    {
        EXPECT_EQ(e.entry.name, r->entries.back().entry.name);
        r->entries.back().ended = true;
        r->events += 'E';
    }
    void operator()(arj_archive_end) const { r->events += 'Z'; }
};

// reads the archive given in portions of `portion` bytes
read_archive read(std::string const& a, size_t portion)
{
    read_archive r;
    auto it = quark_push_iterator(arj() | int8, collector{ &r });
    for (size_t i = 0; i < a.size(); i += portion) {
        it << std::span{ a.data() + i, (std::min)(portion, a.size() - i) };
    }
    it.finish();
    return r;
}

std::string read_error(std::string const& a)
{
    try {
        read(a, a.size());
    } catch (std::exception const& e) {
        return e.what();
    }
    return "no error";
}

void check_time(arj_time t)
{
    EXPECT_TRUE(t.is_unix);
    EXPECT_EQ(t.value, 1589723130u);
    auto c = t.calendar();
    EXPECT_EQ(c.year, 2020);
    EXPECT_EQ(c.month, 5);
    EXPECT_EQ(c.day, 17);
    EXPECT_EQ(c.hour, 13);
    EXPECT_EQ(c.minute, 45);
    EXPECT_EQ(c.second, 30);
}

void check_small(read_archive const& r)
{
    EXPECT_EQ(r.events, "ABDEBEBDEBEBEZ");
    EXPECT_EQ(r.header.name, "small.arj");
    EXPECT_EQ(r.header.host_os, arj_host_os::unix_os);
    EXPECT_TRUE(r.header.created.is_unix);
    ASSERT_EQ(r.entries.size(), 5u);

    struct expected { const char* name; arj_file_type type; const char* data; uint16_t filespec; };
    const expected exp[] = {
        { "hello.txt", arj_file_type::binary, "hello, arj\n", 0 },
        { "empty.txt", arj_file_type::binary, "", 0 },
        { "sub/a.txt", arj_file_type::binary, "a\n", 4 },
        { "emptydir", arj_file_type::directory, "", 0 },
        { "sub", arj_file_type::directory, "", 0 },
    };
    for (size_t i = 0; i < 5; ++i) {
        auto const& e = r.entries[i];
        EXPECT_EQ(e.entry.name, exp[i].name);
        EXPECT_EQ(e.entry.file_type, exp[i].type);
        EXPECT_EQ(e.data, exp[i].data);
        EXPECT_TRUE(e.ended);
        EXPECT_EQ(e.entry.method, 0);
        EXPECT_EQ(e.entry.original_size, std::string_view(exp[i].data).size());
        EXPECT_EQ(e.entry.filespec_position, exp[i].filespec);
        EXPECT_EQ(e.entry.host_os, arj_host_os::unix_os);
        EXPECT_EQ(e.entry.file_mode & 0777, exp[i].type == arj_file_type::directory ? 0775 : 0664);
        check_time(e.entry.modified);
        EXPECT_TRUE(e.entry.accessed.has_value());
        EXPECT_TRUE(e.entry.created.has_value());
    }
}

}

void arj_test()
{
    // a small archive: stored files, an empty file, directories
    std::string small = from_b64(arj_small_b64);
    for (size_t portion : { size_t{ 1 }, size_t{ 5 }, small.size() }) {
        check_small(read(small, portion));
    }

    // a self-extracting archive: bytes before the main header, among them a false header id
    {
        std::string sfx = "MZ\x60\xEA\x10\x00 not an ARJ header \x60";
        check_small(read(sfx + small, 3));
        check_small(read(sfx + small, sfx.size() + small.size()));
    }

    // compression methods 1-4
    const std::string text16 = make_text(16, 70000);
    const std::string text4 = make_text(4, 66000);
    const std::string_view b64[] = { arj_t1_b64, arj_t2_b64, arj_t3_b64, arj_t4_b64 };
    for (unsigned m = 1; m <= 4; ++m) {
        std::string const& text = m == 1 ? text16 : text4;
        std::string a = from_b64(b64[m - 1]);
        for (size_t portion : { size_t{ 1 }, size_t{ 13 }, size_t{ 4096 }, a.size() }) {
            read_archive r = read(a, portion);
            EXPECT_EQ(r.events, "ABDEZ") << "method " << m << ", portion " << portion;
            ASSERT_EQ(r.entries.size(), 1u);
            auto const& e = r.entries[0];
            EXPECT_EQ(e.entry.name, "text.txt");
            EXPECT_EQ(e.entry.method, m);
            EXPECT_EQ(e.entry.original_size, text.size());
            EXPECT_LT(e.entry.compressed_size, text.size() / 4);
            EXPECT_TRUE(e.data == text) << "method " << m << ", portion " << portion;
            check_time(e.entry.modified);
        }

        // the raw compressed stream of the entry: in a one-entry archive it ends before the
        // end-of-archive header (60 EA 00 00)
        uint32_t csize = read(a, a.size()).entries[0].entry.compressed_size;
        std::string raw = a.substr(a.size() - 4 - csize, csize);
        DATAFORGE_TEST(arj_codec(m, text.size()) | int8, raw, std::span{ text });
        // the input after the original size is ignored
        DATAFORGE_PUSH_TEST(arj_codec(m, text.size()) | int8, raw + "trailing", std::span{ text });
        // a prefix of the original
        DATAFORGE_PUSH_TEST(arj_codec(m, 1000) | int8, raw, (std::span{ text.data(), 1000 }));

        // damaged data
        std::string bad = a;
        bad[a.size() - 4 - csize / 2] ^= 0x5A;
        EXPECT_TRUE(read_error(bad).starts_with("arj: ")) << read_error(bad);
        CONV_PUSH_EXCEPTION_TEST(arj_codec(m, text.size()) | int8, raw.substr(0, csize / 2), "arj: ");
    }

    // a stored stream
    DATAFORGE_TEST(arj_codec(0, 5) | int8, std::string("hello, arj"), (std::span{ "hello", 5 }));
    CONV_PUSH_EXCEPTION_TEST(arj_codec(0, 20) | int8, std::string("hello, arj"), "arj: the compressed data is truncated");
    CONV_PUSH_EXCEPTION_TEST(arj_codec(7, 20) | int8, std::string("hello, arj"), "arj: unsupported compression method");

    // errors
    EXPECT_EQ(read_error(from_b64(arj_garbled_b64)), "arj: encrypted entries are not supported");
    {
        std::string bad = small;
        size_t at = bad.find("hello.txt");
        bad[at] = 'H'; // in the header of the first entry
        EXPECT_EQ(read_error(bad), "arj: header CRC error");
    }
    {
        std::string bad = small;
        size_t at = bad.find("hello, arj\n");
        bad[at] = 'H'; // in the stored data
        EXPECT_EQ(read_error(bad), "arj: CRC error");
    }
    EXPECT_EQ(read_error(small.substr(0, small.size() - 4)), "arj: unexpected end of the archive");
    EXPECT_EQ(read_error(small.substr(0, small.find("hello, arj\n") + 3)), "arj: unexpected end of the archive");
    EXPECT_EQ(read_error("not an archive"), "arj: unexpected end of the archive");
}

namespace {

// encodes `data` with the raw codec in portions of `portion` bytes
std::string encode(unsigned m, std::string const& data, size_t portion)
{
    std::string out;
    auto it = quark_push_iterator(int8 | arj_codec(m), std::back_inserter(out));
    for (size_t i = 0; i < data.size(); i += portion) {
        it << std::span{ data.data() + i, (std::min)(portion, data.size() - i) };
    }
    it.finish();
    return out;
}

arj_entry make_entry(std::string name, unsigned method, arj_file_type type = arj_file_type::binary)
{
    arj_entry e;
    e.name = std::move(name);
    e.method = static_cast<uint8_t>(method);
    e.file_type = type;
    e.host_os = arj_host_os::unix_os;
    e.modified = { 1589723130u, true };
    e.file_mode = type == arj_file_type::directory ? 040755 : 0100644;
    return e;
}

struct file_to_write { arj_entry entry; std::string data; };

template <typename IteratorT>
void write_files(IteratorT& it, std::vector<file_to_write> const& files, size_t portion)
{
    for (auto const& f : files) {
        it << arj_entry_begin{ f.entry };
        for (size_t i = 0; i < f.data.size(); i += portion) {
            it << std::span{ f.data.data() + i, (std::min)(portion, f.data.size() - i) };
        }
        if (&f != &files.back()) it << arj_entry_end{ f.entry }; // the last one is closed by finish()
    }
    it.finish();
}

std::string write_error(std::vector<file_to_write> const& files)
{
    try {
        std::string out;
        auto it = quark_push_iterator(int8 | arj() | linearized, std::back_inserter(out));
        write_files(it, files, 100);
    } catch (std::exception const& e) {
        return e.what();
    }
    return "no error";
}

}

void arj_write_test()
{
    std::vector<std::pair<std::string, std::string>> sets = {
        { "empty", "" }, { "one", "x" }, { "abc", "abcabcabc" },
        { "text16", make_text(16, 70000) }, { "text4", make_text(4, 66000) },
        { "zeros", std::string(100000, '\0') },
    };
    {
        std::string r(20000, '\0');
        uint32_t x = 7;
        for (auto& c : r) { x = x * 1103515245u + 12345u; c = static_cast<char>(x >> 24); }
        sets.push_back({ "random", r });
        std::string ramp;
        for (int i = 0; i < 60000; ++i) ramp += static_cast<char>(i % 256);
        sets.push_back({ "ramp", ramp });
    }

    // the raw codec: the stream decodes to the data, does not depend on the portions, and the
    // methods 1-3 and 4 compress the texts at least as well as ARJ 3.10 did (t1..t4 above)
    for (auto const& [name, data] : sets) {
        for (unsigned m = 0; m <= 4; ++m) {
            std::string c = encode(m, data, data.size() + 1);
            EXPECT_EQ(c, encode(m, data, 997)) << name << ", method " << m;
            EXPECT_EQ(c, encode(m, data, 1 + data.size() / 3)) << name << ", method " << m;
            DATAFORGE_TEST(arj_codec(m, data.size()) | int8, c, std::span{ data });
            DATAFORGE_TEST(int8 | arj_codec(m, data.size()) | int8, data, std::span{ data });
            if (m == 0) { EXPECT_EQ(c, data); }
        }
    }
    for (unsigned m = 1; m <= 4; ++m) {
        std::string_view b64[] = { arj_t1_b64, arj_t2_b64, arj_t3_b64, arj_t4_b64 };
        std::string const& text = sets[m == 1 ? 3 : 4].second;
        uint32_t by_arj = read(from_b64(b64[m - 1]), 1u << 20).entries[0].entry.compressed_size;
        EXPECT_LE(encode(m, text, text.size()).size(), by_arj) << "method " << m;
    }
    CONV_PUSH_EXCEPTION_TEST(int8 | arj_codec(5), std::string("abc"), "arj: unsupported compression method");

    // archives
    const std::string text = make_text(16, 70000);
    for (unsigned m = 0; m <= 4; ++m) {
        std::vector<file_to_write> files;
        files.push_back({ make_entry("hello.txt", m), "hello, arj\n" });
        files.back().entry.comment = "a comment";
        files.push_back({ make_entry("empty.txt", m), "" });
        files.push_back({ make_entry("dir/text.txt", m), text });
        files.back().entry.accessed = arj_time{ 1600000000u, true };
        files.back().entry.created = arj_time{ 1500000000u, true };
        files.push_back({ make_entry("dir", m, arj_file_type::directory), "" });

        arj_archive_header h;
        h.name = "test.arj";
        h.comment = "archive comment";
        h.host_os = arj_host_os::unix_os;
        h.created = h.modified = { 1765000000u, true };

        // into a seekable stream and through `linearized`: the same bytes
        std::stringstream ss;
        {
            auto it = quark_push_iterator(int8 | arj(h), ostream_sink{ ss });
            write_files(it, files, 1000);
        }
        std::string lin;
        {
            auto it = quark_push_iterator(int8 | arj(h) | linearized, std::back_inserter(lin));
            write_files(it, files, 333);
        }
        EXPECT_EQ(ss.str(), lin) << "method " << m;

        // read back, also in one pipeline: write, linearize, read
        read_archive r = read(lin, 77);
        read_archive r2;
        {
            auto it = quark_push_iterator(int8 | arj(h) | linearized / arj() | int8, collector{ &r2 });
            write_files(it, files, 4096);
        }
        EXPECT_EQ(r2.events, r.events);
        EXPECT_EQ(r.events, "ABDEBEBDEBEZ") << "method " << m;
        EXPECT_EQ(r.header.name, "test.arj");
        EXPECT_EQ(r.header.comment, "archive comment");
        EXPECT_EQ(r.header.host_os, arj_host_os::unix_os);
        EXPECT_EQ(r.header.created.value, 1765000000u);
        ASSERT_EQ(r.entries.size(), files.size());
        for (size_t i = 0; i < files.size(); ++i) {
            auto const& got = r.entries[i];
            auto const& exp = files[i];
            EXPECT_EQ(got.entry.name, exp.entry.name);
            EXPECT_EQ(got.entry.comment, exp.entry.comment);
            EXPECT_EQ(got.entry.file_type, exp.entry.file_type);
            EXPECT_EQ(got.data, exp.data) << exp.entry.name << ", method " << m;
            EXPECT_EQ(r2.entries[i].data, exp.data);
            EXPECT_EQ(got.entry.original_size, exp.data.size());
            EXPECT_EQ(got.entry.method, exp.data.empty() ? 0u : m);
            EXPECT_EQ(got.entry.file_mode, exp.entry.file_mode);
            EXPECT_EQ(got.entry.host_os, arj_host_os::unix_os);
            check_time(got.entry.modified);
            EXPECT_EQ(got.entry.accessed.has_value(), exp.entry.accessed.has_value());
            if (got.entry.created) { EXPECT_EQ(got.entry.created->value, 1500000000u); }
        }
        EXPECT_EQ(r.entries[2].entry.filespec_position, 4);
        if (m) { EXPECT_LT(r.entries[2].entry.compressed_size, text.size() / 4); }
    }

    // data compressed by the caller: the archive is the same as when the archiver compresses them
    // (the encoder does not depend on the portions); the caller keeps the compressed stream only if
    // it is smaller, else writes the original with method 0
    auto write_one = [](arj_entry const& e, std::string const& data, bool precompressed) {
        std::string out;
        auto it = quark_push_iterator(int8 | arj() | linearized, std::back_inserter(out));
        if (precompressed) it << arj_compressed_entry_begin{ e }; else it << arj_entry_begin{ e };
        it << std::span{ data.data(), data.size() };
        it.finish();
        return out;
    };
    for (auto const& [name, data] : { sets[3], sets[6] }) { // text16: compresses; random: does not
        for (unsigned m = 1; m <= 4; ++m) {
            arj_entry e = make_entry(name, m);
            std::string by_archiver = write_one(e, data, false);
            std::string c = encode(m, data, data.size());
            if (c.size() < data.size()) {
                arj_entry ce = e;
                ce.original_size = static_cast<uint32_t>(data.size());
                ce.crc = read(by_archiver, by_archiver.size()).entries[0].entry.crc;
                std::string archive = write_one(ce, c, true);
                EXPECT_EQ(archive, by_archiver) << name << ", method " << m;
                read_archive r = read(archive, archive.size());
                EXPECT_TRUE(r.entries[0].data == data);
                EXPECT_EQ(r.entries[0].entry.method, m);
            } else {
                EXPECT_EQ(name, "random");
                std::string archive = write_one(make_entry(name, 0), data, false);
                read_archive r = read(archive, archive.size());
                EXPECT_EQ(r.entries[0].entry.method, 0);
                EXPECT_EQ(r.entries[0].entry.compressed_size, data.size());
                EXPECT_TRUE(r.entries[0].data == data);
            }
        }
    }

    // errors
    {
        std::string out;
        auto it = quark_push_iterator(int8 | arj() | linearized, std::back_inserter(out));
        EXPECT_THROW(it << "data"_sp, std::runtime_error); // before an entry
    }
    {
        std::string out;
        auto it = quark_push_iterator(int8 | arj() | linearized, std::back_inserter(out));
        arj_entry d = make_entry("d", 1, arj_file_type::directory);
        EXPECT_THROW(it << arj_compressed_entry_begin{ d }, std::runtime_error);
    }
    {
        std::string out;
        auto it = quark_push_iterator(int8 | arj() | linearized, std::back_inserter(out));
        arj_entry e = make_entry("stored", 0);
        e.original_size = 5;
        it << arj_compressed_entry_begin{ e } << "abc"_sp;
        try {
            it.finish();
            ADD_FAILURE() << "no error for stored data of a wrong size";
        } catch (std::exception const& ex) {
            EXPECT_STREQ(ex.what(), "arj: stored data of another size than the original size");
        }
    }
    EXPECT_EQ(write_error({ { make_entry("a", 9), "x" } }), "arj: unsupported compression method");
    EXPECT_EQ(write_error({ { make_entry(std::string(3000, 'n'), 1), "x" } }), "arj: the name or the comment is too long");
    EXPECT_EQ(write_error({ { make_entry("d", 1, arj_file_type::directory), "x" } }), "arj: data outside a file entry");
}

}

#endif // DATAFORGE_TEST_FULL_SUITE
