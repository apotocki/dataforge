/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// rx: extracts a RAR archive (its volumes given in order) into a directory with the reader of dataforge; the
// data of each service header goes to outdir/@<n>.<name><target>. Prints the events in short: A archive,
// V volume, B(name) entry, S(name) service, E / e their end, Z the end. The password: env RXPW.
//   g++ -std=c++20 -O1 -g -fsanitize=address,undefined -I<dataforge>/include rx.cpp -o rx
#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/compression/rar.hpp"
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>
using namespace dataforge;
namespace fs = std::filesystem;
struct sink {
    fs::path dir;
    std::unique_ptr<std::ofstream> f{};
    int nsvc = 0;
    void operator()(rar_archive_begin const&) { std::printf("A"); }
    void operator()(rar_volume_begin const&) { std::printf("V"); }
    void operator()(rar_entry_begin const& e) {
        std::printf("B(%s)", e.entry.name.c_str());
        fs::path p = dir / e.entry.name;
        if (e.entry.directory || e.entry.redirection != rar_redirection::none) return;
        fs::create_directories(p.parent_path());
        f = std::make_unique<std::ofstream>(p, std::ios::binary);
    }
    void operator()(rar_service_begin const& e) {
        std::string t(e.entry.service_data.begin(), e.entry.service_data.end());
        for (auto& c : t) if (c == ':' || c == '/' || c == '\\') c = '_';
        std::printf("S(%s%s)", e.entry.name.c_str(), t.c_str());
        f = std::make_unique<std::ofstream>(dir / ("@" + std::to_string(nsvc++) + "." + e.entry.name + t), std::ios::binary);
    }
    void operator()(std::span<const unsigned char> s) { if (f) f->write((const char*)s.data(), s.size()); }
    void operator()(rar_entry_end const&) { f.reset(); std::printf("E"); }
    void operator()(rar_service_end const&) { f.reset(); std::printf("e"); }
    void operator()(rar_archive_end const&) { std::printf("Z\n"); }
};
struct sink_ref { sink* p; template <class T> void operator()(T const& v) const { (*p)(v); } };
int main(int argc, char** argv)
{
    if (argc < 3) return 2;
    const char* pw = std::getenv("RXPW");
    sink s{ argv[1] };
    try {
        auto it = quark_push_iterator{ rar(pw ? pw : "", 64ull << 30) | int8, sink_ref{ &s } };
        std::vector<char> buf(100003);
        for (int i = 2; i < argc; ++i) {
            std::ifstream in(argv[i], std::ios::binary);
            while (in) {
                in.read(buf.data(), buf.size());
                if (in.gcount()) it << std::span{ buf.data(), (size_t)in.gcount() };
            }
        }
        it.finish();
    } catch (std::exception const& e) {
        std::printf("\nERROR: %s\n", e.what());
        return 1;
    }
    return 0;
}
