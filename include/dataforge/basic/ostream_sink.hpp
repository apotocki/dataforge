/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <cstddef>
#include <ostream>
#include <span>
#include <stdexcept>
#include <type_traits>

#include "../detail/utility/output_patch.hpp"

namespace dataforge {

// The output of a push pipeline into a seekable std::ostream (std::ofstream opened in binary mode,
// std::stringstream). Bytes and spans of bytes are written at the current position; an output_patch
// seeks back, overwrites and returns to the end. Patch offsets count from the position of the stream
// when the sink was made, so the output may follow other data already in the stream.
//
//     std::ofstream f("out.bin", std::ios::binary);
//     auto it = quark_push_iterator(int8 | some_archiver(...), ostream_sink{ f });
//
// The sink keeps a reference to the stream. Errors of the stream are thrown as std::runtime_error.
class ostream_sink
{
public:
    explicit ostream_sink(std::ostream& os)
        : os_{ &os }
        , start_{ os.tellp() }
    {}

    template <typename T>
    requires (sizeof(T) == 1 && (std::is_integral_v<T> || std::is_same_v<T, std::byte>))
    void operator()(T v) const
    {
        os_->put(static_cast<char>(v));
        check("ostream_sink: write error");
    }

    template <typename T, size_t E>
    requires (sizeof(T) == 1 && (std::is_integral_v<std::remove_cv_t<T>> || std::is_same_v<std::remove_cv_t<T>, std::byte>))
    void operator()(std::span<T, E> s) const
    {
        if (s.empty()) return;
        os_->write(reinterpret_cast<const char*>(s.data()), static_cast<std::streamsize>(s.size()));
        check("ostream_sink: write error");
    }

    void operator()(output_patch p) const
    {
        if (start_ == std::ostream::pos_type(-1)) {
            throw std::runtime_error("ostream_sink: the stream is not seekable");
        }
        auto end = os_->tellp();
        check("ostream_sink: tellp error");
        auto written = static_cast<uint64_t>(end - start_);
        if (p.offset > written || p.data.size() > written - p.offset) {
            throw std::out_of_range("ostream_sink: the patch is outside the written data");
        }
        os_->seekp(start_ + static_cast<std::streamoff>(p.offset));
        os_->write(reinterpret_cast<const char*>(p.data.data()), static_cast<std::streamsize>(p.data.size()));
        os_->seekp(end);
        check("ostream_sink: patch error");
    }

    void operator()(output_commit) const noexcept {}

private:
    std::ostream* os_;
    std::ostream::pos_type start_;

    void check(const char* what) const
    {
        if (!*os_) throw std::runtime_error(what);
    }
};

}
