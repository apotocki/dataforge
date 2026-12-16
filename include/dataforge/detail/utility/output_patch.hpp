/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <cstdint>
#include <span>
#include <type_traits>

namespace dataforge {

// Out-of-order output of a byte-producing quark (archives, length-prefixed formats): besides bytes
// and spans of bytes, which are appended to the output, such a quark gives its consumer
//
// - output_patch: overwrite bytes it has already emitted (a header written as a placeholder and
//   filled in when the sizes and checksums are known). The offset counts from the first byte the
//   quark emitted; the patched range must lie inside the bytes emitted so far.
// - output_commit: the bytes before `offset` will not be patched any more. A consumer may ignore it;
//   `linearized` uses it to release the bytes it holds.
//
// The end of the pipeline must take them: a seekable sink (ostream_sink) or the `linearized` quark,
// which applies the patches in memory and gives plain bytes in order.
struct output_patch
{
    uint64_t offset;
    std::span<const unsigned char> data;
};

struct output_commit
{
    uint64_t offset;
};

template <typename T>
concept OutputControl = std::is_same_v<T, output_patch> || std::is_same_v<T, output_commit>;

}
