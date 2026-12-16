/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include "../detail/quarks.hpp"
#include "../detail/utility/output_patch.hpp"

namespace dataforge {

// Turns the out-of-order output of a quark that patches it (output_patch, output_commit; see
// detail/utility/output_patch.hpp) into plain bytes in order, for an output that cannot seek
// (std::back_inserter, a socket, a next quark):
//
//     int8 | some_archiver(...) | linearized, std::back_inserter(v)
//     int8 | some_archiver(...) | linearized / int8 | base64, std::back_inserter(s)
//
// The bytes are held in memory until an output_commit releases them, or until finish(): memory is
// bounded by what the producer leaves open between commits.
struct linearize_qrk : cvt_qrk<void> {};

inline linearize_qrk linearized;

}

#include "../detail/basic/linearizer.hpp"
