/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <stdexcept>

namespace dataforge {

// thrown by a verification when the signature does not match the message and the key (a signature that cannot be one
// of the key, by its size or its encoding, does not match either). A runtime_error, as the verifications threw before
// it had a type of its own; wrong keys and options throw std::invalid_argument.
class signature_verification_failed : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

}
