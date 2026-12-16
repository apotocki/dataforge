/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <algorithm>
#include <cstddef>
#include <stdexcept>
#include <type_traits>
#include <vector>

namespace dataforge {

class linearizer
{
    std::vector<unsigned char> buf_;
    uint64_t base_ = 0; // the offset of buf_[0] in the producer's output

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename SrcT>
    linearizer(SrcT const&, linearize_qrk const&) {}

    template <typename T, typename ConsumerT>
    requires (sizeof(T) == 1 && (std::is_integral_v<T> || std::is_same_v<T, std::byte>))
    void push(T v, ConsumerT)
    {
        buf_.push_back(static_cast<unsigned char>(v));
    }

    template <typename T, size_t E, typename ConsumerT>
    requires (sizeof(T) == 1 && (std::is_integral_v<std::remove_cv_t<T>> || std::is_same_v<std::remove_cv_t<T>, std::byte>))
    void push(std::span<T, E> s, ConsumerT)
    {
        auto p = reinterpret_cast<const unsigned char*>(s.data());
        buf_.insert(buf_.end(), p, p + s.size());
    }

    template <typename ConsumerT>
    void push(output_patch p, ConsumerT)
    {
        if (p.offset < base_) {
            throw std::logic_error("linearized: the patch overwrites committed bytes");
        }
        uint64_t pos = p.offset - base_;
        if (pos > buf_.size() || p.data.size() > buf_.size() - pos) {
            throw std::out_of_range("linearized: the patch is outside the written data");
        }
        std::copy(p.data.begin(), p.data.end(), buf_.begin() + static_cast<ptrdiff_t>(pos));
    }

    template <typename ConsumerT>
    void push(output_commit c, ConsumerT cons)
    {
        if (c.offset <= base_) return;
        size_t n = static_cast<size_t>((std::min)(c.offset - base_, static_cast<uint64_t>(buf_.size())));
        if (!n) return;
        cons(std::span<const unsigned char>{ buf_.data(), n });
        buf_.erase(buf_.begin(), buf_.begin() + static_cast<ptrdiff_t>(n));
        base_ += n;
    }

    // flush() gives nothing: bytes that are not committed may still be patched.

    template <typename ConsumerT>
    void finish(ConsumerT cons)
    {
        if (!buf_.empty()) {
            cons(std::span<const unsigned char>{ buf_.data(), buf_.size() });
        }
        reset();
    }

    void reset() noexcept
    {
        buf_.clear();
        base_ = 0;
    }
};

template <typename SrcT>
struct cvt_resolver<SrcT, linearize_qrk>
{
    using type = linearizer;
};

}
