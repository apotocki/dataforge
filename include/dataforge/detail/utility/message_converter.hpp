/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// A converter that collects the whole message and transforms it at the end (finish() in the push
// model, the end of input in the pull model), for the algorithms whose output starts with a value of
// the whole message (a tag in front of the ciphertext) or that release nothing before it is checked.
// message_cipher_converter is the same over a block cipher instance.
//
// Policy interface:
//   static constexpr const char* iv_reuse_error;   // optional: one encryption per converter
//   template <typename QrkT> void init(QrkT const& q);  // reads (copies) the parameters; may throw
//   const char* encrypt(std::vector<unsigned char>& data);  // in place; an error or nullptr
//   const char* decrypt(std::vector<unsigned char>& data);

#include <span>
#include <vector>

#include "../quarks.hpp"
#include "message_cipher.hpp" // message_cipher_detail::wipe

namespace dataforge {

template <typename PolicyT, typename ErrorHandlerT, bool DecryptV>
class message_converter : public generic_pusher<ErrorHandlerT>
{
    // the quark is the destination when encrypting and the source when decrypting
    template <typename SrcQrkT, typename DestQrkT>
    static auto const& algo_quark(SrcQrkT const& src, DestQrkT const& dest)
    {
        if constexpr (DecryptV) return src; else return dest;
    }

    static constexpr bool one_encryption = !DecryptV && requires { PolicyT::iv_reuse_error; };

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename SrcQrkT, typename DestQrkT>
    message_converter(SrcQrkT const& src, DestQrkT const& dest)
        : generic_pusher<ErrorHandlerT>{ algo_quark(src, dest) }
    {
        policy_.init(algo_quark(src, dest));
    }

    message_converter(message_converter const&) = default;
    message_converter& operator=(message_converter const&) = default;
    message_converter(message_converter&&) = default;
    message_converter& operator=(message_converter&&) = default;
    ~message_converter() { message_cipher_detail::wipe(data_); }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT&&)
    {
        auto sp = span_cast<const unsigned char>(ivals);
        data_.insert(data_.end(), sp.begin(), sp.end());
    }

    template <Integral<8> LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT&& cons)
    {
        push(std::span{ &ival, 1 }, std::forward<ConsumerT>(cons));
    }

    template <typename ConsumerT>
    void finish(ConsumerT&& cons)
    {
        if (const char* err = run(); err) {
            reset();
            this->on_error(err, *this);
            return;
        }
        if (!data_.empty()) cons(std::span<const unsigned char>{ data_.data(), data_.size() });
        reset();
    }

    template <typename ProviderT>
    std::span<const output_element_type> pull(std::span<const input_element_type>& input, ProviderT p)
    {
        if (done_) return {};
        for (;;) {
            data_.insert(data_.end(), input.begin(), input.end());
            input = span_cast<const input_element_type>(p());
            if (input.empty()) break;
        }
        done_ = true;
        if (const char* err = run(); err) {
            this->on_error(err, *this);
            return {};
        }
        return { data_.data(), data_.size() };
    }

    void reset()
    {
        message_cipher_detail::wipe(data_);
        data_.clear();
        done_ = false;
    }

private:
    const char* run()
    {
        if constexpr (DecryptV) {
            return policy_.decrypt(data_);
        } else {
            if constexpr (one_encryption) {
                if (used_) return PolicyT::iv_reuse_error;
                used_ = true;
            }
            return policy_.encrypt(data_);
        }
    }

    PolicyT policy_;
    std::vector<unsigned char> data_;
    bool done_ = false;
    bool used_ = false;
};

}
