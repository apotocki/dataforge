/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The converter of bitwise_qrk (basic/bitwise.hpp). ReverseV: the reverse direction
// (int8 / q | int8), which undoes the operation.

#include <algorithm>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <vector>

#include "../quarks.hpp"

namespace dataforge {

template <typename ErrorHandlerT, bool ReverseV>
class bitwise_pusher : public generic_pusher<ErrorHandlerT>
{
    static constexpr size_t out_size = 1024;

    struct state
    {
        bitwise_op op;
        xor_scheme scheme;
        bit_scope scope;
        bool null_preserving;
        unsigned int amount;
        std::vector<unsigned char> key0;    // the given key
        std::vector<unsigned char> key;     // the working key (changed by the differential schemes)
        size_t pos = 0;                     // the position in the key

        bool held = false;                  // a byte waits for the next one (prev)
        unsigned char prev = 0;             // the held byte; the previous byte for the data-wide shr
        unsigned char first = 0;            // the first byte (the data-wide rol)
        std::vector<unsigned char> all;     // the whole input (the buffered operations)

        unsigned char out[out_size];
    };

    template <typename A, typename B>
    static decltype(auto) quark(A const& a, B const& b) noexcept
    {
        if constexpr (ReverseV) return (a); else return (b);
    }

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    // (source quark, bitwise quark) forward, (bitwise quark, destination quark) reverse
    template <typename A, typename B>
    bitwise_pusher(A const& a, B const& b)
        : generic_pusher<ErrorHandlerT>{ quark(a, b) }
        , st_{ std::make_shared<state>() }
    {
        init(quark(a, b));
    }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT&& cons)
    {
        auto data = span_cast<const unsigned char>(ivals);
        state& s = *st_;
        if (buffered()) {
            s.all.insert(s.all.end(), data.begin(), data.end());
            return;
        }
        while (!data.empty()) {
            size_t n = (std::min)(data.size(), out_size - 1); // + 1 for a held byte
            size_t on = (s.scope == bit_scope::data || s.scheme == xor_scheme::cascade)
                ? apply_held(data.data(), n) : apply_bytes(data.data(), n);
            if (on) cons(std::span<const unsigned char>{ s.out, on });
            data = data.subspan(n);
        }
    }

    template <Integral<8> LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT&& cons)
    {
        push(std::span{ &ival, 1 }, std::forward<ConsumerT>(cons));
    }

    template <typename ConsumerT>
    void finish(ConsumerT&& cons)
    {
        state& s = *st_;
        if (buffered()) {
            finish_buffered(cons);
        } else if (s.held) {
            unsigned char b = 0;
            if (s.scheme == xor_scheme::cascade) {
                b = xor_byte(s.prev, 0);
            } else if (s.op == bitwise_op::shl) {
                b = static_cast<unsigned char>(s.prev << s.amount);
            } else { // rol
                b = static_cast<unsigned char>((s.prev << s.amount) | (s.first >> (8 - s.amount)));
            }
            cons(std::span<const unsigned char>{ &b, 1 });
        }
        reset();
    }

    void reset() noexcept
    {
        state& s = *st_;
        s.key = s.key0;
        s.pos = 0;
        s.held = false;
        s.prev = 0;
        s.first = 0;
        s.all.clear();
    }

private:
    template <typename QrkT>
    void init(QrkT const& q)
    {
        state& s = *st_;
        s.op = q.op;
        s.scheme = q.scheme;
        s.scope = q.scope;
        s.null_preserving = q.null_preserving;
        s.amount = q.amount;

        const bool keyed = s.op <= bitwise_op::sub_key;
        const bool shift = s.op >= bitwise_op::shl;
        if (s.op != bitwise_op::xor_key && (s.scheme != xor_scheme::standard || s.null_preserving)) {
            throw std::invalid_argument("bitwise: the xor schemes and null preserving are for xor only");
        }
        if (keyed && q.key.empty() && s.scheme != xor_scheme::cascade) {
            throw std::invalid_argument("bitwise: empty key");
        }
        if (shift && s.amount > 7) throw std::invalid_argument("bitwise: wrong bit count, 0..7 expected");
        if (!shift) s.scope = bit_scope::byte;

        if constexpr (ReverseV) {
            switch (s.op) {
            case bitwise_op::add_key: s.op = bitwise_op::sub_key; break;
            case bitwise_op::sub_key: s.op = bitwise_op::add_key; break;
            case bitwise_op::rol: s.op = bitwise_op::ror; break;
            case bitwise_op::ror: s.op = bitwise_op::rol; break;
            case bitwise_op::and_key:
            case bitwise_op::or_key:
            case bitwise_op::shl:
            case bitwise_op::shr:
                throw std::invalid_argument("bitwise: the operation has no reverse (and, or, shl, shr)");
            default: break;
            }
        }
        if (keyed) s.key0.assign(q.key.begin(), q.key.end());
        s.key = s.key0;
    }

    // the operations that keep the whole input until finish()
    bool buffered() const noexcept
    {
        state const& s = *st_;
        return (s.scheme == xor_scheme::cascade && ReverseV)
            || (s.scope == bit_scope::data && s.op == bitwise_op::ror);
    }

    // xor of one byte with k, null preserving
    unsigned char xor_byte(unsigned char b, unsigned char k) const noexcept
    {
        // in the reverse direction b is the forward output: b == 0 || b == k iff the input was so
        if (st_->null_preserving && (b == 0 || b == k)) return b;
        return static_cast<unsigned char>(b ^ k);
    }

    // the bytewise operations: n bytes into out, returns n
    size_t apply_bytes(const unsigned char* in, size_t n) noexcept
    {
        state& s = *st_;
        unsigned char* out = s.out;
        const unsigned int a = s.amount;
        switch (s.op) {
        case bitwise_op::xor_key:
            if (s.scheme == xor_scheme::standard) {
                for (size_t i = 0; i < n; ++i) {
                    out[i] = xor_byte(in[i], s.key[s.pos]);
                    if (++s.pos == s.key.size()) s.pos = 0;
                }
            } else { // a differential scheme
                const bool input_diff = s.scheme == xor_scheme::input_differential;
                for (size_t i = 0; i < n; ++i) {
                    unsigned char k = s.key[s.pos];
                    unsigned char x = xor_byte(in[i], k);
                    out[i] = x;
                    if (!(s.null_preserving && (in[i] == 0 || in[i] == k))) {
                        // the forward input and output of this byte
                        unsigned char fin = ReverseV ? x : in[i];
                        unsigned char fout = ReverseV ? in[i] : x;
                        s.key[s.pos] = input_diff ? fin : fout;
                    }
                    if (++s.pos == s.key.size()) s.pos = 0;
                }
            }
            break;
        case bitwise_op::and_key: keyed(in, out, n, [](unsigned b, unsigned k) { return b & k; }); break;
        case bitwise_op::or_key:  keyed(in, out, n, [](unsigned b, unsigned k) { return b | k; }); break;
        case bitwise_op::add_key: keyed(in, out, n, [](unsigned b, unsigned k) { return b + k; }); break;
        case bitwise_op::sub_key: keyed(in, out, n, [](unsigned b, unsigned k) { return b - k; }); break;
        case bitwise_op::invert:
            for (size_t i = 0; i < n; ++i) out[i] = static_cast<unsigned char>(~in[i]);
            break;
        case bitwise_op::shl:
            for (size_t i = 0; i < n; ++i) out[i] = static_cast<unsigned char>(in[i] << a);
            break;
        case bitwise_op::shr:
            for (size_t i = 0; i < n; ++i) out[i] = static_cast<unsigned char>(in[i] >> a);
            break;
        case bitwise_op::rol:
            for (size_t i = 0; i < n; ++i) out[i] = static_cast<unsigned char>((in[i] << a) | (in[i] >> (8 - a)));
            break;
        case bitwise_op::ror:
            for (size_t i = 0; i < n; ++i) out[i] = static_cast<unsigned char>((in[i] >> a) | (in[i] << (8 - a)));
            break;
        }
        return n;
    }

    template <typename FnT>
    void keyed(const unsigned char* in, unsigned char* out, size_t n, FnT fn) noexcept
    {
        state& s = *st_;
        for (size_t i = 0; i < n; ++i) {
            out[i] = static_cast<unsigned char>(fn(in[i], s.key[s.pos]));
            if (++s.pos == s.key.size()) s.pos = 0;
        }
    }

    // the streaming operations that look at the neighbouring byte: the forward cascade xor, the
    // data-wide shl, shr, rol; returns the output size (up to n)
    size_t apply_held(const unsigned char* in, size_t n) noexcept
    {
        state& s = *st_;
        unsigned char* out = s.out;
        const unsigned int a = s.amount;
        size_t on = 0;
        if (s.op == bitwise_op::shr) { // the bits of the previous byte come in from the left
            for (size_t i = 0; i < n; ++i) {
                out[i] = static_cast<unsigned char>((in[i] >> a) | (s.prev << (8 - a)));
                s.prev = in[i];
            }
            return n;
        }
        for (size_t i = 0; i < n; ++i) {
            unsigned char b = in[i];
            if (!s.held) {
                s.first = b;
                s.held = true;
            } else if (s.scheme == xor_scheme::cascade) {
                out[on++] = xor_byte(s.prev, b);
            } else { // shl, rol: the high bits of the next byte come in from the right
                out[on++] = static_cast<unsigned char>((s.prev << a) | (b >> (8 - a)));
            }
            s.prev = b;
        }
        return on;
    }

    template <typename ConsumerT>
    void finish_buffered(ConsumerT& cons)
    {
        state& s = *st_;
        std::vector<unsigned char>& v = s.all;
        if (v.empty()) return;
        const size_t n = v.size();
        if (s.scheme == xor_scheme::cascade) {
            // the reverse cascade: input i = output i ^ input i + 1, from the end
            unsigned char next = 0;
            for (size_t i = n; i-- > 0; ) {
                v[i] = xor_byte(v[i], next);
                next = v[i];
            }
        } else { // the data-wide ror: the low bits of the last byte go to the first one
            const unsigned int a = s.amount;
            unsigned char prev = v[n - 1];
            for (size_t i = 0; i < n; ++i) {
                unsigned char b = v[i];
                v[i] = static_cast<unsigned char>((b >> a) | (prev << (8 - a)));
                prev = b;
            }
        }
        cons(std::span<const unsigned char>{ v.data(), n });
    }

    std::shared_ptr<state> st_;
};

}
