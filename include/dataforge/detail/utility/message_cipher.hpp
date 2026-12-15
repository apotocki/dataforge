/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The whole-message modes of the 128-bit block ciphers: CCM (NIST SP 800-38C, RFC 3610) and the
// key wraps KW (RFC 3394) and KWP (RFC 5649), NIST SP 800-38F. The output depends on the length
// of the whole input, so the input is buffered and transformed at the end: finish() in the push
// model, the end of input in the pull model.
//
// Policy interface:
//   static constexpr const char* name;
//   static constexpr const char* iv_reuse_error;   // optional: one encryption per converter
//   void init(ModeT const& mode);                  // may throw std::invalid_argument
//   template <class AlgoFactoryT, typename QrkT> void setup(QrkT const& q);  // optional: after the
//                                                  // cipher is created (more cipher instances, key checks)
//   static constexpr bool allow_64;                // optional: the 64-bit block ciphers too
//   static constexpr bool any_block;               // optional: any block size (the DSTU 7624 modes)
//   void set_block_size(size_t bsz);               // optional: told the block size (may throw)
//   const char* encrypt(CipherT& c, std::vector<unsigned char>& data);  // in place; error or nullptr
//   const char* decrypt(CipherT& c, std::vector<unsigned char>& data);

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <vector>

#include "dataforge/ciphers/modes.hpp"
#include "concepts.hpp"
#include "block_cipher_instance.hpp"

namespace dataforge {

namespace message_cipher_detail {

inline void store_be(unsigned char* p, size_t n, uint_least64_t v) noexcept
{
    for (size_t i = n; i > 0; --i, v >>= 8) p[i - 1] = static_cast<unsigned char>(v);
}

inline uint_least64_t load_be(const unsigned char* p, size_t n) noexcept
{
    uint_least64_t v = 0;
    for (size_t i = 0; i < n; ++i) v = (v << 8) | p[i];
    return v;
}

inline bool equal_ct(const unsigned char* a, const unsigned char* b, size_t n) noexcept
{
    unsigned char diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    return !diff;
}

inline void wipe(std::vector<unsigned char>& v) noexcept
{
    volatile unsigned char* p = v.data();
    for (size_t i = 0; i < v.size(); ++i) p[i] = 0;
}

}

// ---- CCM

class ccm_policy
{
public:
    static constexpr const char* name = "CCM";
    static constexpr const char* iv_reuse_error = "CCM: nonce reuse, create a new quark with a fresh nonce to encrypt another message";

    void init(ccm_mode const& m)
    {
        if (m.nonce.size() < 7 || m.nonce.size() > 13) throw std::invalid_argument("CCM: wrong nonce size, 7 to 13 bytes expected");
        if (m.tag_size < 4 || m.tag_size > 16 || (m.tag_size & 1)) throw std::invalid_argument("CCM: wrong tag size, 4, 6, 8, 10, 12, 14 or 16 bytes expected");
        // copies: the mode's spans needn't outlive init (the message is transformed at its end)
        nonce_.assign(m.nonce.begin(), m.nonce.end());
        aad_.assign(m.aad.begin(), m.aad.end());
        tag_size_ = m.tag_size;
    }

    template <typename CipherT>
    const char* encrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        if (const char* err = check_length(data.size())) return err;
        unsigned char tag[16];
        mac(c, data.data(), data.size(), tag);
        ctr(c, data.data(), data.size(), tag);
        data.insert(data.end(), tag, tag + tag_size_);
        return nullptr;
    }

    template <typename CipherT>
    const char* decrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        const size_t t = tag_size_;
        if (data.size() < t) return "insufficient input data";
        const size_t plen = data.size() - t;
        if (const char* err = check_length(plen)) return err;
        unsigned char received[16], tag[16];
        std::memcpy(received, data.data() + plen, t);
        data.resize(plen);
        // the counter keystream turns the received tag into the MAC value and the ciphertext into the plaintext
        ctr(c, data.data(), plen, received);
        mac(c, data.data(), plen, tag);
        if (!message_cipher_detail::equal_ct(tag, received, t)) {
            message_cipher_detail::wipe(data);
            data.clear();
            return "authentication failed";
        }
        return nullptr;
    }

private:
    size_t q() const noexcept { return 15 - nonce_.size(); } // the size of the length field

    const char* check_length(size_t plen) const noexcept
    {
        if (q() < 8 && (static_cast<uint_least64_t>(plen) >> (8 * q())) != 0) return "CCM: the message is too long for the nonce size";
        return nullptr;
    }

    // CBC-MAC of B0 || encoded AAD || payload, the first tag_size bytes into tag
    template <typename CipherT>
    void mac(CipherT& c, const unsigned char* p, size_t plen, unsigned char* tag) const
    {
        unsigned char y[16], b[16];
        const size_t n = nonce_.size();
        b[0] = static_cast<unsigned char>((aad_.empty() ? 0 : 64) + 8 * ((tag_size_ - 2) / 2) + (q() - 1));
        std::memcpy(b + 1, nonce_.data(), n);
        message_cipher_detail::store_be(b + 1 + n, q(), plen);
        c.encrypt_bytes(b, y);

        size_t fill = 0; // bytes of the current block taken
        auto absorb = [&](const unsigned char* d, size_t len) {
            while (len) {
                const size_t k = (std::min)(len, 16 - fill);
                for (size_t i = 0; i < k; ++i) y[fill + i] ^= d[i];
                fill += k; d += k; len -= k;
                if (fill == 16) { c.encrypt_bytes(y, y); fill = 0; }
            }
        };
        auto flush = [&]() { if (fill) { c.encrypt_bytes(y, y); fill = 0; } }; // zero padding

        if (const size_t a = aad_.size(); a) {
            unsigned char enc[10];
            size_t elen;
            if (a < 0xff00) { message_cipher_detail::store_be(enc, 2, a); elen = 2; }
            else if (static_cast<uint_least64_t>(a) <= 0xffffffffu) { enc[0] = 0xff; enc[1] = 0xfe; message_cipher_detail::store_be(enc + 2, 4, a); elen = 6; }
            else { enc[0] = 0xff; enc[1] = 0xff; message_cipher_detail::store_be(enc + 2, 8, a); elen = 10; }
            absorb(enc, elen);
            absorb(aad_.data(), a);
            flush();
        }
        absorb(p, plen);
        flush();
        std::memcpy(tag, y, tag_size_);
    }

    // counter mode: tag ^= S0, data ^= S1 S2 ...
    template <typename CipherT>
    void ctr(CipherT& c, unsigned char* p, size_t plen, unsigned char* tag) const
    {
        unsigned char ctr[16], s[16];
        const size_t n = nonce_.size();
        ctr[0] = static_cast<unsigned char>(q() - 1);
        std::memcpy(ctr + 1, nonce_.data(), n);
        std::memset(ctr + 1 + n, 0, q());
        c.encrypt_bytes(ctr, s);
        for (size_t i = 0; i < tag_size_; ++i) tag[i] ^= s[i];
        for (size_t pos = 0; pos < plen; pos += 16) {
            for (size_t i = 15; ++ctr[i] == 0 && i > 1 + n; --i); // the counter is the last q bytes
            c.encrypt_bytes(ctr, s);
            const size_t k = (std::min)(size_t{ 16 }, plen - pos);
            for (size_t i = 0; i < k; ++i) p[pos + i] ^= s[i];
        }
    }

    std::vector<unsigned char> nonce_;
    std::vector<unsigned char> aad_;
    size_t tag_size_ = 16;
};

// ---- the key wraps

namespace key_wrap_detail {

inline constexpr unsigned char kw_iv[8] = { 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6 };
inline constexpr unsigned char kwp_aiv[4] = { 0xa6, 0x59, 0x59, 0xa6 };

// W (RFC 3394 2.2.1): a[8] is A, r holds the n 64-bit blocks R[1..n]
template <typename CipherT>
void wrap(CipherT& c, unsigned char* a, unsigned char* r, size_t n)
{
    unsigned char b[16];
    for (uint_least64_t j = 0; j < 6; ++j) {
        for (size_t i = 0; i < n; ++i) {
            std::memcpy(b, a, 8);
            std::memcpy(b + 8, r + 8 * i, 8);
            c.encrypt_bytes(b, b);
            const uint_least64_t t = n * j + i + 1;
            for (size_t k = 0; k < 8; ++k) a[k] = static_cast<unsigned char>(b[k] ^ (t >> (56 - 8 * k)));
            std::memcpy(r + 8 * i, b + 8, 8);
        }
    }
}

// W^-1 (RFC 3394 2.2.2)
template <typename CipherT>
void unwrap(CipherT& c, unsigned char* a, unsigned char* r, size_t n)
{
    unsigned char b[16];
    for (uint_least64_t j = 6; j-- > 0;) {
        for (size_t i = n; i-- > 0;) {
            const uint_least64_t t = n * j + i + 1;
            for (size_t k = 0; k < 8; ++k) b[k] = static_cast<unsigned char>(a[k] ^ (t >> (56 - 8 * k)));
            std::memcpy(b + 8, r + 8 * i, 8);
            c.decrypt_bytes(b, b);
            std::memcpy(a, b, 8);
            std::memcpy(r + 8 * i, b + 8, 8);
        }
    }
}

}

// KW: RFC 3394, NIST SP 800-38F
class kw_policy
{
public:
    static constexpr const char* name = "KW";

    void init(kw_mode const&) {}

    template <typename CipherT>
    const char* encrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        if (data.size() < 16 || data.size() % 8) return "KW: the key data must be a multiple of 8 bytes, at least 16";
        const size_t n = data.size() / 8;
        data.insert(data.begin(), key_wrap_detail::kw_iv, key_wrap_detail::kw_iv + 8);
        key_wrap_detail::wrap(c, data.data(), data.data() + 8, n);
        return nullptr;
    }

    template <typename CipherT>
    const char* decrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        if (data.size() < 24 || data.size() % 8) return "KW: the wrapped data must be a multiple of 8 bytes, at least 24";
        const size_t n = data.size() / 8 - 1;
        key_wrap_detail::unwrap(c, data.data(), data.data() + 8, n);
        const bool ok = message_cipher_detail::equal_ct(data.data(), key_wrap_detail::kw_iv, 8);
        if (!ok) {
            message_cipher_detail::wipe(data);
            data.clear();
            return "KW: integrity check failed";
        }
        data.erase(data.begin(), data.begin() + 8);
        return nullptr;
    }
};

// KWP: RFC 5649, NIST SP 800-38F
class kwp_policy
{
public:
    static constexpr const char* name = "KWP";

    void init(kwp_mode const& m)
    {
        if (!m.header.empty()) throw std::invalid_argument("KWP: no header expected (the header is a parameter of belt-kwp)");
    }

    template <typename CipherT>
    const char* encrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        const size_t mli = data.size();
        if (!mli) return "KWP: the key data must not be empty";
        if (static_cast<uint_least64_t>(mli) > 0xffffffffu) return "KWP: the key data is too long";
        unsigned char aiv[8];
        std::memcpy(aiv, key_wrap_detail::kwp_aiv, 4);
        message_cipher_detail::store_be(aiv + 4, 4, mli);
        data.resize((mli + 7) / 8 * 8, 0);
        data.insert(data.begin(), aiv, aiv + 8);
        if (data.size() == 16) {
            c.encrypt_bytes(data.data(), data.data());
        } else {
            key_wrap_detail::wrap(c, data.data(), data.data() + 8, data.size() / 8 - 1);
        }
        return nullptr;
    }

    template <typename CipherT>
    const char* decrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        if (data.size() < 16 || data.size() % 8) return "KWP: the wrapped data must be a multiple of 8 bytes, at least 16";
        const size_t n = data.size() / 8 - 1;
        if (n == 1) {
            c.decrypt_bytes(data.data(), data.data());
        } else {
            key_wrap_detail::unwrap(c, data.data(), data.data() + 8, n);
        }
        // A = A65959A6 || MLI, 8(n-1) < MLI <= 8n, the padding zeros
        const uint_least64_t mli = message_cipher_detail::load_be(data.data() + 4, 4);
        bool ok = message_cipher_detail::equal_ct(data.data(), key_wrap_detail::kwp_aiv, 4)
            && mli > 8 * (n - 1) && mli <= 8 * n;
        if (ok) {
            unsigned char pad = 0;
            for (size_t i = 8 + static_cast<size_t>(mli); i < data.size(); ++i) pad |= data[i];
            ok = !pad;
        }
        if (!ok) {
            message_cipher_detail::wipe(data);
            data.clear();
            return "KWP: integrity check failed";
        }
        data.resize(8 + static_cast<size_t>(mli));
        data.erase(data.begin(), data.begin() + 8);
        return nullptr;
    }
};

// The converter: push and pull, encryption (DecryptV false) or decryption.
template <class AlgoFactoryT, class PolicyT, typename ErrorHandlerT, bool DecryptV>
class message_cipher_converter : public generic_pusher<ErrorHandlerT>
{
    // the cipher quark is the destination when encrypting and the source when decrypting
    template <typename SrcQrkT, typename DestQrkT>
    static auto const& cipher_quark(SrcQrkT const& src, DestQrkT const& dest)
    {
        if constexpr (DecryptV) return src; else return dest;
    }

    static constexpr bool one_encryption = !DecryptV && requires { PolicyT::iv_reuse_error; };

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename SrcQrkT, typename DestQrkT>
    message_cipher_converter(SrcQrkT const& src, DestQrkT const& dest)
        : generic_pusher<ErrorHandlerT>{ cipher_quark(src, dest) }
    {
        auto const& q = cipher_quark(src, dest);
        policy_.init(q.mode);
        // a policy with allow_64 takes the 64-bit block ciphers too, with any_block any block size
        constexpr bool allow_64 = requires { PolicyT::allow_64; };
        constexpr bool any_block = requires { PolicyT::any_block; };
        cipher_ = make_block_cipher_instance<AlgoFactoryT>(q, q.key, PolicyT::name, allow_64, any_block);
        if constexpr (requires { policy_.set_block_size(size_t{}); }) policy_.set_block_size(cipher_->block_size());
        if constexpr (requires { policy_.template setup<AlgoFactoryT>(q); }) {
            policy_.template setup<AlgoFactoryT>(q);
        }
    }

    message_cipher_converter(message_cipher_converter const&) = default;
    message_cipher_converter& operator=(message_cipher_converter const&) = default;
    message_cipher_converter(message_cipher_converter&&) = default;
    message_cipher_converter& operator=(message_cipher_converter&&) = default;
    ~message_cipher_converter() { message_cipher_detail::wipe(data_); }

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
        message_cipher_detail::wipe(data_); // the data may be a key
        data_.clear();
        done_ = false;
    }

private:
    const char* run()
    {
        if constexpr (DecryptV) {
            return policy_.decrypt(*cipher_, data_);
        } else {
            if constexpr (one_encryption) {
                if (used_) return PolicyT::iv_reuse_error;
                used_ = true;
            }
            return policy_.encrypt(*cipher_, data_);
        }
    }

    std::shared_ptr<block_cipher_instance<AlgoFactoryT>> cipher_;
    PolicyT policy_;
    std::vector<unsigned char> data_;
    bool done_ = false;
    bool used_ = false;
};

template <class AlgoFactoryT, typename ErrorHandlerT>
using ccm_encrypter = message_cipher_converter<AlgoFactoryT, ccm_policy, ErrorHandlerT, false>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using ccm_decrypter = message_cipher_converter<AlgoFactoryT, ccm_policy, ErrorHandlerT, true>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using kw_encrypter = message_cipher_converter<AlgoFactoryT, kw_policy, ErrorHandlerT, false>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using kw_decrypter = message_cipher_converter<AlgoFactoryT, kw_policy, ErrorHandlerT, true>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using kwp_encrypter = message_cipher_converter<AlgoFactoryT, kwp_policy, ErrorHandlerT, false>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using kwp_decrypter = message_cipher_converter<AlgoFactoryT, kwp_policy, ErrorHandlerT, true>;

}
