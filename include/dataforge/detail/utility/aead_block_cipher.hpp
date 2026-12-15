/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Streaming core of the AEAD modes. aead_block_cipher: GCM, MGM, belt-dwp/che on top of any
// block cipher algorithm that basic_block_cipher accepts (the same AlgoFactoryT);
// aead_stream_cipher: constructions without a block cipher (ChaCha20-Poly1305). The mode itself
// is a policy (gcm_policy, mgm_policy, belt_aead_policy, chacha20_poly1305_policy) that
// processes whole blocks and the final tail; aead_core does the buffering for both.
//
// Encryption output: ciphertext || tag.
// Decryption input:  ciphertext || tag. The last tag_size bytes are held back while
// streaming; the tag is checked in finish() (push) or at the end of input (pull).
// Plaintext released before that point is NOT authenticated yet: a failed check
// reports "authentication failed" through the error handler, and the consumer must
// discard everything it received for this message.
//
// One encrypter encrypts one message: after it has produced output, finish() or reset()
// locks it, and further encryption reports "IV reuse" through the error handler
// (the same IV/nonce for two messages breaks both modes). Decrypters can be reused.
//
// Policy interface (bsz = PolicyT::block_size):
//   static constexpr size_t block_size;
//   static constexpr const char* name;                          // "GCM", "MGM", "belt-dwp"
//   static constexpr const char* iv_reuse_error;
//   void init(CipherT& c, ModeT const& mode);                   // may throw std::invalid_argument
//                                    // (aead_stream_cipher: void init(QrkT const& q))
//   size_t tag_size() const;                                    // at most block_size, or
//   static constexpr size_t max_tag_size;                       // optional: when the tag can be longer
//   void reset();                                               // back to the state after init()
//   const char* encrypt_block(CipherT& c, const uchar* in, uchar* out);  // bsz bytes; error or nullptr
//   const char* decrypt_block(CipherT& c, const uchar* in, uchar* out);
//   const char* finalize_encryption(CipherT& c, const uchar* in, size_t n, uchar* out); // n < bsz; out: n bytes || tag
//   const char* finalize_decryption(CipherT& c, const uchar* in, size_t n, const uchar* tag, uchar* out);
// CipherT provides encrypt_bytes(const uchar* in, uchar* out) for one block.

#include <climits>
#include <cstdint>
#include <cstring>
#include <memory>
#include <algorithm>
#include <bit>
#include <span>
#include <string>
#include <stdexcept>

#include "dataforge/ciphers/modes.hpp"

#include "concepts.hpp"
#include "data_ops.hpp"
#include "basic_block_cipher.hpp" // shared_algorithm

namespace dataforge {

namespace aead_detail {

inline uint64_t load_be64(const unsigned char* p) noexcept
{
    uint64_t v = 0;
    for (size_t i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

inline void store_be64(unsigned char* p, uint64_t v) noexcept
{
    for (size_t i = 8; i > 0; --i, v >>= 8) p[i - 1] = static_cast<unsigned char>(v);
}

inline uint64_t load_le64(const unsigned char* p) noexcept
{
    uint64_t v = 0;
    for (size_t i = 8; i > 0; --i) v = (v << 8) | p[i - 1];
    return v;
}

inline void store_le64(unsigned char* p, uint64_t v) noexcept
{
    for (size_t i = 0; i < 8; ++i, v >>= 8) p[i] = static_cast<unsigned char>(v);
}

// Products of field elements given as integers: bit i is the coefficient of x^i.
// Shift-and-add without data dependent branches.

// GF(2^64) modulo x^64 + x^4 + x^3 + x + 1
inline uint64_t gf64_mul(uint64_t a, uint64_t b) noexcept
{
    uint64_t z = 0;
    for (size_t i = 0; i < 64; ++i) {
        z ^= a & (uint64_t(0) - (b & 1));
        b >>= 1;
        a = (a << 1) ^ (uint64_t(0x1b) & (uint64_t(0) - (a >> 63)));
    }
    return z;
}

// GF(2^128) modulo x^128 + x^7 + x^2 + x + 1; (hi, lo) halves of the 128-bit integers
inline void gf128_mul(uint64_t ah, uint64_t al, uint64_t bh, uint64_t bl, uint64_t& rh, uint64_t& rl) noexcept
{
    uint64_t zh = 0, zl = 0;
    for (size_t k = 0; k < 2; ++k) {
        uint64_t y = k ? bh : bl; // from the least significant bits
        for (size_t i = 0; i < 64; ++i) {
            uint64_t mask = uint64_t(0) - (y & 1);
            zh ^= ah & mask;
            zl ^= al & mask;
            y >>= 1;
            uint64_t carry = uint64_t(0) - (ah >> 63);
            ah = (ah << 1) | (al >> 63);
            al = (al << 1) ^ (uint64_t(0x87) & carry);
        }
    }
    rh = zh;
    rl = zl;
}

// constant time comparison
inline bool equal_tags(const unsigned char* a, const unsigned char* b, size_t n) noexcept
{
    unsigned char diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    return !diff;
}

}

// The streaming part shared by all AEAD modes: buffering, the held back tag, the encryption lock.
// DerivedT is passed to the policy as its cipher argument; it may define reset_cipher(),
// called by reset().
template <class DerivedT, class PolicyT>
class aead_core
{
public:
    static constexpr size_t bsz = PolicyT::block_size; // block size in bytes
    // the longest tag: PolicyT::max_tag_size if the policy gives it, else the block size
    static constexpr size_t max_tag = [] {
        if constexpr (requires { PolicyT::max_tag_size; }) return size_t{ PolicyT::max_tag_size };
        else return bsz;
    }();
    static_assert(bsz <= 128 && max_tag <= 32); // AEGIS-128X4: a 128-byte block

    // Restarts the message with the same key and IV. Fine for decryption; an encrypter
    // that has already produced output becomes locked.
    void reset() noexcept
    {
        if constexpr (requires(DerivedT& d) { d.reset_cipher(); }) {
            derived().reset_cipher();
        }
        policy_.reset();
        nin_ = 0;
        done_ = false;
        if (iv_used_) encryption_locked_ = true;
    }

    // ---- encryption

    template <typename ErrorH, typename ConsumerT>
    void encrypt_push(ErrorH const& errh, std::span<const unsigned char> data, ConsumerT& cons)
    {
        if (check_lock(errh)) return;
        while (!data.empty()) {
            if (!nin_ && data.size() >= bsz) {
                if (encrypt_full_block(errh, data.data())) return;
                data = data.subspan(bsz);
            } else {
                size_t n = (std::min)(bsz - nin_, data.size());
                std::memcpy(inbuf_ + nin_, data.data(), n);
                nin_ += n;
                data = data.subspan(n);
                if (nin_ < bsz) return;
                if (encrypt_full_block(errh, inbuf_)) return;
                nin_ = 0;
            }
            cons(std::span<const unsigned char>{ outbuf_, bsz });
        }
    }

    template <typename ErrorH, typename ConsumerT>
    void encrypt_finish(ErrorH const& errh, ConsumerT& cons)
    {
        if (check_lock(errh)) return;
        iv_used_ = true;
        const size_t n = nin_;
        const char* err = policy_.finalize_encryption(derived(), inbuf_, n, outbuf_);
        reset(); // locks the encrypter
        if (err) {
            errh.on_error(err, errh);
            return;
        }
        cons(std::span<const unsigned char>{ outbuf_, n + tag_size_ });
    }

    template <typename ErrorH, typename ProviderT>
    std::span<const unsigned char> encrypt_pull(ErrorH const& errh, std::span<const unsigned char>& input, ProviderT& p)
    {
        if (check_lock(errh)) return {};
        while (!done_) {
            if (input.empty()) {
                input = p();
                if (input.empty()) {
                    done_ = true;
                    iv_used_ = true;
                    if (const char* err = policy_.finalize_encryption(derived(), inbuf_, nin_, outbuf_); err) {
                        errh.on_error(err, errh);
                        return {};
                    }
                    return { outbuf_, nin_ + tag_size_ };
                }
            }
            if (!nin_ && input.size() >= bsz) {
                if (encrypt_full_block(errh, input.data())) return {};
                input = input.subspan(bsz);
                return { outbuf_, bsz };
            }
            size_t n = (std::min)(bsz - nin_, input.size());
            std::memcpy(inbuf_ + nin_, input.data(), n);
            nin_ += n;
            input = input.subspan(n);
            if (nin_ == bsz) {
                if (encrypt_full_block(errh, inbuf_)) return {};
                nin_ = 0;
                return { outbuf_, bsz };
            }
        }
        return {};
    }

    // ---- decryption

    template <typename ErrorH, typename ConsumerT>
    void decrypt_push(ErrorH const& errh, std::span<const unsigned char> data, ConsumerT& cons)
    {
        const size_t cap = bsz + tag_size_; // one block plus the held back tag candidate
        while (!data.empty()) {
            if (!nin_ && data.size() >= cap) {
                if (decrypt_full_block(errh, data.data())) return;
                data = data.subspan(bsz);
            } else {
                size_t n = (std::min)(cap - nin_, data.size());
                std::memcpy(inbuf_ + nin_, data.data(), n);
                nin_ += n;
                data = data.subspan(n);
                if (nin_ < cap) return;
                if (decrypt_full_block(errh, inbuf_)) return;
                std::memmove(inbuf_, inbuf_ + bsz, tag_size_);
                nin_ = tag_size_;
            }
            cons(std::span<const unsigned char>{ outbuf_, bsz });
        }
    }

    template <typename ErrorH, typename ConsumerT>
    void decrypt_finish(ErrorH const& errh, ConsumerT& cons)
    {
        const char* err = nullptr;
        size_t n = finalize_decryption(err);
        reset();
        if (err) {
            errh.on_error(err, errh);
            return;
        }
        if (n) cons(std::span<const unsigned char>{ outbuf_, n });
    }

    template <typename ErrorH, typename ProviderT>
    std::span<const unsigned char> decrypt_pull(ErrorH const& errh, std::span<const unsigned char>& input, ProviderT& p)
    {
        const size_t cap = bsz + tag_size_;
        while (!done_) {
            if (input.empty()) {
                input = p();
                if (input.empty()) {
                    done_ = true;
                    const char* err = nullptr;
                    size_t n = finalize_decryption(err);
                    if (err) {
                        errh.on_error(err, errh);
                        return {};
                    }
                    return { outbuf_, n };
                }
            }
            size_t n = (std::min)(cap - nin_, input.size());
            std::memcpy(inbuf_ + nin_, input.data(), n);
            nin_ += n;
            input = input.subspan(n);
            if (nin_ == cap) {
                if (decrypt_full_block(errh, inbuf_)) return {};
                std::memmove(inbuf_, inbuf_ + bsz, tag_size_);
                nin_ = tag_size_;
                return { outbuf_, bsz };
            }
        }
        return {};
    }

protected:
    // call after policy_ is initialized
    void init_core()
    {
        tag_size_ = policy_.tag_size();
        reset();
    }

    PolicyT policy_;

private:
    DerivedT& derived() noexcept { return static_cast<DerivedT&>(*this); }

    template <typename ErrorH>
    bool check_lock(ErrorH const& errh) const
    {
        if (encryption_locked_) {
            errh.on_error(PolicyT::iv_reuse_error, errh);
            return true;
        }
        return false;
    }

    // returns true on error
    template <typename ErrorH>
    bool encrypt_full_block(ErrorH const& errh, const unsigned char* in)
    {
        iv_used_ = true;
        if (const char* err = policy_.encrypt_block(derived(), in, outbuf_); err) {
            errh.on_error(err, errh);
            return true;
        }
        return false;
    }

    template <typename ErrorH>
    bool decrypt_full_block(ErrorH const& errh, const unsigned char* in)
    {
        if (const char* err = policy_.decrypt_block(derived(), in, outbuf_); err) {
            errh.on_error(err, errh);
            return true;
        }
        return false;
    }

    // Decrypted tail in outbuf_ if the tag matches, returns its size; sets err otherwise.
    size_t finalize_decryption(const char*& err)
    {
        if (nin_ < tag_size_) {
            err = "insufficient input data";
            return 0;
        }
        const size_t tail = nin_ - tag_size_;
        err = policy_.finalize_decryption(derived(), inbuf_, tail, inbuf_ + tail, outbuf_);
        return err ? 0 : tail;
    }

    unsigned char inbuf_[bsz + max_tag];  // pending input (decryption: up to a block plus the tag)
    unsigned char outbuf_[bsz + max_tag]; // output block, or the final tail plus the tag
    size_t nin_ = 0;
    size_t tag_size_ = 0;
    bool done_ = false;
    bool iv_used_ = false;            // the encrypter has produced output with this IV
    bool encryption_locked_ = false;  // ... and has been reset since then
};

// An AEAD mode of a block cipher algorithm (the AlgoFactoryT of basic_block_cipher).
template <class AlgoFactoryT, class PolicyT, typename AllocatorT = std::allocator<char>>
class aead_block_cipher
    : public AlgoFactoryT::template apply<aead_block_cipher<AlgoFactoryT, PolicyT, AllocatorT>>::type
    , AllocatorT
    , public aead_core<aead_block_cipher<AlgoFactoryT, PolicyT, AllocatorT>, PolicyT>
{
    using algo_t = typename AlgoFactoryT::template apply<aead_block_cipher>::type;
    using core_t = aead_core<aead_block_cipher, PolicyT>;
    using word_type = typename algo_t::word_type;
    using core_t::bsz;

    static constexpr size_t wcount = bsz * 8 / algo_t::word_size;
    static_assert(wcount * algo_t::word_size == bsz * 8);

    template <typename QrkT>
    aead_block_cipher(QrkT const& q, AllocatorT alloc, size_t osz)
        : algo_t{ q }, AllocatorT{ alloc }
        , object_size_{ osz }
    {
        if (algo_t::block_wsize() * algo_t::word_size != bsz * 8) {
            throw std::invalid_argument(std::string{ PolicyT::name } + " requires a " + std::to_string(bsz * 8) + "-bit block cipher");
        }
        algo_t::expand_key(q.key);
        core_t::policy_.init(*this, q.mode);
        core_t::init_core();
    }

public:
    using core_t::reset;

    template <typename QrkT>
    [[nodiscard]] static aead_block_cipher* create(QrkT const& q, AllocatorT alloc = AllocatorT{})
    {
        algo_t zombie{ q };
        size_t total_sz;
        if constexpr (requires{ zombie.calculate_size(); }) {
            total_sz = zombie.calculate_size();
        } else {
            total_sz = sizeof(aead_block_cipher);
        }
        total_sz = (std::max)(total_sz, sizeof(aead_block_cipher));
        auto* place = alloc.allocate(total_sz);
        try {
            return new(place) aead_block_cipher{ q, std::move(alloc), total_sz };
        } catch (...) {
            alloc.deallocate(place, total_sz);
            throw;
        }
    }

    inline void destroy() noexcept
    {
        size_t osz = object_size_;
        AllocatorT alloc = std::move(static_cast<AllocatorT&>(*this));
        this->~aead_block_cipher();
        alloc.deallocate(reinterpret_cast<char*>(this), osz);
    }

    // one block of the underlying cipher, bytes in and out (for the policy)
    void encrypt_bytes(const unsigned char* in, unsigned char* out)
    {
        word_type win[wcount], wout[wcount];
        xe_copy<8, algo_t::word_size>(in, bsz, win);
        algo_t::encrypt_block(win, wout);
        xe_copy<algo_t::word_size, 8>(wout, wcount, out);
    }

    void reset_cipher() noexcept
    {
        if constexpr (requires { algo_t::reset(); }) {
            algo_t::reset();
        }
    }

private:
    template <size_t SrcBitC, size_t DestBitC, typename SrcT, typename T>
    void xe_copy(SrcT const* src, size_t n, T* dest)
    {
        if (algo_t::cipher_endianness() == std::endian::little) {
            le_copy<SrcBitC, DestBitC>(src, n, dest);
        } else {
            be_copy<SrcBitC, DestBitC>(src, n, dest);
        }
    }

    size_t object_size_;
};

// An AEAD construction that is not a mode of a block cipher (ChaCha20-Poly1305): the policy
// holds all the state and gets it from the quark, policy.init(q); its cipher argument is unused.
template <class PolicyT, typename AllocatorT = std::allocator<char>>
class aead_stream_cipher
    : AllocatorT
    , public aead_core<aead_stream_cipher<PolicyT, AllocatorT>, PolicyT>
{
    using core_t = aead_core<aead_stream_cipher, PolicyT>;

    template <typename QrkT>
    aead_stream_cipher(QrkT const& q, AllocatorT alloc)
        : AllocatorT{ alloc }
    {
        core_t::policy_.init(q);
        core_t::init_core();
    }

public:
    using core_t::reset;

    template <typename QrkT>
    [[nodiscard]] static aead_stream_cipher* create(QrkT const& q, AllocatorT alloc = AllocatorT{})
    {
        auto* place = alloc.allocate(sizeof(aead_stream_cipher));
        try {
            return new(place) aead_stream_cipher{ q, std::move(alloc) };
        } catch (...) {
            alloc.deallocate(place, sizeof(aead_stream_cipher));
            throw;
        }
    }

    inline void destroy() noexcept
    {
        AllocatorT alloc = std::move(static_cast<AllocatorT&>(*this));
        this->~aead_stream_cipher();
        alloc.deallocate(reinterpret_cast<char*>(this), sizeof(aead_stream_cipher));
    }
};

template <typename ImplT, typename ErrorHandlerT>
class aead_encrypter
    : public ImplT
    , public generic_pusher<ErrorHandlerT>
{
public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename SrcQrkT, typename QrkT>
    aead_encrypter(SrcQrkT const&, QrkT const& q)
        : ImplT{ q }
        , generic_pusher<ErrorHandlerT>{ q }
    {}

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    inline void push(SpanT ivals, ConsumerT&& cons)
    {
        ImplT::alg().encrypt_push(*this, span_cast<const unsigned char>(ivals), cons);
    }

    template <Integral<8> LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT&& cons)
    {
        push(std::span{ &ival, 1 }, std::forward<ConsumerT>(cons));
    }

    template <typename ConsumerT>
    void finish(ConsumerT&& cons)
    {
        ImplT::alg().encrypt_finish(*this, cons);
    }

    template <typename ProviderT>
    std::span<const output_element_type> pull(std::span<const input_element_type>& input, ProviderT p)
    {
        auto provider = [&p]() { return span_cast<const input_element_type>(p()); };
        return ImplT::alg().encrypt_pull(*this, input, provider);
    }

    inline void reset() { ImplT::alg().reset(); }
};

template <typename ImplT, typename ErrorHandlerT>
class aead_decrypter
    : public ImplT
    , public generic_pusher<ErrorHandlerT>
{
public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename QrkT, typename DestQrkT>
    aead_decrypter(QrkT const& q, DestQrkT const&)
        : ImplT{ q }
        , generic_pusher<ErrorHandlerT>{ q }
    {}

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    inline void push(SpanT ivals, ConsumerT&& cons)
    {
        ImplT::alg().decrypt_push(*this, span_cast<const unsigned char>(ivals), cons);
    }

    template <Integral<8> LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT&& cons)
    {
        push(std::span{ &ival, 1 }, std::forward<ConsumerT>(cons));
    }

    template <typename ConsumerT>
    void finish(ConsumerT&& cons)
    {
        ImplT::alg().decrypt_finish(*this, cons);
    }

    template <typename ProviderT>
    std::span<const output_element_type> pull(std::span<const input_element_type>& input, ProviderT p)
    {
        auto provider = [&p]() { return span_cast<const input_element_type>(p()); };
        return ImplT::alg().decrypt_pull(*this, input, provider);
    }

    inline void reset() { ImplT::alg().reset(); }
};

}
