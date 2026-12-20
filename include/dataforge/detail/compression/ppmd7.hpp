/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// PPMd var.H, the decoder: the context model of Dmitry Shkarin's PPMd var.H (2001, public domain) as Igor
// Pavlov wrote it in Ppmd7.c (2010, public domain), with the range decoder of RAR 2.9-4.x (Subbotin's
// carry-less coder: a low bound and a bottom of 0x8000), which is how RAR 2.9-4.x compresses text.
// Ported from the public-domain Ppmd7.c (as kept in libarchive, archive_ppmd7.c); the structure and the
// names follow it.
//
// The model lives in one block of memory (its size is given by the stream: 1 to 256 MiB); the references
// between its records are 32-bit offsets into that block. Whatever the input, the model stays consistent
// (it only ever sees symbols it decoded itself), so damaged data gives wrong symbols or an error (-2), never
// a reference out of the block.

#include <cstdint>
#include <cstring>
#include <vector>

#if defined(__GNUC__) || defined(__clang__)
#define DATAFORGE_PPMD_MAY_ALIAS __attribute__((__may_alias__))
#else
#define DATAFORGE_PPMD_MAY_ALIAS
#endif

namespace dataforge::ppmd7_detail {

inline constexpr unsigned int_bits = 7;
inline constexpr unsigned period_bits = 7;
inline constexpr uint32_t bin_scale = 1u << (int_bits + period_bits);
inline constexpr unsigned num_indexes = 4 + 4 + 4 + (128 + 3 - 1 * 4 - 2 * 4 - 3 * 4) / 4;  // 38
inline constexpr unsigned max_order = 64;
inline constexpr unsigned max_freq = 124;
inline constexpr unsigned unit_size = 12;
inline constexpr uint32_t top_value = 1u << 24;

struct DATAFORGE_PPMD_MAY_ALIAS see_t
{
    uint16_t summ;
    unsigned char shift;
    unsigned char count;

    void update() noexcept
    {
        if (shift < period_bits && --count == 0) {
            summ = static_cast<uint16_t>(summ << 1);
            count = static_cast<unsigned char>(3 << shift++);
        }
    }
};

struct DATAFORGE_PPMD_MAY_ALIAS state_t
{
    unsigned char symbol;
    unsigned char freq;
    uint16_t successor_low;
    uint16_t successor_high;

    uint32_t successor() const noexcept { return uint32_t(successor_low) | (uint32_t(successor_high) << 16); }
    void set_successor(uint32_t v) noexcept
    {
        successor_low = static_cast<uint16_t>(v & 0xffff);
        successor_high = static_cast<uint16_t>(v >> 16);
    }
};

struct DATAFORGE_PPMD_MAY_ALIAS context_t
{
    uint16_t num_stats;
    uint16_t summ_freq;
    uint32_t stats;
    uint32_t suffix;

    state_t* one_state() noexcept { return reinterpret_cast<state_t*>(&summ_freq); }
};

struct DATAFORGE_PPMD_MAY_ALIAS node_t
{
    uint16_t stamp; // at the place of context_t::num_stats; 0: free
    uint16_t nu;
    uint32_t next;
    uint32_t prev;
};

static_assert(sizeof(state_t) == 6 && sizeof(context_t) == 12 && sizeof(node_t) == 12);

// The range decoder of RAR 2.9-4.x. ByteInT: a callable giving the next byte (0 past the end).
template <typename ByteInT>
struct range_decoder
{
    uint32_t range = 0, code = 0, low = 0, bottom = 0;
    ByteInT* in = nullptr;

    // false: a bad start of the stream
    bool init(ByteInT& src)
    {
        in = &src;
        low = 0;
        range = 0xffffffffu;
        code = 0;
        for (int i = 0; i < 4; ++i) code = (code << 8) | (*in)();
        bottom = 0x8000;
        return code < 0xffffffffu;
    }

    uint32_t threshold(uint32_t total) noexcept
    {
        range /= total;
        return (code - low) / range;
    }

    void normalize()
    {
        for (;;) {
            if ((low ^ (low + range)) >= top_value) {
                if (range >= bottom) break;
                range = (0u - low) & (bottom - 1);
            }
            code = (code << 8) | (*in)();
            range <<= 8;
            low <<= 8;
        }
    }

    void decode(uint32_t start, uint32_t size)
    {
        low += start * range;
        range *= size;
        normalize();
    }

    uint32_t decode_bit(uint32_t size0)
    {
        if (threshold(bin_scale) < size0) {
            decode(0, size0);
            return 0;
        }
        decode(size0, bin_scale - size0);
        return 1;
    }
};

class model
{
public:
    model() { construct(); }

    // the memory of the model, from the stream; false if it cannot be had
    bool alloc(uint32_t size)
    {
        if (size < unit_size) return false;
        if (base_.empty() || size_ != size) {
            align_offset_ = 4 - (size & 3);
            base_.assign(size_t{ align_offset_ } + size + unit_size, 0);
            size_ = size;
        }
        return true;
    }

    bool allocated() const noexcept { return !base_.empty(); }
    uint32_t size() const noexcept { return size_; }

    void init(unsigned order)
    {
        max_order_ = order;
        restart_model();
        dummy_see_.shift = period_bits;
        dummy_see_.summ = 0;
        dummy_see_.count = 64;
    }

    unsigned init_esc = 0;

    // the next symbol (0-255), -1 at the end of the data, -2 for bad data
    template <typename ByteInT>
    int decode_symbol(range_decoder<ByteInT>& rc)
    {
        signed char char_mask[256];
        if (min_context_->num_stats != 1) {
            state_t* s = stats(min_context_);
            uint32_t count, hi_cnt;
            if ((count = rc.threshold(min_context_->summ_freq)) < (hi_cnt = s->freq)) {
                rc.decode(0, s->freq);
                found_state_ = s;
                const unsigned char symbol = s->symbol;
                update1_0();
                return symbol;
            }
            prev_success_ = 0;
            unsigned i = min_context_->num_stats - 1u;
            do {
                if ((hi_cnt += (++s)->freq) > count) {
                    rc.decode(hi_cnt - s->freq, s->freq);
                    found_state_ = s;
                    const unsigned char symbol = s->symbol;
                    update1();
                    return symbol;
                }
            } while (--i);
            if (count >= min_context_->summ_freq) return -2;
            hi_bits_flag_ = hb2flag_[found_state_->symbol];
            rc.decode(hi_cnt, min_context_->summ_freq - hi_cnt);
            std::memset(char_mask, -1, sizeof(char_mask));
            char_mask[s->symbol] = 0;
            i = min_context_->num_stats - 1u;
            do { char_mask[(--s)->symbol] = 0; } while (--i);
        } else {
            uint16_t* prob = bin_summ();
            if (rc.decode_bit(*prob) == 0) {
                *prob = static_cast<uint16_t>(*prob + (1 << int_bits) - get_mean(*prob));
                const unsigned char symbol = (found_state_ = min_context_->one_state())->symbol;
                update_bin();
                return symbol;
            }
            *prob = static_cast<uint16_t>(*prob - get_mean(*prob));
            init_esc = exp_escape[*prob >> 10];
            std::memset(char_mask, -1, sizeof(char_mask));
            char_mask[min_context_->one_state()->symbol] = 0;
            prev_success_ = 0;
        }
        for (;;) {
            state_t* ps[256];
            uint32_t freq_sum, count, hi_cnt;
            const unsigned num_masked = min_context_->num_stats;
            do {
                ++order_fall_;
                if (!min_context_->suffix) return -1;
                min_context_ = ctx(min_context_->suffix);
            } while (min_context_->num_stats == num_masked);
            hi_cnt = 0;
            state_t* s = stats(min_context_);
            unsigned i = 0;
            const unsigned num = min_context_->num_stats - num_masked;
            do {
                const int k = char_mask[s->symbol];
                hi_cnt += (s->freq & static_cast<unsigned>(k));
                ps[i] = s++;
                i -= static_cast<unsigned>(k);
            } while (i != num);

            see_t* see = make_esc_freq(num_masked, freq_sum);
            freq_sum += hi_cnt;
            count = rc.threshold(freq_sum);
            if (count < hi_cnt) {
                state_t** pps = ps;
                for (hi_cnt = 0; (hi_cnt += (*pps)->freq) <= count; ++pps) {}
                s = *pps;
                rc.decode(hi_cnt - s->freq, s->freq);
                see->update();
                found_state_ = s;
                const unsigned char symbol = s->symbol;
                update2();
                return symbol;
            }
            if (count >= freq_sum) return -2;
            rc.decode(hi_cnt, freq_sum - hi_cnt);
            see->summ = static_cast<uint16_t>(see->summ + freq_sum);
            do { char_mask[ps[--i]->symbol] = 0; } while (i != 0);
        }
    }

private:
    static constexpr uint16_t init_bin_esc[8] = { 0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051 };
    static constexpr unsigned char exp_escape[16] = { 25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2 };

    static unsigned get_mean(unsigned prob) noexcept { return (prob + (1u << (period_bits - 2))) >> period_bits; }

    unsigned char* ptr(uint32_t offs) noexcept { return base_.data() + offs; }
    uint32_t ref(const void* p) const noexcept { return static_cast<uint32_t>(static_cast<const unsigned char*>(p) - base_.data()); }
    context_t* ctx(uint32_t offs) noexcept { return reinterpret_cast<context_t*>(ptr(offs)); }
    state_t* stats(context_t* c) noexcept { return reinterpret_cast<state_t*>(ptr(c->stats)); }
    node_t* node(uint32_t offs) noexcept { return reinterpret_cast<node_t*>(ptr(offs)); }
    context_t* suffix(context_t* c) noexcept { return ctx(c->suffix); }

    static uint32_t u2b(unsigned nu) noexcept { return uint32_t(nu) * unit_size; }
    unsigned u2i(unsigned nu) const noexcept { return units2indx_[nu - 1]; }
    unsigned i2u(unsigned indx) const noexcept { return indx2units_[indx]; }

    uint16_t* bin_summ() noexcept
    {
        state_t* s = min_context_->one_state();
        return &bin_summ_[s->freq - 1][prev_success_ + ns2bsindx_[suffix(min_context_)->num_stats - 1] +
            (hi_bits_flag_ = hb2flag_[found_state_->symbol]) + 2 * hb2flag_[s->symbol] + ((run_length_ >> 26) & 0x20)];
    }

    void construct()
    {
        unsigned i, k, m;
        for (i = 0, k = 0; i < num_indexes; ++i) {
            unsigned step = i >= 12 ? 4 : (i >> 2) + 1;
            do { units2indx_[k++] = static_cast<unsigned char>(i); } while (--step);
            indx2units_[i] = static_cast<unsigned char>(k);
        }
        ns2bsindx_[0] = 0 << 1;
        ns2bsindx_[1] = 1 << 1;
        std::memset(ns2bsindx_ + 2, 2 << 1, 9);
        std::memset(ns2bsindx_ + 11, 3 << 1, 256 - 11);
        for (i = 0; i < 3; ++i) ns2indx_[i] = static_cast<unsigned char>(i);
        for (m = i, k = 1; i < 256; ++i) {
            ns2indx_[i] = static_cast<unsigned char>(m);
            if (--k == 0) k = (++m) - 2;
        }
        std::memset(hb2flag_, 0, 0x40);
        std::memset(hb2flag_ + 0x40, 8, 0x100 - 0x40);
    }

    void insert_node(void* n, unsigned indx) noexcept
    {
        const uint32_t next = free_list_[indx];
        std::memcpy(n, &next, 4);
        free_list_[indx] = ref(n);
    }

    void* remove_node(unsigned indx) noexcept
    {
        unsigned char* n = ptr(free_list_[indx]);
        uint32_t next;
        std::memcpy(&next, n, 4);
        free_list_[indx] = next;
        return n;
    }

    void split_block(void* p, unsigned old_indx, unsigned new_indx) noexcept
    {
        const unsigned nu = i2u(old_indx) - i2u(new_indx);
        unsigned char* q = static_cast<unsigned char*>(p) + u2b(i2u(new_indx));
        unsigned i = u2i(nu);
        if (i2u(i) != nu) {
            const unsigned k = i2u(--i);
            insert_node(q + u2b(k), nu - k - 1);
        }
        insert_node(q, i);
    }

    void glue_free_blocks()
    {
        const uint32_t head = align_offset_ + size_;
        uint32_t n = head;
        glue_count_ = 255;

        // a doubly-linked list of the free blocks
        for (unsigned i = 0; i < num_indexes; ++i) {
            const uint16_t nu = i2u(i);
            uint32_t next = free_list_[i];
            free_list_[i] = 0;
            while (next != 0) {
                node_t* nd = node(next);
                nd->next = n;
                n = node(n)->prev = next;
                std::memcpy(&next, nd, 4);
                nd->stamp = 0;
                nd->nu = nu;
            }
        }
        node(head)->stamp = 1;
        node(head)->next = n;
        node(n)->prev = head;
        if (lo_unit_ != hi_unit_) reinterpret_cast<node_t*>(lo_unit_)->stamp = 1;

        // glue the free blocks
        while (n != head) {
            node_t* nd = node(n);
            uint32_t nu = nd->nu;
            for (;;) {
                node_t* nd2 = node(n) + nu;
                nu += nd2->nu;
                if (nd2->stamp != 0 || nu >= 0x10000) break;
                node(nd2->prev)->next = nd2->next;
                node(nd2->next)->prev = nd2->prev;
                nd->nu = static_cast<uint16_t>(nu);
            }
            n = nd->next;
        }

        // fill the lists of free blocks
        for (n = node(head)->next; n != head;) {
            node_t* nd = node(n);
            const uint32_t next = nd->next;
            unsigned nu;
            for (nu = nd->nu; nu > 128; nu -= 128, nd += 128) insert_node(nd, num_indexes - 1);
            unsigned i = u2i(nu);
            if (i2u(i) != nu) {
                const unsigned k = i2u(--i);
                insert_node(nd + k, nu - k - 1);
            }
            insert_node(nd, i);
            n = next;
        }
    }

    void* alloc_units_rare(unsigned indx)
    {
        if (glue_count_ == 0) {
            glue_free_blocks();
            if (free_list_[indx] != 0) return remove_node(indx);
        }
        unsigned i = indx;
        do {
            if (++i == num_indexes) {
                const uint32_t num_bytes = u2b(i2u(indx));
                --glue_count_;
                return static_cast<uint32_t>(units_start_ - text_) > num_bytes ? (units_start_ -= num_bytes) : nullptr;
            }
        } while (free_list_[i] == 0);
        void* r = remove_node(i);
        split_block(r, i, indx);
        return r;
    }

    void* alloc_units(unsigned indx)
    {
        if (free_list_[indx] != 0) return remove_node(indx);
        const uint32_t num_bytes = u2b(i2u(indx));
        if (num_bytes <= static_cast<uint32_t>(hi_unit_ - lo_unit_)) {
            void* r = lo_unit_;
            lo_unit_ += num_bytes;
            return r;
        }
        return alloc_units_rare(indx);
    }

    static void copy_units(void* dest, const void* src, unsigned num) noexcept { std::memmove(dest, src, size_t{ num } * unit_size); }

    void* shrink_units(void* old_ptr, unsigned old_nu, unsigned new_nu)
    {
        const unsigned i0 = u2i(old_nu);
        const unsigned i1 = u2i(new_nu);
        if (i0 == i1) return old_ptr;
        if (free_list_[i1] != 0) {
            void* p = remove_node(i1);
            copy_units(p, old_ptr, new_nu);
            insert_node(old_ptr, i0);
            return p;
        }
        split_block(old_ptr, i0, i1);
        return old_ptr;
    }

    void restart_model()
    {
        std::memset(free_list_, 0, sizeof(free_list_));
        text_ = base_.data() + align_offset_;
        hi_unit_ = text_ + size_;
        lo_unit_ = units_start_ = hi_unit_ - size_ / 8 / unit_size * 7 * unit_size;
        glue_count_ = 0;

        order_fall_ = max_order_;
        run_length_ = init_rl_ = -static_cast<int32_t>(max_order_ < 12 ? max_order_ : 12) - 1;
        prev_success_ = 0;

        hi_unit_ -= unit_size;
        min_context_ = max_context_ = reinterpret_cast<context_t*>(hi_unit_);
        min_context_->suffix = 0;
        min_context_->num_stats = 256;
        min_context_->summ_freq = 256 + 1;
        found_state_ = reinterpret_cast<state_t*>(lo_unit_);
        lo_unit_ += u2b(256 / 2);
        min_context_->stats = ref(found_state_);
        for (unsigned i = 0; i < 256; ++i) {
            state_t* s = &found_state_[i];
            s->symbol = static_cast<unsigned char>(i);
            s->freq = 1;
            s->set_successor(0);
        }
        for (unsigned i = 0; i < 128; ++i) {
            for (unsigned k = 0; k < 8; ++k) {
                uint16_t* dest = bin_summ_[i] + k;
                const uint16_t val = static_cast<uint16_t>(bin_scale - init_bin_esc[k] / (i + 2));
                for (unsigned m = 0; m < 64; m += 8) dest[m] = val;
            }
        }
        for (unsigned i = 0; i < 25; ++i) {
            for (unsigned k = 0; k < 16; ++k) {
                see_t* s = &see_[i][k];
                s->shift = period_bits - 4;
                s->summ = static_cast<uint16_t>((5 * i + 10) << s->shift);
                s->count = 4;
            }
        }
    }

    context_t* create_successors(bool skip)
    {
        context_t* c = min_context_;
        const uint32_t up_branch = found_state_->successor();
        state_t* ps[max_order];
        unsigned num_ps = 0;
        if (!skip) ps[num_ps++] = found_state_;
        while (c->suffix) {
            c = suffix(c);
            state_t* s;
            if (c->num_stats != 1) {
                for (s = stats(c); s->symbol != found_state_->symbol; ++s) {}
            } else {
                s = c->one_state();
            }
            const uint32_t successor = s->successor();
            if (successor != up_branch) {
                c = ctx(successor);
                if (num_ps == 0) return c;
                break;
            }
            ps[num_ps++] = s;
        }

        state_t up_state;
        up_state.symbol = *ptr(up_branch);
        up_state.set_successor(up_branch + 1);
        if (c->num_stats == 1) {
            up_state.freq = c->one_state()->freq;
        } else {
            state_t* s;
            for (s = stats(c); s->symbol != up_state.symbol; ++s) {}
            const uint32_t cf = s->freq - 1u;
            const uint32_t s0 = c->summ_freq - c->num_stats - cf;
            up_state.freq = static_cast<unsigned char>(1 + ((2 * cf <= s0) ? (5 * cf > s0) : ((2 * cf + 3 * s0 - 1) / (2 * s0))));
        }

        while (num_ps != 0) {
            context_t* c1;
            if (hi_unit_ != lo_unit_) {
                c1 = reinterpret_cast<context_t*>(hi_unit_ -= unit_size);
            } else if (free_list_[0] != 0) {
                c1 = static_cast<context_t*>(remove_node(0));
            } else {
                c1 = static_cast<context_t*>(alloc_units_rare(0));
                if (!c1) return nullptr;
            }
            c1->num_stats = 1;
            *c1->one_state() = up_state;
            c1->suffix = ref(c);
            ps[--num_ps]->set_successor(ref(c1));
            c = c1;
        }
        return c;
    }

    static void swap_states(state_t* t1, state_t* t2) noexcept
    {
        const state_t tmp = *t1;
        *t1 = *t2;
        *t2 = tmp;
    }

    void update_model()
    {
        uint32_t f_successor = found_state_->successor();
        uint32_t successor;

        if (found_state_->freq < max_freq / 4 && min_context_->suffix != 0) {
            context_t* c = suffix(min_context_);
            if (c->num_stats == 1) {
                state_t* s = c->one_state();
                if (s->freq < 32) ++s->freq;
            } else {
                state_t* s = stats(c);
                if (s->symbol != found_state_->symbol) {
                    do { ++s; } while (s->symbol != found_state_->symbol);
                    if (s[0].freq >= s[-1].freq) {
                        swap_states(&s[0], &s[-1]);
                        --s;
                    }
                }
                if (s->freq < max_freq - 9) {
                    s->freq = static_cast<unsigned char>(s->freq + 2);
                    c->summ_freq = static_cast<uint16_t>(c->summ_freq + 2);
                }
            }
        }

        if (order_fall_ == 0) {
            min_context_ = max_context_ = create_successors(true);
            if (!min_context_) {
                restart_model();
                return;
            }
            found_state_->set_successor(ref(min_context_));
            return;
        }

        *text_++ = found_state_->symbol;
        successor = ref(text_);
        if (text_ >= units_start_) {
            restart_model();
            return;
        }

        if (f_successor) {
            if (f_successor <= successor) {
                context_t* cs = create_successors(false);
                if (!cs) {
                    restart_model();
                    return;
                }
                f_successor = ref(cs);
            }
            if (--order_fall_ == 0) {
                successor = f_successor;
                text_ -= (max_context_ != min_context_);
            }
        } else {
            found_state_->set_successor(successor);
            f_successor = ref(min_context_);
        }

        const unsigned ns = min_context_->num_stats;
        const unsigned s0 = min_context_->summ_freq - ns - (found_state_->freq - 1u);

        for (context_t* c = max_context_; c != min_context_; c = suffix(c)) {
            const unsigned ns1 = c->num_stats;
            if (ns1 != 1) {
                if ((ns1 & 1) == 0) {
                    // expand for one unit
                    const unsigned old_nu = ns1 >> 1;
                    const unsigned i = u2i(old_nu);
                    if (i != u2i(old_nu + 1)) {
                        void* p = alloc_units(i + 1);
                        if (!p) {
                            restart_model();
                            return;
                        }
                        void* old_ptr = stats(c);
                        copy_units(p, old_ptr, old_nu);
                        insert_node(old_ptr, i);
                        c->stats = ref(p);
                    }
                }
                c->summ_freq = static_cast<uint16_t>(c->summ_freq + (2 * ns1 < ns) + 2 * ((4 * ns1 <= ns) & (c->summ_freq <= 8 * ns1)));
            } else {
                state_t* s = static_cast<state_t*>(alloc_units(0));
                if (!s) {
                    restart_model();
                    return;
                }
                *s = *c->one_state();
                c->stats = ref(s);
                if (s->freq < max_freq / 4 - 1) {
                    s->freq = static_cast<unsigned char>(s->freq << 1);
                } else {
                    s->freq = max_freq - 4;
                }
                c->summ_freq = static_cast<uint16_t>(s->freq + init_esc + (ns > 3));
            }
            uint32_t cf = 2 * uint32_t(found_state_->freq) * (c->summ_freq + 6u);
            const uint32_t sf = uint32_t(s0) + c->summ_freq;
            if (cf < 6 * sf) {
                cf = 1 + (cf > sf) + (cf >= 4 * sf);
                c->summ_freq = static_cast<uint16_t>(c->summ_freq + 3);
            } else {
                cf = 4 + (cf >= 9 * sf) + (cf >= 12 * sf) + (cf >= 15 * sf);
                c->summ_freq = static_cast<uint16_t>(c->summ_freq + cf);
            }
            state_t* s = stats(c) + ns1;
            s->set_successor(successor);
            s->symbol = found_state_->symbol;
            s->freq = static_cast<unsigned char>(cf);
            c->num_stats = static_cast<uint16_t>(ns1 + 1);
        }
        max_context_ = min_context_ = ctx(f_successor);
    }

    void rescale()
    {
        state_t* st = stats(min_context_);
        state_t* s = found_state_;
        {
            const state_t tmp = *s;
            for (; s != st; --s) s[0] = s[-1];
            *s = tmp;
        }
        unsigned esc_freq = min_context_->summ_freq - s->freq;
        s->freq = static_cast<unsigned char>(s->freq + 4);
        const unsigned adder = order_fall_ != 0;
        s->freq = static_cast<unsigned char>((s->freq + adder) >> 1);
        unsigned sum_freq = s->freq;

        unsigned i = min_context_->num_stats - 1u;
        do {
            esc_freq -= (++s)->freq;
            s->freq = static_cast<unsigned char>((s->freq + adder) >> 1);
            sum_freq += s->freq;
            if (s[0].freq > s[-1].freq) {
                state_t* s1 = s;
                const state_t tmp = *s1;
                do {
                    s1[0] = s1[-1];
                } while (--s1 != st && tmp.freq > s1[-1].freq);
                *s1 = tmp;
            }
        } while (--i);

        if (s->freq == 0) {
            const unsigned num_stats = min_context_->num_stats;
            do { ++i; } while ((--s)->freq == 0);
            esc_freq += i;
            min_context_->num_stats = static_cast<uint16_t>(min_context_->num_stats - i);
            if (min_context_->num_stats == 1) {
                state_t tmp = *st;
                do {
                    tmp.freq = static_cast<unsigned char>(tmp.freq - (tmp.freq >> 1));
                    esc_freq >>= 1;
                } while (esc_freq > 1);
                insert_node(st, u2i((num_stats + 1) >> 1));
                *(found_state_ = min_context_->one_state()) = tmp;
                return;
            }
            const unsigned n0 = (num_stats + 1) >> 1;
            const unsigned n1 = (min_context_->num_stats + 1u) >> 1;
            if (n0 != n1) min_context_->stats = ref(shrink_units(st, n0, n1));
        }
        min_context_->summ_freq = static_cast<uint16_t>(sum_freq + esc_freq - (esc_freq >> 1));
        found_state_ = stats(min_context_);
    }

    see_t* make_esc_freq(unsigned num_masked, uint32_t& esc_freq)
    {
        const unsigned non_masked = min_context_->num_stats - num_masked;
        if (min_context_->num_stats != 256) {
            see_t* see = see_[ns2indx_[non_masked - 1]] +
                (non_masked < unsigned(suffix(min_context_)->num_stats) - min_context_->num_stats) +
                2 * (min_context_->summ_freq < 11u * min_context_->num_stats) +
                4 * (num_masked > non_masked) +
                hi_bits_flag_;
            const unsigned r = see->summ >> see->shift;
            see->summ = static_cast<uint16_t>(see->summ - r);
            esc_freq = r + (r == 0);
            return see;
        }
        esc_freq = 1;
        return &dummy_see_;
    }

    void next_context()
    {
        context_t* c = ctx(found_state_->successor());
        if (order_fall_ == 0 && reinterpret_cast<unsigned char*>(c) > text_) {
            min_context_ = max_context_ = c;
        } else {
            update_model();
        }
    }

    void update1()
    {
        state_t* s = found_state_;
        s->freq = static_cast<unsigned char>(s->freq + 4);
        min_context_->summ_freq = static_cast<uint16_t>(min_context_->summ_freq + 4);
        if (s[0].freq > s[-1].freq) {
            swap_states(&s[0], &s[-1]);
            found_state_ = --s;
            if (s->freq > max_freq) rescale();
        }
        next_context();
    }

    void update1_0()
    {
        prev_success_ = (2u * found_state_->freq > min_context_->summ_freq);
        run_length_ += static_cast<int32_t>(prev_success_);
        min_context_->summ_freq = static_cast<uint16_t>(min_context_->summ_freq + 4);
        if ((found_state_->freq = static_cast<unsigned char>(found_state_->freq + 4)) > max_freq) rescale();
        next_context();
    }

    void update_bin()
    {
        found_state_->freq = static_cast<unsigned char>(found_state_->freq + (found_state_->freq < 128 ? 1 : 0));
        prev_success_ = 1;
        ++run_length_;
        next_context();
    }

    void update2()
    {
        min_context_->summ_freq = static_cast<uint16_t>(min_context_->summ_freq + 4);
        if ((found_state_->freq = static_cast<unsigned char>(found_state_->freq + 4)) > max_freq) rescale();
        run_length_ = init_rl_;
        update_model();
    }

    std::vector<unsigned char> base_;
    uint32_t size_ = 0;
    uint32_t align_offset_ = 0;

    context_t* min_context_ = nullptr;
    context_t* max_context_ = nullptr;
    state_t* found_state_ = nullptr;
    unsigned order_fall_ = 0, prev_success_ = 0, max_order_ = 0, hi_bits_flag_ = 0;
    int32_t run_length_ = 0, init_rl_ = 0;

    uint32_t glue_count_ = 0;
    unsigned char *lo_unit_ = nullptr, *hi_unit_ = nullptr, *text_ = nullptr, *units_start_ = nullptr;

    unsigned char indx2units_[num_indexes] = {};
    unsigned char units2indx_[128] = {};
    uint32_t free_list_[num_indexes] = {};
    unsigned char ns2indx_[256] = {}, ns2bsindx_[256] = {}, hb2flag_[256] = {};
    see_t dummy_see_{}, see_[25][16] = {};
    uint16_t bin_summ_[128][64] = {};
};

}
