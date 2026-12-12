/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// PEM (RFC 7468): DER in base64 between "-----BEGIN label-----" and "-----END label-----".
//
//     std::string pem = pem_encode("PUBLIC KEY", der);       // lines of 64 characters, '\n'
//     auto der = pem_decode(text, "PUBLIC KEY");             // the first block of the label
//     auto blocks = pem_decode_all(text);                    // every block: { label, data }
//
// The text around the blocks is skipped, the lines may end with "\r\n". Headers inside a block (the
// "Proc-Type: 4,ENCRYPTED" of the old OpenSSL encryption) are not supported: std::invalid_argument, as
// for a block without its END line or a wrong base64.

#include <iterator>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "../quark_push_iterator.hpp"
#include "../base_xx/base64.hpp"
#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span

namespace dataforge {

struct pem_block
{
    std::string label;
    std::vector<unsigned char> data;
};

template <SpanConvertible DT>
std::string pem_encode(std::string_view label, DT&& der)
{
    const auto d = cipher_detail::as_byte_span(std::forward<DT>(der));
    std::string b64;
    (quark_push_iterator{ int8 | base64, std::back_inserter(b64) } << d).finish();
    std::string o;
    o.reserve(b64.size() + b64.size() / 64 + 2 * label.size() + 40);
    o.append("-----BEGIN ").append(label).append("-----\n");
    for (size_t i = 0; i < b64.size(); i += 64) o.append(b64, i, 64).push_back('\n');
    o.append("-----END ").append(label).append("-----\n");
    return o;
}

namespace pem_detail {

[[noreturn]] inline void fail(std::string const& what)
{
    throw std::invalid_argument("pem: " + what);
}

// the next block from pos (moved past it); false if there is none
inline bool next_block(std::string_view text, size_t& pos, pem_block& b)
{
    static constexpr std::string_view begin = "-----BEGIN ", dashes = "-----";
    const size_t at = text.find(begin, pos);
    if (at == std::string_view::npos) {
        pos = text.size();
        return false;
    }
    const size_t lstart = at + begin.size();
    const size_t lend = text.find(dashes, lstart);
    if (lend == std::string_view::npos) fail("a BEGIN line without its end");
    const std::string_view label = text.substr(lstart, lend - lstart);
    if (label.find('\n') != std::string_view::npos) fail("a BEGIN line without its end");
    const std::string end_line = std::string("-----END ").append(label).append(dashes);
    const size_t body = lend + dashes.size();
    const size_t ending = text.find(end_line, body);
    if (ending == std::string_view::npos) fail("no END line for \"" + std::string(label) + "\"");

    std::string b64;
    for (char ch : text.substr(body, ending - body)) {
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') continue;
        if (ch == ':') fail("headers in a PEM block (the old encryption of OpenSSL) are not supported");
        b64.push_back(ch);
    }
    b.label.assign(label);
    b.data.clear();
    try {
        (quark_push_iterator{ base64 | int8, std::back_inserter(b.data) } << std::string_view{ b64 }).finish();
    } catch (std::exception const&) {
        fail("wrong base64 in \"" + b.label + "\"");
    }
    pos = ending + end_line.size();
    return true;
}

}

inline std::vector<pem_block> pem_decode_all(std::string_view text)
{
    std::vector<pem_block> r;
    size_t pos = 0;
    pem_block b;
    while (pem_detail::next_block(text, pos, b)) r.push_back(std::move(b));
    return r;
}

// the data of the first block of the label
inline std::vector<unsigned char> pem_decode(std::string_view text, std::string_view label)
{
    size_t pos = 0;
    pem_block b;
    while (pem_detail::next_block(text, pos, b)) {
        if (b.label == label) return std::move(b.data);
    }
    pem_detail::fail("no \"" + std::string(label) + "\" block");
}

}
