# Text Encoding Converter

`dataforge/unicode/icu.hpp`: a text from one encoding to another with the converters of
[ICU](https://icu.unicode.org/) (link `icuuc` and its data).

`icu_qrk<>("windows-1251") | utf16 | icu_qrk<>("UTF-8")`: the names are ICU's, the text goes through UTF-16. A character the
result encoding lacks becomes ICU's substitute, a byte that is no character U+FFFD; `icu_qrk<icu_basic_escaper_handler<>>` writes
`\u20ac` and `\xe9` instead, so that nothing is lost, and throws on an unknown name. Between UTF-8, UTF-16 and UTF-32 no ICU
is needed: `utf8`, `utf16` and `utf32` of `dataforge/unicode/utf.hpp`.


```cpp
--8<-- "tests/algorithm_examples/textencoding.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/textencoding.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Text Encoding Converter reference](https://apps.otok-dev.com/hex/algorithms/en/textencoding.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## UTF-8 to UTF-16 {#utf16}

```cpp
--8<-- "tests/algorithm_examples/textencoding.cpp:utf16"
```

[Try it in Compiler Explorer](ce:textencoding/utf16){ .md-button .try-it }

`utf16` is the point where the two encodings meet: any encoding of ICU's to it, and from it to any other.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/textencoding.html#example-utf16).

## A text for an old program {#legacy}

```cpp
--8<-- "tests/algorithm_examples/textencoding.cpp:legacy"
```

[Try it in Compiler Explorer](ce:textencoding/legacy){ .md-button .try-it }

One byte a letter. Swap the two names for the way back.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/textencoding.html#example-legacy).

## A character the encoding doesn't have {#missing}

```cpp
--8<-- "tests/algorithm_examples/textencoding.cpp:missing"
```

[Try it in Compiler Explorer](ce:textencoding/missing){ .md-button .try-it }

`icu_basic_escaper_handler` writes the character's number; with `icu_qrk<>` it would be ICU's substitute, the byte 1A.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/textencoding.html#example-missing).

## The wrong encoding of the input {#wrong}

```cpp
--8<-- "tests/algorithm_examples/textencoding.cpp:wrong"
```

[Try it in Compiler Explorer](ce:textencoding/wrong){ .md-button .try-it }

With `icu_qrk<>` the byte would be U+FFFD, the replacement character, and lost.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/textencoding.html#example-wrong).
