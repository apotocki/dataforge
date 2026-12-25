# GOST R 34.11-94

`dataforge/hashes/gost.hpp`: the 32-byte hash of GOST R 34.11-94 (RFC 5831), Russia's standard before
[Streebog](streebog.md). It is built on the block cipher of GOST 28147-89, so its result depends on the S-boxes:
`gost` takes those of the standard's test parameter set, `gost_cpro` those of CryptoPro (RFC 4357).

A hash quark takes bytes (`int8`) and gives its bytes when the iterator is finished; `| base16l` turns them into hex
digits (`base16u`: upper case).

```cpp
--8<-- "tests/algorithm_examples/gost94.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/gost94.cpp`), so it compiles and gives the result
shown.

## An example of the standard {#message}

```cpp
--8<-- "tests/algorithm_examples/gost94.cpp:message"
```

[Try it in Compiler Explorer](ce:gost94/message){ .md-button .try-it }

## With the CryptoPro S-boxes {#cryptopro}

```cpp
--8<-- "tests/algorithm_examples/gost94.cpp:cryptopro"
```

[Try it in Compiler Explorer](ce:gost94/cryptopro){ .md-button .try-it }

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/gost94.cpp:empty"
```

[Try it in Compiler Explorer](ce:gost94/empty){ .md-button .try-it }
