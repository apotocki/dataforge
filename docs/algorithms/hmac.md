# HMAC

`dataforge/hashes/hmac.hpp`: HMAC of RFC 2104 and FIPS 198-1 over a hash given by its quark, `hmac(sha256, key)` -
any hash of dataforge but MD6 and the XOFs (SHAKE); include the hash's header too. The key may be of any length (a
string, a span of bytes); one longer than the hash's block is hashed first. The tag has the hash's size.

A MAC quark takes bytes (`int8`) and gives the tag when the iterator is finished; `| base16l` turns it into hex digits
in lower case (`base16u`: upper case), and without it the bytes themselves come out.

```cpp
--8<-- "tests/algorithm_examples/hmac.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/hmac.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [HMAC reference](https://apps.otok-dev.com/hex/algorithms/en/hmac.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## The example of RFC 4231 {#jefe}

```cpp
--8<-- "tests/algorithm_examples/hmac.cpp:jefe"
```

[Try it in Compiler Explorer](ce:hmac/jefe){ .md-button .try-it }

Test case 2 of RFC 4231, HMAC-SHA256 with the key `Jefe`.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hmac.html#example-jefe): the tag opens
there in a new tab, its 32 bytes `5B DC C1 46 …`.

## A key of bytes {#hithere}

```cpp
--8<-- "tests/algorithm_examples/hmac.cpp:hithere"
```

[Try it in Compiler Explorer](ce:hmac/hithere){ .md-button .try-it }

Test case 1 of RFC 4231: a key of 20 bytes `0x0b`.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hmac.html#example-hithere).

## The tag of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/hmac.cpp:part"
```

[Try it in Compiler Explorer](ce:hmac/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hmac.html#example-part): a selection of
the file.

## HMAC-SHA512 {#sha512}

```cpp
--8<-- "tests/algorithm_examples/hmac.cpp:sha512"
```

[Try it in Compiler Explorer](ce:hmac/sha512){ .md-button .try-it }

The same test case with SHA-512: a 64-byte tag.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hmac.html#example-sha512).

## HMAC-MD5 {#md5}

```cpp
--8<-- "tests/algorithm_examples/hmac.cpp:md5"
```

[Try it in Compiler Explorer](ce:hmac/md5){ .md-button .try-it }

Test case 2 of RFC 2202: HMAC-MD5, still found in old protocols.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hmac.html#example-md5).

## A key longer than the block {#longkey}

```cpp
--8<-- "tests/algorithm_examples/hmac.cpp:longkey"
```

[Try it in Compiler Explorer](ce:hmac/longkey){ .md-button .try-it }

Test case 6 of RFC 4231: a key longer than the block is hashed first.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hmac.html#example-longkey).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/hmac.cpp:empty"
```

[Try it in Compiler Explorer](ce:hmac/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the tag of an empty message still depends on the key.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hmac.html#example-empty): the run without
a selection.
