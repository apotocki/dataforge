# Argon2

`dataforge/hashes/argon2.hpp`: Argon2 of RFC 9106 (version 1.3), a memory-hard key from a password:
`argon2id(salt, passes, memory_kib, lanes, size)`, `argon2i(...)` and `argon2d(...)`. The memory is in KiB, at least 8
per lane; the salt is at least 8 bytes, the key at least 4. The secret K and the associated data X may follow the size.
The lanes are computed one after another. Wrong parameters throw `std::invalid_argument`; `argon2_version::v10` as the
first argument gives the old version 1.0.

The quark takes the password as bytes (`int8`) and gives the key when the iterator is finished; `| base16l` turns it into
hex digits, and without it the bytes themselves come out: the raw key, not the `$argon2id$...` string. The function
`argon2id(password, salt, passes, memory_kib, lanes, size)` returns a `std::vector<unsigned char>`. Both take a progress
callback as the last argument: it may cancel a long derivation.


```cpp
--8<-- "tests/algorithm_examples/argon2.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/argon2.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Argon2 reference](https://apps.otok-dev.com/hex/algorithms/en/argon2.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A key from a password {#argon2id}

```cpp
--8<-- "tests/algorithm_examples/argon2.cpp:argon2id"
```

[Try it in Compiler Explorer](ce:argon2/argon2id){ .md-button .try-it }

The parameters RFC 9106 advises where 2 GiB of memory is too much.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/argon2.html#example-argon2id): the key opens
there in a new tab.

## The password as a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/argon2.cpp:part"
```

[Try it in Compiler Explorer](ce:argon2/part){ .md-button .try-it }

Only the bytes pushed count; the password may come in several pushes.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/argon2.html#example-part): a selection of
the file.

## What the argon2 command prints {#command}

```cpp
--8<-- "tests/algorithm_examples/argon2.cpp:command"
```

[Try it in Compiler Explorer](ce:argon2/command){ .md-button .try-it }

The example of the reference implementation, `echo -n password | argon2 somesalt -t 2 -m 16 -p 4 -l 24`: Argon2i,
`-m 16` is 2^16 KiB.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/argon2.html#example-command).

## Checking a password against a stored string {#stored}

```cpp
--8<-- "tests/algorithm_examples/argon2.cpp:stored"
```

[Try it in Compiler Explorer](ce:argon2/stored){ .md-button .try-it }

The type, the version, m, t, p and the salt are read from the string. The parameters are OWASP's least for a site. A
program that checks its users' passwords compares in constant time.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/argon2.html#example-stored), where the keys are
compared as bytes.

## With a secret and associated data {#rfc9106}

```cpp
--8<-- "tests/algorithm_examples/argon2.cpp:rfc9106"
```

[Try it in Compiler Explorer](ce:argon2/rfc9106){ .md-button .try-it }

The Argon2id vector of RFC 9106: K and X follow the size.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/argon2.html#example-rfc9106).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/argon2.cpp:empty"
```

[Try it in Compiler Explorer](ce:argon2/empty){ .md-button .try-it }

The key of an empty password; the salt still needs its 8 bytes.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/argon2.html#example-empty): the run without
a selection.
