# bcrypt

`dataforge/hashes/bcrypt.hpp`: bcrypt, the password hash of OpenBSD. These are functions, not quarks: the result is the
string `$2b$<cost>$<salt><hash>`, 60 characters.

- `bcrypt_hash(password, salt, cost)` makes the string with a salt of 16 bytes;
- `bcrypt_hash(password, cost, version, pubkey_random{})` makes it with a random salt;
- `bcrypt_verify(password, string)` tells whether the password is the string's;
- `bcrypt_parse(string)` gives the version, the cost, the salt and the hash.

The cost is 4 to 31, and each step doubles the time; a progress callback as the last argument may cancel a long run.
Only the first 72 bytes of a password count. Wrong parameters throw `std::invalid_argument`.


```cpp
--8<-- "tests/algorithm_examples/bcrypt.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/bcrypt.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [bcrypt reference](https://apps.otok-dev.com/hex/algorithms/en/bcrypt.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## The string of a password {#hash}

```cpp
--8<-- "tests/algorithm_examples/bcrypt.cpp:hash"
```

[Try it in Compiler Explorer](ce:bcrypt/hash){ .md-button .try-it }

The version is `bcrypt_version::v2b` unless another is given. `bcrypt_hash(password, cost, version, pubkey_random{})`
takes a random salt: use that for real passwords.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bcrypt.html#example-hash): the string opens
there in a new tab.

## Checking a password {#verify}

```cpp
--8<-- "tests/algorithm_examples/bcrypt.cpp:verify"
```

[Try it in Compiler Explorer](ce:bcrypt/verify){ .md-button .try-it }

The string of PHP's manual. The hashes are compared in constant time.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bcrypt.html#example-verify), where a message
tells the outcome.

## The password as a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/bcrypt.cpp:part"
```

[Try it in Compiler Explorer](ce:bcrypt/part){ .md-button .try-it }

Only the bytes given count: a line break after the password would make it another one.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bcrypt.html#example-part): a selection of
the file.

## What is in a string {#parse}

```cpp
--8<-- "tests/algorithm_examples/bcrypt.cpp:parse"
```

[Try it in Compiler Explorer](ce:bcrypt/parse){ .md-button .try-it }

A malformed string throws `std::invalid_argument`.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bcrypt.html#example-parse), which shows all four
parts.

## A password longer than 72 bytes {#long}

```cpp
--8<-- "tests/algorithm_examples/bcrypt.cpp:long"
```

[Try it in Compiler Explorer](ce:bcrypt/long){ .md-button .try-it }

A test vector of crypt_blowfish: bcrypt takes the first 72 bytes of a password.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bcrypt.html#example-long).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/bcrypt.cpp:empty"
```

[Try it in Compiler Explorer](ce:bcrypt/empty){ .md-button .try-it }

The string of an empty password.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bcrypt.html#example-empty): the run without
a selection.
