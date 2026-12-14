# crypto

The `crypto` namespace hashes data and files, signs and checks messages with HMAC, compares secrets safely, and makes
random bytes, tokens and UUIDs. Base64 is a bytes method, [`b.base64()`](strings.md#bytesbase64), read back with
[`bytes.frombase64()`](builtins.md#bytesfrombase64).

Data is a string or bytes everywhere: a string counts as its UTF-8 bytes, so `crypto.sha256("é")` and
`crypto.sha256(b"\xc3\xa9")` are the same. Digests are lower-case hex strings, the form `sha256sum` prints and vendors
publish; `binary=true` gives the raw bytes instead, for chaining HMACs or for base64.

`algo` is one of `"md5"`, `"sha1"`, `"sha224"`, `"sha256"`, `"sha384"` and `"sha512"`. MD5 and SHA-1 are broken for
security: use them only to match a checksum someone else publishes, or a protocol that needs them.

Secrets passed in as strings or bytes stay in memory until they're collected, like any other value: SABF can't wipe
them. The copies made inside the crypto functions are wiped before they return.

Signatures are written as in [Built-in functions](builtins.md): `name=value` can also be given by name.

## Hashes

### crypto.sha256

`crypto.sha256(data, binary=false)`

The SHA-256 digest of data. `crypto.sha224`, `crypto.sha384` and `crypto.sha512` work the same way.

```sabf
print(crypto.sha256("abc"))
print(crypto.sha256(b"abc", binary=true).hex() == crypto.sha256("abc"))
```

```output
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
true
```

### crypto.sha224

`crypto.sha224(data, binary=false)`

The SHA-224 digest of data.

```sabf
print(crypto.sha224("abc"))
```

```output
23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7
```

### crypto.sha384

`crypto.sha384(data, binary=false)`

The SHA-384 digest of data.

```sabf
print(crypto.sha384("abc")[:32])
```

```output
cb00753f45a35e8bb5a03d699ac65007
```

### crypto.sha512

`crypto.sha512(data, binary=false)`

The SHA-512 digest of data.

```sabf
print(len(crypto.sha512("abc")), len(crypto.sha512("abc", binary=true)))
```

```output
128 64
```

### crypto.sha1

`crypto.sha1(data, binary=false)`

The SHA-1 digest of data. Not for security: for checksums, git object ids and protocols that need it (TOTP).

```sabf
print(crypto.sha1("blob 6\x00hello\n"))  # what `git hash-object` gives a file holding "hello"
```

```output
ce013625030ba8dba906f756967f9e9ca394464a
```

### crypto.md5

`crypto.md5(data, binary=false)`

The MD5 digest of data. Not for security: for matching an `.md5` checksum file.

```sabf
print(crypto.md5(""))
```

```output
d41d8cd98f00b204e9800998ecf8427e
```

### crypto.hash_file

`crypto.hash_file(path, algo="sha256", binary=false)`

The digest of a file's contents, the same as `sha256sum` (or `md5sum`, `sha512sum` ...) prints. The file is read a
piece at a time, so a 4 GB image doesn't need 4 GB of memory. Reading it needs the same permission as
[`fs.read`](fs.md#fsread) (`--allow-read`). A missing file is a FileNotFoundError, a directory an IsADirectoryError.

```sabf
fs.write("release.tar.gz", "pretend this is a tarball\n")
expected = run("sha256sum", "release.tar.gz").out.split()[0]
if crypto.hash_file("release.tar.gz") != expected:
    raise ValueError("release.tar.gz: checksum mismatch")
print(crypto.hash_file("release.tar.gz", "md5") == run("md5sum", "release.tar.gz").out.split()[0])
```

```output
true
```

## Signing and comparing

### crypto.hmac

`crypto.hmac(key, data, algo="sha256", binary=false)`

The HMAC ([RFC 2104](https://www.rfc-editor.org/rfc/rfc2104)) of data under key: what webhooks sign their payloads
with, and the building block of request signing schemes. key and data are strings or bytes.

Check a GitHub webhook's `X-Hub-Signature-256` header, comparing with [`crypto.equal`](#cryptoequal):

```sabf
secret = "It's a Secret to Everybody"
body = "Hello, World!"
header = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
print(crypto.equal(header, "sha256=" + crypto.hmac(secret, body)))
```

```output
true
```

With `binary=true`, one HMAC's result is the next one's key, as AWS Signature Version 4 derives its signing key:

```sabf
k = crypto.hmac("AWS4wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20150830", binary=true)
for part in ["us-east-1", "iam", "aws4_request"]:
    k = crypto.hmac(k, part, binary=true)
print(k.hex())
```

```output
c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9
```

### crypto.equal

`crypto.equal(a, b)`

Whether two strings, or two bytes, are the same, taking as long wherever they differ. Use it to check a token, a
password or a signature that someone sent: `==` stops at the first difference, and how long it takes tells an
attacker how much of a guess was right. Strings of different lengths are simply not equal (the length isn't
hidden). A string and bytes are a TypeError: encode or decode one first.

```sabf
expected = "f2b9c3d5e0a14c7b"
print(crypto.equal(expected, "f2b9c3d5e0a14c7b"), crypto.equal(expected, "f2b9c3d5e0a14c7a"))
```

```output
true false
```

## Random values

All of them come from the kernel's random number generator (`getrandom()`), which is safe for keys and passwords.
Early in boot, before the kernel's generator is ready, they wait until it is. If the kernel can't give random
numbers at all (a seccomp filter that blocks `getrandom`), it's an OSError, never a weaker source.

### crypto.random_bytes

`crypto.random_bytes(n)`

n random bytes, from 0 to 1 MB (1048576). Other sizes are a ValueError.

```sabf
key = crypto.random_bytes(32)
print(type(key), len(key))
```

```output
bytes 32
```

### crypto.token

`crypto.token(n=32)`

A random string made of n random bytes, as URL-safe base64 without padding (letters, digits, `-` and `_`): 32 bytes
give 43 characters. The same as Python's `secrets.token_urlsafe(n)`. For API keys, session ids, one-time links and
generated passwords.

```sabf
password = crypto.token(18)
print(len(password), re.fullmatch(r"[A-Za-z0-9_-]+", password) != nil)
```

```output
24 true
```

### crypto.uuid4

`crypto.uuid4()`

A random UUID (version 4), as a string such as `"9f1c2b3a-5d6e-4f70-8a9b-0c1d2e3f4a5b"`, the same form as Python's
`str(uuid.uuid4())`.

```sabf
u = crypto.uuid4()
print(len(u), u[14], u != crypto.uuid4())
```

```output
36 4 true
```
