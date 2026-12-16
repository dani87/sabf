# crypto

The `crypto` namespace hashes data, files and passwords, signs and checks messages with HMAC, compares secrets
safely, makes random bytes, tokens and UUIDs, and encrypts data and files in the age format. Base64 is a bytes method,
[`b.base64()`](strings.md#bytesbase64), read back with [`bytes.frombase64()`](builtins.md#bytesfrombase64).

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

n random bytes, from 0 to 1 MB (1048576). Other sizes are a ValueError, and `nil` is a TypeError, so a missing
setting can't become an empty key.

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

## Passwords

Password hashes in the crypt(3) form that `/etc/shadow`, htpasswd files and most applications keep: one string with
the scheme, the cost, a random salt and the hash, such as `$2b$12$` followed by 53 more characters. Hashing is slow on
purpose, so that whoever steals the hashes can only try a few guesses a second on each core.

### crypto.password_hash

`crypto.password_hash(password, scheme="bcrypt", cost=nil)`

A hash string for password (a string or bytes), with a new random salt each time: the same password gives a
different string every call. Keep the string, and check a password against it with
[`crypto.password_verify`](#cryptopassword_verify).

| scheme | gives | cost | read by |
|---|---|---|---|
| `"bcrypt"` | `$2b$12$...` | 4 to 31 (2^cost rounds), default 12 | htpasswd files for nginx and Apache, web apps |
| `"sha512crypt"` | `$6$rounds=656000$...` | rounds, 1000 to 999,999,999, default 656,000 | `/etc/shadow` on any Linux |

At the default costs either takes about a quarter of a second on a current x86 core. Each step of bcrypt's cost
doubles its time; sha512crypt's time grows with its rounds, and at the standard 5000 the string leaves `rounds=` out.
`usermod -p`, `chpasswd -e` and `openssl passwd -6` take and make sha512crypt hashes.

bcrypt reads only the first 72 bytes of a password, so a longer one is a ValueError instead of being cut without a
word. A password with a NUL byte, or longer than 511 bytes, is a ValueError for both schemes, as it is for the
system's `crypt()`.

```sabf
line = "deploy:" + crypto.password_hash("s3cret")  # a line for an htpasswd file
print(line[:14], len(line))
h = crypto.password_hash("s3cret", scheme="sha512crypt")  # for usermod -p or chpasswd -e
print(h[:17])
```

```output
deploy:$2b$12$ 67
$6$rounds=656000$
```

### crypto.password_verify

`crypto.password_verify(password, hash)`

Whether password gives hash. It reads the scheme, cost and salt from the hash: bcrypt (`$2b$`, and `$2a$` and
`$2y$`, which hash the same; `htpasswd -B` writes `$2y$`), sha512crypt (`$6$`) and sha256crypt (`$5$`). The final
comparison takes as long wherever the hashes differ. One exception: for some passwords containing the byte `0xff`,
a `$2a$` hash from a system using crypt_blowfish (libxcrypt, Ruby's bcrypt gem) doesn't verify here, as SABF hashes
`$2a$` the way OpenBSD does. It fails closed, and a string password can't hold that byte, only a bytes one.

A hash it can't read is a ValueError. That includes yescrypt (`$y$`), which Debian, Ubuntu and Fedora write to
`/etc/shadow` by default today, and a locked account's `!` or `*`. The message names what's wrong but never shows the
hash. A password no hash can come from, one with a NUL byte or longer than 511 bytes, is simply false: the password
usually comes from a client, and a client shouldn't be able to make a check fail with an error. A bcrypt hash is
checked against the first 72 bytes of the password, as every bcrypt does.

Both functions stop with a TimeoutError when a [`serve.auth`](serve.md) hook's time limit runs out, however high the
cost.

```sabf
users = {"alice": crypto.password_hash("s3cret", cost=10)}

def allowed(header):  # a request's Authorization header
    if not header.startswith("Basic "):
        return false
    user, _, password = bytes.frombase64(header[6:]).decode().partition(":")
    return user in users and crypto.password_verify(password, users[user])

print(allowed("Basic " + b"alice:s3cret".base64()), allowed("Basic " + b"alice:guess".base64()))
```

```output
true false
```

## Encryption

Encrypted data and files in the [age](https://age-encryption.org) format (`age-encryption.org/v1`). The `age` and
`rage` tools and the age libraries for Go, Rust, Python and others read what these functions write, and these
functions read what they write. Data is encrypted either to recipients, public keys of the form `age1...` whose
identities (secret keys, `AGE-SECRET-KEY-1...`) can decrypt it, or to a passphrase. The payload is encrypted with
ChaCha20-Poly1305 in 64 KiB chunks. Any change to the data, or data cut short, is a ValueError, and no part of the
plaintext comes back.

Keys are X25519 keys, as `age-keygen` makes them. Post-quantum keys (`age1pq1...`), SSH keys and plugin keys
(`age1yubikey1...` and other `age1...1...` forms) are a ValueError that names the kind of key.

### crypto.age_keygen

`crypto.age_keygen()`

A new key pair, as a dict: `identity` is the secret key, `recipient` the public key to encrypt to. Keep the identity
as secret as a password. A file in `age-keygen`'s form, with the public key in a comment, works with `age -i` and
with [`crypto.decrypt`](#cryptodecrypt).

```sabf
key = crypto.age_keygen()
print(key["identity"][:16], len(key["identity"]), key["recipient"][:4], len(key["recipient"]))
fs.write("key.txt", "# public key: " + key["recipient"] + "\n" + key["identity"] + "\n", mode=0o600)
```

```output
AGE-SECRET-KEY-1 74 age1 62
```

### crypto.encrypt

`crypto.encrypt(data, recipients=nil, passphrase=nil, armor=false)`

The data (a string or bytes) encrypted, as bytes. Give exactly one of the two keyword arguments:

- `recipients`: one `age1...` string or a list of up to 1024. Anyone with the identity of any of them can decrypt.
- `passphrase`: a string or bytes. The key is derived from it with scrypt at a work factor of 2^18, as `age -p` does,
  which takes about a second and 256 MiB of memory each way. Under a
  [memory limit](../embedding.md#sabf_set_memory_limit) that memory counts: a limit that can't hold it is a
  MemoryError.

`armor=true` returns a string instead: the same file in PEM-style base64 between `-----BEGIN AGE ENCRYPTED
FILE-----` and `-----END AGE ENCRYPTED FILE-----` lines, for a config file, a ticket or a terminal. Each call uses a
new random file key, so encrypting the same data twice gives different results. The result is the data plus about
200 bytes, and 16 more per 64 KiB.

```sabf
backup_key = crypto.age_keygen()
secret = crypto.encrypt("db_password = hunter2\n", recipients=backup_key["recipient"], armor=true)
print(secret.split("\n")[0])
print(crypto.decrypt(secret, identities=backup_key["identity"]).decode(), end="")
```

```output
-----BEGIN AGE ENCRYPTED FILE-----
db_password = hunter2
```

### crypto.decrypt

`crypto.decrypt(data, identities=nil, passphrase=nil)`

The plaintext of an age file (bytes, or a string), as bytes. Armored data is recognized, with whitespace before and
after it. Give exactly one of:

- `identities`: one string or a list. Each string is either an identity or the text of an identities file, as
  `age-keygen` writes it: one identity per line, with empty lines and lines starting with `#` left out. So
  `identities=fs.read("key.txt")` works.
- `passphrase`: for data encrypted with one. scrypt work factors above 2^22 (4 GiB of memory) are a ValueError, as in
  `age`; under a memory limit, the memory a work factor needs counts against it.

Every failure is a ValueError, whose message says which it is:

- none of the identities fits;
- the passphrase is wrong;
- the data is for a passphrase and identities were given, or the reverse;
- the header or the payload was changed or cut short;
- the data isn't an age file at all.

The message never shows a key. Both functions stop with a TimeoutError when a [`serve.auth`](serve.md) hook's time
limit runs out, in scrypt as well as between recipients and chunks.

```sabf
ops = crypto.age_keygen()
oncall = crypto.age_keygen()
c = crypto.encrypt("rotate the TLS key", recipients=[ops["recipient"], oncall["recipient"]])
print(crypto.decrypt(c, identities=oncall["identity"]))
other = crypto.age_keygen()
try:
    crypto.decrypt(c, identities=other["identity"])
except ValueError as e:
    print(e)
```

```output
b"rotate the TLS key"
crypto.decrypt() none of the identities can decrypt it (its recipient stanzas: X25519)
```

### crypto.encrypt_file

`crypto.encrypt_file(src, dst, recipients=nil, passphrase=nil, armor=false, mode=nil)`

Encrypts the file src into dst, as [`crypto.encrypt`](#cryptoencrypt) would, and returns `nil`. It reads and writes
64 KiB at a time, so a file of any size needs little memory. dst is written as [`fs.write`](fs.md#fswrite) writes: to
a new file beside it that's renamed over it at the end, so a failure leaves dst as it was. An existing dst keeps its
permission bits, a new one gets `0o666` minus the umask; `mode` sets them.

It needs `--allow-read` for src and `--allow-write` for dst. Under `--dry-run` it's recorded and nothing is read or
written; `--audit` records it with both paths.

```sabf
fs.write("app.db", "pretend this is a database\n")
key = crypto.age_keygen()
crypto.encrypt_file("app.db", "app.db.age", recipients=key["recipient"])
print(fs.read_bytes("app.db.age")[:22])
```

```output
b"age-encryption.org/v1\n"
```

### crypto.decrypt_file

`crypto.decrypt_file(src, dst, identities=nil, passphrase=nil, mode=nil)`

Decrypts the age file src into dst, as [`crypto.decrypt`](#cryptodecrypt) would, and returns `nil`. It reads 64 KiB
at a time; an armored file is read whole, and counts against a memory limit as [`fs.read`](fs.md#fsread) does. As
in `encrypt_file`, dst is replaced only at the end. Every chunk is
checked before that, so a file that was changed or cut short leaves no plaintext behind, not even part of it. A new
dst gets `0o600`, since what's in it was secret, unless `mode` says otherwise; an existing one keeps its bits.
Permissions, `--dry-run` and `--audit` work as for `encrypt_file`.

```sabf
key = crypto.age_keygen()
fs.write("key.txt", key["identity"] + "\n", mode=0o600)
fs.write("notes.txt", "the vault code is 4711\n")
crypto.encrypt_file("notes.txt", "notes.txt.age", recipients=key["recipient"])
crypto.decrypt_file("notes.txt.age", "notes.out", identities=fs.read("key.txt"))
print(repr(fs.read("notes.out")), oct(fs.stat("notes.out").mode))
```

```output
"the vault code is 4711\n" 0o600
```
