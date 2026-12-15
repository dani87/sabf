# age test vectors

These files come from the Community Cryptography Test Vectors project, [C2SP/CCTV](https://github.com/C2SP/CCTV),
directory `age/testdata`, commit `b88c4b206254ac543df240097e0f1fcc6a664821`. They are under the 0BSD, CC0 1.0 or
Unlicense license, at our choice (CCTV's `age/README.md`), and are copied here unchanged.

Only 108 of the 147 vectors are here. The ones left out are:

- the 22 zlib-compressed vectors (`compressed: zlib`), which SABF can't read without zlib;
- the post-quantum (hybrid) vectors, because SABF doesn't support those keys.

`tools/age_cctv.py` runs the whole set from a CCTV checkout.

Each file holds `key: value` lines, then an empty line, then the age file. `test/crypto_age_vectors.sab` decrypts each
one. A vector marked `expect: success` must decrypt to data whose SHA-256 is `payload`. Every other vector must raise
a ValueError.
