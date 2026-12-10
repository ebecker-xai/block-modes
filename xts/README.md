# RustCrypto: XTS

[![crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
[![Build Status][build-image]][build-link]
![Apache2/MIT licensed][license-image]
![Rust Version][rustc-image]
[![Project Chat][chat-image]][chat-link]

Generic implementation of the [XTS] (IEEE 1619 / NIST SP 800-38E) block cipher
mode of operation for 128-bit block ciphers.

## ⚠️ Security Warning: [Hazmat!][hazmat-link]

XTS does not provide ciphertext authentication. Use an [AEAD][RustCrypto/AEADs]
unless you specifically need length-preserving, tweakable sector encryption.

## Example

```rust
use aes::Aes128;
use hex_literal::hex;
use xts::{KeyInit, Xts};

let key = [0x00u8; 32];
let cipher = Xts::<Aes128>::new(&key.into());

let mut sector = [0x00u8; 32];
cipher.encrypt_sector([0u8; 16], &mut sector).unwrap();
assert_eq!(
    sector,
    hex!("917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e"),
);

cipher.decrypt_sector([0u8; 16], &mut sector).unwrap();
assert_eq!(sector, [0x00u8; 32]);
```

For multi-sector buffers (such as disk images or snapshots), use `encrypt_area`
and `decrypt_area` to batch tweak encryption and stay inside the underlying
block cipher's SIMD backend across sectors:

```rust
use aes::Aes256;
use xts::{KeyInit, Xts};

let key = [0x42u8; 64];
let cipher = Xts::<Aes256>::new(&key.into());

let mut area = [0u8; 4096 * 4];
cipher.encrypt_area(4096, 0, &mut area).unwrap();
cipher.decrypt_area(4096, 0, &mut area).unwrap();
assert_eq!(area, [0u8; 4096 * 4]);
```

## License

Licensed under either of:

 * [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0)
 * [MIT license](http://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

[//]: # (badges)

[crate-image]: https://img.shields.io/crates/v/xts.svg?logo=rust
[crate-link]: https://crates.io/crates/xts
[docs-image]: https://docs.rs/xts/badge.svg
[docs-link]: https://docs.rs/xts/
[license-image]: https://img.shields.io/badge/license-Apache2.0/MIT-blue.svg
[rustc-image]: https://img.shields.io/badge/rustc-1.85+-blue.svg
[chat-image]: https://img.shields.io/badge/zulip-join_chat-blue.svg
[chat-link]: https://rustcrypto.zulipchat.com/#narrow/stream/308460-block-modes
[build-image]: https://github.com/RustCrypto/block-modes/actions/workflows/xts.yml/badge.svg
[build-link]: https://github.com/RustCrypto/block-modes/actions/workflows/xts.yml
[hazmat-link]: https://github.com/RustCrypto/meta/blob/master/HAZMAT.md

[//]: # (links)

[XTS]: https://en.wikipedia.org/wiki/Disk_encryption_theory#XTS
[RustCrypto/AEADs]: https://github.com/RustCrypto/AEADs
