//! AES-XTS integration tests.

use aes::{Aes128, Aes256};
use hex_literal::hex;
use xts::{Error, KeyInit, Xts};

#[test]
fn ieee_1619_vec1_aes128() {
    let key = [0u8; 32];
    let tweak = [0u8; 16];
    let pt = [0u8; 32];
    let expected = hex!("917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e");

    let xts = Xts::<Aes128>::new(&key.into());
    let mut buf = pt;
    xts.encrypt_sector(tweak, &mut buf).expect("encrypt failed");
    assert_eq!(buf, expected);

    xts.decrypt_sector(tweak, &mut buf).expect("decrypt failed");
    assert_eq!(buf, pt);
}

#[test]
fn ieee_1619_vec2_aes128() {
    let key = hex!(
        "11111111111111111111111111111111"
        "22222222222222222222222222222222"
    );
    let tweak = 0x0033_3333_3333_u128.to_le_bytes();
    let pt = [0x44u8; 32];
    let expected = hex!("c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0");

    let xts = Xts::<Aes128>::new(&key.into());
    let mut ct = [0u8; 32];
    xts.encrypt_sector_b2b(tweak, &pt, &mut ct)
        .expect("encrypt_b2b failed");
    assert_eq!(ct, expected);

    let mut rt = [0u8; 32];
    xts.decrypt_sector_b2b(tweak, &ct, &mut rt)
        .expect("decrypt_b2b failed");
    assert_eq!(rt, pt);
}

#[test]
fn ieee_1619_vec10_aes256_512b() {
    let key = hex!(
        "2718281828459045235360287471352662497757247093699959574966967627"
        "3141592653589793238462643383279502884197169399375105820974944592"
    );
    let tweak = 0xffu128.to_le_bytes();
    let mut pt = [0u8; 512];
    for (i, b) in pt.iter_mut().enumerate() {
        *b = u8::try_from(i & 0xff).expect("masked to u8");
    }
    let expected = hex!(
        "1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b"
        "5d31e276f8fe4a8d66b317f9ac683f44680a86ac35adfc3345befecb4bb188fd"
        "5776926c49a3095eb108fd1098baec70aaa66999a72a82f27d848b21d4a741b0"
        "c5cd4d5fff9dac89aeba122961d03a757123e9870f8acf1000020887891429ca"
        "2a3e7a7d7df7b10355165c8b9a6d0a7de8b062c4500dc4cd120c0f7418dae3d0"
        "b5781c34803fa75421c790dfe1de1834f280d7667b327f6c8cd7557e12ac3a0f"
        "93ec05c52e0493ef31a12d3d9260f79a289d6a379bc70c50841473d1a8cc81ec"
        "583e9645e07b8d9670655ba5bbcfecc6dc3966380ad8fecb17b6ba02469a020a"
        "84e18e8f84252070c13e9f1f289be54fbc481457778f616015e1327a02b140f1"
        "505eb309326d68378f8374595c849d84f4c333ec4423885143cb47bd71c5edae"
        "9be69a2ffeceb1bec9de244fbe15992b11b77c040f12bd8f6a975a44a0f90c29"
        "a9abc3d4d893927284c58754cce294529f8614dcd2aba991925fedc4ae74ffac"
        "6e333b93eb4aff0479da9a410e4450e0dd7ae4c6e2910900575da401fc07059f"
        "645e8b7e9bfdef33943054ff84011493c27b3429eaedb4ed5376441a77ed4385"
        "1ad77f16f541dfd269d50d6a5f14fb0aab1cbb4c1550be97f7ab4066193c4caa"
        "773dad38014bd2092fa755c824bb5e54c4f36ffda9fcea70b9c6e693e148c151"
    );

    let xts = Xts::<Aes256>::new(&key.into());
    let mut buf = pt;
    xts.encrypt_sector(tweak, &mut buf).expect("encrypt failed");
    assert_eq!(buf, expected);

    xts.decrypt_sector(tweak, &mut buf).expect("decrypt failed");
    assert_eq!(buf, pt);
}

#[test]
fn ieee_1619_cts_vectors_15_to_18() {
    let key = hex!(
        "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0"
        "bfbebdbcbbbab9b8b7b6b5b4b3b2b1b0"
    );
    let xts = Xts::<Aes128>::new(&key.into());

    let cases: [([u8; 16], &[u8], &[u8]); 4] = [
        (
            0x0012_3456_789a_u128.to_le_bytes(),
            &hex!("000102030405060708090a0b0c0d0e0f10"),
            &hex!("6c1625db4671522d3d7599601de7ca09ed"),
        ),
        (
            0x0012_3456_789a_u128.to_le_bytes(),
            &hex!("000102030405060708090a0b0c0d0e0f1011"),
            &hex!("d069444b7a7e0cab09e24447d24deb1fedbf"),
        ),
        (
            0x0012_3456_789a_u128.to_le_bytes(),
            &hex!("000102030405060708090a0b0c0d0e0f101112"),
            &hex!("e5df1351c0544ba1350b3363cd8ef4beedbf9d"),
        ),
        (
            hex!("123456789a0000000000000000000000"),
            &hex!("000102030405060708090a0b0c0d0e0f10111213"),
            &hex!("a8ba0048d75084603eb8423a09b7bf7595c871f6"),
        ),
    ];

    for (tweak, pt, expected_ct) in cases {
        let mut buf = pt.to_vec();
        xts.encrypt_sector(tweak, &mut buf).expect("encrypt failed");
        assert_eq!(buf.as_slice(), expected_ct);

        xts.decrypt_sector(tweak, &mut buf).expect("decrypt failed");
        assert_eq!(buf.as_slice(), pt);

        let mut ct_b2b = vec![0u8; pt.len()];
        xts.encrypt_sector_b2b(tweak, pt, &mut ct_b2b)
            .expect("encrypt_b2b failed");
        assert_eq!(ct_b2b.as_slice(), expected_ct);

        let mut rt_b2b = vec![0u8; pt.len()];
        xts.decrypt_sector_b2b(tweak, &ct_b2b, &mut rt_b2b)
            .expect("decrypt_b2b failed");
        assert_eq!(rt_b2b.as_slice(), pt);
    }
}

#[test]
fn area_matches_sector_across_sizes_and_batches() {
    let key = [0x5au8; 64];
    let xts = Xts::<Aes256>::new(&key.into());
    let first_sector = 7u128;

    for (sector_size, num_sectors) in [(16, 4), (37, 70), (512, 8), (4096, 70)] {
        let orig: Vec<u8> = (0..(sector_size * num_sectors))
            .map(|i| u8::try_from((i * 31 + 17) & 0xff).expect("masked to u8"))
            .collect();

        let mut via_area = orig.clone();
        xts.encrypt_area(sector_size, first_sector, &mut via_area)
            .expect("encrypt_area failed");

        let mut via_sector = orig.clone();
        for (i, sector) in via_sector.chunks_exact_mut(sector_size).enumerate() {
            let tw = (first_sector + i as u128).to_le_bytes();
            xts.encrypt_sector(tw, sector)
                .expect("encrypt_sector failed");
        }
        assert_eq!(via_area, via_sector);

        xts.decrypt_area(sector_size, first_sector, &mut via_area)
            .expect("decrypt_area failed");
        assert_eq!(via_area, orig);
    }
}

#[test]
fn error_conditions() {
    let xts = Xts::<Aes128>::new(&[0u8; 32].into());

    let mut short = [0u8; 15];
    assert_eq!(
        xts.encrypt_sector([0u8; 16], &mut short),
        Err(Error::InputTooShort)
    );
    assert_eq!(
        xts.decrypt_sector([0u8; 16], &mut short),
        Err(Error::InputTooShort)
    );

    let mut out = [0u8; 32];
    assert_eq!(
        xts.encrypt_sector_b2b([0u8; 16], &[0u8; 16], &mut out),
        Err(Error::BufferLengthMismatch)
    );
    assert_eq!(
        xts.decrypt_sector_b2b([0u8; 16], &[0u8; 16], &mut out),
        Err(Error::BufferLengthMismatch)
    );

    let mut area = [0u8; 32];
    assert_eq!(
        xts.encrypt_area(15, 0, &mut area),
        Err(Error::InvalidSectorSize)
    );
    assert_eq!(
        xts.encrypt_area(24, 0, &mut area),
        Err(Error::InvalidSectorSize)
    );
    assert_eq!(
        xts.decrypt_area(24, 0, &mut area),
        Err(Error::InvalidSectorSize)
    );

    let mut empty = [];
    assert_eq!(xts.encrypt_area(512, 0, &mut empty), Ok(()));
    assert_eq!(xts.decrypt_area(512, 0, &mut empty), Ok(()));
}
