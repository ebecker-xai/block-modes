#![no_std]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/media/6ee8e381/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/media/6ee8e381/logo.svg"
)]
#![cfg_attr(docsrs, feature(doc_cfg))]

pub use cipher;
pub use cipher::KeyInit;

use cipher::{
    BlockCipherDecBackend, BlockCipherDecClosure, BlockCipherDecrypt, BlockCipherEncBackend,
    BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser, Key, KeySizeUser, ParBlocks,
    array::{Array, ArraySize},
    consts::U16,
    inout::InOutBuf,
    typenum::{Sum, Unsigned},
};
use core::{fmt, ops::Add};

/// AES / IEEE 1619 block size in bytes.
const BLOCK_SIZE: usize = 16;

/// Number of sector tweaks encrypted together in `encrypt_area` / `decrypt_area`.
///
/// Chosen to match the widest current `ParBlocksSize` (`U64` for AVX-512 VAES)
/// while keeping the stack buffer to 1 KiB.
const TWEAK_BATCH: usize = 64;

/// Errors returned by XTS operations.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Error {
    /// Input buffer is shorter than one 16-byte block.
    InputTooShort,
    /// `sector_size` is smaller than 16 bytes, or the buffer length is not a
    /// multiple of `sector_size`.
    InvalidSectorSize,
    /// Input and output buffers have different lengths.
    BufferLengthMismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooShort => f.write_str("XTS input must be at least 16 bytes"),
            Self::InvalidSectorSize => {
                f.write_str("sector size must be >= 16 and evenly divide the buffer length")
            }
            Self::BufferLengthMismatch => f.write_str("input and output buffer lengths differ"),
        }
    }
}

impl core::error::Error for Error {}

/// XTS (IEEE 1619 / NIST SP 800-38E) block cipher mode for 128-bit block ciphers.
#[derive(Clone, Debug)]
pub struct Xts<C> {
    data_cipher: C,
    tweak_cipher: C,
}

impl<C> Xts<C> {
    /// Construct an XTS instance from pre-initialized data and tweak ciphers.
    #[must_use]
    pub const fn from_ciphers(data_cipher: C, tweak_cipher: C) -> Self {
        Self {
            data_cipher,
            tweak_cipher,
        }
    }
}

impl<C> KeySizeUser for Xts<C>
where
    C: BlockSizeUser<BlockSize = U16> + KeySizeUser,
    C::KeySize: Add<C::KeySize>,
    Sum<C::KeySize, C::KeySize>: ArraySize,
{
    type KeySize = Sum<C::KeySize, C::KeySize>;
}

impl<C> KeyInit for Xts<C>
where
    C: BlockSizeUser<BlockSize = U16> + KeyInit,
    C::KeySize: Add<C::KeySize>,
    Sum<C::KeySize, C::KeySize>: ArraySize,
{
    /// Initialize XTS from a double-width key (`key_data || key_tweak`).
    fn new(key: &Key<Self>) -> Self {
        let (k1, k2) = key.split_at(C::key_size());
        let data_key = <&Key<C>>::try_from(k1).expect("key split matches C::KeySize");
        let tweak_key = <&Key<C>>::try_from(k2).expect("key split matches C::KeySize");
        Self {
            data_cipher: C::new(data_key),
            tweak_cipher: C::new(tweak_key),
        }
    }
}

#[cfg(feature = "zeroize")]
impl<C: cipher::zeroize::ZeroizeOnDrop> cipher::zeroize::ZeroizeOnDrop for Xts<C> {}

impl<C: BlockCipherEncrypt<BlockSize = U16>> Xts<C> {
    /// Encrypt a single sector in-place with the given 16-byte little-endian tweak.
    ///
    /// # Errors
    /// Returns [`Error::InputTooShort`] if `buf.len() < 16`.
    pub fn encrypt_sector(&self, tweak: [u8; BLOCK_SIZE], buf: &mut [u8]) -> Result<(), Error> {
        self.encrypt_sector_inout(tweak, buf.into())
    }

    /// Encrypt a single sector from `in_buf` into `out_buf`.
    ///
    /// # Errors
    /// Returns [`Error::BufferLengthMismatch`] if `in_buf.len() != out_buf.len()`,
    /// or [`Error::InputTooShort`] if the buffer is shorter than 16 bytes.
    pub fn encrypt_sector_b2b(
        &self,
        tweak: [u8; BLOCK_SIZE],
        in_buf: &[u8],
        out_buf: &mut [u8],
    ) -> Result<(), Error> {
        let buf = InOutBuf::new(in_buf, out_buf).map_err(|_| Error::BufferLengthMismatch)?;
        self.encrypt_sector_inout(tweak, buf)
    }

    /// Encrypt a single sector using an [`InOutBuf`].
    ///
    /// # Errors
    /// Returns [`Error::InputTooShort`] if `buf.len() < 16`.
    pub fn encrypt_sector_inout(
        &self,
        tweak: [u8; BLOCK_SIZE],
        buf: InOutBuf<'_, '_, u8>,
    ) -> Result<(), Error> {
        if buf.len() < BLOCK_SIZE {
            return Err(Error::InputTooShort);
        }
        let mut initial_tweak = Array::from(tweak);
        self.tweak_cipher.encrypt_block(&mut initial_tweak);
        self.data_cipher.encrypt_with_backend(SectorEncClosure {
            initial_tweak: u128::from_le_bytes(initial_tweak.0),
            buf,
        });
        Ok(())
    }

    /// Encrypt a contiguous multi-sector area in-place.
    ///
    /// Sector tweaks are sequential 128-bit little-endian integers starting at
    /// `first_sector_index`.
    ///
    /// # Errors
    /// Returns [`Error::InvalidSectorSize`] if `sector_size < 16` or
    /// `buf.len() % sector_size != 0`.
    pub fn encrypt_area(
        &self,
        sector_size: usize,
        first_sector_index: u128,
        buf: &mut [u8],
    ) -> Result<(), Error> {
        if sector_size < BLOCK_SIZE || buf.len() % sector_size != 0 {
            return Err(Error::InvalidSectorSize);
        }
        if buf.is_empty() {
            return Ok(());
        }

        let mut initial_tweaks = [Array::from([0u8; BLOCK_SIZE]); TWEAK_BATCH];
        let mut sector_index = first_sector_index;
        let batch_bytes = sector_size.saturating_mul(TWEAK_BATCH);

        for area_chunk in buf.chunks_mut(batch_bytes) {
            let n_sectors = area_chunk.len() / sector_size;
            for tw in &mut initial_tweaks[..n_sectors] {
                *tw = Array::from(sector_index.to_le_bytes());
                sector_index = sector_index.wrapping_add(1);
            }
            self.tweak_cipher
                .encrypt_blocks(&mut initial_tweaks[..n_sectors]);
            self.data_cipher.encrypt_with_backend(AreaEncClosure {
                sector_size,
                initial_tweaks: &initial_tweaks[..n_sectors],
                buf: area_chunk,
            });
        }

        Ok(())
    }
}

impl<C: BlockCipherEncrypt<BlockSize = U16> + BlockCipherDecrypt<BlockSize = U16>> Xts<C> {
    /// Decrypt a single sector in-place with the given 16-byte little-endian tweak.
    ///
    /// # Errors
    /// Returns [`Error::InputTooShort`] if `buf.len() < 16`.
    pub fn decrypt_sector(&self, tweak: [u8; BLOCK_SIZE], buf: &mut [u8]) -> Result<(), Error> {
        self.decrypt_sector_inout(tweak, buf.into())
    }

    /// Decrypt a single sector from `in_buf` into `out_buf`.
    ///
    /// # Errors
    /// Returns [`Error::BufferLengthMismatch`] if `in_buf.len() != out_buf.len()`,
    /// or [`Error::InputTooShort`] if the buffer is shorter than 16 bytes.
    pub fn decrypt_sector_b2b(
        &self,
        tweak: [u8; BLOCK_SIZE],
        in_buf: &[u8],
        out_buf: &mut [u8],
    ) -> Result<(), Error> {
        let buf = InOutBuf::new(in_buf, out_buf).map_err(|_| Error::BufferLengthMismatch)?;
        self.decrypt_sector_inout(tweak, buf)
    }

    /// Decrypt a single sector using an [`InOutBuf`].
    ///
    /// # Errors
    /// Returns [`Error::InputTooShort`] if `buf.len() < 16`.
    pub fn decrypt_sector_inout(
        &self,
        tweak: [u8; BLOCK_SIZE],
        buf: InOutBuf<'_, '_, u8>,
    ) -> Result<(), Error> {
        if buf.len() < BLOCK_SIZE {
            return Err(Error::InputTooShort);
        }
        let mut initial_tweak = Array::from(tweak);
        self.tweak_cipher.encrypt_block(&mut initial_tweak);
        self.data_cipher.decrypt_with_backend(SectorDecClosure {
            initial_tweak: u128::from_le_bytes(initial_tweak.0),
            buf,
        });
        Ok(())
    }

    /// Decrypt a contiguous multi-sector area in-place.
    ///
    /// Sector tweaks are sequential 128-bit little-endian integers starting at
    /// `first_sector_index`.
    ///
    /// # Errors
    /// Returns [`Error::InvalidSectorSize`] if `sector_size < 16` or
    /// `buf.len() % sector_size != 0`.
    pub fn decrypt_area(
        &self,
        sector_size: usize,
        first_sector_index: u128,
        buf: &mut [u8],
    ) -> Result<(), Error> {
        if sector_size < BLOCK_SIZE || buf.len() % sector_size != 0 {
            return Err(Error::InvalidSectorSize);
        }
        if buf.is_empty() {
            return Ok(());
        }

        let mut initial_tweaks = [Array::from([0u8; BLOCK_SIZE]); TWEAK_BATCH];
        let mut sector_index = first_sector_index;
        let batch_bytes = sector_size.saturating_mul(TWEAK_BATCH);

        for area_chunk in buf.chunks_mut(batch_bytes) {
            let n_sectors = area_chunk.len() / sector_size;
            for tw in &mut initial_tweaks[..n_sectors] {
                *tw = Array::from(sector_index.to_le_bytes());
                sector_index = sector_index.wrapping_add(1);
            }
            self.tweak_cipher
                .encrypt_blocks(&mut initial_tweaks[..n_sectors]);
            self.data_cipher.decrypt_with_backend(AreaDecClosure {
                sector_size,
                initial_tweaks: &initial_tweaks[..n_sectors],
                buf: area_chunk,
            });
        }

        Ok(())
    }
}

/// Constant-time multiplication by x in GF(2^128) modulo x^128 + x^7 + x^2 + x + 1.
#[inline(always)]
fn gf_mul(tweak: u128) -> u128 {
    let carry = (tweak >> 127).wrapping_neg() & 0x87;
    (tweak << 1) ^ carry
}

#[inline(always)]
fn xor_block(block: [u8; BLOCK_SIZE], tweak: u128) -> [u8; BLOCK_SIZE] {
    (u128::from_le_bytes(block) ^ tweak).to_le_bytes()
}

#[inline(always)]
fn encrypt_sector_with_backend<B: BlockCipherEncBackend<BlockSize = U16>>(
    backend: &B,
    mut tweak: u128,
    tweaks: &mut ParBlocks<B>,
    buf: InOutBuf<'_, '_, u8>,
) {
    let (mut blocks, tail) = buf.into_chunks::<U16>();

    {
        let mut cur = blocks.reborrow();
        if B::ParBlocksSize::USIZE > 1 {
            let (par_chunks, rem) = cur.into_chunks::<B::ParBlocksSize>();
            for mut chunk in par_chunks {
                let mut t = chunk.clone_in();
                for (b, tw) in t.iter_mut().zip(tweaks.iter_mut()) {
                    tw.0 = tweak.to_le_bytes();
                    b.0 = xor_block(b.0, tweak);
                    tweak = gf_mul(tweak);
                }
                backend.encrypt_par_blocks_inplace(&mut t);
                for (b, tw) in t.iter_mut().zip(tweaks.iter()) {
                    b.0 = xor_block(b.0, u128::from_le_bytes(tw.0));
                }
                *chunk.get_out() = t;
            }
            cur = rem;
        }

        for mut blk in cur {
            let mut x = Array::from(xor_block(blk.get_in().0, tweak));
            backend.encrypt_block_inplace(&mut x);
            blk.get_out().0 = xor_block(x.0, tweak);
            tweak = gf_mul(tweak);
        }
    }

    if !tail.is_empty() {
        let r = tail.len();
        let mut tail_in = [0u8; BLOCK_SIZE];
        tail_in[..r].copy_from_slice(tail.get_in());

        let last_block = blocks
            .get_out()
            .last_mut()
            .expect("buf.len() >= 16 guarantees at least one full block");
        let mut stolen = last_block.0;
        tail.into_out().copy_from_slice(&stolen[..r]);
        stolen[..r].copy_from_slice(&tail_in[..r]);

        let mut x = Array::from(xor_block(stolen, tweak));
        backend.encrypt_block_inplace(&mut x);
        last_block.0 = xor_block(x.0, tweak);
    }
}

#[inline(always)]
fn decrypt_sector_with_backend<B: BlockCipherDecBackend<BlockSize = U16>>(
    backend: &B,
    mut tweak: u128,
    tweaks: &mut ParBlocks<B>,
    mut buf: InOutBuf<'_, '_, u8>,
) {
    let total_len = buf.len();
    let rem_len = total_len % BLOCK_SIZE;
    let full_bytes = if rem_len == 0 {
        total_len
    } else {
        total_len - rem_len - BLOCK_SIZE
    };

    let (full_buf, mut cts_buf) = buf.reborrow().split_at(full_bytes);
    let (mut blocks, _) = full_buf.into_chunks::<U16>();

    if B::ParBlocksSize::USIZE > 1 {
        let (par_chunks, rem) = blocks.into_chunks::<B::ParBlocksSize>();
        for mut chunk in par_chunks {
            let mut t = chunk.clone_in();
            for (b, tw) in t.iter_mut().zip(tweaks.iter_mut()) {
                tw.0 = tweak.to_le_bytes();
                b.0 = xor_block(b.0, tweak);
                tweak = gf_mul(tweak);
            }
            backend.decrypt_par_blocks_inplace(&mut t);
            for (b, tw) in t.iter_mut().zip(tweaks.iter()) {
                b.0 = xor_block(b.0, u128::from_le_bytes(tw.0));
            }
            *chunk.get_out() = t;
        }
        blocks = rem;
    }

    for mut blk in blocks {
        let mut x = Array::from(xor_block(blk.get_in().0, tweak));
        backend.decrypt_block_inplace(&mut x);
        blk.get_out().0 = xor_block(x.0, tweak);
        tweak = gf_mul(tweak);
    }

    if rem_len != 0 {
        let t_prev = tweak;
        let t_last = gf_mul(t_prev);

        let mut c_penult = [0u8; BLOCK_SIZE];
        let mut c_tail = [0u8; BLOCK_SIZE];
        c_penult.copy_from_slice(&cts_buf.get_in()[..BLOCK_SIZE]);
        c_tail[..rem_len].copy_from_slice(&cts_buf.get_in()[BLOCK_SIZE..]);

        let mut pp = Array::from(xor_block(c_penult, t_last));
        backend.decrypt_block_inplace(&mut pp);
        let pp = xor_block(pp.0, t_last);

        let mut reconstructed = pp;
        reconstructed[..rem_len].copy_from_slice(&c_tail[..rem_len]);

        let mut p_penult = Array::from(xor_block(reconstructed, t_prev));
        backend.decrypt_block_inplace(&mut p_penult);
        let p_penult = xor_block(p_penult.0, t_prev);

        let out = cts_buf.get_out();
        out[..BLOCK_SIZE].copy_from_slice(&p_penult);
        out[BLOCK_SIZE..].copy_from_slice(&pp[..rem_len]);
    }
}

struct SectorEncClosure<'a> {
    initial_tweak: u128,
    buf: InOutBuf<'a, 'a, u8>,
}

impl BlockSizeUser for SectorEncClosure<'_> {
    type BlockSize = U16;
}

impl BlockCipherEncClosure for SectorEncClosure<'_> {
    #[inline(always)]
    fn call<B: BlockCipherEncBackend<BlockSize = U16>>(self, backend: &B) {
        let mut tweaks = ParBlocks::<B>::default();
        encrypt_sector_with_backend(backend, self.initial_tweak, &mut tweaks, self.buf);
    }
}

struct SectorDecClosure<'a> {
    initial_tweak: u128,
    buf: InOutBuf<'a, 'a, u8>,
}

impl BlockSizeUser for SectorDecClosure<'_> {
    type BlockSize = U16;
}

impl BlockCipherDecClosure for SectorDecClosure<'_> {
    #[inline(always)]
    fn call<B: BlockCipherDecBackend<BlockSize = U16>>(self, backend: &B) {
        let mut tweaks = ParBlocks::<B>::default();
        decrypt_sector_with_backend(backend, self.initial_tweak, &mut tweaks, self.buf);
    }
}

struct AreaEncClosure<'a> {
    sector_size: usize,
    initial_tweaks: &'a [Array<u8, U16>],
    buf: &'a mut [u8],
}

impl BlockSizeUser for AreaEncClosure<'_> {
    type BlockSize = U16;
}

impl BlockCipherEncClosure for AreaEncClosure<'_> {
    #[inline(always)]
    fn call<B: BlockCipherEncBackend<BlockSize = U16>>(self, backend: &B) {
        let mut tweaks = ParBlocks::<B>::default();
        for (init_tw, sector) in self
            .initial_tweaks
            .iter()
            .zip(self.buf.chunks_exact_mut(self.sector_size))
        {
            encrypt_sector_with_backend(
                backend,
                u128::from_le_bytes(init_tw.0),
                &mut tweaks,
                sector.into(),
            );
        }
    }
}

struct AreaDecClosure<'a> {
    sector_size: usize,
    initial_tweaks: &'a [Array<u8, U16>],
    buf: &'a mut [u8],
}

impl BlockSizeUser for AreaDecClosure<'_> {
    type BlockSize = U16;
}

impl BlockCipherDecClosure for AreaDecClosure<'_> {
    #[inline(always)]
    fn call<B: BlockCipherDecBackend<BlockSize = U16>>(self, backend: &B) {
        let mut tweaks = ParBlocks::<B>::default();
        for (init_tw, sector) in self
            .initial_tweaks
            .iter()
            .zip(self.buf.chunks_exact_mut(self.sector_size))
        {
            decrypt_sector_with_backend(
                backend,
                u128::from_le_bytes(init_tw.0),
                &mut tweaks,
                sector.into(),
            );
        }
    }
}
