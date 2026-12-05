//! The footer a recovery image ends in for the bootloader to verify it by:
//! an unsigned vbmeta image holding the image's digest, laid out over the
//! whole partition as avbtool's `add_hash_footer --algorithm NONE` lays it.
//! An unlocked bootloader boots such an image whatever its digest; it gives
//! up on the whole slot when the footer at the partition's end points at
//! anything but a vbmeta image, as a stock footer left behind an image
//! written over the start of the partition does.

use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};

/// The unit avbtool lays an image and its vbmeta image out in.
const BLOCK: usize = 4096;
const FOOTER_LEN: usize = 64;
const HEADER_LEN: usize = 256;
const TAG_PROPERTY: u64 = 0;
const TAG_HASH: u64 = 2;
const RELEASE: &[u8] = b"skyward-pack";

/// `image` grown to fill a `partition_size`-byte partition named
/// `partition`: the image, its vbmeta image from the next block on, and the
/// footer locating that in the partition's last bytes, zeros between.
pub fn footed(image: &[u8], partition: &str, partition_size: usize, salt: &[u8], properties: &[u8]) -> Result<Vec<u8>> {
    let digest = Sha256::new().chain_update(salt).chain_update(image).finalize();
    let mut descriptors = hash_descriptor(image.len() as u64, partition, salt, &digest);
    descriptors.extend_from_slice(properties);
    let vbmeta = vbmeta(&descriptors);
    let offset = image.len().next_multiple_of(BLOCK);
    let end = offset + vbmeta.len().next_multiple_of(BLOCK);
    ensure!(
        end + BLOCK <= partition_size,
        "a {}-byte image and its vbmeta image do not fit a {partition_size}-byte {partition} partition beside its footer",
        image.len()
    );
    let mut out = Vec::with_capacity(partition_size);
    out.extend_from_slice(image);
    out.resize(offset, 0);
    out.extend_from_slice(&vbmeta);
    out.resize(partition_size - FOOTER_LEN, 0);
    out.extend_from_slice(b"AVBf");
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    for n in [image.len(), offset, vbmeta.len()] {
        out.extend_from_slice(&(n as u64).to_be_bytes());
    }
    out.resize(partition_size, 0);
    Ok(out)
}

/// Keep the stock build properties while the digest descriptor is rebuilt.
pub fn boot_properties(stock: &[u8]) -> Result<Vec<u8>> {
    let (stock, footer) = stock.split_last_chunk::<FOOTER_LEN>().context("missing stock AVB footer")?;
    ensure!(footer.starts_with(b"AVBf"), "invalid stock AVB footer");
    let vbmeta = slice(stock, number(footer, 20)?, number(footer, 28)?)?;
    ensure!(vbmeta.len() >= HEADER_LEN && vbmeta.starts_with(b"AVB0"), "invalid stock vbmeta header");
    let auth_size = number(vbmeta, 12)?;
    let auth_end = HEADER_LEN.checked_add(auth_size).context("invalid stock vbmeta authentication size")?;
    let auxiliary = slice(vbmeta, auth_end, number(vbmeta, 20)?)?;
    let mut descriptors = slice(auxiliary, number(vbmeta, 96)?, number(vbmeta, 104)?)?;
    let mut properties = Vec::new();
    while !descriptors.is_empty() {
        let size = number(descriptors, 8)?;
        ensure!(size.is_multiple_of(8), "unaligned stock AVB descriptor");
        let end = 16usize.checked_add(size).context("invalid stock AVB descriptor size")?;
        let (descriptor, rest) = descriptors.split_at_checked(end).context("truncated stock AVB descriptor")?;
        if descriptor.starts_with(&TAG_PROPERTY.to_be_bytes()) {
            properties.extend_from_slice(descriptor);
        }
        descriptors = rest;
    }
    Ok(properties)
}

fn number(bytes: &[u8], offset: usize) -> Result<usize> {
    let field = slice(bytes, offset, 8)?;
    usize::try_from(u64::from_be_bytes(field.try_into()?)).context("stock AVB field exceeds the host's address space")
}

fn slice(bytes: &[u8], offset: usize, size: usize) -> Result<&[u8]> {
    bytes.get(offset..).and_then(|tail| tail.get(..size)).context("truncated stock AVB structure")
}

/// A descriptor saying the first `image_size` bytes of `partition`, salted
/// with `salt`, hash to `digest` under SHA-256.
fn hash_descriptor(image_size: u64, partition: &str, salt: &[u8], digest: &[u8]) -> Vec<u8> {
    let mut algorithm = [0u8; 32];
    algorithm[..6].copy_from_slice(b"sha256");
    let mut d = Vec::new();
    d.extend_from_slice(&TAG_HASH.to_be_bytes());
    // How many bytes follow these first sixteen, once they are known.
    d.extend_from_slice(&0u64.to_be_bytes());
    d.extend_from_slice(&image_size.to_be_bytes());
    d.extend_from_slice(&algorithm);
    // The lengths of the name, salt and digest, then the flags.
    for n in [partition.len(), salt.len(), digest.len(), 0] {
        d.extend_from_slice(&(n as u32).to_be_bytes());
    }
    d.extend_from_slice(&[0; 60]);
    d.extend_from_slice(partition.as_bytes());
    d.extend_from_slice(salt);
    d.extend_from_slice(digest);
    d.resize(d.len().next_multiple_of(8), 0);
    let following = (d.len() - 16) as u64;
    d[8..16].copy_from_slice(&following.to_be_bytes());
    d
}

/// An unsigned vbmeta image holding `descriptors`: its header, an empty
/// authentication block and the descriptors as its auxiliary block.
fn vbmeta(descriptors: &[u8]) -> Vec<u8> {
    let aux = descriptors.len().next_multiple_of(64);
    let mut v = Vec::with_capacity(HEADER_LEN + aux);
    v.extend_from_slice(b"AVB0");
    // The libavb version it needs, 1.0.
    v.extend_from_slice(&1u32.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes());
    v.extend_from_slice(&0u64.to_be_bytes());
    v.extend_from_slice(&(aux as u64).to_be_bytes());
    // No signing algorithm.
    v.extend_from_slice(&0u32.to_be_bytes());
    // The offsets and sizes of the hash, the signature, the public key, its
    // metadata and the descriptors, then the rollback index.
    let n = descriptors.len();
    for field in [0, 0, 0, 0, n, 0, n, 0, 0, n, 0] {
        v.extend_from_slice(&(field as u64).to_be_bytes());
    }
    // The flags and the rollback index location.
    v.extend_from_slice(&0u32.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes());
    v.extend_from_slice(RELEASE);
    v.resize(HEADER_LEN, 0);
    v.extend_from_slice(descriptors);
    v.resize(HEADER_LEN + aux, 0);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    const SALT: [u8; 32] = [0x5a; 32];

    /// What avbtool 1.4.0 makes of `len` bytes of `S`, given by
    /// `add_hash_footer --partition_size 81920 --partition_name recovery
    /// --algorithm NONE --salt 5a…5a --internal_release_string skyward-pack`.
    fn avbtool(len: usize) -> &'static [u8] {
        match len {
            4096 => include_bytes!("../tests/avb-footer-4096.bin"),
            1000 => include_bytes!("../tests/avb-footer-1000.bin"),
            _ => unreachable!(),
        }
    }

    #[test]
    fn the_footer_is_avbtools_byte_for_byte() {
        for len in [4096, 1000] {
            let got = footed(&vec![b'S'; len], "recovery", 81920, &SALT, &[]).unwrap();
            assert!(got == avbtool(len), "a {len}-byte image");
        }
    }

    #[test]
    fn an_image_that_leaves_no_room_for_its_vbmeta_and_footer_is_refused() {
        let image = vec![b'S'; 8192];
        assert!(footed(&image, "recovery", 16384, &SALT, &[]).is_ok(), "a block each for the vbmeta image and the footer");
        assert!(footed(&image, "recovery", 12288, &SALT, &[]).is_err());
    }

    #[test]
    fn boot_keeps_stock_properties_and_replaces_the_hash() {
        let mut property = Vec::new();
        for field in [TAG_PROPERTY, 24, 3, 1] {
            property.extend_from_slice(&field.to_be_bytes());
        }
        property.extend_from_slice(b"key\0v\0\0\0");
        let stock = footed(b"stock", "boot", 16384, &SALT, &property).unwrap();
        let properties = boot_properties(&stock).unwrap();
        assert_eq!(properties, property);
        let boot = footed(b"patched", "boot", 16384, &SALT, &properties).unwrap();
        assert_eq!(boot_properties(&boot).unwrap(), property);
        let digest = Sha256::new().chain_update(SALT).chain_update(b"patched").finalize();
        let hash = hash_descriptor(7, "boot", &SALT, &digest);
        assert_eq!(&boot[BLOCK + HEADER_LEN..][..hash.len()], hash);
        assert!(boot_properties(&boot[..boot.len() - 1]).is_err());
    }
}
