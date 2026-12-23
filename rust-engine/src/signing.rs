//! Extract signer metadata only. This does not verify APK signatures.
use crate::archive::*;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

fn cert(bytes: &[u8], scheme: &str) -> Result<Value> {
    let (_, c) = X509Certificate::from_der(bytes).map_err(|_| anyhow::anyhow!("invalid X509"))?;
    let sha256 = format!("{:x}", Sha256::digest(c.as_raw()));
    let sha1 = format!("{:x}", Sha1::digest(c.as_raw()));
    Ok(
        json!({"scheme":scheme,"subject":c.subject().to_string(),"issuer":c.issuer().to_string(),
        "serial":c.raw_serial_as_string(),"sha256":sha256,"sha1":sha1,"certificate_sha256":sha256,
        "certificate_sha1":sha1,"not_before":c.validity().not_before.to_string(),
        "not_after":c.validity().not_after.to_string()}),
    )
}

fn field<'a>(b: &mut &'a [u8]) -> Result<&'a [u8]> {
    let n = int(b, 0)?;
    let data = part(b, 4, n)?;
    *b = &b[4 + n..];
    Ok(data)
}
fn block(b: &[u8]) -> Result<Value> {
    ensure!(b.len() >= 32 && b.ends_with(b"APK Sig Block 42"));
    let size = int(b, b.len() - 24)?;
    ensure!(size >= 24 && size + 8 <= b.len());
    let mut pairs = part(b, b.len() - size, size - 24)?;
    let mut found = None;
    while !pairs.is_empty() {
        let len = int(pairs, 0)?;
        ensure!(len >= 4);
        let pair = part(pairs, 8, len)?;
        pairs = &pairs[8 + len..];
        let scheme = match int(pair, 0)? {
            0x7109871a => "v2",
            0xf05368c0 => "v3",
            0x1b93ad61 => "v3.1",
            _ => continue,
        };
        let mut signers = field(&mut &pair[4..])?;
        let mut signer = field(&mut signers)?;
        let mut signed = field(&mut signer)?;
        field(&mut signed)?;
        let mut certs = field(&mut signed)?;
        let value = cert(field(&mut certs)?, scheme)?;
        if scheme != "v2" {
            return Ok(value);
        }
        found = Some(value);
    }
    found.context("no signer")
}

// Read DER TLVs in CMS ContentInfo -> SignedData -> certificates.
fn tlv<'a>(data: &mut &'a [u8]) -> Result<&'a [u8]> {
    let mut n = part(data, 1, 1)?[0] as usize;
    let mut start = 2;
    if n >= 128 {
        let len = n - 128;
        ensure!((1..=4).contains(&len));
        n = 0;
        for &x in part(data, start, len)? {
            n = n * 256 + x as usize
        }
        start += len;
    }
    let item = part(data, start, n)?;
    *data = &data[start + n..];
    Ok(item)
}
fn v1(mut b: &[u8]) -> Result<Value> {
    let mut ci = tlv(&mut b)?;
    tlv(&mut ci)?;
    let mut explicit = tlv(&mut ci)?;
    let mut signed = tlv(&mut explicit)?;
    for _ in 0..3 {
        tlv(&mut signed)?;
    }
    cert(tlv(&mut signed)?, "v1")
}
pub fn extract(b: &[u8], files: &[Entry]) -> Option<Value> {
    block(b).ok().or_else(|| {
        files
            .iter()
            .filter(|e| {
                e.name.starts_with("META-INF/")
                    && [".RSA", ".DSA", ".EC"].iter().any(|s| e.name.ends_with(s))
                    && e.size <= 4 * MB
            })
            .find_map(|e| v1(&e.read().ok()?).ok())
    })
}
