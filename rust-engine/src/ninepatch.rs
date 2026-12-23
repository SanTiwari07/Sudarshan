//! Reconstruct Android nine-patch border pixels for VIDE asset hashes.
use crate::archive::{MB, part};
use anyhow::{Context, Result, ensure};
use flate2::{Compression, write::ZlibEncoder};
use std::io::{Cursor, Write};

fn be(b: &[u8], i: usize) -> Result<usize> {
    Ok(u32::from_be_bytes(part(b, i, 4)?.try_into()?) as usize)
}
fn push(out: &mut Vec<u8>, key: &[u8; 4], data: &[u8]) {
    out.extend((data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend(key);
    out.extend(data);
    out.extend(crc32fast::hash(&out[start..]).to_be_bytes());
}
pub fn decode(b: &[u8]) -> Result<Vec<u8>> {
    let mut p = 8;
    let mut optical = None;
    let meta = loop {
        let n = be(b, p)?;
        if part(b, p + 4, 4)? == b"npLb" {
            optical = Some(part(b, p + 8, 16)?);
        }
        if part(b, p + 4, 4)? == b"npTc" {
            break part(b, p + 8, n)?;
        }
        p += 12 + n;
    };
    part(meta, 0, 32)?;
    let mut d = png::Decoder::new(Cursor::new(b));
    d.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = d.read_info()?;
    let n = reader.output_buffer_size().context("PNG dimensions")?;
    ensure!(n <= 4 * MB);
    let mut decoded = vec![0; n];
    let info = reader.next_frame(&mut decoded)?;
    let (w, h) = (info.width as usize, info.height as usize);
    let stride = 1 + (w + 2) * 4;
    let mut rows = vec![0; stride * (h + 2)];
    let channels = info.color_type.samples();
    for (i, pixel) in decoded.chunks_exact(channels).enumerate() {
        let mut color = match *pixel {
            [g] => [g, g, g, 255],
            [g, a] => [g, g, g, a],
            [r, g, b] => [r, g, b, 255],
            [r, g, b, a] => [r, g, b, a],
            _ => continue,
        };
        // Java2D composites through premultiplied channels.
        let alpha = u32::from(color[3]);
        if channels == 4 && alpha > 0 && alpha < 255 {
            for v in &mut color[..3] {
                let pre = (u32::from(*v) * alpha + 127) / 255;
                *v = ((pre * 255 + alpha / 2) / alpha) as u8;
            }
        }
        let pos = (i / w + 1) * stride + 1 + 4 * (1 + i % w);
        rows[pos..pos + 4].copy_from_slice(&color);
    }
    let mut off = 32;
    for (count, size, base, step, pad, pad_offset) in [
        (meta[1], w, 8, 4, (h + 1) * stride, 12),
        (meta[2], h, 4 + stride, stride, (w + 1) * 4, 20),
    ] {
        for _ in 0..count / 2 {
            for i in be(meta, off)?..be(meta, off + 4)?.min(size) {
                rows[base + i * step] = 255
            }
            off += 8;
        }
        for i in be(meta, pad_offset)?..size.saturating_sub(be(meta, pad_offset + 4)?) {
            rows[pad + base + i * step] = 255
        }
    }
    if let Some(o) = optical {
        for (size, base, step, start, end) in [
            (w, (h + 1) * stride + 8, 4, 0, 8),
            (h, (w + 1) * 4 + stride + 4, stride, 4, 12),
        ] {
            let left = crate::archive::int(o, start)?.min(size);
            let right = size.saturating_sub(crate::archive::int(o, end)?);
            for i in (0..left).chain(right..size) {
                rows[base + i * step] = 255;
                rows[base + i * step - 3] = 255;
            }
        }
    }
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut header = (info.width + 2).to_be_bytes().to_vec();
    header.extend((info.height + 2).to_be_bytes());
    header.extend([8, 6, 0, 0, 0]);
    push(&mut out, b"IHDR", &header);
    let mut z = ZlibEncoder::new(Vec::new(), Compression::new(4));
    z.write_all(&rows)?;
    for block in z.finish()?.chunks(32768) {
        push(&mut out, b"IDAT", block)
    }
    push(&mut out, b"IEND", &[]);
    Ok(out)
}
