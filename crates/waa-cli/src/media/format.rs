//! Bounded container checks, never a decoder. No external tools or codecs run on peer data.
use super::*;
use std::io::{BufRead, BufReader};

pub const IMAGE: u64 = 200 * 1024 * 1024;
pub const VIDEO: u64 = 5 * 1024 * 1024 * 1024;

pub fn check_size(kind: &str, size: u64) -> Result<()> {
    let limit = match kind {
        "png" | "jpg" => IMAGE,
        "mp4" => VIDEO,
        _ => return Err("unsupported media type".into()),
    };
    ensure(size > 0 && size <= limit, "media size out of range")
}

fn word(r: &mut impl Read) -> Result<u32> {
    Ok(u32::from_be_bytes(bytes(r)?))
}

pub fn inspect(file: &mut File, size: u64) -> Result<&'static str> {
    file.rewind()?;
    let mut r = BufReader::new(file);
    let header: [u8; 8] = bytes(&mut r)?;
    r.rewind()?;
    let kind = if header == *b"\x89PNG\r\n\x1a\n" {
        "png"
    } else if header.starts_with(&[255, 216, 255]) {
        "jpg"
    } else if &header[4..] == b"ftyp" {
        "mp4"
    } else {
        return Err("unsupported media signature".into());
    };
    check_size(kind, size)?;
    match kind {
        "mp4" => mp4(&mut r, size)?,
        "png" => png(&mut r, size)?,
        _ => jpeg(&mut r, size)?,
    }
    r.rewind()?;
    Ok(kind)
}

fn png(r: &mut (impl Read + Seek), size: u64) -> Result<()> {
    r.seek(SeekFrom::Start(8))?;
    let mut data = false;
    let mut buf = [0u8; 65536];
    for i in 0..65536 {
        let mut left = word(r)? as usize;
        let kind: [u8; 4] = bytes(r)?;
        ensure(
            left <= IMAGE as usize
                && kind.iter().all(u8::is_ascii_alphabetic)
                && if i == 0 {
                    kind == *b"IHDR" && left == 13
                } else {
                    kind[0].is_ascii_lowercase() || matches!(&kind, b"PLTE" | b"IDAT" | b"IEND")
                },
            "invalid PNG header",
        )?;
        let mut crc = crc32fast::Hasher::new();
        crc.update(&kind);
        let end = kind == *b"IEND";
        if end {
            ensure(left == 0 && data, "invalid PNG end")?
        }
        if kind == *b"IDAT" && left > 0 {
            data = true
        }
        while left > 0 {
            let n = left.min(buf.len());
            r.read_exact(&mut buf[..n])?;
            if i == 0 {
                ensure(
                    buf[..4] != [0; 4] && buf[4..8] != [0; 4],
                    "invalid PNG dimensions",
                )?;
            }
            crc.update(&buf[..n]);
            left -= n;
        }
        ensure(word(r)? == crc.finalize(), "invalid PNG CRC")?;
        if end {
            return ensure(r.stream_position()? == size, "trailing PNG data");
        }
    }
    Err("too many PNG chunks".into())
}

fn jpeg(r: &mut (impl BufRead + Seek), size: u64) -> Result<()> {
    r.seek(SeekFrom::Start(2))?;
    let mut frame = false;
    let mut scan = false;
    let mut data = false;
    loop {
        if scan {
            let n = r.skip_until(255)?;
            data |= n > 1;
            ensure(n != 0, "missing JPEG end")?;
        } else {
            ensure(bytes::<1>(r)? == [255], "invalid JPEG marker")?;
        }
        let mut tag = bytes::<1>(r)?[0];
        while tag == 255 {
            tag = bytes::<1>(r)?[0];
        }
        if scan && matches!(tag, 0 | 208..=215) {
            continue;
        }
        if tag == 217 {
            return ensure(
                scan && frame && data && r.stream_position()? == size,
                "invalid JPEG end",
            );
        }
        let length = u16::from_be_bytes(bytes(r)?);
        ensure(length >= 2, "invalid JPEG segment")?;
        if matches!(tag, 192..=194) {
            let header = bytes::<6>(r)?;
            ensure(
                !frame
                    && header[1..3] != [0; 2]
                    && header[3..5] != [0; 2]
                    && (1..=4).contains(&header[5])
                    && length == 8 + 3 * u16::from(header[5]),
                "invalid JPEG frame",
            )?;
            frame = true;
            r.seek(SeekFrom::Current(i64::from(length) - 8))?;
            continue;
        }
        if tag == 218 {
            ensure(frame && length >= 8, "invalid JPEG scan")?;
            scan = true;
        }
        r.seek(SeekFrom::Current(i64::from(length) - 2))?;
    }
}

fn mp4(r: &mut (impl Read + Seek), size: u64) -> Result<()> {
    let mut video = false;
    let mut media = false;
    let mut budget = 100_000;
    boxes(r, size, 0, &mut budget, &mut video, &mut media)?;
    ensure(video && media, "MP4 requires video and media data")
}

fn boxes(
    r: &mut (impl Read + Seek),
    end: u64,
    depth: u8,
    budget: &mut u32,
    video: &mut bool,
    media: &mut bool,
) -> Result<()> {
    loop {
        let start = r.stream_position()?;
        if start == end {
            return Ok(());
        }
        ensure(*budget > 0 && start < end, "invalid MP4 structure")?;
        *budget -= 1;
        let len = word(r)?;
        let tag: [u8; 4] = bytes(r)?;
        let length = match len {
            0 => end - start,
            1 => u64::from_be_bytes(bytes(r)?),
            _ => u64::from(len),
        };
        let next = start.checked_add(length).ok_or("invalid MP4 size")?;
        let pos = r.stream_position()?;
        ensure(next >= pos && next <= end, "invalid MP4 box")?;
        match (depth, &tag) {
            (0, b"ftyp") => {
                ensure(
                    next - pos >= 8
                        && matches!(
                            &bytes::<4>(r)?,
                            b"isom"
                                | b"iso2"
                                | b"iso5"
                                | b"iso6"
                                | b"mp41"
                                | b"mp42"
                                | b"avc1"
                                | b"M4V "
                        ),
                    "unsupported MP4 brand",
                )?;
            }
            (0, b"moov") | (1, b"trak") | (2, b"mdia") => {
                boxes(r, next, depth + 1, budget, video, media)?
            }
            (3, b"hdlr") if next - pos >= 12 => {
                r.seek(SeekFrom::Current(8))?;
                *video |= bytes::<4>(r)? == *b"vide";
            }
            (0, b"mdat") if next > pos => *media = true,
            _ => {}
        }
        r.seek(SeekFrom::Start(next))?;
    }
}

#[test]
fn limits_are_binary_and_inclusive() {
    for (kind, n) in [("jpg", IMAGE), ("png", IMAGE), ("mp4", VIDEO)] {
        check_size(kind, n).unwrap();
        assert!(check_size(kind, n + 1).is_err());
    }
    assert!(check_size("exe", 1).is_err());
    for content in [
        b"not media".as_slice(),
        b"\x89PNG\r\n\x1a\n",
        b"\0\0\0\x10ftypisom\0\0\0\0",
        b"\xff\xd8\xff\xd9xxxx",
    ] {
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(content).unwrap();
        assert!(inspect(&mut f, content.len() as u64).is_err());
    }
}

#[test]
fn audio_only_mp4_and_corrupt_box_lengths_are_rejected() {
    fn atom(name: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut b = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
        b.extend(name);
        b.extend(payload);
        b
    }
    let mut data = atom(b"ftyp", b"isom0000");
    data.extend(atom(b"mdat", b"x"));
    let hdlr = atom(b"hdlr", b"00000000soun");
    data.extend(atom(b"moov", &atom(b"trak", &atom(b"mdia", &hdlr))));
    assert!(mp4(&mut std::io::Cursor::new(&data), data.len() as u64).is_err());
    let end = data.len();
    data[end - 4..].copy_from_slice(b"vide");
    mp4(&mut std::io::Cursor::new(&data), data.len() as u64).unwrap();
    data[end - 20..end - 16].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(mp4(&mut std::io::Cursor::new(&data), data.len() as u64).is_err());
}
