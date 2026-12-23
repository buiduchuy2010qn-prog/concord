use std::collections::BTreeSet;

use rand::RngExt as _;

use super::{DecoyMethod, DecoyOptions};

pub(crate) const TLS_HANDSHAKE_RECORD: u8 = 0x16;
pub(crate) const TLS_CLIENT_HELLO: u8 = 0x01;
pub(crate) const TLS_RECORD_HEADER: usize = 5;
const TLS_HANDSHAKE_HEADER: usize = 4;
pub(crate) const TLS_SESSION_ID_AT: usize = TLS_RECORD_HEADER + TLS_HANDSHAKE_HEADER + 2 + 32;
const TLS_EXTENSION_HEADER: usize = 4;
const SNI_NAME_AT: usize = 9;
const SNI_EXT_LEN_AT: usize = 2;
const SNI_LIST_LEN_AT: usize = 4;
const SNI_NAME_LEN_AT: usize = 7;
const BYTES_AFTER_NAME: usize = 16;
const REQUEST_DECOY_BYTES: usize = 1200;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DecoyPlan {
    pub(crate) real: Vec<u8>,
    pub(crate) decoy: Vec<u8>,
    pub(crate) tail: Vec<u8>,
    pub(crate) how: &'static str,
    pub(crate) fallback_why: Option<&'static str>,
}

fn read_u16(b: &[u8], at: usize) -> Option<usize> {
    let hi = usize::from(*b.get(at)?);
    let lo = usize::from(*b.get(at.checked_add(1)?)?);
    Some((hi << 8) | lo)
}

fn write_u16(b: &mut [u8], at: usize, val: usize) -> Option<()> {
    let v = u16::try_from(val).ok()?.to_be_bytes();
    let dst = b.get_mut(at..at.checked_add(2)?)?;
    dst.copy_from_slice(&v);
    Some(())
}

fn add_u16(b: &mut [u8], at: usize, delta: isize) -> Option<()> {
    let cur = isize::try_from(read_u16(b, at)?).ok()?;
    let next = usize::try_from(cur.checked_add(delta)?).ok()?;
    write_u16(b, at, next)
}

fn tls_record_end(b: &[u8]) -> Option<usize> {
    TLS_RECORD_HEADER.checked_add(read_u16(b, 3)?)
}

fn tls_hello_end(b: &[u8]) -> Option<usize> {
    let b0 = usize::from(*b.get(6)?);
    let b1 = usize::from(*b.get(7)?);
    let b2 = usize::from(*b.get(8)?);
    let len = (b0 << 16) | (b1 << 8) | b2;
    TLS_RECORD_HEADER
        .checked_add(TLS_HANDSHAKE_HEADER)?
        .checked_add(len)
}

pub(crate) fn hello_session_id(b: &[u8]) -> Option<&[u8]> {
    if *b.first()? != TLS_HANDSHAKE_RECORD {
        return None;
    }
    let n = usize::from(*b.get(TLS_SESSION_ID_AT)?);
    if n == 0 {
        return None;
    }
    let start = TLS_SESSION_ID_AT.checked_add(1)?;
    let end = start.checked_add(n)?;
    b.get(start..end)
}

fn hello_extensions(b: &[u8]) -> Option<(usize, usize)> {
    let mut p = TLS_SESSION_ID_AT;
    let sid_len = usize::from(*b.get(p)?);
    p = p.checked_add(1)?.checked_add(sid_len)?;
    let cs_len = read_u16(b, p)?;
    p = p.checked_add(2)?.checked_add(cs_len)?;
    let comp_len = usize::from(*b.get(p)?);
    p = p.checked_add(1)?.checked_add(comp_len)?;
    let ext_len = read_u16(b, p)?;
    let end = p.checked_add(2)?.checked_add(ext_len)?;
    Some((p, end))
}

pub(crate) fn sni_span(b: &[u8]) -> Option<(usize, usize)> {
    if *b.first()? != TLS_HANDSHAKE_RECORD || *b.get(TLS_RECORD_HEADER)? != TLS_CLIENT_HELLO {
        return None;
    }
    let limit = b.len().min(tls_record_end(b)?);
    let (ext_len_at, ext_end) = hello_extensions(b)?;
    let ext_limit = ext_end.min(limit);
    let mut p = ext_len_at.checked_add(2)?;
    while p.checked_add(TLS_EXTENSION_HEADER)? <= ext_limit {
        let ext_type = read_u16(b, p)?;
        let ext_size = read_u16(b, p.checked_add(2)?)?;
        if ext_type == 0 {
            let start = p.checked_add(SNI_NAME_AT)?;
            let name_len = read_u16(b, p.checked_add(SNI_NAME_LEN_AT)?)?;
            let end = start.checked_add(name_len)?;
            if name_len > 0 && end <= limit {
                return Some((start, end));
            }
            return None;
        }
        p = p.checked_add(TLS_EXTENSION_HEADER)?.checked_add(ext_size)?;
    }
    None
}

pub(crate) fn is_change_cipher_spec(p: &[u8]) -> bool {
    p.len() == 6 && p.first() == Some(&0x14) && p.get(3) == Some(&0) && p.get(4) == Some(&1)
}

pub(crate) fn second_hello_at(p: &[u8]) -> Option<usize> {
    let at = if p.len() > 6 && p.get(..6).is_some_and(is_change_cipher_spec) {
        6
    } else {
        0
    };
    let rec = p.get(at..)?;
    if rec.len() > TLS_RECORD_HEADER
        && rec.first() == Some(&TLS_HANDSHAKE_RECORD)
        && rec.get(TLS_RECORD_HEADER) == Some(&TLS_CLIENT_HELLO)
    {
        Some(at)
    } else {
        None
    }
}

pub(crate) fn tls_record_split(data: &[u8], cuts: &[usize]) -> Option<Vec<u8>> {
    if data.len() <= TLS_RECORD_HEADER || data.first() != Some(&TLS_HANDSHAKE_RECORD) {
        return None;
    }
    let rec_end = tls_record_end(data)?;
    if rec_end > data.len() {
        return None;
    }
    let body = data.get(TLS_RECORD_HEADER..rec_end)?;
    let mut bounds = Vec::with_capacity(cuts.len().saturating_add(2));
    bounds.push(0);
    for &raw_cut in cuts {
        let c = raw_cut.checked_sub(TLS_RECORD_HEADER)?;
        let last = bounds.last().copied().unwrap_or(0);
        if c <= last || c >= body.len() {
            return None;
        }
        bounds.push(c);
    }
    bounds.push(body.len());

    let h0 = *data.first()?;
    let h1 = *data.get(1)?;
    let h2 = *data.get(2)?;
    let mut out = Vec::with_capacity(data.len().saturating_add(cuts.len().saturating_mul(5)));
    for pair in bounds.windows(2) {
        let (Some(&from), Some(&to)) = (pair.first(), pair.get(1)) else {
            return None;
        };
        let part = body.get(from..to)?;
        let [p0, p1] = u16::try_from(part.len()).ok()?.to_be_bytes();
        out.extend_from_slice(&[h0, h1, h2, p0, p1]);
        out.extend_from_slice(part);
    }
    if let Some(rest) = data.get(rec_end..) {
        out.extend_from_slice(rest);
    }
    Some(out)
}

fn extension_types(b: &[u8], ext_len_at: usize, ext_end: usize) -> BTreeSet<u16> {
    let mut seen = BTreeSet::new();
    let limit = ext_end.min(b.len());
    let Some(mut q) = ext_len_at.checked_add(2) else {
        return seen;
    };
    while let (Some(t), Some(sz)) = (read_u16(b, q), read_u16(b, q.saturating_add(2))) {
        let next = q.saturating_add(TLS_EXTENSION_HEADER).saturating_add(sz);
        if next > limit {
            break;
        }
        seen.insert(u16::try_from(t).unwrap_or(0));
        q = next;
    }
    seen
}

fn spare_grease_type(seen: &BTreeSet<u16>) -> Option<[u8; 2]> {
    let mut v: u8 = 0x0a;
    loop {
        let code = (u16::from(v) << 8) | u16::from(v);
        if !seen.contains(&code) {
            return Some([v, v]);
        }
        let next = v.checked_add(0x10)?;
        v = next;
    }
}

fn fake_sni_decoy(
    hello: &[u8],
    start: usize,
    end: usize,
    name: &str,
) -> Result<Vec<u8>, &'static str> {
    let white = name.as_bytes();
    let orig_len = end.checked_sub(start).ok_or("malformed SNI span")?;
    let shrink = isize::try_from(orig_len)
        .ok()
        .and_then(|o| isize::try_from(white.len()).ok().map(|w| o - w))
        .ok_or("SNI length overflow")?;
    let sid_len = usize::from(*hello.get(TLS_SESSION_ID_AT).ok_or("short ClientHello")?);
    let (ext_len_at, ext_end) = hello_extensions(hello).ok_or("malformed extensions")?;
    let ext_at = start
        .checked_sub(SNI_NAME_AT)
        .ok_or("malformed SNI offset")?;

    let (cut, filler) = if shrink < 0 {
        (
            usize::try_from(-shrink).map_err(|_| "bad shrink")?,
            Vec::new(),
        )
    } else if shrink > 0 {
        let shrink_u = usize::try_from(shrink).map_err(|_| "bad shrink")?;
        let cut = TLS_EXTENSION_HEADER.saturating_sub(shrink_u);
        let seen = extension_types(hello, ext_len_at, ext_end);
        let [s0, s1] = spare_grease_type(&seen).ok_or("no spare extension type")?;
        let body_len = shrink_u.saturating_sub(TLS_EXTENSION_HEADER);
        let [l0, l1] = u16::try_from(body_len)
            .map_err(|_| "filler overflow")?
            .to_be_bytes();
        let mut filler = Vec::with_capacity(TLS_EXTENSION_HEADER + body_len);
        filler.extend_from_slice(&[s0, s1, l0, l1]);
        filler.resize(TLS_EXTENSION_HEADER + body_len, 0);
        (cut, filler)
    } else {
        (0, Vec::new())
    };
    if cut > sid_len {
        return Err("session ID too short for decoy SNI");
    }

    let mut d = hello.get(..start).ok_or("short hello head")?.to_vec();
    let cut_i = isize::try_from(cut).map_err(|_| "cut overflow")?;
    add_u16(&mut d, ext_len_at, cut_i).ok_or("ext len update failed")?;
    for rel in [SNI_EXT_LEN_AT, SNI_LIST_LEN_AT, SNI_NAME_LEN_AT] {
        add_u16(&mut d, ext_at.saturating_add(rel), -shrink).ok_or("sni len update failed")?;
    }
    d.extend_from_slice(white);
    d.extend_from_slice(&filler);
    let new_sid = u8::try_from(sid_len - cut).map_err(|_| "sid len overflow")?;
    if let Some(slot) = d.get_mut(TLS_SESSION_ID_AT) {
        *slot = new_sid;
    }
    let from = TLS_SESSION_ID_AT + 1 + sid_len - cut;
    let to = from + cut;
    if to <= d.len() {
        d.drain(from..to);
    }
    Ok(d)
}

fn swap_plan(
    data: &[u8],
    start: usize,
    end: usize,
    decoy_name: &str,
) -> Result<DecoyPlan, &'static str> {
    let head = fake_sni_decoy(data, start, end, decoy_name)?;
    let rec_end = tls_record_end(data).ok_or("missing TLS record end")?;
    let hello_end = tls_hello_end(data).ok_or("missing ClientHello end")?;
    if data.len() < rec_end || rec_end < hello_end {
        return Err("ClientHello is not one complete record");
    }
    let mut cut = end.saturating_add(BYTES_AFTER_NAME);
    let last = rec_end.saturating_sub(TLS_RECORD_HEADER);
    if cut >= last {
        cut = ((start + end) / 2).min(last.saturating_sub(1));
    }
    if cut <= TLS_RECORD_HEADER {
        return Err("ClientHello too short to frame");
    }
    let framed = tls_record_split(data, &[cut, last]).ok_or("ClientHello too short to frame")?;
    let real = framed.get(..rec_end).ok_or("short framed real")?.to_vec();
    let tail = framed.get(rec_end..).unwrap_or_default().to_vec();
    let mut decoy = head;
    decoy.extend_from_slice(data.get(end..rec_end).ok_or("short hello tail")?);
    Ok(DecoyPlan {
        real,
        decoy,
        tail,
        how: "swap",
        fallback_why: None,
    })
}

/// Builds a compact (~190B + sni.len()) TLS 1.3 ClientHello carrying `sni` with fresh
/// CSPRNG random, session ID, and X25519 key share.
pub(crate) fn build_compact_client_hello(sni: &str) -> Option<Vec<u8>> {
    let sni_bytes = sni.as_bytes();
    let sni_len = u16::try_from(sni_bytes.len()).ok()?;
    let mut rng = rand::rng();
    let mut random = [0u8; 32];
    let mut sid = [0u8; 32];
    let mut keyshare = [0u8; 32];
    rng.fill(&mut random);
    rng.fill(&mut sid);
    rng.fill(&mut keyshare);

    let mut exts = Vec::with_capacity(128 + sni_bytes.len());
    // server_name (0x0000)
    exts.extend_from_slice(&0u16.to_be_bytes());
    exts.extend_from_slice(&(sni_len.checked_add(5)?).to_be_bytes());
    exts.extend_from_slice(&(sni_len.checked_add(3)?).to_be_bytes());
    exts.push(0);
    exts.extend_from_slice(&sni_len.to_be_bytes());
    exts.extend_from_slice(sni_bytes);
    // supported_versions (0x002b): TLS 1.3
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    // supported_groups (0x000a): x25519
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]);
    // signature_algorithms (0x000d)
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
    ]);
    // ec_point_formats (0x000b)
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // alpn (0x0010): http/1.1
    exts.extend_from_slice(&[
        0x00, 0x10, 0x00, 0x0b, 0x00, 0x09, 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
    ]);
    // key_share (0x0033): x25519
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(&keyshare);

    let exts_len = u16::try_from(exts.len()).ok()?;
    let mut body = Vec::with_capacity(80 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&sid);
    // cipher_suites (4 common TLS 1.3 + 1.2 suites)
    body.extend_from_slice(&[0x00, 0x08, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b]);
    // legacy_compression_methods: null
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&exts_len.to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let rec_len = u16::try_from(hs_len.checked_add(4)?).ok()?;
    let mut out = Vec::with_capacity(TLS_RECORD_HEADER + 4 + hs_len);
    out.extend_from_slice(&[TLS_HANDSHAKE_RECORD, 0x03, 0x01]);
    out.extend_from_slice(&rec_len.to_be_bytes());
    out.push(TLS_CLIENT_HELLO);
    out.extend_from_slice(&[
        u8::try_from((hs_len >> 16) & 0xff).ok()?,
        u8::try_from((hs_len >> 8) & 0xff).ok()?,
        u8::try_from(hs_len & 0xff).ok()?,
    ]);
    out.extend_from_slice(&body);
    Some(out)
}

fn fresh_spans(h: &[u8]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    if h.len() <= TLS_SESSION_ID_AT
        || h.first() != Some(&TLS_HANDSHAKE_RECORD)
        || h.get(TLS_RECORD_HEADER) != Some(&TLS_CLIENT_HELLO)
    {
        return spans;
    }
    let rand_start = TLS_RECORD_HEADER + TLS_HANDSHAKE_HEADER + 2;
    spans.push((rand_start, TLS_SESSION_ID_AT));
    let sid_len = usize::from(h.get(TLS_SESSION_ID_AT).copied().unwrap_or(0));
    let sid_end = TLS_SESSION_ID_AT + 1 + sid_len;
    if sid_end <= h.len() && sid_len > 0 {
        spans.push((TLS_SESSION_ID_AT + 1, sid_end));
    }
    let Some((ext_len_at, ext_end)) = hello_extensions(h) else {
        return spans;
    };
    let mut q = ext_len_at + 2;
    while let (Some(t), Some(sz)) = (read_u16(h, q), read_u16(h, q.saturating_add(2))) {
        let next = q.saturating_add(TLS_EXTENSION_HEADER).saturating_add(sz);
        if next > ext_end || next > h.len() {
            break;
        }
        if t == 51 {
            let list = q + TLS_EXTENSION_HEADER + 2;
            let list_len = read_u16(h, q + TLS_EXTENSION_HEADER).unwrap_or(0);
            let mut k = list;
            while k + 4 <= list + list_len && k + 4 <= next {
                let key_len = read_u16(h, k + 2).unwrap_or(0);
                let key_end = k + 4 + key_len;
                if key_end <= next && key_len > 0 {
                    spans.push((k + 4, key_end));
                }
                k = key_end;
            }
        }
        q = next;
    }
    spans
}

fn refreshed_hex(raw: &[u8]) -> Vec<u8> {
    let mut h = raw.to_vec();
    let mut rng = rand::rng();
    for (from, to) in fresh_spans(raw) {
        if let Some(slice) = h.get_mut(from..to) {
            rng.fill(slice);
        }
    }
    h
}

fn request_plan(data: &[u8], verb: &str, path: &str, name: &str, how: &'static str) -> DecoyPlan {
    let n = data.len().saturating_sub(1).min(REQUEST_DECOY_BYTES);
    let head = format!("{verb} {path} HTTP/1.1\r\nHost: {name}\r\nX-Pad: ");
    let mut decoy = head.into_bytes();
    if decoy.len() + 4 < n {
        decoy.resize(n - 4, b'a');
    }
    decoy.extend_from_slice(b"\r\n\r\n");
    decoy.truncate(n);
    let real = data.get(..n).unwrap_or_default().to_vec();
    let tail = data.get(n..).unwrap_or_default().to_vec();
    DecoyPlan {
        real,
        decoy,
        tail,
        how,
        fallback_why: None,
    }
}

pub(crate) fn build_decoy_plan(data: &[u8], opt: &DecoyOptions) -> Result<DecoyPlan, &'static str> {
    let (start, end) = sni_span(data).ok_or("write is not a complete ClientHello with SNI")?;
    match opt.method {
        DecoyMethod::Hello => {
            if let Some(decoy) = build_compact_client_hello(&opt.sni)
                && let Some(framed) = tls_record_split(data, &[decoy.len()])
            {
                let dlen = decoy.len();
                if let (Some(real), Some(tail)) = (framed.get(..dlen), framed.get(dlen..)) {
                    return Ok(DecoyPlan {
                        real: real.to_vec(),
                        decoy,
                        tail: tail.to_vec(),
                        how: "hello",
                        fallback_why: None,
                    });
                }
            }
            let mut fallback = swap_plan(data, start, end, &opt.sni)?;
            fallback.fallback_why = Some("ClientHello not longer than compact decoy");
            Ok(fallback)
        }
        DecoyMethod::Swap => swap_plan(data, start, end, &opt.sni),
        DecoyMethod::Hex => {
            let decoy = refreshed_hex(&opt.hex);
            let framed = tls_record_split(data, &[decoy.len()])
                .ok_or("hex decoy is not shorter than hello")?;
            let n = decoy.len();
            Ok(DecoyPlan {
                real: framed.get(..n).ok_or("short framed hex")?.to_vec(),
                decoy,
                tail: framed.get(n..).unwrap_or_default().to_vec(),
                how: "hex",
                fallback_why: None,
            })
        }
        DecoyMethod::Get => Ok(request_plan(data, "GET", "/", &opt.sni, "get")),
        DecoyMethod::Post => Ok(request_plan(data, "POST", "/api", &opt.sni, "post")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reassemble_tls_body(parts: &[&[u8]]) -> Vec<u8> {
        let mut joined = Vec::new();
        for p in parts {
            joined.extend_from_slice(p);
        }
        let mut body = Vec::new();
        let mut i = 0;
        while i + 5 <= joined.len() {
            assert_eq!(joined.get(i), Some(&TLS_HANDSHAKE_RECORD));
            let len = read_u16(&joined, i + 3).unwrap_or(0);
            body.extend_from_slice(joined.get(i + 5..i + 5 + len).unwrap_or_default());
            i += 5 + len;
        }
        assert_eq!(i, joined.len());
        body
    }

    #[test]
    fn compact_client_hello_parses_with_tls_wire_and_sni() {
        let hello = build_compact_client_hello("cdn.viettel.vn").unwrap_or_default();
        let (s, e) = sni_span(&hello).unwrap_or((0, 0));
        assert_eq!(hello.get(s..e), Some(b"cdn.viettel.vn".as_slice()));
        assert_eq!(hello_session_id(&hello).map(<[u8]>::len), Some(32));
        let hs_body = hello.get(TLS_RECORD_HEADER..).unwrap_or_default();
        let parsed = concord_common::tls_wire::sniff_client_hello_sni(hs_body);
        assert_eq!(parsed.ok(), Some(b"cdn.viettel.vn".as_slice()));
    }

    #[test]
    fn hello_swap_get_post_plans_preserve_length_and_payload() {
        // Make real hello longer than compact decoy so `hello` plan succeeds without fallback.
        let extra_sni = "long-real-subdomain-padding.real.secret-node.example";
        let real = build_compact_client_hello(extra_sni).unwrap_or_default();
        let orig_body = reassemble_tls_body(&[&real]);

        for (method, decoy_sni) in [
            (DecoyMethod::Hello, "a.vn"),
            (DecoyMethod::Swap, "a.vn"),
            (DecoyMethod::Swap, extra_sni),
            (DecoyMethod::Swap, "longer-than-short.example.com"),
            (DecoyMethod::Get, "a.vn"),
            (DecoyMethod::Post, "a.vn"),
        ] {
            if decoy_sni.len() > extra_sni.len() {
                continue;
            }
            let opt = DecoyOptions {
                sni: decoy_sni.to_string(),
                method,
                drop: super::super::DecoyDropMode::Auto,
                strict: false,
                hex: Vec::new(),
            };
            let plan = build_decoy_plan(&real, &opt).unwrap_or_else(|e| panic!("{method:?}: {e}"));
            assert_eq!(plan.real.len(), plan.decoy.len());
            if matches!(method, DecoyMethod::Hello | DecoyMethod::Swap) {
                let rebuilt = reassemble_tls_body(&[&plan.real, &plan.tail]);
                assert_eq!(rebuilt, orig_body, "method {method:?} corrupted hello");
            } else {
                let mut rebuilt = plan.real.clone();
                rebuilt.extend_from_slice(&plan.tail);
                assert_eq!(rebuilt, real);
            }
        }
    }
}
