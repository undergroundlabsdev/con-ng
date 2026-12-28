// SPDX-License-Identifier: GPL-2.0-only
//! The viewer against what FreeRDP's shadow server sent on the build VM (tests/shadow-*.bin: from
//! its answer to the connection request on, without TLS and login), whole, cut and spoiled.

use con_ng_rdp::session::{End, SIDE_MAX, Screen, Session};
use ironrdp_input::{Operation, Scancode};
use ironrdp_pdu::rdp::server_license::ServerCertificate;
use ironrdp_pdu::rdp::server_license::cert::{CertificateType, X509CertificateChain};

const GFX: &[u8] = include_bytes!("shadow-gfx.bin");
const PLAIN: &[u8] = include_bytes!("shadow-plain.bin");

#[derive(Default)]
struct Page {
    sent: Vec<Vec<u8>>,
    size: (u16, u16),
    drawn: usize,
    picture: Vec<u8>,
}

impl Screen for Page {
    fn send(&mut self, b: &[u8]) {
        assert!(!b.is_empty());
        self.sent.push(b.to_vec());
    }
    fn size(&mut self, w: u16, h: u16) {
        assert!(w > 0 && h > 0 && w <= SIDE_MAX && h <= SIDE_MAX);
        self.size = (w, h);
        self.picture = vec![0; usize::from(w) * usize::from(h) * 4];
    }
    fn draw(&mut self, b: &[u8], x: u16, y: u16, w: u16, h: u16) {
        assert!(w > 0 && h > 0 && u32::from(x) + u32::from(w) <= u32::from(self.size.0));
        assert!(u32::from(y) + u32::from(h) <= u32::from(self.size.1));
        assert_eq!(b.len(), usize::from(w) * usize::from(h) * 4);
        for (i, row) in b.chunks_exact(usize::from(w) * 4).enumerate() {
            let at = ((usize::from(y) + i) * usize::from(self.size.0) + usize::from(x)) * 4;
            self.picture[at..at + row.len()].copy_from_slice(row);
        }
        self.drawn += 1;
    }
    fn pointer(&mut self, b: &[u8], w: u16, h: u16, _: u16, _: u16) {
        assert_eq!(b.len(), usize::from(w) * usize::from(h) * 4);
    }
    fn pointer_plain(&mut self, _: bool) {}
    fn logged_in(&mut self) {}
}

fn run(stream: &[u8], piece: usize, plain: bool) -> (Page, Result<(), End>) {
    let mut p = Page::default();
    let mut s = Session::new(1024, 768, plain).unwrap();
    for b in stream.chunks(piece) {
        if let Err(e) = s.feed(b, &mut p) {
            assert!(s.feed(b"\x03", &mut p).is_err(), "it went on after its end");
            return (p, Err(e));
        }
    }
    (p, Ok(()))
}

#[test]
fn draws_what_the_server_sent() {
    for (stream, plain) in [(GFX, false), (PLAIN, true)] {
        let (whole, end) = run(stream, usize::MAX, plain);
        assert_eq!(end, Ok(()));
        assert_eq!(whole.size, (1024, 768));
        assert!(whole.drawn > 0);
        // The terminal's white at the left, the empty desktop's black at the right.
        let at = |x: usize, y: usize| &whole.picture[(y * 1024 + x) * 4..][..4];
        assert!(at(500, 400)[..3].iter().all(|c| *c > 0xf0), "{:?}", at(500, 400));
        assert!(at(900, 100)[..3].iter().all(|c| *c < 0x10), "{:?}", at(900, 100));
        assert!(whole.picture.chunks_exact(4).all(|c| c[3] == 0xff || c == [0; 4]), "a point that can be seen through");
        // In what pieces it comes makes no difference.
        for piece in [1, 7, 1460] {
            let (cut, end) = run(stream, piece, plain);
            assert_eq!(end, Ok(()));
            assert!(cut.picture == whole.picture && cut.sent == whole.sent, "in pieces of {piece}");
        }
    }
}

#[test]
fn sends_no_login() {
    let (p, _) = run(GFX, usize::MAX, false);
    let all = p.sent.concat();
    assert!(!all.is_empty());
    // The first message is the MCS connect-initial (TPKT, X.224 data): not a second request.
    assert_eq!((p.sent[0][0], p.sent[0][5]), (3, 0xf0));
    // Its channels: the one for pictures alone. No clipboard, drives, printers, sound.
    let has = |n: &[u8]| all.windows(n.len()).any(|w| w == n);
    assert!(has(b"drdynvc"));
    for other in [&b"cliprdr"[..], b"rdpdr", b"rdpsnd", b"rail"] {
        assert!(!has(other), "{}", String::from_utf8_lossy(other));
    }
}

#[test]
fn keys_and_mouse() {
    let mut p = Page::default();
    let mut s = Session::new(1024, 768, false).unwrap();
    s.input(Operation::KeyPressed(Scancode::from_u16(0x1e)), &mut p).unwrap();
    assert!(p.sent.is_empty(), "a key before there is a session");
    s.feed(GFX, &mut p).unwrap();
    p.sent.clear();
    s.input(Operation::KeyPressed(Scancode::from_u16(0x1e)), &mut p).unwrap();
    assert_eq!(p.sent, [[0x04, 0x04, 0x00, 0x1e]]); // one fast-path event: key 1e down
    p.sent.clear();
    s.release(&mut p).unwrap(); // the window is left: nothing stays pressed
    assert_eq!(p.sent.concat()[2..], [0x01, 0x1e]);
    p.sent.clear();
    s.whole(&mut p).unwrap();
    assert!(!p.sent.is_empty(), "the whole picture was not asked for");
}

/// Text goes as its letters (fast-path event 4: flags, then the letter's UTF-16), whatever keys the
/// server's keyboard has; line ends and tabs as their keys. Each is let go at once.
#[test]
fn text_as_keys() {
    let mut p = Page::default();
    let mut s = Session::new(1024, 768, false).unwrap();
    assert_eq!(s.text("a", &mut p), Ok(false), "there is no session yet");
    assert!(p.sent.is_empty());
    s.feed(GFX, &mut p).unwrap();
    p.sent.clear();
    assert_eq!(s.text("A€", &mut p), Ok(true));
    let letters = [0x80, 0x41, 0, 0x81, 0x41, 0, 0x80, 0xac, 0x20, 0x81, 0xac, 0x20];
    assert_eq!(p.sent, [[&[0x10, 14][..], &letters].concat()], "one message");
    p.sent.clear();
    s.text("\n\t\u{1b}\u{8}", &mut p).unwrap();
    assert_eq!(p.sent.concat()[2..], [0, 0x1c, 1, 0x1c, 0, 0x0f, 1, 0x0f, 0, 0x01, 1, 0x01, 0, 0x0e, 1, 0x0e]);
    p.sent.clear();
    s.text("\u{1f600}", &mut p).unwrap(); // two halves
    assert_eq!(p.sent.concat()[2..], [0x80, 0x3d, 0xd8, 0x80, 0x00, 0xde, 0x81, 0x3d, 0xd8, 0x81, 0x00, 0xde]);
    p.sent.clear();
    s.release(&mut p).unwrap();
    assert!(p.sent.is_empty(), "nothing is held");
}

#[test]
fn cut_anywhere_it_waits() {
    for n in (0..GFX.len().min(4096)).chain((4096..GFX.len()).step_by(997)) {
        let (_, end) = run(&GFX[..n], usize::MAX, false);
        assert_eq!(end, Ok(()), "cut at {n}");
    }
}

/// Spoiled bytes end the session or are taken for what they are; nothing else. A panic would end
/// the WASM program: the page takes that for the end too, but it is not what is wanted.
#[test]
fn spoiled_bytes_do_not_panic() {
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        usize::try_from(x % n as u64).unwrap()
    };
    let rounds = std::env::var("ROUNDS").ok().and_then(|r| r.parse().ok()).unwrap_or(300);
    let mut ended = 0;
    let mut panics = std::collections::BTreeMap::new();
    std::panic::set_hook(Box::new(|_| {}));
    for round in 0..rounds {
        let (from, plain) = if round % 2 == 0 { (GFX, false) } else { (PLAIN, true) };
        let mut b = from.to_vec();
        let reach = if next(2) == 0 { b.len().min(3000) } else { b.len() };
        for _ in 0..=next(4) {
            let at = next(reach);
            b[at] = u8::try_from(next(256)).unwrap();
        }
        let r = std::panic::catch_unwind(|| run(&b, usize::MAX, plain).1.is_err());
        match r {
            Ok(e) => ended += usize::from(e),
            Err(e) => {
                let why = e.downcast_ref::<String>().cloned().or(e.downcast_ref::<&str>().map(|s| (*s).to_owned()));
                *panics.entry(why.unwrap_or_default()).or_insert(0) += 1;
            }
        }
    }
    let _ = std::panic::take_hook();
    assert!(ended > 0);
    assert!(panics.is_empty(), "{panics:#?}");
}

#[test]
fn another_place_is_not_gone_to() {
    // The server's answer to the request says a failure, or is no answer at all.
    for b in [&b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x03\x00\x08\x00\x05\x00\x00\x00"[..], b"HTTP/1.1 400 Bad Request\r\n\r\n", b"RFB 003.008\n"] {
        let (p, end) = run(b, usize::MAX, false);
        assert!(matches!(end, Err(End::Broken(_))), "{end:?}");
        assert!(p.sent.is_empty());
    }
    // Old RDP encryption (protocol 0) is refused.
    let (p, end) = run(b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x00\x08\x00\x00\x00\x00\x00", usize::MAX, false);
    assert!(matches!(end, Err(End::Broken(_))) && p.sent.is_empty(), "{end:?}");
}

#[test]
fn sizes() {
    for (w, h) in [(0, 0), (199, 600), (800, 199), (SIDE_MAX + 1, 600), (u16::MAX, u16::MAX)] {
        assert!(Session::new(w, h, false).is_err(), "{w}x{h}");
    }
    assert!(Session::new(SIDE_MAX, SIDE_MAX, false).is_ok());
}

/// The patch to ironrdp-pdu: the key that it reads out of a certificate is the one that OpenSSL
/// reads, and a certificate cut anywhere, or with bytes behind it, is refused.
#[test]
fn the_certificates_key() {
    let key = |der: &[u8]| {
        ServerCertificate {
            issued_permanently: true,
            certificate: CertificateType::X509(X509CertificateChain { certificate_array: vec![vec![0], der.to_vec()] }),
        }
        .get_public_key()
    };
    let der = include_bytes!("cert.der");
    assert_eq!(key(der).unwrap(), include_bytes!("cert-key.der"));
    assert_eq!(key(include_bytes!("cert-v1.der")).unwrap(), include_bytes!("cert-key.der")); // without a version
    for n in 0..der.len() {
        assert!(key(&der[..n]).is_err(), "cut at {n}");
    }
    assert!(key(&[&der[..], &[0]].concat()).is_err());
    for at in 0..der.len() {
        let mut b = der.to_vec();
        b[at] ^= 0x80;
        let _ = key(&b); // no panic
    }
}

/// How much of the stream is whole messages.
fn whole_messages(b: &[u8]) -> usize {
    let mut at = 0;
    while let Ok(Some(i)) = ironrdp_pdu::find_size(&b[at..]) {
        if at + i.length > b.len() {
            break;
        }
        at += i.length;
    }
    at
}

/// The server sends people to another machine: over, and nothing of what it said goes anywhere.
#[test]
fn a_redirection_ends_it() {
    use ironrdp_pdu::rdp::headers::{ShareControlHeader, ShareControlPdu};
    use ironrdp_pdu::rdp::server_redirection::{ServerRedirectionFlags, ServerRedirectionPdu};
    let redirection = ServerRedirectionPdu {
        session_id: 7,
        flags: ServerRedirectionFlags::empty(),
        target_net_address: None,
        load_balance_info: Some(b"Cookie: msts=somewhere-else\r\n".to_vec()),
        username: None,
        domain: None,
        password: Some(b"s\0e\0c\0r\0e\0t\0\0\0".to_vec()),
        target_fqdn: None,
        target_netbios_name: None,
        tsv_url: None,
        redirection_guid: None,
        target_certificate: None,
        target_net_addresses: None,
    };
    let said = ironrdp_core::encode_vec(&ShareControlHeader {
        share_control_pdu: ShareControlPdu::ServerRedirect(Box::new(redirection)),
        pdu_source: 1002,
        share_id: 0,
    })
    .unwrap();
    let message = ironrdp_core::encode_vec(&ironrdp_pdu::x224::X224(ironrdp_pdu::mcs::SendDataIndication {
        initiator_id: 1002,
        channel_id: 1003,
        user_data: said.into(),
    }))
    .unwrap();
    let mut p = Page::default();
    let mut s = Session::new(1024, 768, false).unwrap();
    s.feed(&GFX[..whole_messages(GFX)], &mut p).unwrap();
    p.sent.clear();
    assert_eq!(s.feed(&message, &mut p), Err(End::Redirected));
    assert!(p.sent.is_empty());
    assert!(s.feed(&message, &mut p).is_err());
}

/// The server's reason comes back as its number out of the library's text.
#[test]
fn reasons_are_numbers() {
    use con_ng_rdp::session::reason;
    use ironrdp_pdu::rdp::server_error_info::ErrorInfo;
    for n in [1, 3, 5, 0xc, 0x19, 0x1a, 0x102, 0x10c9, 0xffff_0001] {
        assert_eq!(reason(&ErrorInfo::from(n).description()), n, "{n:#x}");
    }
    assert_eq!((reason(""), reason("anything"), reason("[Unknown error info] 0xzz")), (0, 0, 0));
}

/// The terminal's empty part is white in both ways, up to what the compression loses.
#[test]
fn white_is_white() {
    for (stream, plain) in [(GFX, false), (PLAIN, true)] {
        let p = run(stream, usize::MAX, plain).0.picture;
        let mut least = 255;
        for y in 60..640 {
            for x in 300..600 {
                let v = *p[(y * 1024 + x) * 4..][..3].iter().min().unwrap();
                least = least.min(v);
            }
        }
        assert!(least >= if plain { 255 } else { 250 }, "plain {plain}: {least}");
    }
}
