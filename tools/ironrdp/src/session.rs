// SPDX-License-Identifier: GPL-2.0-only
//! One RDP session, from the server's connection answer to its end. Bytes in, bytes and pictures
//! out: there is no network here, no address, no login and no clipboard, drive, printer, camera
//! or sound. What the sequence of steps is was taken from IronRDP's own web client
//! (crates/ironrdp-web, MIT or Apache-2.0, taken under MIT).

use core::net::{Ipv4Addr, SocketAddr};

use ironrdp_connector::connection_activation::{ConnectionActivationFactory, ConnectionActivationSequence, ConnectionActivationState};
use ironrdp_connector::{
    BitmapConfig, ClientConnector, ClientConnectorState, Config, ConnectionOutcome,
    ConnectorError, ConnectorErrorKind, Credentials, DesktopSize, Sequence,
};
use ironrdp_core::WriteBuf;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_egfx::client::{GraphicsPipelineClient, GraphicsPipelineHandler};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{Database, Operation, Scancode, synchronize_event};
use ironrdp_pdu::geometry::{InclusiveRectangle, Rectangle as _};
use ironrdp_pdu::rdp::capability_sets::{BitmapCodecs, InputFlags, client_codecs_capabilities};
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_pdu::rdp::server_error_info::ErrorInfo;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput, GracefulDisconnectReason};

/// The most a message of the server's may be: a TPKT's length has 16 bits.
const MESSAGE_MAX: usize = 0xffff;

/// The largest desktop that is drawn, each way. RDP's own limit is 8192, and a picture has four
/// bytes for each point.
pub const SIDE_MAX: u16 = 4096;

/// What a session wants done.
pub trait Screen {
    fn send(&mut self, bytes: &[u8]);
    /// The desktop has this size from now on, and is empty.
    fn size(&mut self, width: u16, height: u16);
    /// `rgba` has the rows of this part of the desktop, all of it opaque.
    fn draw(&mut self, rgba: &[u8], x: u16, y: u16, width: u16, height: u16);
    fn pointer(&mut self, rgba: &[u8], width: u16, height: u16, hot_x: u16, hot_y: u16);
    /// The browser's own pointer, or none.
    fn pointer_plain(&mut self, shown: bool);
    /// The server says that somebody is logged in.
    fn logged_in(&mut self);
}

/// Why a session is over. After it nothing more is done with it.
#[derive(Debug, PartialEq, Eq)]
pub enum End {
    /// The server or the person ended it, with the server's reason (ERRINFO_...) or 0.
    Over(u32),
    /// The server names another one to go to. Nothing of what it said is kept.
    Redirected,
    /// Not RDP, or not as agreed.
    Broken(String),
}

struct NoEvents;
impl GraphicsPipelineHandler for NoEvents {}

enum Stage {
    Connecting(Box<ClientConnector>),
    Active,
    /// The server starts the desktop anew, for instance with another size.
    Again(Box<ConnectionActivationSequence>),
    Over,
}

pub struct Session {
    stage: Stage,
    waiting: Vec<u8>,
    /// Whether the server has said anything yet.
    begun: bool,
    out: WriteBuf,
    active: Option<ActiveStage>,
    factory: Option<ConnectionActivationFactory>,
    image: DecodedImage,
    shown: (u16, u16),
    redraw: (bool, bool),
    part: Vec<u8>,
    input: Database,
    /// Whether the server takes letters in place of keys.
    letters: bool,
    /// Text that came while the desktop was being started anew: it is sent after that.
    later: String,
}

fn broken(what: &str, e: impl core::fmt::Display) -> End {
    End::Broken(format!("{what}: {e}"))
}

/// The library gives the server's reason as its own text for the number. The number is wanted:
/// the page has words of its own, and shows nothing that comes out of the frame.
pub fn reason(text: &str) -> u32 {
    if let Some(hex) = text.strip_prefix("[Unknown error info] 0x") {
        return u32::from_str_radix(hex, 16).unwrap_or(0);
    }
    (1..0x1200).find(|n| ErrorInfo::from(*n).description() == text).unwrap_or(0)
}

fn step(what: &str, e: &ConnectorError) -> End {
    match e.kind() {
        ConnectorErrorKind::AccessDenied => End::Broken(format!("{what}: access denied")),
        // Its text may hold what the server sent; the kind is enough.
        ConnectorErrorKind::Custom => End::Broken(what.to_owned()),
        k => End::Broken(format!("{what}: {k}")),
    }
}

fn config(width: u16, height: u16, plain: bool) -> Config {
    #[expect(deprecated, reason = "enable_audio_playback has to be given")]
    Config {
        // The unit has made the login, if there is one. Nothing is known here, so nothing is sent.
        credentials: Credentials::UsernamePassword { username: String::new(), password: String::new() },
        domain: None,
        autologon: false,
        enable_tls: true,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        keyboard_type: ironrdp_pdu::gcc::KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_layout: 0, // the server's
        keyboard_functional_keys_count: 12,
        connection_type: ironrdp_pdu::gcc::ConnectionType::BroadbandLow,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize { width, height },
        monitor_layout: None,
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        bitmap: Some(if plain {
            // Servers of Windows 7's time.
            BitmapConfig { color_depth: 32, lossy_compression: false, codecs: BitmapCodecs(Vec::new()), drawing_orders: false }
        } else {
            BitmapConfig {
                color_depth: 16,
                lossy_compression: true,
                codecs: client_codecs_capabilities(&[]).unwrap_or(BitmapCodecs(Vec::new())),
                drawing_orders: false,
            }
        }),
        client_build: 0,
        client_name: "con-ng".to_owned(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(), // as others say it
        alternate_shell: String::new(),
        work_dir: String::new(),
        platform: ironrdp_pdu::rdp::capability_sets::MajorPlatformType::UNSPECIFIED,
        hardware_id: None,
        request_data: None,
        license_cache: None,
        enable_audio_playback: false,
        enable_audio_capture: false,
        redirect_multiple_audio_devices: false,
        audio_playback_mode: None,
        remote_application_mode: false,
        rail_support_level: ironrdp_pdu::rdp::capability_sets::RailSupportLevel::SUPPORTED,
        performance_flags: PerformanceFlags::DISABLE_WALLPAPER
            | PerformanceFlags::DISABLE_FULLWINDOWDRAG
            | PerformanceFlags::DISABLE_MENUANIMATIONS
            | PerformanceFlags::DISABLE_CURSOR_SHADOW,
        timezone_info: TimezoneInfo::default(),
        dynamic_time_zone: None,
        compression_type: None,
        enable_server_pointer: true,
        pointer_software_rendering: false,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: !plain,
        rdp_version: ironrdp_pdu::gcc::RdpVersion::V5_PLUS,
    }
}

impl Session {
    /// `plain`: without the newer way of sending pictures, for servers that make mistakes with it.
    pub fn new(width: u16, height: u16, plain: bool) -> Result<Self, End> {
        if !(200..=SIDE_MAX).contains(&width) || !(200..=SIDE_MAX).contains(&height) {
            return Err(End::Broken("no size for a desktop".to_owned()));
        }
        let mut connector =
            ClientConnector::new(config(width, height, plain), SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        let mut channels = DrdynvcClient::new();
        if !plain {
            // No H.264: without a decoder it is not offered.
            channels = channels.with_dynamic_channel(GraphicsPipelineClient::new(Box::new(NoEvents), None));
        }
        connector.attach_static_channel(channels);
        // The unit has asked the server already, in its own words. What is made here is dropped; it
        // only takes the connector to where it waits for the server's answer.
        let mut asked = WriteBuf::new();
        connector.step_no_input(&mut asked).map_err(|e| step("start", &e))?;
        Ok(Self {
            stage: Stage::Connecting(Box::new(connector)),
            waiting: Vec::new(),
            begun: false,
            out: WriteBuf::new(),
            active: None,
            factory: None,
            image: DecodedImage::new(PixelFormat::RgbA32, 1, 1),
            shown: (0, 0),
            redraw: (false, false),
            part: Vec::new(),
            input: Database::new(),
            letters: false,
            later: String::new(),
        })
    }

    /// Bytes of the server's, in pieces of any size. The first message is its answer to the
    /// connection request, as it came; TLS and the login lie between that and the next one.
    pub fn feed(&mut self, bytes: &[u8], screen: &mut impl Screen) -> Result<(), End> {
        let mut waiting = core::mem::take(&mut self.waiting);
        waiting.extend_from_slice(bytes);
        // The answer to the request is a TPKT. Another service's words could pass for the start of
        // a long message, and be waited for.
        if !self.begun && waiting.first().is_some_and(|b| *b != 3) {
            self.stage = Stage::Over;
            return Err(End::Broken("this is not Remote Desktop".to_owned()));
        }
        self.begun |= !waiting.is_empty();
        let mut at = 0;
        let r = loop {
            match self.message(&waiting[at..], screen) {
                Ok(0) => break Ok(()),
                Ok(n) => at += n,
                Err(e) => break Err(e),
            }
        };
        if r.is_err() {
            self.stage = Stage::Over;
            return r;
        }
        waiting.drain(..at);
        self.waiting = waiting;
        Ok(())
    }

    /// The first whole message of `b`: its length, or 0 if it is not all here.
    fn message(&mut self, b: &[u8], screen: &mut impl Screen) -> Result<usize, End> {
        let hint = match &self.stage {
            Stage::Over => return Err(End::Over(0)),
            Stage::Connecting(c) => Some(c.next_pdu_hint()),
            Stage::Again(a) => Some(a.next_pdu_hint()),
            Stage::Active => None,
        };
        if let Some(hint) = hint {
            let n = match hint {
                None => 0, // a step of its own, without a message
                Some(h) => match h.find_size(b).map_err(|e| broken("connecting", e))? {
                    Some((_, n)) if n > MESSAGE_MAX || n == 0 => return Err(End::Broken("a message too long".to_owned())),
                    Some((_, n)) if n <= b.len() => n,
                    _ => return Ok(0),
                },
            };
            let more = hint.is_none();
            self.steps(&b[..n], screen)?;
            // Steps without a message follow by themselves.
            return if more { self.message(b, screen) } else { Ok(n) };
        }
        let info = match ironrdp_pdu::find_size(b).map_err(|e| broken("a message", e))? {
            Some(i) if i.length == 0 || i.length > MESSAGE_MAX => return Err(End::Broken("a message too long".to_owned())),
            Some(i) if i.length <= b.len() => i,
            _ => return Ok(0),
        };
        let Some(active) = self.active.as_mut() else { return Err(End::Broken("no session".to_owned())) };
        let outputs = active
            .process(&mut self.image, info.action, &b[..info.length], None)
            .map_err(|e| broken("the session", e))?;
        self.outputs(outputs, screen)?;
        Ok(info.length)
    }

    fn steps(&mut self, input: &[u8], screen: &mut impl Screen) -> Result<(), End> {
        self.out.clear();
        match &mut self.stage {
            Stage::Connecting(c) => {
                c.step(input, None, &mut self.out).map_err(|e| step("connecting", &e))?;
                if c.should_perform_security_upgrade() {
                    c.mark_security_upgrade_as_done(); // the unit's TLS
                }
                if c.should_perform_credssp() {
                    c.mark_credssp_as_done(); // the unit's login
                }
                if !self.out.filled().is_empty() {
                    screen.send(self.out.filled());
                }
                if let Some(outcome) = c.take_outcome_if_done() {
                    self.connected(outcome, screen)?;
                }
            }
            Stage::Again(a) => {
                a.step(input, None, &mut self.out).map_err(|e| step("starting anew", &e))?;
                if !self.out.filled().is_empty() {
                    screen.send(self.out.filled());
                }
                match a.connection_activation_state() {
                    ConnectionActivationState::Finalized {
                        desktop_size,
                        share_id,
                        static_channel_chunk_size,
                        enable_server_pointer,
                        pointer_software_rendering,
                        refresh_rect_support,
                        suppress_output_support,
                        input_flags,
                        ..
                    } => {
                        let (io, user) = (a.io_channel_id(), a.user_channel_id());
                        self.desktop(desktop_size, screen)?;
                        self.redraw = (refresh_rect_support, suppress_output_support);
                        let ok = self.active.as_mut().is_some_and(|s| {
                            s.reactivate(
                                io,
                                user,
                                share_id,
                                enable_server_pointer,
                                pointer_software_rendering,
                                static_channel_chunk_size,
                            )
                        });
                        if !ok {
                            return Err(End::Broken("starting anew: the channels' size".to_owned()));
                        }
                        self.stage = Stage::Active;
                        self.letters = input_flags.contains(InputFlags::UNICODE);
                        self.typed(screen)?;
                    }
                    ConnectionActivationState::Redirected { .. } => return Err(End::Redirected),
                    _ => {}
                }
            }
            Stage::Active | Stage::Over => {}
        }
        Ok(())
    }

    fn connected(&mut self, outcome: ConnectionOutcome, screen: &mut impl Screen) -> Result<(), End> {
        let ConnectionOutcome::Connected(r) = outcome else { return Err(End::Redirected) };
        self.desktop(r.desktop_size, screen)?;
        self.redraw = (r.refresh_rect_support, r.suppress_output_support);
        self.letters = r.input_flags.contains(InputFlags::UNICODE);
        self.factory = Some(r.activation_factory);
        self.active = Some(
            ActiveStageBuilder {
                static_channels: r.static_channels,
                user_channel_id: r.user_channel_id,
                io_channel_id: r.io_channel_id,
                message_channel_id: r.message_channel_id,
                share_id: r.share_id,
                compression_type: r.compression_type,
                enable_server_pointer: r.enable_server_pointer,
                pointer_software_rendering: r.pointer_software_rendering,
            }
            .build(),
        );
        self.stage = Stage::Active;
        Ok(())
    }

    fn desktop(&mut self, size: DesktopSize, screen: &mut impl Screen) -> Result<(), End> {
        if size.width == 0 || size.height == 0 || size.width > SIDE_MAX || size.height > SIDE_MAX {
            return Err(End::Broken(format!("a desktop of {}x{}", size.width, size.height)));
        }
        self.image = DecodedImage::new(PixelFormat::RgbA32, 1, 1); // the old one goes first
        self.image = DecodedImage::new(PixelFormat::RgbA32, size.width, size.height);
        self.sized(screen)
    }

    fn sized(&mut self, screen: &mut impl Screen) -> Result<(), End> {
        let now = (self.image.width(), self.image.height());
        if now == self.shown {
            return Ok(());
        }
        if now.0 == 0 || now.1 == 0 || now.0 > SIDE_MAX || now.1 > SIDE_MAX {
            return Err(End::Broken(format!("a desktop of {}x{}", now.0, now.1)));
        }
        self.shown = now;
        screen.size(now.0, now.1);
        Ok(())
    }

    fn outputs(&mut self, outputs: Vec<ActiveStageOutput>, screen: &mut impl Screen) -> Result<(), End> {
        self.sized(screen)?; // the picture's own channel may have given it another size
        for o in outputs {
            match o {
                ActiveStageOutput::ResponseFrame(f) if !f.is_empty() => screen.send(&f),
                ActiveStageOutput::GraphicsUpdate(r) => self.draw(&r, screen),
                ActiveStageOutput::PointerDefault => screen.pointer_plain(true),
                ActiveStageOutput::PointerHidden => screen.pointer_plain(false),
                ActiveStageOutput::PointerBitmap(p) => {
                    let n = usize::from(p.width) * usize::from(p.height) * 4;
                    if n > 0 && p.bitmap_data.len() == n {
                        screen.pointer(&p.bitmap_data, p.width, p.height, p.hotspot_x, p.hotspot_y);
                    }
                }
                ActiveStageOutput::DeactivateAll => {
                    let Some(f) = &self.factory else { return Err(End::Broken("no session".to_owned())) };
                    self.stage = Stage::Again(Box::new(f.create()));
                }
                ActiveStageOutput::SaveSessionInfo { logon_complete: true } => screen.logged_in(),
                ActiveStageOutput::ServerRedirection(_) => return Err(End::Redirected),
                ActiveStageOutput::Terminate(why) => {
                    return Err(End::Over(match why {
                        GracefulDisconnectReason::UserInitiated | GracefulDisconnectReason::ServerInitiated => 0,
                        GracefulDisconnectReason::Other(s) => reason(&s),
                    }));
                }
                // Among them the cookie for coming back without a login: it is dropped.
                _ => {}
            }
        }
        let broken_picture = self.active.as_mut().is_some_and(ActiveStage::take_bitmap_recovery_request);
        if broken_picture && matches!(self.stage, Stage::Active) {
            self.whole(screen)?;
        }
        Ok(())
    }

    fn draw(&mut self, r: &InclusiveRectangle, screen: &mut impl Screen) {
        let (w, h) = (self.image.width(), self.image.height());
        if r.left > r.right || r.top > r.bottom || r.right >= w || r.bottom >= h {
            return;
        }
        let (stride, row) = (usize::from(w) * 4, usize::from(r.width()) * 4);
        self.part.clear();
        for y in r.top..=r.bottom {
            let from = usize::from(y) * stride + usize::from(r.left) * 4;
            self.part.extend_from_slice(&self.image.data()[from..from + row]);
        }
        for p in self.part.chunks_exact_mut(4) {
            p[3] = 0xff;
        }
        screen.draw(&self.part, r.left, r.top, r.width(), r.height());
    }

    /// Ask the server for the whole picture again.
    pub fn whole(&mut self, screen: &mut impl Screen) -> Result<(), End> {
        if let (Stage::Active, Some(a)) = (&self.stage, &self.active) {
            let (rect, suppress) = self.redraw;
            for f in a
                .request_full_redraw(self.image.width(), self.image.height(), rect, suppress)
                .map_err(|e| broken("the whole picture", e))?
            {
                screen.send(&f);
            }
        }
        Ok(())
    }

    fn events(
        &mut self,
        events: &[ironrdp_pdu::input::fast_path::FastPathInputEvent],
        screen: &mut impl Screen,
    ) -> Result<(), End> {
        let (Stage::Active, Some(a)) = (&self.stage, self.active.as_mut()) else { return Ok(()) };
        let outputs = a.process_fastpath_input(&mut self.image, events).map_err(|e| broken("input", e))?;
        self.outputs(outputs, screen)
    }

    pub fn input(&mut self, op: Operation, screen: &mut impl Screen) -> Result<(), End> {
        if !matches!(self.stage, Stage::Active) {
            return Ok(()); // nobody is there yet; it is not kept
        }
        let events = self.input.apply([op]);
        self.events(&events, screen)
    }

    /// Text as key presses: its letters as such, whatever keyboard the server has, and line ends,
    /// tabs, Esc and Backspace as those keys. False: the server takes no letters.
    pub fn text(&mut self, text: &str, screen: &mut impl Screen) -> Result<bool, End> {
        if !self.letters {
            return Ok(false);
        }
        self.later.push_str(text);
        self.typed(screen)?;
        Ok(true)
    }

    fn typed(&mut self, screen: &mut impl Screen) -> Result<(), End> {
        if !matches!(self.stage, Stage::Active) {
            return Ok(());
        }
        let text = core::mem::take(&mut self.later);
        let events = self.input.apply(text.chars().flat_map(|c| {
            let key = |code| [Operation::KeyPressed(Scancode::from_u8(false, code)), Operation::KeyReleased(Scancode::from_u8(false, code))];
            match c {
                '\n' => key(0x1c),
                '\t' => key(0x0f),
                '\u{8}' => key(0x0e),
                '\u{1b}' => key(0x01),
                c => [Operation::UnicodeKeyPressed(c), Operation::UnicodeKeyReleased(c)],
            }
        }));
        self.events(&events, screen)
    }

    /// All keys and buttons up, as when the browser's window is left.
    pub fn release(&mut self, screen: &mut impl Screen) -> Result<(), End> {
        let events = self.input.release_all();
        self.events(&events, screen)
    }

    pub fn locks(&mut self, scroll: bool, num: bool, caps: bool, screen: &mut impl Screen) -> Result<(), End> {
        self.events(&[synchronize_event(scroll, num, caps, false)], screen)
    }
}

trait Done {
    fn take_outcome_if_done(&mut self) -> Option<ConnectionOutcome>;
}

impl Done for ClientConnector {
    fn take_outcome_if_done(&mut self) -> Option<ConnectionOutcome> {
        ClientConnectorState::take_outcome(&mut self.state)
    }
}
