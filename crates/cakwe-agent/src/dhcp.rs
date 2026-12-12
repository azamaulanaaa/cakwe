//! DHCPv4 client logic for the guest network interface.
//!
//! The client sends DISCOVER requests. The client accepts a direct
//! ACK. The client accepts an OFFER and then sends REQUEST. The
//! client waits for the ACK. The client retries each phase until
//! a fresh deadline passes. No answer in time gives no
//! configuration. The client
//! never writes `/etc/resolv.conf`. The fixed DNS servers from the
//! agent idle path stay in effect. The client renews a finite
//! lease on request. The renewer runs in a child process. The
//! child resends REQUEST at the renew time. The child rebinds at
//! the rebind time. The PID 1 personality installs the
//! configuration on a fresh boot. A renewal adds or replaces
//! and removes nothing. A changed configuration can leave the
//! old address and routes installed beside the new ones.
//! `Route4` and `LeaseConfig` are plain parsed data.
//! Their fields stay public to the crate so the PID 1 personality
//! reads them directly.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The longest DHCP message the client advertises and accepts.
const MAX_MESSAGE_SIZE: u16 = 4096;
/// The receive buffer size in bytes.
///
/// The client advertises this maximum in option 57. The buffer
/// matches the advertised maximum. A larger reply from a
/// non-compliant server truncates.
const BUFFER_SIZE: usize = 4096;
/// How long the client retransmits before giving up.
///
/// The window is 8 seconds per phase.
const RETRY_WINDOW: Duration = Duration::from_secs(8);
/// The base retransmit interval of one attempt.
///
/// The base interval is 250 milliseconds.
const RETRY_INTERVAL: Duration = Duration::from_millis(250);
/// How long one renewal attempt waits for a reply.
pub(crate) const RENEW_WAIT: Duration = Duration::from_secs(3);
/// The fixed packet size without options.
const PACKET_BASE_SIZE: usize = 240;
/// The full client packet size in bytes.
const PACKET_SIZE: usize = 300;
/// The server host name field range.
const SNAME_FIELD: std::ops::Range<usize> = 44..108;
/// The boot file name field range.
const FILE_FIELD: std::ops::Range<usize> = 108..236;
/// The option overload code (RFC 2132 option 52).
const DHCP_OPTION_OVERLOAD: u8 = 52;
/// The classless routes option code (RFC 2132 option 121).
const CLASSLESS_ROUTES: u8 = 121;
/// The requested parameter codes for option 55.
const REQUESTED_OPTIONS: &[u8] = &[1, CLASSLESS_ROUTES, 3, 6, 26];
/// The DHCPOFFER message type.
const MSG_OFFER: u8 = 2;
/// The DHCPREQUEST message type.
const MSG_REQUEST: u8 = 3;
/// The DHCPACK message type.
const MSG_ACK: u8 = 5;
/// The DHCPNAK message type.
const MSG_NAK: u8 = 6;
/// The DHCP server port (RFC 2131).
pub(crate) const SERVER_PORT: u16 = 67;
/// The BOOTREQUEST opcode (RFC 2131).
const BOOTREQUEST: u8 = 1;
/// The BOOTREPLY opcode (RFC 2131).
const BOOTREPLY: u8 = 2;
/// The Ethernet hardware type (RFC 2131).
const HTYPE_ETHERNET: u8 = 1;
/// The Ethernet hardware address length in bytes.
const HLEN_ETHERNET: u8 = 6;
/// The broadcast reply flag (RFC 2131).
const FLAG_BROADCAST: u16 = 0x8000;
/// The DHCP magic cookie (RFC 2132).
const MAGIC_COOKIE: u32 = 0x6382_5363;

/// One route from the DHCP configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Route4 {
    /// The route destination.
    pub(crate) destination: Ipv4Addr,
    /// The route prefix length in bits.
    pub(crate) prefix_len: u8,
    /// The gateway for the route.
    ///
    /// `None` means a directly connected route.
    pub(crate) gateway: Option<Ipv4Addr>,
}

/// The configuration from one DHCP lease.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LeaseConfig {
    /// The leased IPv4 address.
    pub(crate) address: Ipv4Addr,
    /// The leased prefix length in bits.
    ///
    /// The value is 32 when the reply has no mask option.
    pub(crate) prefix_len: u8,
    /// The routes to install, link routes first.
    pub(crate) routes: Vec<Route4>,
    /// The interface MTU in bytes.
    ///
    /// The value is 65520 when the reply has no MTU option. The
    /// value stays within 1280 to 65520.
    pub(crate) mtu: u16,
    /// The lease duration in seconds.
    ///
    /// The value is 0 when the reply has no lease option. The
    /// value `u32::MAX` means an infinite lease.
    pub(crate) lease_secs: u32,
    /// The server identifier from option 54.
    ///
    /// The value is unspecified when the reply has no server
    /// identifier option.
    pub(crate) server_id: Ipv4Addr,
    /// The renew time in seconds from the lease start.
    ///
    /// The value is half the lease duration when the reply has no
    /// renew option (option 58).
    pub(crate) renew_secs: u32,
    /// The rebind time in seconds from the lease start.
    ///
    /// The value is seven eighths of the lease duration when the
    /// reply has no rebind option (option 59).
    pub(crate) rebind_secs: u32,
}

/// The result of one renewal attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RenewReply {
    /// The server acknowledged the lease with a configuration.
    Ack(LeaseConfig),
    /// The server rejected the lease.
    Nak,
}

/// Run one DHCP transaction on `socket`.
///
/// The transaction sends DISCOVER with the rapid commit option. A
/// direct ACK completes the transaction. An OFFER completes the
/// transaction through REQUEST and ACK. The client retransmits
/// each phase until a fresh 8-second window passes.
///
/// # Errors
///
/// Returns an error when a send or receive fails for a reason
/// other than a timeout. Returns an error when the ACK does not
/// parse. No OFFER or direct ACK during DISCOVER returns
/// `Ok(None)`. No ACK during REQUEST returns a timed-out error.
#[must_use = "the lease configuration must not be discarded"]
pub(crate) fn run(socket: &UdpSocket, xid: u32, mac: [u8; 6]) -> io::Result<Option<LeaseConfig>> {
    let deadline = Instant::now() + RETRY_WINDOW;
    let interval = jitter(RETRY_INTERVAL);
    let discover = discover_packet(xid, mac);
    let Some((offer, from)) = exchange(
        socket,
        &discover,
        xid,
        &mac,
        &[MSG_OFFER, MSG_ACK],
        deadline,
        interval,
    )?
    else {
        return Ok(None);
    };
    if message_type(&offer) == MSG_ACK {
        return config_from_ack(&offer).map(Some);
    }

    let offered = Ack::parse(&offer)?;
    let server_id = match from {
        SocketAddr::V4(from) => *from.ip(),
        SocketAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
    };
    let request = request_packet(xid, mac, offered.address, server_id);
    let request_deadline = Instant::now() + RETRY_WINDOW;
    let Some((ack, _from)) = exchange(
        socket,
        &request,
        xid,
        &mac,
        &[MSG_ACK],
        request_deadline,
        interval,
    )?
    else {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "no DHCP acknowledgement received",
        ));
    };
    config_from_ack(&ack).map(Some)
}

/// Send one renewal REQUEST and wait for the reply.
///
/// The request carries the leased address as `ciaddr`. The
/// destination is the issuing server for a renew and the
/// broadcast address for a rebind. One send happens per call.
/// The wait bounds the total attempt. Non-matching replies do
/// not extend the wait. A timeout returns `Ok(None)`.
///
/// # Errors
///
/// Returns an error when the send or receive fails for a reason
/// other than a timeout, or when the reply does not parse.
#[must_use = "the renewal reply must not be discarded"]
pub(crate) fn renew_once(
    socket: &UdpSocket,
    xid: u32,
    mac: [u8; 6],
    address: Ipv4Addr,
    destination: SocketAddr,
    wait: Duration,
) -> io::Result<Option<RenewReply>> {
    let packet = renew_packet(xid, mac, address);
    let deadline = Instant::now() + wait;
    socket.send_to(&packet, destination)?;
    let mut response = [0u8; BUFFER_SIZE];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        socket.set_read_timeout(Some(remaining))?;
        match socket.recv_from(&mut response) {
            Ok((len, _from)) => {
                let reply = &response[..len];
                if !matches_reply(reply, xid, &mac) {
                    continue;
                }
                match message_type(reply) {
                    MSG_ACK => return Ok(Some(RenewReply::Ack(config_from_ack(reply)?))),
                    MSG_NAK => return Ok(Some(RenewReply::Nak)),
                    _ => continue,
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
    }
}

/// Build a renewal REQUEST packet.
fn renew_packet(xid: u32, mac: [u8; 6], address: Ipv4Addr) -> [u8; PACKET_SIZE] {
    let mut packet = base_packet(xid, mac, address.octets());
    write_options(&mut packet, &[(53, &[MSG_REQUEST][..])]);
    packet
}

/// Send one packet and wait for a matching reply type.
///
/// The function retransmits at the retry interval. The deadline
/// bounds the total wait. A timeout per attempt retransmits.
///
/// # Errors
///
/// Returns an error when the broadcast option cannot be set, when
/// a send or receive fails for a reason other than a timeout, or
/// when the read timeout cannot be set. A passed deadline returns
/// `Ok(None)`.
fn exchange(
    socket: &UdpSocket,
    packet: &[u8],
    xid: u32,
    mac: &[u8; 6],
    message_types: &[u8],
    deadline: Instant,
    interval: Duration,
) -> io::Result<Option<(Vec<u8>, SocketAddr)>> {
    socket.set_broadcast(true)?;
    let mut response = vec![0u8; BUFFER_SIZE];
    loop {
        socket.send_to(packet, (Ipv4Addr::BROADCAST, SERVER_PORT))?;
        let attempt_end = (Instant::now() + interval).min(deadline);
        loop {
            let remaining = attempt_end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            socket.set_read_timeout(Some(remaining))?;
            match socket.recv_from(&mut response) {
                Ok((len, from)) => {
                    let reply = &response[..len];
                    if matches_reply(reply, xid, mac)
                        && message_types.contains(&message_type(reply))
                    {
                        return Ok(Some((reply.to_vec(), from)));
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
    }
}

/// Build a DISCOVER packet.
fn discover_packet(xid: u32, mac: [u8; 6]) -> [u8; PACKET_SIZE] {
    let mut packet = base_packet(xid, mac, [0; 4]);
    write_options(&mut packet, &[(53, &[1][..]), (80, &[][..])]);
    packet
}

/// Build a REQUEST packet for an offered address.
fn request_packet(
    xid: u32,
    mac: [u8; 6],
    offered_address: Ipv4Addr,
    server_id: Ipv4Addr,
) -> [u8; PACKET_SIZE] {
    let mut packet = base_packet(xid, mac, [0; 4]);
    write_options(
        &mut packet,
        &[
            (53, &[MSG_REQUEST][..]),
            (50, &offered_address.octets()[..]),
            (54, &server_id.octets()[..]),
        ],
    );
    packet
}

/// Build the fixed part of a client packet.
fn base_packet(xid: u32, mac: [u8; 6], ciaddr: [u8; 4]) -> [u8; PACKET_SIZE] {
    let mut packet = [0u8; PACKET_SIZE];
    packet[0] = BOOTREQUEST;
    packet[1] = HTYPE_ETHERNET;
    packet[2] = HLEN_ETHERNET;
    packet[4..8].copy_from_slice(&xid.to_be_bytes());
    packet[10..12].copy_from_slice(&FLAG_BROADCAST.to_be_bytes());
    packet[12..16].copy_from_slice(&ciaddr);
    packet[28..34].copy_from_slice(&mac);
    packet[236..240].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    packet
}

/// Write options and the request trailer into a packet.
///
/// The trailer asks for the address mask, classless routes, the
/// router, DNS servers, and the interface MTU. The trailer
/// advertises the maximum message size.
fn write_options(packet: &mut [u8; PACKET_SIZE], options: &[(u8, &[u8])]) {
    let mut pos = PACKET_BASE_SIZE;
    let push = |packet: &mut [u8; PACKET_SIZE], pos: &mut usize, code: u8, data: &[u8]| {
        if *pos + 2 + data.len() > PACKET_SIZE {
            return;
        }
        packet[*pos] = code;
        packet[*pos + 1] = data.len() as u8;
        packet[*pos + 2..*pos + 2 + data.len()].copy_from_slice(data);
        *pos += 2 + data.len();
    };
    for (code, data) in options {
        push(packet, &mut pos, *code, data);
    }
    push(packet, &mut pos, 55, REQUESTED_OPTIONS);
    push(packet, &mut pos, 57, &MAX_MESSAGE_SIZE.to_be_bytes());
    if pos < PACKET_SIZE {
        packet[pos] = 0xff;
    }
}

/// Return `true` when a reply matches the transaction.
///
/// The reply must carry the request transaction and client
/// hardware address. The reply must carry the magic cookie.
fn matches_reply(response: &[u8], xid: u32, mac: &[u8; 6]) -> bool {
    response.len() > PACKET_BASE_SIZE
        && response[0] == BOOTREPLY
        && response[1] == HTYPE_ETHERNET
        && response[2] == HLEN_ETHERNET
        && response[4..8] == xid.to_be_bytes()
        && response[28..34] == mac[..]
        && response[236..240] == MAGIC_COOKIE.to_be_bytes()
}

/// Return the DHCP message type of a reply, or 0.
fn message_type(response: &[u8]) -> u8 {
    DhcpOptions::new(response.get(PACKET_BASE_SIZE..).unwrap_or(&[]))
        .map_while(Result::ok)
        .find(|&(code, _)| code == 53)
        .and_then(|(_, data)| data.first().copied())
        .unwrap_or(0)
}

/// Add up to half of `duration` based on the current time.
///
/// Concurrently booting guests do not retransmit in lockstep.
fn jitter(duration: Duration) -> Duration {
    let spread = (duration.as_millis() as u64 / 2).max(1);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| u64::from(time.subsec_nanos()));
    duration + Duration::from_millis(now % spread)
}

/// Build the lease configuration from one ACK reply.
///
/// The prefix length is 32 when the reply has no mask option. The
/// MTU is 65520 when the reply has no MTU option. The MTU stays
/// within 1280 to 65520. The renew time defaults to half the
/// lease. The rebind time defaults to seven eighths of the lease.
///
/// # Errors
///
/// Returns an error when the reply does not parse.
fn config_from_ack(response: &[u8]) -> io::Result<LeaseConfig> {
    let ack = Ack::parse(response)?;
    let prefix_len = ack.prefix_len().unwrap_or(32);
    let routes = prepare_routes(&ack.routes()?, ack.address, prefix_len);
    let mtu = ack
        .option_bytes(26)
        .map(u16::from_be_bytes)
        .unwrap_or(65520)
        .clamp(1280, 65520);
    let lease_secs = ack.option_bytes(51).map(u32::from_be_bytes).unwrap_or(0);
    let renew_secs = ack
        .option_bytes(58)
        .map(u32::from_be_bytes)
        .unwrap_or(lease_secs / 2);
    let rebind_secs = ack
        .option_bytes(59)
        .map(u32::from_be_bytes)
        .unwrap_or(lease_secs - lease_secs / 8);
    Ok(LeaseConfig {
        address: ack.address,
        prefix_len,
        routes,
        mtu,
        lease_secs,
        server_id: ack
            .option_bytes(54)
            .map(Ipv4Addr::from)
            .unwrap_or(Ipv4Addr::UNSPECIFIED),
        renew_secs,
        rebind_secs,
    })
}

/// One parsed DHCP reply.
struct Ack {
    address: Ipv4Addr,
    options: BTreeMap<u8, Vec<u8>>,
    truncated_classless_routes: bool,
}

impl Ack {
    /// Parse one DHCP reply.
    ///
    /// # Errors
    ///
    /// Returns an error when the reply is too short, when the
    /// offered address is zero, or when an option is truncated.
    fn parse(response: &[u8]) -> io::Result<Self> {
        if response.len() <= PACKET_BASE_SIZE {
            return Err(invalid_data(format!(
                "the DHCP reply is too short: {} bytes",
                response.len()
            )));
        }
        let address = Ipv4Addr::new(response[16], response[17], response[18], response[19]);
        if address.is_unspecified() {
            return Err(invalid_data("the DHCP reply has no offered address"));
        }
        let mut ack = Self {
            address,
            options: BTreeMap::new(),
            truncated_classless_routes: false,
        };
        ack.collect_options(&response[PACKET_BASE_SIZE..])?;
        if let Some(&[overload @ 1..=3]) = ack.option(DHCP_OPTION_OVERLOAD) {
            // RFC 3396 processes the file field before the server
            // name field regardless of the wire order.
            for (flag, field) in [(1, FILE_FIELD.clone()), (2, SNAME_FIELD.clone())] {
                if overload & flag != 0 {
                    ack.collect_options(&response[field])?;
                }
            }
        }
        Ok(ack)
    }

    /// Collect the options of one field.
    ///
    /// # Errors
    ///
    /// Returns an error on a truncated option other than the
    /// classless routes option. A truncated classless routes
    /// option sets the truncated flag instead.
    fn collect_options(&mut self, field: &[u8]) -> io::Result<()> {
        for option in DhcpOptions::new(field) {
            match option {
                Ok((code, data)) => self
                    .options
                    .entry(code)
                    .or_default()
                    .extend_from_slice(data),
                Err(CLASSLESS_ROUTES) => self.truncated_classless_routes = true,
                Err(code) => {
                    return Err(invalid_data(format!(
                        "the DHCP reply has a truncated option `{code}`"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Return the data of one option code.
    fn option(&self, code: u8) -> Option<&[u8]> {
        self.options.get(&code).map(Vec::as_slice)
    }

    /// Return the first bytes of one option code as an array.
    fn option_bytes<const N: usize>(&self, code: u8) -> Option<[u8; N]> {
        self.option(code)?.first_chunk().copied()
    }

    /// Return the prefix length from the mask option.
    fn prefix_len(&self) -> Option<u8> {
        self.option_bytes(1)
            .map(|mask| u32::from_be_bytes(mask).leading_ones() as u8)
    }

    /// Return the classless routes or the router default route.
    ///
    /// # Errors
    ///
    /// Returns an error on malformed classless routes when the
    /// reply has no router option.
    fn routes(&self) -> io::Result<Vec<Route4>> {
        let router = self
            .option_bytes(3)
            .map(Ipv4Addr::from)
            .filter(|gateway| !gateway.is_unspecified());
        let classless = if self.truncated_classless_routes {
            Err(invalid_data("the classless routes option is truncated"))
        } else {
            self.option(CLASSLESS_ROUTES)
                .map(parse_classless_routes)
                .transpose()
        };
        match classless {
            Ok(Some(routes)) => return Ok(routes),
            Ok(None) => {}
            Err(error) if router.is_none() => return Err(error),
            Err(error) => {
                eprintln!("cakwe-agent: {error}. Using the router option instead.");
            }
        }
        Ok(router
            .into_iter()
            .map(|gateway| Route4 {
                destination: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
                gateway: Some(gateway),
            })
            .collect())
    }
}

/// Parse the classless routes option (option 121).
///
/// # Errors
///
/// Returns an error on an empty option, on a prefix over 32, or
/// on a truncated route.
fn parse_classless_routes(mut bytes: &[u8]) -> io::Result<Vec<Route4>> {
    if bytes.is_empty() {
        return Err(invalid_data("the classless routes option is empty"));
    }
    let mut routes = Vec::new();
    while let Some((&prefix_len, rest)) = bytes.split_first() {
        if prefix_len > 32 {
            return Err(invalid_data(format!(
                "the classless route prefix `{prefix_len}` is greater than 32"
            )));
        }
        let prefix_size = usize::from(prefix_len).div_ceil(8);
        let Some((prefix, rest)) = rest.split_at_checked(prefix_size) else {
            return Err(invalid_data("the classless route is truncated"));
        };
        let Some((gateway, rest)) = rest.split_first_chunk::<4>() else {
            return Err(invalid_data("the classless route is truncated"));
        };

        let mut destination = Ipv4Addr::UNSPECIFIED.octets();
        destination[..prefix.len()].copy_from_slice(prefix);
        let partial_bits = prefix_len % 8;
        if partial_bits != 0 {
            destination[prefix.len() - 1] &= u8::MAX << (8 - partial_bits);
        }
        let gateway = Ipv4Addr::from(*gateway);
        routes.push(Route4 {
            destination: Ipv4Addr::from(destination),
            prefix_len,
            gateway: (!gateway.is_unspecified()).then_some(gateway),
        });
        bytes = rest;
    }
    Ok(routes)
}

/// Return `true` when both addresses share a prefix.
fn same_prefix(a: Ipv4Addr, b: Ipv4Addr, prefix_len: u8) -> bool {
    (a.to_bits() ^ b.to_bits()).leading_zeros() >= u32::from(prefix_len)
}

/// Order routes for installation and add gateway link routes.
///
/// Duplicate routes collapse. Direct routes come first. Each
/// gateway outside the connected prefix and outside every direct
/// route gains one direct host route.
fn prepare_routes(routes: &[Route4], address: Ipv4Addr, prefix_len: u8) -> Vec<Route4> {
    let mut seen = HashSet::new();
    let (mut link_routes, via_gateway): (Vec<_>, Vec<_>) = routes
        .iter()
        .copied()
        .filter(|route| seen.insert(*route))
        .partition(|route| route.gateway.is_none());

    // Linux validates the next hop when a route through a gateway
    // gets added.
    for gateway in via_gateway.iter().filter_map(|route| route.gateway) {
        let connected = prefix_len != 0 && same_prefix(address, gateway, prefix_len);
        if !connected
            && !link_routes
                .iter()
                .any(|route| same_prefix(route.destination, gateway, route.prefix_len))
        {
            link_routes.push(Route4 {
                destination: gateway,
                prefix_len: 32,
                gateway: None,
            });
        }
    }
    link_routes.extend(via_gateway);
    link_routes
}

/// Build an invalid-data error with `message`.
fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// An iterator over DHCP options in one field.
///
/// Each step yields one option code and its data. Padding bytes
/// skip. The end marker stops the iteration. A truncated option
/// yields the option code once as an error and then stops.
struct DhcpOptions<'a> {
    remaining: &'a [u8],
}

impl<'a> DhcpOptions<'a> {
    /// Start an iteration over the field bytes.
    fn new(field: &'a [u8]) -> Self {
        Self { remaining: field }
    }
}

impl<'a> Iterator for DhcpOptions<'a> {
    type Item = Result<(u8, &'a [u8]), u8>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (&code, rest) = self.remaining.split_first()?;
            if code == 0xff {
                self.remaining = &[];
                return None;
            }
            self.remaining = rest;
            if code == 0 {
                continue;
            }
            let Some((&len, rest)) = self.remaining.split_first() else {
                self.remaining = &[];
                return Some(Err(code));
            };
            let Some((data, after)) = rest.split_at_checked(usize::from(len)) else {
                self.remaining = &[];
                return Some(Err(code));
            };
            self.remaining = after;
            return Some(Ok((code, data)));
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "the tests parse known-good fixtures")]
mod tests {
    use super::{
        Ack, LeaseConfig, Route4, config_from_ack, discover_packet, jitter, matches_reply,
        message_type, prepare_routes, request_packet,
    };
    use std::net::Ipv4Addr;
    use std::time::Duration;

    /// Build the option bytes for `opts` plus the end marker.
    fn option_field(opts: &[(u8, &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        for (code, data) in opts {
            buf.push(*code);
            buf.push(data.len() as u8);
            buf.extend_from_slice(data);
        }
        buf.push(0xff);
        buf
    }

    /// Build one reply buffer with `addr` as the offered address.
    ///
    /// The buffer ends at the magic cookie when `opts` is empty.
    /// Callers extend from offset 240 for the options field.
    fn ack(addr: [u8; 4], opts: &[(u8, &[u8])]) -> Vec<u8> {
        let mut buf = vec![0u8; 236];
        buf[16..20].copy_from_slice(&addr);
        buf.extend_from_slice(&0x6382_5363u32.to_be_bytes());
        buf.extend(option_field(opts));
        buf
    }

    #[test]
    fn replies_must_match_the_request_transaction_and_client() {
        let xid = 0x0102_0304u32;
        let mac = [2, 3, 4, 5, 6, 7];
        let mut response = ack([192, 0, 2, 17], &[(53, &[5])]);
        response[0] = 2;
        response[1] = 1;
        response[2] = 6;
        response[4..8].copy_from_slice(&xid.to_be_bytes());
        response[28..34].copy_from_slice(&mac);

        assert!(matches_reply(&response, xid, &mac), "input {response:?}");
        assert!(
            !matches_reply(&response[..240], xid, &mac),
            "a reply without options must not match"
        );
        response[4] ^= 1;
        assert!(
            !matches_reply(&response, xid, &mac),
            "a reply with another transaction must not match"
        );
        response[4] ^= 1;
        response[28] ^= 1;
        assert!(
            !matches_reply(&response, xid, &mac),
            "a reply for another client must not match"
        );
    }

    #[test]
    fn classless_routes_span_overloaded_fields_and_override_router() {
        let addr = [192, 0, 2, 17];
        let mut response = ack(
            addr,
            &[
                (super::CLASSLESS_ROUTES, &[0, 192]),
                (super::DHCP_OPTION_OVERLOAD, &[3]),
                (3, &[192, 0, 2, 254]),
            ],
        );
        let file = option_field(&[(super::CLASSLESS_ROUTES, &[0, 2])]);
        response[super::FILE_FIELD][..file.len()].copy_from_slice(&file);
        let sname = option_field(&[(
            super::CLASSLESS_ROUTES,
            &[
                1, // End of the default route
                32, 192, 0, 2, 1, 0, 0, 0, 0, // Gateway link route
                32, 192, 0, 2, 1, 0, 0, 0, 0, // Duplicate link route
                25, 198, 51, 100, 193, 192, 0, 2, 1, // Non-byte-aligned prefix
            ],
        )]);
        response[super::SNAME_FIELD][..sname.len()].copy_from_slice(&sname);
        let routes = Ack::parse(&response).unwrap().routes().unwrap();
        let gateway = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(
            prepare_routes(&routes, Ipv4Addr::from(addr), 32),
            [
                Route4 {
                    destination: gateway,
                    prefix_len: 32,
                    gateway: None,
                },
                Route4 {
                    destination: Ipv4Addr::UNSPECIFIED,
                    prefix_len: 0,
                    gateway: Some(gateway),
                },
                Route4 {
                    destination: Ipv4Addr::new(198, 51, 100, 128),
                    prefix_len: 25,
                    gateway: Some(gateway),
                },
            ]
        );
    }

    #[test]
    fn classless_default_route_in_overloaded_file() {
        let mut response = ack([192, 0, 2, 17], &[(super::DHCP_OPTION_OVERLOAD, &[1])]);
        let file = option_field(&[(super::CLASSLESS_ROUTES, &[0, 192, 0, 2, 1])]);
        response[super::FILE_FIELD][..file.len()].copy_from_slice(&file);

        assert_eq!(
            Ack::parse(&response).unwrap().routes().unwrap(),
            [Route4 {
                destination: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
                gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
            }]
        );
    }

    #[test]
    fn off_subnet_gateway_gets_one_link_route() {
        let gateway = Ipv4Addr::new(198, 51, 100, 1);
        let default_route = Route4 {
            destination: Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
            gateway: Some(gateway),
        };
        let network_route = Route4 {
            destination: Ipv4Addr::new(203, 0, 113, 0),
            prefix_len: 24,
            gateway: Some(gateway),
        };
        assert_eq!(
            prepare_routes(
                &[default_route, network_route],
                Ipv4Addr::new(192, 0, 2, 17),
                32,
            ),
            [
                Route4 {
                    destination: gateway,
                    prefix_len: 32,
                    gateway: None,
                },
                default_route,
                network_route,
            ]
        );
    }

    #[test]
    fn gateway_gets_link_route_without_a_connected_prefix() {
        let addr = [192, 0, 2, 17];
        let gateway = Ipv4Addr::new(198, 51, 100, 1);
        for (mask, prefix_len) in [(None, 32), (Some([0; 4]), 0)] {
            let routes = [0, 198, 51, 100, 1];
            let mut options = vec![(super::CLASSLESS_ROUTES, routes.as_slice())];
            if let Some(mask) = &mask {
                options.push((1, mask));
            }
            let response = ack(addr, &options);
            let ack = Ack::parse(&response).unwrap();
            assert_eq!(ack.prefix_len(), mask.map(|_| prefix_len));
            assert_eq!(
                prepare_routes(
                    &ack.routes().unwrap(),
                    ack.address,
                    ack.prefix_len().unwrap_or(32),
                ),
                [
                    Route4 {
                        destination: gateway,
                        prefix_len: 32,
                        gateway: None,
                    },
                    Route4 {
                        destination: Ipv4Addr::UNSPECIFIED,
                        prefix_len: 0,
                        gateway: Some(gateway),
                    },
                ]
            );
        }
    }

    #[test]
    fn reads_classless_routes_from_a_large_ack() {
        let bytes = (1..=40)
            .flat_map(|host| [32, 203, 0, 113, host, 0, 0, 0, 0])
            .chain([0, 192, 0, 2, 1])
            .collect::<Vec<_>>();
        let options = bytes
            .chunks(255)
            .map(|chunk| (super::CLASSLESS_ROUTES, chunk))
            .collect::<Vec<_>>();
        let response = ack([192, 0, 2, 17], &options);
        let routes = Ack::parse(&response).unwrap().routes().unwrap();
        assert_eq!(routes.len(), 41, "input routes {routes:?}");
        assert_eq!(
            routes[40],
            Route4 {
                destination: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
                gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
            }
        );
    }

    #[test]
    fn discover_packet_requests_routes_and_advertises_maximum_size() {
        let packet = discover_packet(0x0102_0304, [2, 3, 4, 5, 6, 7]);
        let options: Vec<(u8, &[u8])> = super::DhcpOptions::new(&packet[240..])
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            options,
            [
                (53, &[1][..]),
                (80, &[][..]),
                (55, &[1, super::CLASSLESS_ROUTES, 3, 6, 26][..]),
                (57, &super::MAX_MESSAGE_SIZE.to_be_bytes()[..]),
            ]
        );
        assert_eq!(packet[0], 1, "discover is a boot request");
        assert_eq!(
            &packet[4..8],
            &0x0102_0304u32.to_be_bytes(),
            "input {packet:?}"
        );
        assert_eq!(&packet[28..34], &[2, 3, 4, 5, 6, 7], "input {packet:?}");
    }

    #[test]
    fn request_packet_carries_the_offered_address_and_server() {
        let packet = request_packet(
            7,
            [2, 3, 4, 5, 6, 7],
            Ipv4Addr::new(192, 0, 2, 17),
            Ipv4Addr::new(192, 0, 2, 1),
        );
        let options: Vec<(u8, &[u8])> = super::DhcpOptions::new(&packet[240..])
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(options[0], (53, &[super::MSG_REQUEST][..]));
        assert_eq!(options[1], (50, &[192, 0, 2, 17][..]));
        assert_eq!(options[2], (54, &[192, 0, 2, 1][..]));
    }

    #[test]
    fn router_option_supplies_default_route_without_classless_routes() {
        let router = Ipv4Addr::new(192, 0, 2, 1);
        let response = ack([192, 0, 2, 17], &[(3, &router.octets())]);
        assert_eq!(
            Ack::parse(&response).unwrap().routes().unwrap(),
            [Route4 {
                destination: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
                gateway: Some(router),
            }]
        );
    }

    #[test]
    fn malformed_classless_routes_fall_back_to_router_option() {
        let router = Ipv4Addr::new(192, 0, 2, 1);
        let fallback = [Route4 {
            destination: Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
            gateway: Some(router),
        }];
        for bytes in [
            &[][..],
            &[33][..],
            &[32, 192, 0][..],
            &[0, 192, 0, 2][..],
            &[0, 192, 0, 2, 254, 33][..],
        ] {
            let response = ack(
                [192, 0, 2, 17],
                &[(super::CLASSLESS_ROUTES, bytes), (3, &router.octets())],
            );
            assert_eq!(
                Ack::parse(&response).unwrap().routes().unwrap(),
                fallback,
                "input {bytes:?}"
            );
        }

        let mut response = ack(
            [192, 0, 2, 17],
            &[(3, &router.octets()), (super::CLASSLESS_ROUTES, &[0; 5])],
        );
        response.truncate(response.len() - 2);
        assert_eq!(Ack::parse(&response).unwrap().routes().unwrap(), fallback);
    }

    #[test]
    fn rejects_malformed_classless_routes_without_router_option() {
        for (bytes, expected) in [
            (&[][..], "the classless routes option is empty"),
            (
                &[33][..],
                "the classless route prefix `33` is greater than 32",
            ),
            (&[32, 192, 0][..], "the classless route is truncated"),
            (&[0, 192, 0, 2][..], "the classless route is truncated"),
        ] {
            let response = ack([192, 0, 2, 17], &[(super::CLASSLESS_ROUTES, bytes)]);
            let error = Ack::parse(&response).unwrap().routes().unwrap_err();
            assert_eq!(error.to_string(), expected, "input {bytes:?}");
        }

        let mut response = ack([192, 0, 2, 17], &[(super::CLASSLESS_ROUTES, &[0; 5])]);
        response.truncate(response.len() - 2);
        let error = Ack::parse(&response).unwrap().routes().unwrap_err();
        assert_eq!(
            error.to_string(),
            "the classless routes option is truncated"
        );
    }

    #[test]
    fn config_from_ack_reads_address_prefix_routes_and_mtu() {
        let router = Ipv4Addr::new(192, 0, 2, 1);
        let response = ack(
            [192, 0, 2, 17],
            &[
                (1, &[255, 255, 255, 0]),
                (3, &router.octets()),
                (26, &1500u16.to_be_bytes()),
            ],
        );
        assert_eq!(
            config_from_ack(&response).unwrap(),
            LeaseConfig {
                address: Ipv4Addr::new(192, 0, 2, 17),
                prefix_len: 24,
                routes: vec![Route4 {
                    destination: Ipv4Addr::UNSPECIFIED,
                    prefix_len: 0,
                    gateway: Some(router),
                }],
                mtu: 1500,
                lease_secs: 0,
                server_id: Ipv4Addr::UNSPECIFIED,
                renew_secs: 0,
                rebind_secs: 0,
            }
        );
    }

    #[test]
    fn rejects_unset_yiaddr() {
        let response = ack([0, 0, 0, 0], &[(51, &3600u32.to_be_bytes())]);
        let error = config_from_ack(&response).unwrap_err();
        assert_eq!(error.to_string(), "the DHCP reply has no offered address");
    }

    #[test]
    fn config_from_ack_rejects_a_short_reply() {
        let error = config_from_ack(&[0u8; 10]).unwrap_err();
        assert_eq!(error.to_string(), "the DHCP reply is too short: 10 bytes");
    }

    #[test]
    fn config_from_ack_rejects_a_truncated_option() {
        let mut response = ack([192, 0, 2, 17], &[(51, &3600u32.to_be_bytes())]);
        response.truncate(response.len() - 3);
        let error = config_from_ack(&response).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the DHCP reply has a truncated option `51`"
        );
    }

    #[test]
    fn config_from_ack_defaults_prefix_and_mtu() {
        let response = ack([192, 0, 2, 17], &[(3, &[192, 0, 2, 1])]);
        let config = config_from_ack(&response).unwrap();
        assert_eq!(config.prefix_len, 32, "input {response:?}");
        assert_eq!(config.mtu, 65520, "input {response:?}");
    }

    #[test]
    fn config_from_ack_clamps_the_mtu() {
        for (advertised, expected) in [(100u16, 1280), (65535, 65520)] {
            let response = ack([192, 0, 2, 17], &[(26, &advertised.to_be_bytes())]);
            let config = config_from_ack(&response).unwrap();
            assert_eq!(config.mtu, expected, "input {response:?}");
        }
    }

    #[test]
    fn reads_options_and_message_type() {
        let lease_secs = 3600u32.to_be_bytes();
        let response = ack(
            [10, 0, 0, 5],
            &[
                (53, &[super::MSG_ACK]),
                (51, &lease_secs[..2]),
                (51, &lease_secs[2..]),
            ],
        );
        assert_eq!(message_type(&response), super::MSG_ACK);
        let reply = Ack::parse(&response).unwrap();
        assert_eq!(reply.option_bytes(51), Some(lease_secs));
        assert!(reply.option(58).is_none(), "input {response:?}");
    }

    #[test]
    fn lease_timers_default_to_rfc_values() {
        let response = ack(
            [192, 168, 1, 5],
            &[(51, &3600u32.to_be_bytes()), (54, &[192, 168, 1, 1])],
        );
        let config = config_from_ack(&response).unwrap();
        assert_eq!(config.lease_secs, 3600, "input {response:?}");
        assert_eq!(
            config.server_id,
            Ipv4Addr::new(192, 168, 1, 1),
            "input {response:?}"
        );
        assert_eq!(
            (config.renew_secs, config.rebind_secs),
            (1800, 3150),
            "input {response:?}"
        );
    }

    #[test]
    fn lease_timers_honour_server_values() {
        let response = ack(
            [10, 0, 0, 5],
            &[
                (51, &300u32.to_be_bytes()),
                (58, &150u32.to_be_bytes()),
                (59, &262u32.to_be_bytes()),
            ],
        );
        let config = config_from_ack(&response).unwrap();
        assert_eq!(
            (config.renew_secs, config.rebind_secs),
            (150, 262),
            "input {response:?}"
        );
    }

    #[test]
    fn infinite_lease_does_not_overflow() {
        let response = ack([10, 0, 0, 5], &[(51, &u32::MAX.to_be_bytes())]);
        let config = config_from_ack(&response).unwrap();
        assert_eq!(config.lease_secs, u32::MAX, "input {response:?}");
        assert_eq!(
            (config.renew_secs, config.rebind_secs),
            (2147483647, 3758096384),
            "input {response:?}"
        );
    }

    #[test]
    fn lease_of_one_second_rounds_the_renew_time_to_zero() {
        let response = ack([10, 0, 0, 5], &[(51, &1u32.to_be_bytes())]);
        let config = config_from_ack(&response).unwrap();
        assert_eq!(
            (config.renew_secs, config.rebind_secs),
            (0, 1),
            "input {response:?}"
        );
    }

    #[test]
    fn renew_packet_carries_the_leased_address() {
        let packet = super::renew_packet(9, [2, 3, 4, 5, 6, 7], Ipv4Addr::new(192, 0, 2, 17));
        assert_eq!(&packet[12..16], &[192, 0, 2, 17], "input {packet:?}");
        let options: Vec<(u8, &[u8])> = super::DhcpOptions::new(&packet[240..])
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(options[0], (53, &[super::MSG_REQUEST][..]));
        let codes: Vec<u8> = options.iter().map(|(code, _)| *code).collect();
        assert_eq!(codes, vec![53, 55, 57], "input {packet:?}");
    }

    /// Serve one renewal reply to the next request on a loopback socket.
    ///
    /// The reply echoes the request transaction and client address.
    /// `message` is the reply message type (ACK or NAK).
    fn serve_one_renewal(server: std::net::UdpSocket, message: u8) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            server
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut request = [0u8; 512];
            let (_len, from) = server.recv_from(&mut request).unwrap();
            assert_eq!(
                &request[12..16],
                &[192, 0, 2, 17],
                "the renewal carries the leased address"
            );
            let mut response = ack([192, 0, 2, 17], &[(53, &[message])]);
            response[0] = 2;
            response[1] = 1;
            response[2] = 6;
            response[4..8].copy_from_slice(&request[4..8]);
            response[28..34].copy_from_slice(&request[28..34]);
            server.send_to(&response, from).unwrap();
        })
    }

    #[test]
    fn renew_once_returns_the_acknowledged_configuration() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();
        let serve = serve_one_renewal(server, super::MSG_ACK);
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let reply = super::renew_once(
            &client,
            42,
            [2, 3, 4, 5, 6, 7],
            Ipv4Addr::new(192, 0, 2, 17),
            server_addr,
            std::time::Duration::from_secs(3),
        )
        .unwrap();
        serve.join().unwrap();
        assert!(
            matches!(reply, Some(super::RenewReply::Ack(_))),
            "the renewal must acknowledge: {reply:?}"
        );
        if let Some(super::RenewReply::Ack(config)) = reply {
            assert_eq!(config.address, Ipv4Addr::new(192, 0, 2, 17));
        }
    }

    #[test]
    fn renew_once_returns_the_rejection() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();
        let serve = serve_one_renewal(server, super::MSG_NAK);
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let reply = super::renew_once(
            &client,
            43,
            [2, 3, 4, 5, 6, 7],
            Ipv4Addr::new(192, 0, 2, 17),
            server_addr,
            std::time::Duration::from_secs(3),
        )
        .unwrap();
        serve.join().unwrap();
        assert_eq!(reply, Some(super::RenewReply::Nak));
    }

    #[test]
    fn renew_once_times_out_without_a_reply() {
        // A bound but silent server receives the request and
        // never answers. The attempt must end at the deadline
        // with no reply.
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let reply = super::renew_once(
            &client,
            44,
            [2, 3, 4, 5, 6, 7],
            Ipv4Addr::new(192, 0, 2, 17),
            addr,
            std::time::Duration::from_millis(300),
        )
        .unwrap();
        assert_eq!(reply, None, "no reply must not fabricate a lease");
    }

    #[test]
    fn jitter_stays_within_half_interval() {
        let duration = Duration::from_millis(250);
        for _ in 0..100 {
            let jittered = jitter(duration);
            assert!(
                jittered >= duration && jittered <= duration + duration / 2,
                "{jittered:?}"
            );
        }
    }
}
