//! Tunnel cryptography, independent of any networking.
//!
//! A tunnel is a bidirectional path through up to [`SLOTS`] hops. The creator
//! sends one build message holding a fixed number of equal-size slots; each hop
//! finds and decrypts its own record, learns only its neighbours, and swaps the
//! record for a reply. Data then travels in fixed-size cells wrapped in one
//! encryption layer per hop.

use crate::crypto::{self, Key, TAG_LEN};
use crate::peer::{id_hint, Identity, Peer};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use x25519_dalek::{PublicKey, StaticSecret};

/// Slots per build message, and so the maximum tunnel length.
pub const SLOTS: usize = 4;
const RECORD_LEN: usize = 107;
pub const SLOT_LEN: usize = 16 + 32 + RECORD_LEN + TAG_LEN;
pub const BUILD_LEN: usize = SLOTS * SLOT_LEN;
/// Size of every data cell on the wire, whatever it carries.
pub const CELL_LEN: usize = 1024;
/// Largest application payload that fits in one cell.
pub const MAX_DATA: usize = CELL_LEN - 8 - TAG_LEN - 2;
/// Build records older or newer than this many seconds are refused.
pub const MAX_CLOCK_SKEW: u64 = 300;

/// All per-hop keys, derived from the one seed in that hop's build record.
pub struct HopKeys {
    fwd: Key,
    bwd: Key,
    iv: Key,
    reply: Key,
    mask_fwd: Key,
    mask_bwd: Key,
    pub e2e_fwd: Key,
    pub e2e_bwd: Key,
}

impl HopKeys {
    pub fn from_seed(seed: &Key) -> Self {
        let k = |label: &[u8]| crypto::kdf(seed, label);
        HopKeys {
            fwd: k(b"layer fwd"),
            bwd: k(b"layer bwd"),
            iv: k(b"iv"),
            reply: k(b"reply"),
            mask_fwd: k(b"mask fwd"),
            mask_bwd: k(b"mask bwd"),
            e2e_fwd: k(b"e2e fwd"),
            e2e_bwd: k(b"e2e bwd"),
        }
    }
}

/// What one hop learns from the build message.
#[derive(Debug, PartialEq, Eq)]
pub struct Record {
    /// Tunnel id on the link this hop receives on.
    pub recv_tid: u64,
    /// Next hop and the tunnel id to use towards it; `None` for the endpoint.
    pub next: Option<(Peer, u64)>,
    pub seed: Key,
    /// Creation time, unix seconds.
    pub time: u64,
}

impl Record {
    fn encode(&self) -> [u8; RECORD_LEN] {
        let mut b = [0u8; RECORD_LEN];
        b[..8].copy_from_slice(&self.recv_tid.to_le_bytes());
        if let Some((peer, tid)) = &self.next {
            b[8] = 1;
            b[9..17].copy_from_slice(&tid.to_le_bytes());
            let ip = match peer.addr.ip() {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            };
            b[17..33].copy_from_slice(&ip.octets());
            b[33..35].copy_from_slice(&peer.addr.port().to_le_bytes());
            b[35..67].copy_from_slice(&peer.key);
        }
        b[67..99].copy_from_slice(&self.seed);
        b[99..107].copy_from_slice(&self.time.to_le_bytes());
        b
    }

    fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != RECORD_LEN {
            return None;
        }
        let u64_at = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        let next = match b[8] {
            0 => None,
            1 => {
                let v6 = Ipv6Addr::from(<[u8; 16]>::try_from(&b[17..33]).unwrap());
                let ip = v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4);
                let port = u16::from_le_bytes([b[33], b[34]]);
                let key = b[35..67].try_into().unwrap();
                Some((
                    Peer {
                        key,
                        addr: SocketAddr::new(ip, port),
                    },
                    u64_at(9),
                ))
            }
            _ => return None,
        };
        Some(Record {
            recv_tid: u64_at(0),
            next,
            seed: b[67..99].try_into().unwrap(),
            time: u64_at(99),
        })
    }
}

fn slot_key(shared: &Key, eph: &Key, hop: &Key) -> Key {
    crypto::hash(&[b"rustprox build", shared, eph, hop])
}

fn seal_record(rec: &Record, hop: &Key) -> Option<[u8; SLOT_LEN]> {
    let eph = StaticSecret::from(crypto::random::<32>());
    let eph_pub = PublicKey::from(&eph).to_bytes();
    let shared = eph.diffie_hellman(&PublicKey::from(*hop));
    if !shared.was_contributory() {
        return None;
    }
    let key = slot_key(shared.as_bytes(), &eph_pub, hop);
    let mut slot = [0u8; SLOT_LEN];
    slot[..16].copy_from_slice(&id_hint(hop));
    slot[16..48].copy_from_slice(&eph_pub);
    slot[48..].copy_from_slice(&crypto::seal(&key, &[0; 12], &rec.encode()));
    Some(slot)
}

fn open_record(slot: &[u8], id: &Identity) -> Option<Record> {
    let eph: Key = slot[16..48].try_into().unwrap();
    let key = slot_key(&id.dh(&eph)?, &eph, &id.public());
    Record::decode(&crypto::open(&key, &[0; 12], &slot[48..])?)
}

fn slot_nonce(index: usize) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0] = index as u8;
    n
}

fn mask(key: &Key, slots: &mut [u8], skip: Option<usize>) {
    for (i, slot) in slots.chunks_exact_mut(SLOT_LEN).enumerate() {
        if Some(i) != skip {
            crypto::stream_xor(key, &slot_nonce(i), slot);
        }
    }
}

/// The creator's side of a tunnel build.
pub struct Plan {
    /// Keys shared with each hop, in path order.
    pub keys: Vec<HopKeys>,
    /// Which slot belongs to each hop.
    pos: Vec<usize>,
    /// Tunnel id on the link from the creator to the first hop.
    pub first_tid: u64,
    /// The build message body to send to the first hop.
    pub slots: Vec<u8>,
}

impl Plan {
    /// Prepare a build message for a path through `hops` (1 to [`SLOTS`] nodes).
    pub fn new(hops: &[Peer], now: u64) -> Option<Plan> {
        let n = hops.len();
        if n == 0 || n > SLOTS {
            return None;
        }
        // Random slot order, so a slot's position says nothing about hop order.
        let mut order: Vec<usize> = (0..SLOTS).collect();
        for i in (1..SLOTS).rev() {
            order.swap(i, (crypto::random_u64() % (i as u64 + 1)) as usize);
        }
        let pos = order[..n].to_vec();
        let tids: Vec<u64> = (0..n).map(|_| crypto::random_u64()).collect();

        let mut slots = vec![0u8; BUILD_LEN];
        slots.copy_from_slice(&crypto::random::<BUILD_LEN>());
        let mut keys = Vec::with_capacity(n);
        for i in 0..n {
            let seed = crypto::random();
            let rec = Record {
                recv_tid: tids[i],
                next: (i + 1 < n).then(|| (hops[i + 1], tids[i + 1])),
                seed,
                time: now,
            };
            let slot = &mut slots[pos[i] * SLOT_LEN..][..SLOT_LEN];
            slot.copy_from_slice(&seal_record(&rec, &hops[i].key)?);
            // Earlier hops will each mask this slot once; cancel that in advance
            // so the record arrives at its hop in the clear.
            for earlier in &keys {
                let earlier: &HopKeys = earlier;
                crypto::stream_xor(&earlier.mask_fwd, &slot_nonce(pos[i]), slot);
            }
            keys.push(HopKeys::from_seed(&seed));
        }
        Some(Plan {
            keys,
            pos,
            first_tid: tids[0],
            slots,
        })
    }

    /// Verify the reply that came back: every hop must have accepted.
    pub fn check_reply(&self, slots: &mut [u8]) -> bool {
        if slots.len() != BUILD_LEN {
            return false;
        }
        for k in &self.keys {
            mask(&k.mask_bwd, slots, None);
        }
        (0..self.keys.len()).all(|i| {
            let slot = &mut slots[self.pos[i] * SLOT_LEN..][..SLOT_LEN];
            for later in &self.keys[i + 1..] {
                crypto::stream_xor(&later.mask_fwd, &slot_nonce(self.pos[i]), slot);
            }
            matches!(crypto::open(&self.keys[i].reply, &[0; 12], slot), Some(p) if p[0] == 1)
        })
    }
}

/// A hop's handling of a build message that arrived with tunnel id `tid`.
///
/// On success the hop's own slot now holds its reply and every other slot has
/// been re-masked, so the message looks unrelated to the one that came in.
pub fn hop_accept(
    id: &Identity,
    tid: u64,
    slots: &mut [u8],
    now: u64,
) -> Option<(Record, HopKeys)> {
    if slots.len() != BUILD_LEN {
        return None;
    }
    let hint = id_hint(&id.public());
    let mine = slots.chunks_exact(SLOT_LEN).position(|s| s[..16] == hint)?;
    let rec = open_record(&slots[mine * SLOT_LEN..][..SLOT_LEN], id)?;
    if rec.recv_tid != tid || rec.time.abs_diff(now) > MAX_CLOCK_SKEW {
        return None;
    }
    let keys = HopKeys::from_seed(&rec.seed);
    let mut reply = crypto::random::<{ SLOT_LEN - TAG_LEN }>();
    reply[0] = 1;
    slots[mine * SLOT_LEN..][..SLOT_LEN].copy_from_slice(&crypto::seal(
        &keys.reply,
        &[0; 12],
        &reply,
    ));
    mask(&keys.mask_fwd, slots, Some(mine));
    Some((rec, keys))
}

/// Applied by every hop to a build reply on its way back to the creator.
pub fn hop_mask_reply(keys: &HopKeys, slots: &mut [u8]) {
    mask(&keys.mask_bwd, slots, None);
}

fn seq_nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&seq.to_be_bytes());
    n
}

fn layer_nonce(iv: &[u8; 16]) -> [u8; 12] {
    iv[..12].try_into().unwrap()
}

/// Seal `data` end to end into a full-size cell. `None` if it does not fit.
pub fn e2e_seal(key: &Key, seq: u64, data: &[u8]) -> Option<Vec<u8>> {
    if data.len() > MAX_DATA {
        return None;
    }
    let mut plain = vec![0u8; MAX_DATA + 2];
    plain[..2].copy_from_slice(&(data.len() as u16).to_le_bytes());
    plain[2..2 + data.len()].copy_from_slice(data);
    let mut cell = seq.to_le_bytes().to_vec();
    cell.extend(crypto::seal(key, &seq_nonce(seq), &plain));
    Some(cell)
}

/// Open a cell sealed by [`e2e_seal`], returning its sequence number and data.
pub fn e2e_open(key: &Key, cell: &[u8]) -> Option<(u64, Vec<u8>)> {
    if cell.len() != CELL_LEN {
        return None;
    }
    let seq = u64::from_le_bytes(cell[..8].try_into().unwrap());
    let mut plain = crypto::open(key, &seq_nonce(seq), &cell[8..])?;
    let len = u16::from_le_bytes([plain[0], plain[1]]) as usize;
    if len > MAX_DATA {
        return None;
    }
    plain.drain(..2);
    plain.truncate(len);
    Some((seq, plain))
}

/// Creator: add every hop's layer to an outgoing cell. `iv` is what goes on the wire.
pub fn client_wrap(keys: &[HopKeys], iv: &[u8; 16], cell: &mut [u8]) {
    let mut iv = *iv;
    for k in keys {
        crypto::stream_xor(&k.fwd, &layer_nonce(&iv), cell);
        crypto::iv_forward(&k.iv, &mut iv);
    }
}

/// Creator: remove every hop's layer from an incoming cell.
pub fn client_unwrap(keys: &[HopKeys], iv: &[u8; 16], cell: &mut [u8]) {
    let mut iv = *iv;
    for k in keys {
        crypto::stream_xor(&k.bwd, &layer_nonce(&iv), cell);
        crypto::iv_backward(&k.iv, &mut iv);
    }
}

/// Hop: strip one layer from a cell heading away from the creator.
pub fn hop_forward(keys: &HopKeys, iv: &mut [u8; 16], cell: &mut [u8]) {
    crypto::stream_xor(&keys.fwd, &layer_nonce(iv), cell);
    crypto::iv_forward(&keys.iv, iv);
}

/// Hop: add one layer to a cell heading back to the creator.
pub fn hop_backward(keys: &HopKeys, iv: &mut [u8; 16], cell: &mut [u8]) {
    crypto::iv_forward(&keys.iv, iv);
    crypto::stream_xor(&keys.bwd, &layer_nonce(iv), cell);
}

/// Sliding-window replay check for end-to-end sequence numbers.
#[derive(Default)]
pub struct ReplayWindow {
    top: u64,
    seen: u64,
    started: bool,
}

impl ReplayWindow {
    /// Returns true the first time `seq` is seen, if it is not too old.
    pub fn accept(&mut self, seq: u64) -> bool {
        if !self.started || seq > self.top {
            let shift = if self.started { seq - self.top } else { 64 };
            self.seen = if shift >= 64 {
                1
            } else {
                (self.seen << shift) | 1
            };
            self.top = seq;
            self.started = true;
            return true;
        }
        let age = self.top - seq;
        if age >= 64 || self.seen & (1 << age) != 0 {
            return false;
        }
        self.seen |= 1 << age;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(n: usize) -> (Vec<Identity>, Vec<Peer>) {
        let ids: Vec<Identity> = (0..n).map(|_| Identity::generate()).collect();
        let peers = ids
            .iter()
            .enumerate()
            .map(|(i, id)| Peer {
                key: id.public(),
                addr: format!("10.0.0.{}:{}", i + 1, 7000 + i).parse().unwrap(),
            })
            .collect();
        (ids, peers)
    }

    /// Walk a build through every hop and back, returning the hops' keys.
    fn build(n: usize) -> (Plan, Vec<HopKeys>) {
        let (ids, peers) = path(n);
        let plan = Plan::new(&peers, 1000).unwrap();
        let mut slots = plan.slots.clone();
        let mut tid = plan.first_tid;
        let mut hop_keys = Vec::new();
        for (i, id) in ids.iter().enumerate() {
            let before = slots.clone();
            let (rec, keys) = hop_accept(id, tid, &mut slots, 1000).expect("hop accepts");
            // No slot survives a hop unchanged, so messages cannot be matched up.
            for s in 0..SLOTS {
                assert_ne!(
                    before[s * SLOT_LEN..][..SLOT_LEN],
                    slots[s * SLOT_LEN..][..SLOT_LEN]
                );
            }
            match rec.next {
                Some((peer, next_tid)) => {
                    assert_eq!(peer, peers[i + 1]);
                    tid = next_tid;
                }
                None => assert_eq!(i, n - 1),
            }
            hop_keys.push(keys);
        }
        for k in hop_keys.iter().rev() {
            hop_mask_reply(k, &mut slots);
        }
        assert!(plan.check_reply(&mut slots));
        (plan, hop_keys)
    }

    #[test]
    fn build_roundtrip_all_lengths() {
        for n in 1..=SLOTS {
            build(n);
        }
        let (_, peers) = path(SLOTS + 1);
        assert!(Plan::new(&peers, 0).is_none());
        assert!(Plan::new(&[], 0).is_none());
    }

    #[test]
    fn build_rejects_wrong_tid_stale_time_and_strangers() {
        let (ids, peers) = path(2);
        let plan = Plan::new(&peers, 1000).unwrap();
        let fresh = || plan.slots.clone();
        assert!(hop_accept(&ids[0], plan.first_tid ^ 1, &mut fresh(), 1000).is_none());
        assert!(hop_accept(
            &ids[0],
            plan.first_tid,
            &mut fresh(),
            1000 + MAX_CLOCK_SKEW + 1
        )
        .is_none());
        assert!(hop_accept(&Identity::generate(), plan.first_tid, &mut fresh(), 1000).is_none());
        // The second hop cannot read its record before the first hop has processed it.
        assert!(hop_accept(&ids[1], plan.first_tid, &mut fresh(), 1000).is_none());
    }

    #[test]
    fn reply_fails_if_a_hop_did_not_answer() {
        let (ids, peers) = path(3);
        let plan = Plan::new(&peers, 1000).unwrap();
        let mut slots = plan.slots.clone();
        // Only the first hop processes the build, then the reply is returned early.
        let (_, k0) = hop_accept(&ids[0], plan.first_tid, &mut slots, 1000).unwrap();
        hop_mask_reply(&k0, &mut slots);
        assert!(!plan.check_reply(&mut slots));
    }

    #[test]
    fn cells_roundtrip_through_layers() {
        let (plan, hops) = build(3);
        let last = hops.last().unwrap();

        // Creator to endpoint.
        let mut cell = e2e_seal(&plan.keys[2].e2e_fwd, 7, b"ping").unwrap();
        assert_eq!(cell.len(), CELL_LEN);
        let sealed = cell.clone();
        let mut iv = crypto::random();
        client_wrap(&plan.keys, &iv, &mut cell);
        let mut ivs = vec![iv];
        for h in &hops {
            assert_ne!(cell, sealed, "still layered before this hop");
            hop_forward(h, &mut iv, &mut cell);
            ivs.push(iv);
        }
        ivs.sort();
        ivs.dedup();
        assert_eq!(ivs.len(), 4, "IV changes at every hop");
        assert_eq!(e2e_open(&last.e2e_fwd, &cell), Some((7, b"ping".to_vec())));

        // Endpoint back to creator.
        let mut cell = e2e_seal(&last.e2e_bwd, 9, b"pong").unwrap();
        let mut iv = crypto::random();
        for h in hops.iter().rev() {
            hop_backward(h, &mut iv, &mut cell);
        }
        client_unwrap(&plan.keys, &iv, &mut cell);
        assert_eq!(
            e2e_open(&plan.keys[2].e2e_bwd, &cell),
            Some((9, b"pong".to_vec()))
        );
    }

    #[test]
    fn tampered_cell_is_rejected_end_to_end() {
        let (plan, hops) = build(2);
        let mut cell = e2e_seal(&plan.keys[1].e2e_fwd, 1, b"data").unwrap();
        let mut iv = crypto::random();
        client_wrap(&plan.keys, &iv, &mut cell);
        cell[100] ^= 0x80;
        for h in &hops {
            hop_forward(h, &mut iv, &mut cell);
        }
        assert!(e2e_open(&hops[1].e2e_fwd, &cell).is_none());
    }

    #[test]
    fn cell_size_limits() {
        let k = crypto::random();
        assert!(e2e_seal(&k, 0, &vec![0; MAX_DATA + 1]).is_none());
        let cell = e2e_seal(&k, 0, &vec![7; MAX_DATA]).unwrap();
        assert_eq!(e2e_open(&k, &cell).unwrap().1, vec![7; MAX_DATA]);
        assert_eq!(e2e_open(&k, &e2e_seal(&k, 0, b"").unwrap()).unwrap().1, b"");
    }

    #[test]
    fn replay_window() {
        let mut w = ReplayWindow::default();
        assert!(w.accept(0));
        assert!(!w.accept(0));
        assert!(w.accept(5));
        assert!(w.accept(3));
        assert!(!w.accept(3));
        assert!(!w.accept(5));
        assert!(w.accept(200));
        assert!(!w.accept(100), "too old");
        assert!(w.accept(199));
    }

    #[test]
    fn record_addr_encoding() {
        for addr in ["192.168.1.9:4000", "[2001:db8::1]:65535"] {
            let rec = Record {
                recv_tid: 1,
                next: Some((
                    Peer {
                        key: [3; 32],
                        addr: addr.parse().unwrap(),
                    },
                    2,
                )),
                seed: [4; 32],
                time: 5,
            };
            assert_eq!(Record::decode(&rec.encode()), Some(rec));
        }
    }
}
