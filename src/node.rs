//! A running node: one UDP socket, one thread, relaying and originating tunnels.
//!
//! Every datagram between two nodes is encrypted and authenticated with a key
//! derived from their long-term keys, so an outside observer sees only
//! random-looking packets of a few fixed sizes.

use crate::crypto::{self, Key};
use crate::peer::{Identity, Peer};
use crate::tunnel::{self, HopKeys, Plan, ReplayWindow, BUILD_LEN, CELL_LEN};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How long a tunnel lives before hops forget it.
pub const TUNNEL_LIFETIME: Duration = Duration::from_secs(600);
/// Most tunnels a node will relay at once; further builds are ignored.
pub const MAX_TUNNELS: usize = 4096;
const MAX_LINK_KEYS: usize = 1024;
const IV_FILTER_SIZE: usize = 4096;
const BUILD_ATTEMPTS: u32 = 3;

const MSG_BUILD: u8 = 1;
const MSG_REPLY: u8 = 2;
const MSG_FWD: u8 = 3;
const MSG_BWD: u8 = 4;
const LINK_OVERHEAD: usize = 32 + 24 + crypto::TAG_LEN;

/// Called at a tunnel's endpoint with each message; may return an answer.
pub type Service = Arc<dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync>;

#[derive(Debug)]
pub enum Error {
    /// The path is empty, too long, repeats a node, or includes this node.
    BadPath,
    /// No hop answered in time.
    Timeout,
    /// The message does not fit in one cell (see [`tunnel::MAX_DATA`]).
    TooLarge,
    /// The tunnel has reached the end of its lifetime.
    Expired,
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::BadPath => write!(
                f,
                "invalid path: need 1-{} distinct other nodes",
                tunnel::SLOTS
            ),
            Error::Timeout => write!(f, "timed out waiting for the tunnel to be built"),
            Error::TooLarge => write!(f, "message larger than {} bytes", tunnel::MAX_DATA),
            Error::Expired => write!(f, "tunnel expired"),
            Error::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

/// Remembers recently seen IVs so a replayed cell is dropped, in bounded memory.
#[derive(Default)]
struct IvFilter {
    current: HashSet<[u8; 16]>,
    previous: HashSet<[u8; 16]>,
}

impl IvFilter {
    fn first_time(&mut self, iv: &[u8; 16]) -> bool {
        if self.previous.contains(iv) || !self.current.insert(*iv) {
            return false;
        }
        if self.current.len() >= IV_FILTER_SIZE {
            self.previous = std::mem::take(&mut self.current);
        }
        true
    }
}

/// State a relay keeps for one tunnel passing through it.
struct Hop {
    prev: Peer,
    next: Option<(Peer, u64)>,
    keys: HopKeys,
    seen_fwd: IvFilter,
    seen_bwd: IvFilter,
    window: ReplayWindow,
    seq: u64,
    born: Instant,
}

/// State the creator keeps for one of its own tunnels.
struct Circuit {
    first: Peer,
    plan: Plan,
    ready: Option<Sender<()>>,
    up: bool,
    seq: u64,
    window: ReplayWindow,
    data: Sender<Vec<u8>>,
    born: Instant,
}

#[derive(Default)]
struct State {
    link_keys: HashMap<Key, Key>,
    /// Relayed tunnels, by the tunnel id we receive on.
    hops: HashMap<u64, Hop>,
    /// Outgoing tunnel id -> the receiving id of the same tunnel.
    back: HashMap<u64, u64>,
    /// Tunnels this node created, by the id used towards the first hop.
    circuits: HashMap<u64, Circuit>,
}

struct Inner {
    sock: UdpSocket,
    id: Identity,
    state: Mutex<State>,
    service: Mutex<Option<Service>>,
    stop: AtomicBool,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn link_key(&self, st: &mut State, peer: &Key) -> Option<Key> {
        if let Some(k) = st.link_keys.get(peer) {
            return Some(*k);
        }
        let shared = self.id.dh(peer)?;
        let me = self.id.public();
        let (lo, hi) = if me < *peer { (&me, peer) } else { (peer, &me) };
        let key = crypto::hash(&[b"rustprox link", &shared, lo, hi]);
        if st.link_keys.len() >= MAX_LINK_KEYS {
            st.link_keys.clear();
        }
        st.link_keys.insert(*peer, key);
        Some(key)
    }

    /// Encrypt `msg` to `to` and send it. Loss is expected on UDP, so errors are ignored.
    fn send(&self, st: &mut State, to: &Peer, msg: &[u8]) {
        let Some(key) = self.link_key(st, &to.key) else {
            return;
        };
        let me = self.id.public();
        let nonce: [u8; 24] = crypto::random();
        let mut pkt = Vec::with_capacity(LINK_OVERHEAD + msg.len());
        pkt.extend_from_slice(&me);
        pkt.extend_from_slice(&nonce);
        pkt.extend(crypto::xseal(&key, &nonce, &me, msg));
        let _ = self.sock.send_to(&pkt, to.addr);
    }

    fn send_tunnel_msg(&self, st: &mut State, to: &Peer, kind: u8, tid: u64, parts: &[&[u8]]) {
        let mut msg = vec![kind];
        msg.extend_from_slice(&tid.to_le_bytes());
        for p in parts {
            msg.extend_from_slice(p);
        }
        self.send(st, to, &msg);
    }

    fn handle(&self, from: SocketAddr, pkt: &[u8]) {
        if pkt.len() < LINK_OVERHEAD + 9 {
            return;
        }
        let sender: Key = pkt[..32].try_into().unwrap();
        let nonce: [u8; 24] = pkt[32..56].try_into().unwrap();
        let mut st = self.lock();
        let Some(key) = self.link_key(&mut st, &sender) else {
            return;
        };
        let Some(msg) = crypto::xopen(&key, &nonce, &sender, &pkt[56..]) else {
            return;
        };
        let tid = u64::from_le_bytes(msg[1..9].try_into().unwrap());
        let body = &msg[9..];
        let peer = Peer {
            key: sender,
            addr: from,
        };
        match msg[0] {
            MSG_BUILD if body.len() == BUILD_LEN => self.on_build(st, peer, tid, body),
            MSG_REPLY if body.len() == BUILD_LEN => self.on_reply(st, &sender, tid, body),
            MSG_FWD | MSG_BWD if body.len() == 16 + CELL_LEN => {
                let iv: [u8; 16] = body[..16].try_into().unwrap();
                let cell = body[16..].to_vec();
                if msg[0] == MSG_FWD {
                    self.on_forward(st, &sender, tid, iv, cell)
                } else {
                    self.on_backward(st, &sender, tid, iv, cell)
                }
            }
            _ => {}
        }
    }

    fn on_build(&self, mut st: MutexGuard<'_, State>, from: Peer, tid: u64, body: &[u8]) {
        if st.hops.len() >= MAX_TUNNELS || st.hops.contains_key(&tid) {
            return;
        }
        let mut slots = body.to_vec();
        let Some((rec, keys)) = tunnel::hop_accept(&self.id, tid, &mut slots, unix_now()) else {
            return;
        };
        match &rec.next {
            Some((next, next_tid)) => {
                if st.back.contains_key(next_tid) {
                    return;
                }
                st.back.insert(*next_tid, tid);
                self.send_tunnel_msg(&mut st, next, MSG_BUILD, *next_tid, &[&slots]);
            }
            None => {
                // We are the endpoint: turn the build around.
                tunnel::hop_mask_reply(&keys, &mut slots);
                self.send_tunnel_msg(&mut st, &from, MSG_REPLY, tid, &[&slots]);
            }
        }
        st.hops.insert(
            tid,
            Hop {
                prev: from,
                next: rec.next,
                keys,
                seen_fwd: IvFilter::default(),
                seen_bwd: IvFilter::default(),
                window: ReplayWindow::default(),
                seq: 0,
                born: Instant::now(),
            },
        );
    }

    fn on_reply(&self, mut st: MutexGuard<'_, State>, sender: &Key, tid: u64, body: &[u8]) {
        let mut slots = body.to_vec();
        if let Some(recv_tid) = st.back.get(&tid).copied() {
            let Some(hop) = st.hops.get(&recv_tid) else {
                return;
            };
            if !matches!(&hop.next, Some((next, _)) if next.key == *sender) {
                return;
            }
            tunnel::hop_mask_reply(&hop.keys, &mut slots);
            let prev = hop.prev;
            self.send_tunnel_msg(&mut st, &prev, MSG_REPLY, recv_tid, &[&slots]);
        } else if let Some(c) = st.circuits.get_mut(&tid) {
            if c.first.key == *sender && !c.up && c.plan.check_reply(&mut slots) {
                c.up = true;
                if let Some(ready) = c.ready.take() {
                    let _ = ready.send(());
                }
            }
        }
    }

    fn on_forward(
        &self,
        mut st: MutexGuard<'_, State>,
        sender: &Key,
        tid: u64,
        mut iv: [u8; 16],
        mut cell: Vec<u8>,
    ) {
        let Some(hop) = st.hops.get_mut(&tid) else {
            return;
        };
        if hop.prev.key != *sender || !hop.seen_fwd.first_time(&iv) {
            return;
        }
        tunnel::hop_forward(&hop.keys, &mut iv, &mut cell);
        if let Some((next, next_tid)) = hop.next {
            self.send_tunnel_msg(&mut st, &next, MSG_FWD, next_tid, &[&iv, &cell]);
            return;
        }
        // Endpoint: the cell must now open with the end-to-end key.
        let Some((seq, data)) = tunnel::e2e_open(&hop.keys.e2e_fwd, &cell) else {
            return;
        };
        if !hop.window.accept(seq) {
            return;
        }
        drop(st);
        let service = self
            .service
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(answer) = service.and_then(|s| s(&data)) else {
            return;
        };

        let mut st = self.lock();
        let Some(hop) = st.hops.get_mut(&tid) else {
            return;
        };
        let Some(mut cell) = tunnel::e2e_seal(&hop.keys.e2e_bwd, hop.seq, &answer) else {
            return;
        };
        hop.seq += 1;
        let mut iv: [u8; 16] = crypto::random();
        tunnel::hop_backward(&hop.keys, &mut iv, &mut cell);
        let prev = hop.prev;
        self.send_tunnel_msg(&mut st, &prev, MSG_BWD, tid, &[&iv, &cell]);
    }

    fn on_backward(
        &self,
        mut st: MutexGuard<'_, State>,
        sender: &Key,
        tid: u64,
        mut iv: [u8; 16],
        mut cell: Vec<u8>,
    ) {
        if let Some(recv_tid) = st.back.get(&tid).copied() {
            let Some(hop) = st.hops.get_mut(&recv_tid) else {
                return;
            };
            if !matches!(&hop.next, Some((next, _)) if next.key == *sender)
                || !hop.seen_bwd.first_time(&iv)
            {
                return;
            }
            tunnel::hop_backward(&hop.keys, &mut iv, &mut cell);
            let prev = hop.prev;
            self.send_tunnel_msg(&mut st, &prev, MSG_BWD, recv_tid, &[&iv, &cell]);
        } else if let Some(c) = st.circuits.get_mut(&tid) {
            if c.first.key != *sender || !c.up {
                return;
            }
            tunnel::client_unwrap(&c.plan.keys, &iv, &mut cell);
            let last = c.plan.keys.last().expect("non-empty path");
            if let Some((seq, data)) = tunnel::e2e_open(&last.e2e_bwd, &cell) {
                if c.window.accept(seq) {
                    let _ = c.data.send(data);
                }
            }
        }
    }

    fn sweep(&self) {
        let mut st = self.lock();
        st.hops.retain(|_, h| h.born.elapsed() < TUNNEL_LIFETIME);
        let State { hops, back, .. } = &mut *st;
        back.retain(|_, recv| hops.contains_key(recv));
    }

    fn run(&self) {
        let mut buf = [0u8; 2048];
        let mut last_sweep = Instant::now();
        while !self.stop.load(Ordering::Relaxed) {
            if let Ok((n, from)) = self.sock.recv_from(&mut buf) {
                self.handle(from, &buf[..n]);
            }
            if last_sweep.elapsed() > Duration::from_secs(5) {
                self.sweep();
                last_sweep = Instant::now();
            }
        }
    }
}

/// A rustprox node. Relays tunnels for others as long as it is alive.
pub struct Node {
    inner: Arc<Inner>,
    thread: Option<JoinHandle<()>>,
}

impl Node {
    /// Bind a UDP socket and start serving.
    pub fn bind(addr: impl ToSocketAddrs, id: Identity) -> io::Result<Node> {
        let sock = UdpSocket::bind(addr)?;
        sock.set_read_timeout(Some(Duration::from_millis(250)))?;
        let inner = Arc::new(Inner {
            sock,
            id,
            state: Mutex::new(State::default()),
            service: Mutex::new(None),
            stop: AtomicBool::new(false),
        });
        let runner = inner.clone();
        let thread = thread::Builder::new()
            .name("rustprox".into())
            .spawn(move || runner.run())?;
        Ok(Node {
            inner,
            thread: Some(thread),
        })
    }

    /// This node's key and local address, as other nodes should see it.
    pub fn peer(&self) -> io::Result<Peer> {
        Ok(Peer {
            key: self.inner.id.public(),
            addr: self.inner.sock.local_addr()?,
        })
    }

    /// Answer messages that arrive when this node is the end of a tunnel.
    pub fn serve(&self, service: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static) {
        *self.inner.service.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(service));
    }

    /// Number of tunnels this node is currently relaying or terminating.
    pub fn relayed_tunnels(&self) -> usize {
        self.inner.lock().hops.len()
    }

    /// Build a tunnel through `path`; the last node is the endpoint.
    ///
    /// Lost packets are handled by starting over with fresh keys, a few times,
    /// within `timeout` overall.
    pub fn build_tunnel(&self, path: &[Peer], timeout: Duration) -> Result<Tunnel, Error> {
        let me = self.inner.id.public();
        let distinct: HashSet<Key> = path.iter().map(|p| p.key).collect();
        if distinct.len() != path.len() || distinct.contains(&me) {
            return Err(Error::BadPath);
        }
        for _ in 0..BUILD_ATTEMPTS {
            let plan = Plan::new(path, unix_now()).ok_or(Error::BadPath)?;
            let tid = plan.first_tid;
            let slots = plan.slots.clone();
            let (ready_tx, ready_rx) = channel();
            let (data_tx, data_rx) = channel();
            {
                let mut st = self.inner.lock();
                st.circuits.insert(
                    tid,
                    Circuit {
                        first: path[0],
                        plan,
                        ready: Some(ready_tx),
                        up: false,
                        seq: 0,
                        window: ReplayWindow::default(),
                        data: data_tx,
                        born: Instant::now(),
                    },
                );
                self.inner
                    .send_tunnel_msg(&mut st, &path[0], MSG_BUILD, tid, &[&slots]);
            }
            if ready_rx.recv_timeout(timeout / BUILD_ATTEMPTS).is_ok() {
                return Ok(Tunnel {
                    inner: self.inner.clone(),
                    tid,
                    rx: data_rx,
                });
            }
            self.inner.lock().circuits.remove(&tid);
        }
        Err(Error::Timeout)
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.inner.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The creator's handle on an established tunnel.
pub struct Tunnel {
    inner: Arc<Inner>,
    tid: u64,
    rx: Receiver<Vec<u8>>,
}

impl Tunnel {
    /// Send one message (at most [`tunnel::MAX_DATA`] bytes) to the endpoint.
    /// Delivery is not guaranteed.
    pub fn send(&self, data: &[u8]) -> Result<(), Error> {
        let mut st = self.inner.lock();
        let c = st.circuits.get_mut(&self.tid).ok_or(Error::Expired)?;
        if c.born.elapsed() >= TUNNEL_LIFETIME {
            return Err(Error::Expired);
        }
        let last = c.plan.keys.last().expect("non-empty path");
        let mut cell = tunnel::e2e_seal(&last.e2e_fwd, c.seq, data).ok_or(Error::TooLarge)?;
        c.seq += 1;
        let iv: [u8; 16] = crypto::random();
        tunnel::client_wrap(&c.plan.keys, &iv, &mut cell);
        let first = c.first;
        self.inner
            .send_tunnel_msg(&mut st, &first, MSG_FWD, self.tid, &[&iv, &cell]);
        Ok(())
    }

    /// Wait up to `timeout` for a message from the endpoint.
    pub fn recv(&self, timeout: Duration) -> Option<Vec<u8>> {
        self.rx.recv_timeout(timeout).ok()
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.inner.lock().circuits.remove(&self.tid);
    }
}
