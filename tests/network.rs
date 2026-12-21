//! End-to-end tests over real UDP sockets on localhost.

use rustprox::tunnel::MAX_DATA;
use rustprox::{Error, Identity, Node, Peer};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(3);

fn node() -> Node {
    Node::bind("127.0.0.1:0", Identity::generate()).unwrap()
}

fn network(hops: usize) -> (Node, Vec<Node>, Vec<Peer>) {
    let relays: Vec<Node> = (0..hops).map(|_| node()).collect();
    let path = relays.iter().map(|n| n.peer().unwrap()).collect();
    (node(), relays, path)
}

#[test]
fn echo_through_every_path_length() {
    for hops in 1..=4 {
        let (client, relays, path) = network(hops);
        relays[hops - 1].serve(|m| Some(m.iter().rev().copied().collect()));
        let t = client.build_tunnel(&path, WAIT).unwrap();
        t.send(b"abc").unwrap();
        assert_eq!(t.recv(WAIT).unwrap(), b"cba");
        for r in &relays {
            assert_eq!(r.relayed_tunnels(), 1);
        }
    }
}

#[test]
fn many_messages_and_full_size_cells() {
    let (client, relays, path) = network(3);
    relays[2].serve(|m| Some(m.to_vec()));
    let t = client.build_tunnel(&path, WAIT).unwrap();
    let big = vec![0xAB; MAX_DATA];
    t.send(&big).unwrap();
    assert_eq!(t.recv(WAIT).unwrap(), big);
    for i in 0..50u8 {
        t.send(&[i]).unwrap();
        assert_eq!(t.recv(WAIT).unwrap(), [i]);
    }
    assert!(matches!(
        t.send(&vec![0; MAX_DATA + 1]),
        Err(Error::TooLarge)
    ));
}

#[test]
fn one_way_messages_need_no_answer() {
    let (client, relays, path) = network(3);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    relays[2].serve(move |m| {
        log.lock().unwrap().push(m.to_vec());
        None
    });
    let t = client.build_tunnel(&path, WAIT).unwrap();
    t.send(b"one way").unwrap();
    assert!(
        t.recv(Duration::from_millis(300)).is_none(),
        "service chose not to answer"
    );
    assert_eq!(*seen.lock().unwrap(), vec![b"one way".to_vec()]);
}

/// Forwards UDP between whoever talks to it and `target`, sending every
/// packet towards `target` twice, as a network attacker replaying traffic would.
fn duplicating_proxy(target: SocketAddr) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let mut source = None;
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            if from == target {
                if let Some(source) = source {
                    let _ = sock.send_to(&buf[..n], source);
                }
            } else {
                source = Some(from);
                for _ in 0..2 {
                    let _ = sock.send_to(&buf[..n], target);
                }
            }
        }
    });
    addr
}

#[test]
fn replayed_packets_are_delivered_once() {
    let (client, relays, mut path) = network(3);
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    relays[2].serve(move |m| {
        counter.fetch_add(1, Ordering::SeqCst);
        Some(m.to_vec())
    });
    // Everything the client sends reaches the first relay twice.
    path[0].addr = duplicating_proxy(path[0].addr);
    let t = client.build_tunnel(&path, WAIT).unwrap();
    for i in 0..10u8 {
        t.send(&[i]).unwrap();
        assert_eq!(t.recv(WAIT).unwrap(), [i]);
    }
    assert!(
        t.recv(Duration::from_millis(300)).is_none(),
        "no duplicate answers"
    );
    assert_eq!(count.load(Ordering::SeqCst), 10);
    assert_eq!(
        relays[0].relayed_tunnels(),
        1,
        "replayed build did not create a second tunnel"
    );
}

#[test]
fn several_clients_share_relays() {
    let (_, relays, path) = network(2);
    relays[1].serve(|m| Some(m.to_vec()));
    let clients: Vec<Node> = (0..4).map(|_| node()).collect();
    let tunnels: Vec<_> = clients
        .iter()
        .map(|c| c.build_tunnel(&path, WAIT).unwrap())
        .collect();
    for (i, t) in tunnels.iter().enumerate() {
        t.send(&[i as u8; 10]).unwrap();
    }
    for (i, t) in tunnels.iter().enumerate() {
        assert_eq!(t.recv(WAIT).unwrap(), [i as u8; 10]);
    }
    assert_eq!(relays[0].relayed_tunnels(), 4);
}

#[test]
fn bad_paths_are_refused() {
    let (client, _relays, path) = network(2);
    assert!(matches!(
        client.build_tunnel(&[], WAIT),
        Err(Error::BadPath)
    ));
    assert!(matches!(
        client.build_tunnel(&[path[0], path[0]], WAIT),
        Err(Error::BadPath)
    ));
    assert!(matches!(
        client.build_tunnel(&[client.peer().unwrap()], WAIT),
        Err(Error::BadPath)
    ));
    let five: Vec<Peer> = (0..5).map(|_| node().peer().unwrap()).collect();
    assert!(matches!(
        client.build_tunnel(&five, WAIT),
        Err(Error::BadPath)
    ));
}

#[test]
fn build_times_out_when_a_hop_is_dead() {
    let (client, _relays, mut path) = network(2);
    // A peer nobody is listening as.
    let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
    path[1] = Peer {
        key: Identity::generate().public(),
        addr: dead.local_addr().unwrap(),
    };
    assert!(matches!(
        client.build_tunnel(&path, Duration::from_millis(600)),
        Err(Error::Timeout)
    ));
}

#[test]
fn wrong_key_for_a_hop_fails_the_build() {
    // Right address, wrong identity: the hop cannot read its record.
    let (client, _relays, mut path) = network(3);
    path[1].key = Identity::generate().public();
    assert!(matches!(
        client.build_tunnel(&path, Duration::from_millis(600)),
        Err(Error::Timeout)
    ));
}

#[test]
fn junk_packets_are_ignored() {
    let (client, relays, path) = network(2);
    relays[1].serve(|m| Some(m.to_vec()));
    let t = client.build_tunnel(&path, WAIT).unwrap();

    // Garbage of every plausible size straight at a relay.
    let attacker = UdpSocket::bind("127.0.0.1:0").unwrap();
    for len in [0, 1, 80, 81, 765, 1121, 2000] {
        attacker.send_to(&vec![0x5A; len], path[0].addr).unwrap();
    }

    // The tunnel still works afterwards.
    t.send(b"still alive").unwrap();
    assert_eq!(t.recv(WAIT).unwrap(), b"still alive");
    assert!(
        t.recv(Duration::from_millis(200)).is_none(),
        "exactly one answer"
    );
}
