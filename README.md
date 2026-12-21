# rustprox

A network like I2P, made in Rust, with less fat: meant to run on a toaster
oven over flaky wifi while being hard to abuse as a malicious node.

**Status: experimental.** The core works (encrypted links, multi-hop onion
tunnels, a relay you can run), but there is no peer discovery yet and nobody
has audited it. Do not rely on it for real anonymity.

## What works today

- **Node identities**: one X25519 key per node.
- **Encrypted links**: every UDP datagram between two nodes is encrypted and
  authenticated; an observer sees random bytes in a few fixed sizes.
- **Onion tunnels**: one message builds a path of 1-4 hops. Each hop learns
  only the node before and after it. Data travels in fixed-size 1024-byte
  cells with one encryption layer per hop.
- **Replay protection**: at every hop and end to end.
- **Small**: about 500 KB stripped, one thread and one socket per node, no
  async runtime. Tunnels expire after 10 minutes and state is bounded.

## Try it

```sh
cargo run --release -- demo     # four nodes on localhost, message through 3 hops
cargo test                      # unit tests + tests over real UDP sockets
```

Run real relays, on one machine or several:

```sh
rustprox node --listen 0.0.0.0:7001 --key a.key            # prints <key>@<addr>
rustprox node --listen 0.0.0.0:7002 --key b.key
rustprox node --listen 0.0.0.0:7003 --key c.key --echo     # tunnel endpoint

rustprox send --via <peer-a>,<peer-b>,<peer-c> "hello"
```

Use `--public <ip:port>` if a node is reachable at a different address than
it listens on.

## As a library

```rust
use rustprox::{Identity, Node};
use std::time::Duration;

let node = Node::bind("0.0.0.0:0", Identity::generate())?;
let tunnel = node.build_tunnel(&[hop_a, hop_b, endpoint], Duration::from_secs(9))?;
tunnel.send(b"hello")?;
let answer = tunnel.recv(Duration::from_secs(2));
```

## Not done yet

See [DESIGN.md](DESIGN.md) for the protocol and the full list. The big ones:

1. Peer discovery, and making it expensive to flood the network with
   malicious nodes. This is the hard part of the original goal and is not
   solved here.
2. Hidden destinations (both ends anonymous, like I2P's inbound tunnels).
3. Forward secrecy on links, and reliable delivery over lossy paths.
