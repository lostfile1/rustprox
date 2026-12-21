# rustprox design

This describes what the code does now, why, and what is missing.

## Goals

- Run on very small machines over bad networks: UDP only, no handshakes that
  must complete before traffic flows, bounded memory, one thread.
- Each relay learns as little as possible: only its two neighbours.
- Few moving parts, few dependencies, small binary.

## Layers

```
application message
  end-to-end cell      ChaCha20-Poly1305, creator <-> endpoint      (tunnel.rs)
  onion layers         ChaCha20, one per hop                        (tunnel.rs)
  link packet          XChaCha20-Poly1305, node <-> node            (node.rs)
  UDP
```

### Identity

A node is an X25519 key pair. A peer is `<public key>@<ip:port>`.

### Link

`sender key (32) | nonce (24) | ciphertext`. The key is derived from the
static-static X25519 secret of the two nodes, so there is no handshake and a
restarted or roaming node needs no resync. The sender key is authenticated;
relays use it to check that tunnel traffic comes from the right neighbour.

Trade-off: no forward secrecy at this layer, and the sender key is visible
to a network observer.

### Tunnel build

The creator picks a path and sends one build message of 4 equal slots in
random order. Each hop's slot holds a record encrypted to that hop's key with
a fresh ephemeral X25519 key:

- the tunnel id on its incoming link, and a timestamp,
- the next hop's key, address and tunnel id (or "you are the endpoint"),
- a seed from which all keys shared with the creator are derived.

A hop finds its slot by a 16-byte hint, decrypts it, replaces it with an
encrypted "accepted" reply, and re-masks every other slot with a keystream.
The creator cancels those masks in advance, so each record only becomes
readable once the hops before it have processed the message. The result:

- a slot's position reveals nothing about hop order or path length,
- the message looks completely different on every link,
- tunnel ids differ on every link.

The endpoint sends the reply back along the path; each hop masks it once
more. The creator unmasks it and checks that every hop accepted. A lost build
is retried from scratch with new keys.

Unlike I2P, tunnels are bidirectional (as in Tor). That halves the state and
the build traffic; I2P's one-way tunnels make traffic analysis somewhat
harder and could be added later.

### Data

Cells are always 1024 bytes and carry up to 998 bytes of payload. The creator
seals the payload for the endpoint, then adds one ChaCha20 layer per hop.
Each cell carries a random 16-byte IV; every hop also transforms the IV with
AES-256 under its own key, so neither payload nor IV matches across links.

Hops drop cells whose IV they have seen before. The endpoint and creator
verify the end-to-end seal and reject replays with a sliding window. A cell
modified in transit fails at the far end.

### Limits a relay enforces

- at most 4096 tunnels, each forgotten after 10 minutes,
- build records must be within 5 minutes of the relay's clock,
- traffic on a tunnel is accepted only from the neighbour that set it up.

## Known gaps

Security:

- **No peer discovery and no Sybil resistance.** Paths are given by hand.
  A network database plus a way to make running many malicious nodes costly
  (path selection rules, per-subnet limits, reputation, proof of work...) is
  the main open problem.
- **Only the creator is anonymous.** The endpoint is a known node. Hidden
  destinations need two tunnels joined at a meeting point.
- **No forward secrecy on links**, and a hop's long-term key protects its
  build record. A handshake with ephemeral keys (Noise IK) would fix both.
- **Tagging**: hops cannot verify cells, only the ends can, so a relay can
  corrupt a cell and a colluding endpoint can notice. Same weakness as
  classic Tor.
- **Timing and volume correlation**: no padding traffic, batching or delays.
- Unknown senders cost one X25519 operation per packet; there is no rate
  limiting.
- Keys are not wiped from memory.
- Needs roughly synchronised clocks (5 minutes).
- Not audited.

Functionality:

- No retransmission, ordering or fragmentation: one message, one cell, may
  be lost.
- No tunnel teardown message (tunnels just expire) and no automatic rebuild.
- The endpoint service is request/answer only.
- No NAT traversal help beyond replying to the address packets came from.
