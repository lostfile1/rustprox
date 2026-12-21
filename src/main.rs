use rustprox::{crypto, Identity, Node, Peer};
use std::process::ExitCode;
use std::time::Duration;
use std::{env, fs, thread};

const USAGE: &str = "\
rustprox - a lean onion-routing overlay over UDP

USAGE:
  rustprox demo
      Run four nodes on this machine and send a message through three hops.

  rustprox node --listen <ip:port> [--key <file>] [--public <ip:port>] [--echo]
      Run a relay. Prints the peer string others use to reach it.
      --key     load the node key from <file>, creating it if missing
      --public  address to advertise, if different from --listen
      --echo    answer messages when this node is the end of a tunnel

  rustprox send --via <peer>[,<peer>...] <message>
      Build a tunnel through the listed peers (the last one must run --echo),
      send <message> and print the answer.

A peer string looks like <64 hex chars>@<ip:port>.";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("demo") => demo(),
        Some("node") => node(&args[1..]),
        Some("send") => send(&args[1..]),
        _ => {
            println!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// Value following `--name`, if present.
fn opt<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

fn load_identity(path: Option<&str>) -> Res<Identity> {
    let Some(path) = path else {
        return Ok(Identity::generate());
    };
    match fs::read_to_string(path) {
        Ok(hex) => {
            let key = crypto::from_hex(hex.trim()).ok_or("key file is not 64 hex characters")?;
            Ok(Identity::from_secret(key))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let id = Identity::generate();
            write_private(path, &crypto::to_hex(&id.secret_bytes()))?;
            Ok(id)
        }
        Err(e) => Err(e.into()),
    }
}

/// Write a file only its owner can read.
fn write_private(path: &str, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)?.write_all(contents.as_bytes())
}

fn node(args: &[String]) -> Res<()> {
    let listen = opt(args, "--listen").ok_or("--listen <ip:port> is required")?;
    let node = Node::bind(listen, load_identity(opt(args, "--key"))?)?;
    let mut peer = node.peer()?;
    if let Some(public) = opt(args, "--public") {
        peer.addr = public.parse()?;
    }
    if args.iter().any(|a| a == "--echo") {
        node.serve(|msg| Some(msg.to_vec()));
    }
    println!("{peer}");
    loop {
        thread::park();
    }
}

fn send(args: &[String]) -> Res<()> {
    let via = opt(args, "--via").ok_or("--via <peer>[,<peer>...] is required")?;
    let path = via
        .split(',')
        .map(str::parse)
        .collect::<Result<Vec<Peer>, _>>()?;
    let message = args
        .iter()
        .enumerate()
        .find(|(i, a)| !a.starts_with("--") && (*i == 0 || args[i - 1] != "--via"))
        .map(|(_, a)| a.as_str())
        .ok_or("nothing to send")?;

    let bind = if path[0].addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let node = Node::bind(bind, Identity::generate())?;
    let tunnel = node.build_tunnel(&path, Duration::from_secs(9))?;
    // UDP may drop the message or its answer, so try a few times.
    for _ in 0..3 {
        tunnel.send(message.as_bytes())?;
        if let Some(answer) = tunnel.recv(Duration::from_secs(2)) {
            println!("{}", String::from_utf8_lossy(&answer));
            return Ok(());
        }
    }
    Err("no answer from the endpoint".into())
}

fn demo() -> Res<()> {
    let relays = (0..3)
        .map(|_| Node::bind("127.0.0.1:0", Identity::generate()))
        .collect::<Result<Vec<_>, _>>()?;
    let client = Node::bind("127.0.0.1:0", Identity::generate())?;
    relays[2].serve(|msg| Some([b"echo: ", msg].concat()));

    let path = relays
        .iter()
        .map(Node::peer)
        .collect::<Result<Vec<_>, _>>()?;
    println!("client   {}", client.peer()?.addr);
    for (i, p) in path.iter().enumerate() {
        let role = if i == 2 { "endpoint" } else { "relay" };
        println!(
            "hop {}    {}  ({role}, key {}...)",
            i + 1,
            p.addr,
            &crypto::to_hex(&p.key)[..12]
        );
    }

    let tunnel = client.build_tunnel(&path, Duration::from_secs(3))?;
    println!("tunnel built through {} hops", path.len());
    tunnel.send(b"hello through the onion")?;
    let answer = tunnel.recv(Duration::from_secs(2)).ok_or("no answer")?;
    println!("answer:  {}", String::from_utf8_lossy(&answer));
    Ok(())
}
