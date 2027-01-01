//! Validate the same GPUX/2 path used by rnetch without loading any driver.
//! Supply the echo address and synthetic fixture key on stdin as two fields.
use anyhow::{ensure, Context, Result};
use rnetch::{
    config::{AppConfig, UdpTransportKind},
    upstream::UdpUpstream,
};
use std::{
    io,
    net::SocketAddr,
    path::Path,
    thread,
    time::{Duration, Instant},
};
fn main() -> Result<()> {
    let cfg = std::env::args()
        .nth(1)
        .context("usage: gpux_latency config.xml")?;
    let config = AppConfig::load(Path::new(&cfg))?;
    ensure!(
        config.udp_transport == UdpTransportKind::Gpux,
        "GPUX config required"
    );
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let target: SocketAddr = parts.next().context("echo target required")?.parse()?;
    let token = parts.next().context("one-use measurement key required")?;
    ensure!(
        token.len() == 48 && token.is_ascii(),
        "invalid measurement key"
    );
    let prefix: Vec<u8> = (0..24)
        .map(|i| u8::from_str_radix(&token[i * 2..i * 2 + 2], 16))
        .collect::<Result<_, _>>()?;
    let start = Instant::now();
    let core = UdpUpstream::start(&config)?;
    let ready = start.elapsed().as_micros() as u64;
    let session = core.open_session()?;
    let mut ping = prefix.clone();
    ping.extend_from_slice(b"p123456789");
    let mut buf = [0u8; 2048];
    let limit = Instant::now() + Duration::from_secs(5);
    let mut next = Instant::now();
    loop {
        ensure!(Instant::now() < limit, "warm-up timeout");
        if Instant::now() >= next {
            session.send_to(&ping, target, Instant::now())?;
            next = Instant::now() + Duration::from_millis(320);
        }
        if let Ok((n, addr)) = session.recv_from(&mut buf) {
            if target == addr && buf[..n] == ping {
                break;
            }
        }
        thread::sleep(Duration::from_micros(250));
    }
    const COUNT: usize = 1024;
    let sizes = [64, 96, 160, 384, 764, 1140, 1200, 512];
    let payloads: Vec<Vec<u8>> = (0..COUNT)
        .map(|i| {
            let mut p = prefix.clone();
            p.push(b'e');
            p.extend_from_slice(&(i as u32).to_be_bytes());
            p.resize(sizes[i % 8], (i % 251) as u8);
            p
        })
        .collect();
    let mut sent = vec![None; COUNT];
    let mut latency = vec![None; COUNT];
    let mut dup = 0;
    let mut i = 0;
    let mut local_drops = 0;
    let base = Instant::now();
    let mut next = base;
    while Instant::now() < base + Duration::from_secs(18) {
        session.check_alive()?;
        if i < COUNT && Instant::now() >= next {
            let t = Instant::now();
            sent[i] = Some(t);
            if session.send_to(&payloads[i], target, t)? != payloads[i].len() {
                local_drops += 1
            }
            i += 1;
            next = base + Duration::from_micros(i as u64 * 15625);
        }
        loop {
            match session.recv_from(&mut buf) {
                Ok((n, src)) => {
                    let t = Instant::now();
                    if buf[..n] == ping {
                        continue;
                    }
                    ensure!(
                        src == target && n >= 29 && buf[..24] == prefix,
                        "unexpected datagram"
                    );
                    let j = u32::from_be_bytes(buf[25..29].try_into().unwrap()) as usize;
                    ensure!(j < i && buf[..n] == payloads[j], "invalid reply");
                    if latency[j].is_some() {
                        dup += 1;
                    } else {
                        latency[j] = Some(t.duration_since(sent[j].unwrap()).as_micros() as u64);
                    }
                }
                Err(e)
                    if e.downcast_ref::<io::Error>()
                        .is_some_and(|ex| ex.kind() == io::ErrorKind::WouldBlock) =>
                {
                    break
                }
                Err(e) => return Err(e),
            }
        }
        thread::sleep(Duration::from_micros(220));
    }
    ensure!(i == COUNT, "incomplete test");
    drop(session);
    core.stop();
    println!(
        "{}",
        serde_json::json!({"rtt_us":latency,"handshake_us":ready,"local_drops":local_drops,"duplicates":dup})
    );
    Ok(())
}
