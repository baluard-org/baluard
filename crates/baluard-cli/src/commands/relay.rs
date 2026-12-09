//! `baluard relay`: host the tether rendezvous relay (ADR 0114) with the
//! embedded vault-free crate. This is the one-command self-host story:
//! plain HTTP listener, TLS terminates at the user's reverse proxy
//! (Caddy, Tailscale Funnel), no disk, counters-only accounting.

use baluard_relay::RelayConfig;
use std::net::SocketAddr;

pub struct RelayArgs {
    pub listen: String,
    pub max_rooms: usize,
    pub trust_proxy: bool,
}

pub fn run(args: RelayArgs) -> Result<(), Box<dyn std::error::Error>> {
    let listen: SocketAddr = args
        .listen
        .parse()
        .map_err(|_| format!("invalid --listen address '{}'", args.listen))?;
    let config = RelayConfig {
        listen,
        max_rooms: args.max_rooms,
        trust_proxy: args.trust_proxy,
        ..RelayConfig::new(listen)
    };
    println!(
        "baluard relay listening on {} (plain HTTP; terminate TLS at your reverse proxy)",
        listen
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(baluard_relay::serve(config, async {
        let _ = tokio::signal::ctrl_c().await;
    }))?;
    Ok(())
}
