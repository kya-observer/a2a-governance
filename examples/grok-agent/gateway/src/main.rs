//! CLI entrypoint for the reference A2A Delegation Governance gateway.
//!
//! Usage:
//! `cargo run -p a2a-gov-grok-gateway -- [--bind 127.0.0.1:8787]`
//!
//! Prints one JSON startup line to stdout (`{"url":"http://...","audience":"..."}`)
//! once listening so harnesses and scripts can bind port `0` cleanly.

use std::io::Write;
use std::sync::Arc;

use a2a_gov_grok_gateway::{Gateway, GatewayConfig, bind, serve_listener};
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut bind_addr = String::from("127.0.0.1:8787");
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--bind"
            && let Some(val) = args.next()
        {
            bind_addr = val;
        }
    }

    let config = GatewayConfig::default();
    let audience = config.audience.clone();
    let domain = config.domain.clone();
    let gateway = Arc::new(Gateway::new(config));
    let (listener, local_addr) = bind(&bind_addr)?;

    println!(
        "{}",
        json!({
            "url": format!("http://{local_addr}"),
            "audience": audience,
            "domain": domain,
        })
    );
    std::io::stdout().flush()?;

    serve_listener(listener, gateway)?;
    Ok(())
}
