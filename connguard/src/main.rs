mod admin;
mod asn;
mod behavior;
mod bot_score;
mod crawler;
mod device_ref;
mod dns_probe;
mod drops;
mod events;
#[cfg(test)]
mod flow_tests;
mod fp_v21;
mod gate;
mod geo_rtt;
mod guard;
mod h3_server;
mod h3_tap;
mod hello_tap;
mod honeypot;
mod icmp_probe;
mod locale;
mod p0f_fp;
mod quic_fp;
mod quic_hello;
mod rdns;
mod request_log;
mod rtt_budget;
mod rtt_profile;
mod rules;
mod sni_route;
mod stack_fp;
mod tls_fp;
mod tor;
mod turn;
mod turnstile;
mod upstream;
mod waf;
mod web_service;
mod ws_rtt;

use std::{sync::Arc, time::Duration};

/// Rustls 0.23 requires selecting a crypto provider when multiple are compiled
/// in (aws-lc-rs is the one used). Do this once before any TLS config is built.
fn install_crypto_provider() {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("failed to install Rustls crypto provider");
}

fn main() -> anyhow::Result<()> {
    // `--turn-selftest <addr>`: only the WebRTC probe endpoint, for the
    // real-browser test (tests/browser/test_turn.py).
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--turn-selftest") {
        let bind = args
            .get(2)
            .map(String::as_str)
            .unwrap_or("127.0.0.1:0")
            .parse()?;
        return tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(turn::selftest(bind));
    }
    // `--check-mmdb <file>`: deploy/geoip-update.sh asks before a download
    // replaces a working database.
    if let [_, flag, path] = args.as_slice()
        && flag == "--check-mmdb"
    {
        let reader = maxminddb::Reader::open_readfile(path)?;
        reader.verify()?;
        // An empty one is valid too, and would make every address unlisted.
        let nodes = reader.metadata().node_count;
        anyhow::ensure!(
            nodes > 100_000,
            "only {nodes} nodes: not the whole database"
        );
        println!("{}", reader.metadata().database_type);
        return Ok(());
    }
    // Users of the web interface; a new one's token is shown once.
    let given: Vec<&str> = args.iter().skip(1).map(String::as_str).collect();
    let role = |word: &str| match word {
        "admin" => Some(admin::Role::Admin),
        "viewer" => Some(admin::Role::Viewer),
        "metrics" => Some(admin::Role::Metrics),
        _ => None,
    };
    const USAGE: &str =
        "usage: --admin-user NAME [admin|viewer|metrics [DAYS]] | --admin-user-remove NAME";
    let user = match given[..] {
        // A new token must not make more of a viewer.
        ["--admin-user", name] => {
            let role = admin::role_of(name).map_err(anyhow::Error::msg)?;
            Some((name, Some(role.unwrap_or(admin::Role::Admin)), None))
        }
        ["--admin-user", name, word] if role(word).is_some() => Some((name, role(word), None)),
        ["--admin-user", name, word, days] if role(word).is_some() => Some((
            name,
            role(word),
            Some(days.parse().map_err(|_| anyhow::Error::msg(USAGE))?),
        )),
        ["--admin-user-remove", name] => Some((name, None, None)),
        ["--admin-user" | "--admin-user-remove", ..] => anyhow::bail!(USAGE),
        _ => None,
    };
    if let Some((name, role, days)) = user {
        println!(
            "{}",
            admin::change_user(name, role, days).map_err(anyhow::Error::msg)?
        );
        return Ok(());
    }
    let location = geo_rtt::read_server_location().map_err(anyhow::Error::msg)?;
    if location == geo_rtt::ServerLocation::Custom {
        rtt_profile::load()?;
    }
    if args.get(1).map(String::as_str) == Some("--check-rtt-profile") {
        println!("Geo-RTT configuration valid: {}", location.name());
        return Ok(());
    }
    // integrations/install-verifier.sh asks before it replaces a configuration.
    if args.get(1).map(String::as_str) == Some("--check-config") {
        web_service::public_check_from_env().map_err(anyhow::Error::msg)?;
        web_service::drain_from_env().map_err(anyhow::Error::msg)?;
        let guard = guard::Guard::from_env(&[]).map_err(anyhow::Error::msg)?;
        admin::address_from_env(guard.waf.is_some()).map_err(anyhow::Error::msg)?;
        println!("ConnGuard configuration valid");
        return Ok(());
    }
    request_log::init()?;
    install_crypto_provider();

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);

    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?
        .block_on(async_main())
}

/// Held by what must run for as long as the service does. A request that
/// panics ends alone; a panic here ends the process, and systemd starts it anew.
pub(crate) struct Vital;

impl Drop for Vital {
    fn drop(&mut self) {
        if std::thread::panicking() {
            std::process::exit(101);
        }
    }
}

async fn async_main() -> anyhow::Result<()> {
    let iface = std::env::var("IFACE").unwrap_or_else(|_| "eth0".to_string());
    let fp: Arc<p0f_fp::P0fFp> = p0f_fp::P0fFp::start(iface, 90);

    // Graceful-shutdown handles
    let axum_handle = axum_server::Handle::<std::net::SocketAddr>::new();

    // Run HTTP/1.1 + HTTP/2 in the background
    let fp_h1h2 = fp.clone();
    let axum_handle_task = axum_handle.clone();
    let mut h1h2_task = tokio::spawn(async move {
        let _vital = Vital;
        web_service::launch_server(fp_h1h2, axum_handle_task).await;
        Err::<(), anyhow::Error>(anyhow::anyhow!(
            "web_service::launch_server returned unexpectedly"
        ))
    });

    // Wait for ctrl-c or the HTTP/1.1+HTTP/2 task exiting unexpectedly.
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            eprintln!("Shutdown requested (ctrl-c). Draining in-flight requests…");
        }
        res = &mut h1h2_task => {
            match res {
                Ok(Err(e)) => eprintln!("HTTP/1.1+HTTP/2 task ended: {e:#}"),
                Ok(Ok(())) => eprintln!("HTTP/1.1+HTTP/2 task ended unexpectedly."),
                Err(e) => eprintln!("HTTP/1.1+HTTP/2 task panicked/join error: {e}"),
            }
        }
    }

    // Signal the HTTP/1.1+HTTP/2 server to shut down and give it up to 10 s to drain.
    axum_handle.graceful_shutdown(Some(Duration::from_secs(10)));

    // Sleep slightly longer than the axum grace period so in-flight requests
    // finish before the runtime is torn down.
    tokio::time::sleep(Duration::from_secs(11)).await;

    eprintln!("Server stopped.");
    Ok(())
}
