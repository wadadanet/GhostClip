mod cert;
mod routes;
mod state;

use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use axum_server::tls_rustls::RustlsConfig;
use clap::Parser;
use qrcode::QrCode;
use qrcode::render::{svg, unicode};

use crate::cert::generate_self_signed_cert;
use crate::routes::create_router;
use crate::state::{AppState, generate_pin};

const DEFAULT_PORT: u16 = 7443;
const FALLBACK_PORT_END: u16 = 7453;

#[derive(Parser, Debug)]
#[command(
    name = "ghostclip",
    version,
    about = "LAN-only zero-persistence HTTPS clipboard sharing for PC & Meta Quest"
)]
struct Cli {
    /// 待ち受けポート（未指定時は 7443 を試し、使用中なら 7444..=7453 にフォールバック）
    #[arg(short, long)]
    port: Option<u16>,

    /// 共有アイテムのデフォルト自動消去時間（秒）
    #[arg(long, default_value_t = 300)]
    ttl: u64,

    /// ワンタイム PIN の桁数（4〜6）
    #[arg(long, default_value_t = 6)]
    pin_length: usize,

    /// 起動時に PC のブラウザを自動で開かない
    #[arg(long)]
    no_open: bool,
}

#[tokio::main]
async fn main() {
    if rustls::crypto::ring::default_provider()
        .install_default()
        .is_err()
    {
        eprintln!("Failed to install rustls ring crypto provider");
        std::process::exit(1);
    }

    let cli = Cli::parse();

    let (listener, port) = match bind_listener(cli.port) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("ポートのバインドに失敗しました: {err}");
            std::process::exit(1);
        }
    };

    let lan_ip = detect_lan_ip();
    let local_url = format!("https://127.0.0.1:{port}");
    let lan_url = match lan_ip {
        Some(ip) => format!("https://{ip}:{port}"),
        None => local_url.clone(),
    };

    let cert = match generate_self_signed_cert(lan_ip) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("自己署名証明書の生成に失敗しました: {err}");
            std::process::exit(1);
        }
    };

    let tls_config = match RustlsConfig::from_pem(cert.cert_pem, cert.key_pem).await {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("TLS 設定の初期化に失敗しました: {err}");
            std::process::exit(1);
        }
    };

    let pin = generate_pin(cli.pin_length);
    let (qr_svg, qr_terminal) = render_qr(&lan_url);

    let state = Arc::new(AppState::new(
        pin.clone(),
        lan_url.clone(),
        local_url.clone(),
        qr_svg,
        cli.ttl,
    ));

    print_banner(&local_url, &lan_url, &pin, &qr_terminal, cli.ttl);

    // 期限切れアイテムの定期掃除（1秒ごと）
    let purge_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            purge_state.purge_expired().await;
        }
    });

    // PC ブラウザを自動起動
    if !cli.no_open {
        if let Err(err) = open::that_detached(&local_url) {
            eprintln!("ブラウザの自動起動をスキップしました ({err})。手動で {local_url} を開いてください。");
        }
    }

    let handle = axum_server::Handle::new();
    let shutdown_handle = handle.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            println!("\n終了シグナルを受信しました。メモリ上のデータを破棄して終了します...");
            shutdown_handle.graceful_shutdown(Some(Duration::from_secs(2)));
        }
    });

    let app = create_router(state);
    if let Err(err) = axum_server::from_tcp_rustls(listener, tls_config)
        .expect("有効な TCP リスナーであること")
        .handle(handle)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await
    {
        eprintln!("HTTPS サーバーエラー: {err}");
        std::process::exit(1);
    }
}

fn bind_listener(requested_port: Option<u16>) -> std::io::Result<(TcpListener, u16)> {
    if let Some(port) = requested_port {
        let addr = SocketAddr::from(([0, 0, 0, 0], port));
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        return Ok((listener, port));
    }

    let mut last_err = None;
    for port in DEFAULT_PORT..=FALLBACK_PORT_END {
        let addr = SocketAddr::from(([0, 0, 0, 0], port));
        match TcpListener::bind(addr) {
            Ok(listener) => {
                listener.set_nonblocking(true)?;
                return Ok((listener, port));
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "利用できるポートが見つかりませんでした",
        )
    }))
}

fn detect_lan_ip() -> Option<IpAddr> {
    match local_ip_address::local_ip() {
        Ok(ip) if !ip.is_loopback() => Some(ip),
        _ => None,
    }
}

fn render_qr(url: &str) -> (String, String) {
    match QrCode::new(url.as_bytes()) {
        Ok(code) => {
            let svg_str = code
                .render::<svg::Color>()
                .min_dimensions(180, 180)
                .dark_color(svg::Color("#111111"))
                .light_color(svg::Color("#ffffff"))
                .build();

            let term_str = code
                .render::<unicode::Dense1x2>()
                .dark_color(unicode::Dense1x2::Light)
                .light_color(unicode::Dense1x2::Dark)
                .quiet_zone(true)
                .build();

            (svg_str, term_str)
        }
        Err(_) => (String::new(), String::new()),
    }
}

fn print_banner(local_url: &str, lan_url: &str, pin: &str, qr_terminal: &str, ttl_secs: u64) {
    println!("============================================================");
    println!("  GhostClip — LAN Ephemeral Clipboard (Zero Persistence)");
    println!("============================================================");
    println!("  PC (Local) : {local_url}");
    println!("  Quest / LAN: {lan_url}");
    println!("  One-time PIN: {pin}");
    println!("  Default TTL : {ttl_secs} 秒（メモリ上のみ保持・終了時に完全消去）");
    println!("------------------------------------------------------------");
    if !qr_terminal.is_empty() {
        println!("{qr_terminal}");
        println!("------------------------------------------------------------");
    }
    println!("  [Quest での初回接続手順]");
    println!("   1. Quest ブラウザで {lan_url} を開く");
    println!("   2. 証明書警告が出たら「詳細設定」→「アクセスする」を押す");
    println!("   3. PIN「{pin}」を入力して接続");
    println!("  ※ 別端末から接続できない場合は Windows ファイアウォールで許可してください。");
    println!("  ※ 終了するには Ctrl+C を押してください。");
    println!("============================================================");
}
