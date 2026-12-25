// proxydiff <12|13> <url> [<domain to resolve to 127.0.0.1>]: one GET with the library's own
// system-proxy detection; prints the body the listener that answered sent ("proxy" or "direct").
use std::net::SocketAddr;
use std::time::Duration;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (ver, url) = (&args[1], &args[2]);
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let out = if ver == "12" {
        let mut b = r12::Client::builder().timeout(Duration::from_secs(3));
        if let Some(d) = args.get(3) { b = b.resolve(d, addr); }
        match b.build().unwrap().get(url).send().await {
            Ok(r) => r.text().await.unwrap_or_else(|e| format!("error-body {e}")),
            Err(e) => format!("error {}", if e.is_connect() { "connect" } else if e.is_timeout() { "timeout" } else { "other" }),
        }
    } else {
        let mut b = r13::Client::builder().timeout(Duration::from_secs(3));
        if let Some(d) = args.get(3) { b = b.resolve(d, addr); }
        match b.build().unwrap().get(url).send().await {
            Ok(r) => r.text().await.unwrap_or_else(|e| format!("error-body {e}")),
            Err(e) => format!("error {}", if e.is_connect() { "connect" } else if e.is_timeout() { "timeout" } else { "other" }),
        }
    };
    println!("{}", out.trim());
}
