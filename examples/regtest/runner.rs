//! Black-box acceptance probe for two local Lightning nodes on Bitcoin regtest.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::process::Command;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine};
use keychat_lnc::{Credentials, Error, Method, RpcStream, Session};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
struct SavedSession {
    #[serde(alias = "mailboxHost")]
    mailbox_host: String,
    #[serde(default, alias = "pairingPhrase")]
    pairing_phrase: String,
    local_static_key: Option<String>,
    remote_static_key: Option<String>,
    #[serde(default)]
    identity: String,
}

impl SavedSession {
    fn credentials(&self) -> Credentials {
        let authority: http::uri::Authority = self
            .mailbox_host
            .parse()
            .expect("mailbox host must be a loopback authority");
        let host = authority.host();
        let loopback = host.eq_ignore_ascii_case("localhost")
            || host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        assert!(
            loopback && authority.port_u16().is_some(),
            "fixture requires a loopback host and port"
        );
        Credentials {
            mailbox_host: self.mailbox_host.clone(),
            pairing_phrase: self.pairing_phrase.clone(),
            local_static_key: self.local_static_key.clone(),
            remote_static_key: self.remote_static_key.clone(),
        }
    }

    fn record(&mut self, session: &Session, info: &Value) {
        self.identity = info["identity_pubkey"].as_str().unwrap().to_owned();
        self.local_static_key = session.credentials().local_static_key.clone();
        self.remote_static_key = session.credentials().remote_static_key.clone();
        assert_eq!(self.local_static_key.as_ref().unwrap().len(), 64);
        assert_eq!(self.remote_static_key.as_ref().unwrap().len(), 66);
    }

    fn save(&self, path: &str) {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        serde_json::to_writer(file, self).unwrap();
    }
}

async fn unary(session: &Session, method: Method, input: Value) -> Value {
    serde_json::from_str(
        &session
            .unary_json(method, &input.to_string())
            .await
            .unwrap(),
    )
    .unwrap()
}

async fn node_info(session: &Session, expected: &str) -> Value {
    let info = unary(session, Method::GetInfo, json!({})).await;
    assert_eq!(info["chains"][0]["network"], "regtest");
    if !expected.is_empty() {
        assert_eq!(info["identity_pubkey"], expected);
    }
    info
}

fn hash(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    let bytes = hex::decode(text)
        .or_else(|_| STANDARD.decode(text))
        .unwrap();
    assert_eq!(bytes.len(), 32);
    bytes
}

async fn next(stream: &mut RpcStream) -> Option<Value> {
    stream
        .message()
        .await
        .unwrap()
        .map(|frame| serde_json::from_str(&frame).unwrap())
}

async fn sent(session: &Session, config: &Value) -> RpcStream {
    let input = json!({
        "payment_request": config["paymentInvoice"], "timeout_seconds": 90,
        "fee_limit_sat": "12", "cancelable": false, "no_inflight_updates": false,
    });
    session
        .stream_json(Method::SendPaymentV2, &input.to_string())
        .await
        .unwrap()
}

async fn track(session: &Session, config: &Value) -> RpcStream {
    let input = json!({ "payment_hash": STANDARD.encode(hash(&config["paymentHash"])), "no_inflight_updates": false });
    session
        .stream_json(Method::TrackPaymentV2, &input.to_string())
        .await
        .unwrap()
}

async fn settlement(mut stream: RpcStream, config: &Value) {
    let expected = hash(&config["paymentHash"]);
    let expected_amount = config["paymentSats"].as_u64().unwrap().to_string();
    while let Some(update) = next(&mut stream).await {
        assert_eq!(hash(&update["payment_hash"]), expected);
        let status = update["status"].as_str().unwrap();
        println!("{status}");
        io::stdout().flush().unwrap();
        assert_ne!(status, "FAILED");
        if status == "SUCCEEDED" {
            assert_eq!(update["value_sat"], expected_amount);
            assert_eq!(
                Sha256::digest(hash(&update["payment_preimage"])).as_slice(),
                expected
            );
            return;
        }
    }
    panic!("stream ended before settlement");
}

async fn six_live(session: &Session, peer_pay: &str, config: &Value) {
    for method in [
        Method::GetInfo,
        Method::ChannelBalance,
        Method::AddInvoice,
        Method::LookupInvoice,
        Method::SendPaymentV2,
        Method::TrackPaymentV2,
    ] {
        assert!(session.has_permission(method));
    }
    node_info(session, "").await;
    let balance = unary(session, Method::ChannelBalance, json!({})).await;
    for side in ["local_balance", "remote_balance"] {
        assert!(
            balance[side]["sat"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                > 0
        );
    }
    let invoice = unary(
        session,
        Method::AddInvoice,
        json!({ "value": "1237", "expiry": "3600" }),
    )
    .await;
    let invoice_hash = hex::encode(hash(&invoice["r_hash"]));
    assert_eq!(
        unary(
            session,
            Method::LookupInvoice,
            json!({ "r_hash": invoice["r_hash"] })
        )
        .await["state"],
        "OPEN"
    );
    let paid = Command::new(peer_pay)
        .arg(invoice["payment_request"].as_str().unwrap())
        .output()
        .unwrap();
    assert!(paid.status.success(), "peer payment failed");
    let peer: Value = serde_json::from_slice(&paid.stdout).unwrap();
    assert_eq!(peer["payment_hash"], invoice_hash);
    let settled = unary(
        session,
        Method::LookupInvoice,
        json!({ "r_hash": invoice["r_hash"] }),
    )
    .await;
    assert_eq!(settled["state"], "SETTLED");
    assert_eq!(settled["amt_paid_sat"], "1237");
    println!("GetInfo and ChannelBalance OK; AddInvoice and LookupInvoice OPEN → SETTLED {invoice_hash} 1237 sat");
    settlement(sent(session, config).await, config).await;
    settlement(track(session, config).await, config).await;
}

fn denied(error: Error) {
    assert!(
        error.is_permission_denied(),
        "unexpected rejection: {error}"
    );
    println!("server rejected the ungranted method: {error}");
}

async fn grant(session: &Session, case: &str) {
    match case {
        "restrictedPhrase" => {
            assert!(session.is_read_only());
            node_info(session, "").await;
            unary(session, Method::ChannelBalance, json!({})).await;
            assert!(session.has_permission(Method::LookupInvoice));
            assert!(session.has_permission(Method::TrackPaymentV2));
            assert!(!session.has_permission(Method::AddInvoice));
            assert!(!session.has_permission(Method::SendPaymentV2));
            denied(
                session
                    .unary_json(Method::AddInvoice, "{}")
                    .await
                    .unwrap_err(),
            );
            let send = session.stream_json(Method::SendPaymentV2, "{}").await;
            match send {
                Ok(mut stream) => denied(stream.message().await.unwrap_err()),
                Err(error) => denied(error),
            }
        }
        "noInfoPhrase" => {
            assert!(!session.has_permission(Method::GetInfo));
            unary(session, Method::ChannelBalance, json!({})).await;
            denied(session.unary_json(Method::GetInfo, "{}").await.unwrap_err());
        }
        "noTrack" => {
            node_info(session, "").await;
            assert!(session.has_permission(Method::SendPaymentV2));
            assert!(!session.has_permission(Method::TrackPaymentV2));
            let input = json!({ "payment_hash": STANDARD.encode([0; 32]) }).to_string();
            match session.stream_json(Method::TrackPaymentV2, &input).await {
                Ok(mut stream) => denied(stream.message().await.unwrap_err()),
                Err(error) => denied(error),
            }
        }
        "noLookup" => {
            node_info(session, "").await;
            assert!(session.has_permission(Method::AddInvoice));
            assert!(!session.has_permission(Method::LookupInvoice));
            let invoice = unary(session, Method::AddInvoice, json!({ "value": "111" })).await;
            let input = json!({ "r_hash": invoice["r_hash"] }).to_string();
            denied(
                session
                    .unary_json(Method::LookupInvoice, &input)
                    .await
                    .unwrap_err(),
            );
        }
        _ => panic!("unknown grant case"),
    }
    println!("{case} permission hints match the expected operations");
}

#[tokio::main(flavor = "current_thread")]
pub async fn run() {
    if std::env::var_os("LNC_REGTEST_TRACE").is_some() {
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_env_filter(
                "lnd_rs::mailbox::conn=debug,lnd_rs::mailbox::ws=debug,lnd_rs::gbn=debug",
            )
            .with_writer(io::stderr)
            .init();
    }
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let [mode, input, ca, argument] = arguments.as_slice() else {
        panic!("usage: regtest MODE INPUT_JSON CA_DER MODE_ARGUMENT_OR_DASH");
    };
    let data = fs::read(input).unwrap();
    let config: Value = serde_json::from_slice(&data).unwrap();
    let mut saved: SavedSession = match config.get("session") {
        Some(state) => serde_json::from_value(state.clone()).unwrap(),
        None => serde_json::from_slice(&data).unwrap(),
    };
    if mode == "reopen-keys" {
        saved.pairing_phrase.clear();
    }
    if mode == "grant" {
        saved.pairing_phrase = config[argument].as_str().unwrap().to_owned();
    }
    let started = Instant::now();
    if mode == "untrusted" {
        let result = Session::connect(saved.credentials()).await;
        assert!(
            matches!(result, Err(Error::Tls)),
            "unexpected TLS result: {:?}",
            result.err()
        );
        println!("fixture root absent from production trust store; TLS rejected");
        return;
    }
    let session = Session::connect_with_ca(saved.credentials(), fs::read(ca).unwrap())
        .await
        .unwrap();
    assert!(session.is_connected());
    match mode.as_str() {
        "pair" | "reopen" | "reopen-keys" => {
            let info = node_info(&session, &saved.identity).await;
            saved.record(&session, &info);
            if argument != "-" {
                saved.save(argument);
            }
            println!(
                "{mode} same-node authenticated GetInfo {} ms",
                started.elapsed().as_millis()
            );
        }
        "six-live" => six_live(&session, argument, &config).await,
        "grant" => grant(&session, argument).await,
        "hold-send" => {
            node_info(&session, "").await;
            let mut stream = sent(&session, &config).await;
            let first = next(&mut stream).await.unwrap();
            assert_eq!(hash(&first["payment_hash"]), hash(&config["paymentHash"]));
            assert_eq!(first["status"], "IN_FLIGHT");
            println!("IN_FLIGHT");
            io::stdout().flush().unwrap();
            if argument == "kill" {
                std::future::pending::<()>().await;
            }
            session.close().await;
            assert!(matches!(
                stream.message().await,
                Ok(None) | Err(Error::Closed)
            ));
        }
        "track" => settlement(track(&session, &config).await, &config).await,
        "expiry" => {
            node_info(&session, "").await;
            println!("GetInfo authorized before fixture session expiry");
            tokio::time::sleep(Duration::from_secs(argument.parse().unwrap())).await;
            let error = session.unary_json(Method::GetInfo, "{}").await.unwrap_err();
            println!("GetInfo rejected after fixture session expiry: {error}");
        }
        #[cfg(feature = "full-rpc")]
        "full" => {
            let methods: Vec<_> = keychat_lnc::full::methods().unwrap().collect();
            assert_eq!(methods.len(), 171);
            let grants = keychat_lnc::full::permissions("/lnrpc.Lightning/WalletBalance")
                .unwrap()
                .unwrap();
            assert!(!grants.is_empty());
            let wallet_balance = session
                .unary_json_full("/lnrpc.Lightning/WalletBalance", "{}")
                .await
                .unwrap();
            let balance: Value = serde_json::from_str(&wallet_balance).unwrap();
            assert!(balance["total_balance"].is_string());
            let mut state = session
                .stream_json_full("/lnrpc.State/SubscribeState", "{}")
                .await
                .unwrap();
            assert!(next(&mut state).await.unwrap()["state"].is_string());
            let wrong_direction = session
                .stream_json_full("/lnrpc.Lightning/ChannelAcceptor", "{}")
                .await;
            assert!(matches!(wrong_direction, Err(Error::Method)));
            println!("{} methods; optional WalletBalance and SubscribeState authorized; duplex ChannelAcceptor rejected by JSON streaming dispatch", methods.len());
        }
        _ => panic!("unknown run mode"),
    }
    let close_started = Instant::now();
    session.close().await;
    session.close().await;
    assert!(!session.is_connected());
    println!(
        "duplicate close returned in {} ms",
        close_started.elapsed().as_millis()
    );
}
