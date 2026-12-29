#![cfg(windows)]

use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use tracelens_collector::NetworkCollector;
use tracelens_network::{NetworkEventKind, NetworkProvider};

#[test]
#[ignore = "requires an elevated Windows token with network-provider tracing rights"]
fn real_etw_observes_loopback_tcp_and_stops_cleanly() {
    let mut collector = NetworkCollector::start(4096)
        .expect("start real Windows Kernel-Network and TCPIP provider sessions");
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback listener");
    let server_address = listener.local_addr().expect("read listener address");

    let mut client = TcpStream::connect(server_address).expect("connect to loopback listener");
    let (mut accepted, _) = listener.accept().expect("accept loopback connection");
    client
        .write_all(b"TraceLens ETW integration payload")
        .expect("send loopback data");
    let mut payload = [0_u8; 64];
    let read = accepted.read(&mut payload).expect("receive loopback data");
    assert!(read > 0);

    let current_pid = std::process::id();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut saw_connect = false;
    let mut observed = Vec::new();
    while Instant::now() < deadline {
        while let Ok(event) = collector.try_recv() {
            if event.provider == NetworkProvider::tcpip() && event.process_id == Some(current_pid) {
                if event.kind == NetworkEventKind::Established
                    && event.tuple.as_ref().is_some_and(|tuple| {
                        tuple.remote.port == server_address.port()
                            && tuple.remote.address.is_loopback()
                    })
                {
                    saw_connect = true;
                }
                observed.push(event);
            }
        }
        if saw_connect {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        saw_connect,
        "no TCPIP connect-complete event for loopback server port {}",
        server_address.port()
    );

    drop(client);
    drop(accepted);
    let close_deadline = Instant::now() + Duration::from_secs(15);
    let mut saw_close = false;
    while Instant::now() < close_deadline {
        while let Ok(event) = collector.try_recv() {
            if event.provider == NetworkProvider::tcpip()
                && event.process_id == Some(current_pid)
                && event.kind == NetworkEventKind::Closed
            {
                saw_close = true;
            }
            if event.provider == NetworkProvider::tcpip() && event.process_id == Some(current_pid) {
                observed.push(event);
            }
        }
        if saw_close {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let stats = collector.stop().expect("stop and join network ETW session");
    assert!(saw_close, "no TCPIP disconnect-completed event observed");
    assert!(stats.tcpip_callbacks_seen > 0);
    assert_eq!(stats.decode_errors, 0, "{:?}", stats.last_decode_error);
    assert_eq!(stats.queue_saturated_events, 0);
    assert_eq!(stats.consumer_disconnected_drops, 0);
    assert!(observed.iter().any(|event| {
        event.kind == NetworkEventKind::Established
            && event.process_id == Some(current_pid)
            && event
                .tuple
                .as_ref()
                .is_some_and(|tuple| tuple.local.port != 0)
    }));
}

use std::io::{Read, Write};
