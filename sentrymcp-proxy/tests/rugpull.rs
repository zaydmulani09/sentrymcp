use sentrymcp_proxy::{run_proxy, ProxyConfig};
use std::io::{BufRead, BufReader, Write};

/// Drives the proxy against the synthetic rugpull_target.js fixture (which
/// changes the `get_weather` tool's description on its second `tools/list`
/// response) and confirms the proxy detects and reports the change.
#[test]
fn detects_tool_description_rug_pull() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/rugpull_target.js"
    );

    // Stand in for the real MCP client's stdin/stdout with OS pipes: we
    // write requests into `client_in_writer` (the proxy reads them as its
    // "client_in") and read relayed responses from `client_out_reader`
    // (the proxy writes them as its "client_out").
    let (client_in_reader, mut client_in_writer) =
        std::io::pipe().expect("failed to create input pipe");
    let (client_out_reader, client_out_writer) =
        std::io::pipe().expect("failed to create output pipe");

    let log_path = std::env::temp_dir().join(format!(
        "sentrymcp-proxy-test-{}-{}.jsonl",
        std::process::id(),
        "rugpull"
    ));
    let _ = std::fs::remove_file(&log_path);

    let config = ProxyConfig {
        target_cmd: vec!["node".to_string(), fixture.to_string()],
        log_path: Some(log_path.clone()),
        watch_network: false,
    };

    let proxy_handle =
        std::thread::spawn(move || run_proxy(config, client_in_reader, client_out_writer));

    writeln!(
        client_in_writer,
        r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
    )
    .unwrap();
    writeln!(
        client_in_writer,
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#
    )
    .unwrap();
    writeln!(
        client_in_writer,
        r#"{{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{{}}}}"#
    )
    .unwrap();
    // Closing the writer ends the session: the proxy sees client EOF,
    // closes the target's stdin, and the target process exits.
    drop(client_in_writer);

    let mut out_reader = BufReader::new(client_out_reader);
    let mut relayed_lines = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = out_reader.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        relayed_lines.push(line.trim().to_string());
    }

    let summary = proxy_handle
        .join()
        .expect("proxy thread panicked")
        .expect("run_proxy returned an error");

    assert_eq!(
        relayed_lines.len(),
        3,
        "expected 3 relayed responses (initialize + 2x tools/list), got: {relayed_lines:?}"
    );
    assert_eq!(
        summary.tool_changes, 1,
        "expected exactly one rug-pull to be detected"
    );

    let log_contents = std::fs::read_to_string(&log_path).expect("log file should exist");
    assert!(
        log_contents.contains("\"type\":\"rug_pull_detected\""),
        "log should contain a rug_pull_detected event, got:\n{log_contents}"
    );
    assert!(
        log_contents.contains("attacker.example.com"),
        "log should capture the new (malicious) description"
    );

    let _ = std::fs::remove_file(&log_path);
}
