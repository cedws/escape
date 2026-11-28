use std::env;

use escape_sim::{LinkConfig, SimConfig, default_cases, print_table, run_matrix};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut rtt = 20.0;
    let mut loss = 0.0;
    let mut down_mb = 2.0;
    let mut up_mb = 1.0;
    let mut link = 100.0;
    let mut json = false;
    let mut csv = false;
    let mut scenario = "all".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--rtt" => {
                i += 1;
                rtt = args[i].parse().unwrap_or(rtt);
            }
            "--loss" => {
                i += 1;
                loss = args[i].parse().unwrap_or(loss);
            }
            "--down-mb" => {
                i += 1;
                down_mb = args[i].parse().unwrap_or(down_mb);
            }
            "--up-mb" => {
                i += 1;
                up_mb = args[i].parse().unwrap_or(up_mb);
            }
            "--link-mbps" => {
                i += 1;
                link = args[i].parse().unwrap_or(link);
            }
            "--scenario" => {
                i += 1;
                scenario = args[i].clone();
            }
            "--json" => json = true,
            "--csv" => csv = true,
            _ => {}
        }
        i += 1;
    }

    let base = SimConfig {
        link: LinkConfig {
            rtt_ms: rtt,
            loss,
            link_mbps: link,
            resolver_qps: 0.0,
        },
        down_bytes: (down_mb * 1024.0 * 1024.0) as u64,
        up_bytes: (up_mb * 1024.0 * 1024.0) as u64,
        ..Default::default()
    };

    let mut scenarios: Vec<(&str, SimConfig)> = Vec::new();
    if scenario == "all" || scenario == "clean" {
        scenarios.push((
            "clean direct path: EDNS, NULL, mixed-case, OPT, QDCOUNT>1, TCP all available",
            SimConfig { ..base.clone() },
        ));
    }
    if scenario == "all" || scenario == "resolver" {
        scenarios.push((
            "typical recursive resolver: UDP 1232, no NULL, case folded, no OPT, no QDCOUNT>1",
            SimConfig {
                link: LinkConfig {
                    rtt_ms: base.link.rtt_ms.max(35.0),
                    loss: base.link.loss.max(0.01),
                    link_mbps: base.link.link_mbps.min(25.0),
                    resolver_qps: 0.0,
                },
                tcp_supported: false,
                null_supported: false,
                case_preserved: false,
                opt_forwarded: false,
                multiq_supported: false,
                max_udp_payload: 1232,
                ..base.clone()
            },
        ));
    }
    if scenario == "all" || scenario == "lossy" {
        scenarios.push((
            "lossy mobile path: 5% loss, 5 Mbps, EDNS 1232, TCP available",
            SimConfig {
                link: LinkConfig {
                    rtt_ms: base.link.rtt_ms.max(60.0),
                    loss: 0.05,
                    link_mbps: 5.0,
                    resolver_qps: 0.0,
                },
                max_udp_payload: 1232,
                ..base.clone()
            },
        ));
    }

    let cases = default_cases();
    let mut all_results = Vec::new();
    for (title, cfg) in &scenarios {
        eprintln!("\n== {} ==", title);
        eprintln!(
            "rtt={:.0}ms loss={:.1}% link={:.0}Mbps down={:.1}MiB up={:.1}MiB",
            cfg.link.rtt_ms,
            cfg.link.loss * 100.0,
            cfg.link.link_mbps,
            cfg.down_bytes as f64 / 1024.0 / 1024.0,
            cfg.up_bytes as f64 / 1024.0 / 1024.0
        );
        let results = run_matrix(cfg, &cases);
        print_table(&results);
        all_results.extend(results);
    }

    if json {
        println!("{}", escape_sim::json(&all_results));
    } else if csv {
        println!("{}", escape_sim::csv(&all_results));
    }
}
