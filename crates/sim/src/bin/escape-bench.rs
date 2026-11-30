use clap::{Parser, ValueEnum};
use escape_sim::{LinkConfig, SimConfig, default_cases, print_table, run_matrix};

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    All,
    Clean,
    Resolver,
    Lossy,
}

#[derive(Parser, Debug)]
#[command(
    name = "escape-bench",
    about = "Simulated-network benchmark for escape"
)]
struct Args {
    #[arg(long, default_value_t = 20.0)]
    rtt: f64,
    #[arg(long, default_value_t = 0.0)]
    loss: f64,
    #[arg(long, default_value_t = 2.0)]
    down_mb: f64,
    #[arg(long, default_value_t = 1.0)]
    up_mb: f64,
    #[arg(long, default_value_t = 100.0)]
    link_mbps: f64,
    #[arg(long, value_enum, default_value_t = Scenario::All)]
    scenario: Scenario,
    #[arg(long)]
    json: bool,
    #[arg(long)]
    csv: bool,
}

fn main() {
    let args = Args::parse();

    let base = SimConfig {
        link: LinkConfig {
            rtt_ms: args.rtt,
            loss: args.loss,
            link_mbps: args.link_mbps,
            resolver_qps: 0.0,
        },
        down_bytes: (args.down_mb * 1024.0 * 1024.0) as u64,
        up_bytes: (args.up_mb * 1024.0 * 1024.0) as u64,
        ..Default::default()
    };

    let mut scenarios: Vec<(&str, SimConfig)> = Vec::new();
    if matches!(args.scenario, Scenario::All | Scenario::Clean) {
        scenarios.push((
            "clean direct path: EDNS, NULL, mixed-case, OPT, QDCOUNT>1, TCP all available",
            SimConfig { ..base.clone() },
        ));
    }
    if matches!(args.scenario, Scenario::All | Scenario::Resolver) {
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
    if matches!(args.scenario, Scenario::All | Scenario::Lossy) {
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
        eprintln!("\n== {title} ==");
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

    if args.json {
        println!("{}", escape_sim::json(&all_results));
    } else if args.csv {
        println!("{}", escape_sim::csv(&all_results));
    }
}
