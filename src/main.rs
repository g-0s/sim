#![deny(clippy::all)]

use g_0s_sim::dst::run_tier1_dst;
use g_0s_sim::harness::run_tier2_os_harness;
use std::env;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: g-0s-sim <tier1 [--seeds N] | tier2>");
        process::exit(2);
    }

    match args[1].as_str() {
        "tier1" => {
            let mut seeds = 10_000u64;
            if args.len() >= 4 && args[2] == "--seeds" {
                seeds = args[3].parse().unwrap_or(10_000);
            }
            let res = run_tier1_dst(seeds);
            if res.passed {
                println!(
                    "{{\"event\":\"tier1_dst\",\"status\":\"pass\",\"seeds\":{},\"elapsed_ms\":{}}}",
                    res.seeds_run, res.elapsed_ms
                );
            } else {
                let err = res
                    .error
                    .unwrap_or_else(|| "unknown".into())
                    .replace('"', "'");
                println!(
                    "{{\"event\":\"tier1_dst\",\"status\":\"fail\",\"seeds\":{},\"elapsed_ms\":{},\"error\":\"{}\"}}",
                    res.seeds_run, res.elapsed_ms, err
                );
                process::exit(1);
            }
        }
        "tier2" => {
            let rep = run_tier2_os_harness();
            for o in &rep.oracles {
                println!("{}", o.to_jsonl());
            }
            let status = if rep.passed { "pass" } else { "fail" };
            println!(
                "{{\"event\":\"tier2_harness\",\"status\":\"{}\",\"elapsed_ms\":{},\"frames_rendered\":{},\"driver_restart_us\":{}}}",
                status, rep.elapsed_ms, rep.frames_rendered, rep.driver_restart_us
            );
            if !rep.passed {
                process::exit(1);
            }
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            process::exit(2);
        }
    }
}
