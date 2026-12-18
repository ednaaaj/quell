use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

fn make_perf_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("quell_perf_{label}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create perf temp dir");
    dir
}

#[test]
fn test_pipeline_speed_500_files_budget() {
    let dir = make_perf_dir("500files");

    // Generate 500 realistic multi-language files (~25,000+ lines)
    for i in 0..500 {
        let sub = dir.join(format!("pkg_{}/src", i % 10));
        fs::create_dir_all(&sub).unwrap();
        match i % 5 {
            0 => {
                let ts = format!(
                    r#"import React, {{ useEffect, useState }} from "react";
export interface Props{i} {{ id: string; items: Array<{{ id: string; price: number }}>; }}
export function Widget{i}({{ id, items }}: Props{i}) {{
  const [count, setCount] = useState(0);
  useEffect(() => {{
    const onResize = () => setCount((c) => c + 1);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }}, []);
  let total = 0;
  for (const item of items) {{
    if (item.price > 0) {{
      total += item.price;
    }}
  }}
  return <section data-id={{id}}><span>{{total + count}}</span></section>;
}}
"#
                );
                fs::write(sub.join(format!("Widget{i}.tsx")), ts).unwrap();
            }
            1 => {
                let py = format!(
                    r#"from dataclasses import dataclass

@dataclass
class Order{i}:
    id: int
    amount: float

def compute_total_{i}(orders):
    total = 0.0
    for o in orders:
        if o.amount > 0:
            total += o.amount
    return round(total, 2)
"#
                );
                fs::write(sub.join(format!("service_{i}.py")), py).unwrap();
            }
            2 => {
                let go = format!(
                    r#"package svc

import "fmt"

func FormatOrder{i}(id int, total float64) string {{
	if total < 0 {{
		return fmt.Sprintf("invalid-%d", id)
	}}
	return fmt.Sprintf("order-%d:%.2f", id, total)
}}
"#
                );
                fs::write(sub.join(format!("order_{i}.go")), go).unwrap();
            }
            3 => {
                let rs = format!(
                    r#"pub fn calc_{i}(values: &[i64]) -> i64 {{
    let mut sum = 0;
    for &v in values {{
        if v > 0 {{
            sum += v;
        }}
    }}
    sum
}}
"#
                );
                fs::write(sub.join(format!("calc_{i}.rs")), rs).unwrap();
            }
            _ => {
                let tf = format!(
                    r#"resource "aws_s3_bucket" "bucket_{i}" {{
  bucket = "app-assets-{i}"
  force_destroy = false
}}
"#
                );
                fs::write(sub.join(format!("infra_{i}.tf")), tf).unwrap();
            }
        }
    }

    let bin = env!("CARGO_BIN_EXE_quell");
    let html_out = dir.join("out/index.html");
    let t0 = Instant::now();
    let out = Command::new(bin)
        .arg(&dir)
        .arg("--json")
        .arg("--html")
        .arg(&html_out)
        .output()
        .expect("run quell perf benchmark");
    let wall_ms = t0.elapsed().as_millis();

    let report: Value = serde_json::from_slice(&out.stdout).expect("valid JSON report");
    let files = report["summary"]["files_scanned"].as_u64().unwrap();
    let lines = report["summary"]["total_lines"].as_u64().unwrap();
    let scan_ms = report["summary"]["duration_ms"].as_u64().unwrap();
    let lines_per_sec = if scan_ms > 0 {
        (lines as f64 / (scan_ms as f64 / 1000.0)) as u64
    } else {
        lines * 1000
    };

    eprintln!(
        "[quell perf] {files} files, {lines} lines -> scan={scan_ms}ms, wall={wall_ms}ms, throughput={lines_per_sec} lines/sec"
    );

    assert_eq!(files, 500);
    assert!(html_out.exists(), "HTML report must be generated");
    // Strict speed budget even in unoptimized debug test binary (< 5000ms)
    assert!(
        scan_ms < 5000,
        "pipeline perf regression: 500 files took {scan_ms}ms (budget: <5000ms debug)"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_dynamic_ci_config_init_and_disable_rule() {
    let dir = make_perf_dir("ci_config");
    let bin = env!("CARGO_BIN_EXE_quell");

    // 1. --init creates starter quell.json
    let init_out = Command::new(bin).arg(&dir).arg("--init").output().unwrap();
    assert!(init_out.status.success(), "--init should succeed");
    assert!(dir.join("quell.json").exists(), "quell.json created");

    // 2. Dynamic --project-key + --disable-rule + env override
    fs::write(dir.join("sample.ts"), "export const x: any = 1;\n").unwrap();
    let out = Command::new(bin)
        .arg(&dir)
        .arg("--json")
        .arg("--no-html")
        .arg("--project-key")
        .arg("org:hotels-web")
        .arg("--disable-rule")
        .arg("JS109")
        .env("QUELL_PROJECT_NAME", "hotels-web")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0), "disabled JS109 should pass gate");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["project_key"].as_str(), Some("org:hotels-web"));
    assert_eq!(report["project_name"].as_str(), Some("hotels-web"));
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);

    let _ = fs::remove_dir_all(&dir);
}
