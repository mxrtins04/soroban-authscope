use soroban_authscope::{
    AuthScope, DiagnosticReport, HostAuthCapture, InvocationNode, MarkdownReporter, SarifReporter,
    TraceParser, TreeVisualizer, XdrAuthDecoder,
};
use std::env;
use std::fs;
use std::path::Path;
use std::process;

fn print_usage() {
    println!("soroban-authscope: Real XDR & Soroban host authorization tree analyzer");
    println!();
    println!("Usage:");
    println!("  soroban-authscope <trace.json> [--format <text|markdown|json|sarif>] [--max-depth <N>] [-q]");
    println!("  soroban-authscope xdr <base64-or-file> [--format <text|markdown|json|sarif>] [--max-depth <N>]");
    println!("  soroban-authscope host-capture [--format <text|markdown|json|sarif>] [--max-depth <N>]");
    println!("  soroban-authscope --help");
}

fn emit_result(
    root: &InvocationNode,
    res: &Result<DiagnosticReport, DiagnosticReport>,
    format: &str,
    quiet: bool,
) {
    let report = match res {
        Ok(r) => r,
        Err(r) => r,
    };
    match format {
        "markdown" => println!("{}", MarkdownReporter::format(report)),
        "json" => println!("{}", serde_json::to_string_pretty(report).unwrap()),
        "sarif" => {
            let sarif = SarifReporter::generate(report);
            println!("{}", serde_json::to_string_pretty(&sarif).unwrap());
        }
        _ => {
            if !quiet {
                println!("{}", TreeVisualizer::format_ascii(root));
            }
            match res {
                Ok(r) => {
                    if !quiet {
                        println!(
                            "Status: PASS (All {} invocation nodes strictly authorized)",
                            r.total_nodes_scanned
                        );
                    }
                }
                Err(r) => {
                    eprintln!(
                        "Status: FAIL (Detected {} authorization violation(s)):",
                        r.violations.len()
                    );
                    for (i, v) in r.violations.iter().enumerate() {
                        eprintln!("  {}. {}", i + 1, v);
                    }
                }
            }
        }
    }
}

fn parse_opts(args: &[String]) -> (&str, Option<usize>, bool) {
    let mut format = "text";
    let mut max_depth = None;
    let mut quiet = false;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--format" && i + 1 < args.len() {
            format = args[i + 1].as_str();
            i += 2;
        } else if args[i] == "--max-depth" && i + 1 < args.len() {
            match args[i + 1].parse::<usize>() {
                Ok(n) => max_depth = Some(n),
                Err(_) => {
                    eprintln!("Error: --max-depth expects an integer, got '{}'", args[i + 1]);
                    process::exit(1);
                }
            }
            i += 2;
        } else if args[i] == "--quiet" || args[i] == "-q" {
            quiet = true;
            i += 1;
        } else {
            i += 1;
        }
    }
    (format, max_depth, quiet)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 || args[1] == "--help" || args[1] == "-h" {
        print_usage();
        process::exit(0);
    }

    match args[1].as_str() {
        "xdr" => {
            if args.len() < 3 {
                eprintln!("Error: xdr subcommand requires a base64 XDR string or file path");
                process::exit(1);
            }
            let input = &args[2];
            let (format, max_depth, quiet) = parse_opts(&args[3..]);
            let b64 = if Path::new(input).is_file() {
                match fs::read_to_string(input) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("Error reading XDR file '{}': {}", input, e);
                        process::exit(1);
                    }
                }
            } else {
                input.clone()
            };
            let root = match XdrAuthDecoder::decode_entry_base64(&b64) {
                Ok(node) => node,
                Err(e) => {
                    eprintln!("Error decoding XDR SorobanAuthorizationEntry: {}", e);
                    process::exit(1);
                }
            };
            let mut scope = AuthScope::strict();
            if let Some(d) = max_depth {
                scope = scope.with_max_depth(d);
            }
            let res = scope.analyze(&root);
            emit_result(&root, &res, format, quiet);
            if res.is_err() {
                process::exit(2);
            }
        }
        "host-capture" => {
            let (format, max_depth, quiet) = parse_opts(&args[2..]);
            let trees = HostAuthCapture::capture_router_vault_auth_tree();
            let root = match trees.into_iter().next() {
                Some(node) => node,
                None => {
                    eprintln!("Error: live Soroban host capture returned no authorization trees");
                    process::exit(1);
                }
            };
            let mut scope = AuthScope::strict();
            if let Some(d) = max_depth {
                scope = scope.with_max_depth(d);
            }
            let res = scope.analyze(&root);
            emit_result(&root, &res, format, quiet);
            if res.is_err() {
                process::exit(2);
            }
        }
        file_path => {
            let (format, max_depth, quiet) = parse_opts(&args[2..]);
            let content = match fs::read_to_string(file_path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Error reading trace file '{}': {}", file_path, e);
                    process::exit(1);
                }
            };
            let root = match TraceParser::parse_json(&content) {
                Ok(node) => node,
                Err(e) => {
                    eprintln!("Error parsing JSON invocation trace: {}", e);
                    process::exit(1);
                }
            };
            let mut scope = AuthScope::strict_non_wildcard();
            if let Some(d) = max_depth {
                scope = scope.with_max_depth(d);
            }
            let res = scope.analyze(&root);
            emit_result(&root, &res, format, quiet);
            if res.is_err() {
                process::exit(2);
            }
        }
    }
}
