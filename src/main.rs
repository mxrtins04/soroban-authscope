use soroban_authscope::{
    AuthMismatch, AuthScope, DiagnosticReport, HostAuthCapture, InvocationFilter, InvocationNode,
    MarkdownReporter, SarifReporter, TraceParser, TreeVisualizer, XdrAuthDecoder,
};
use std::env;
use std::fs;
use std::path::Path;
use std::process;

struct CliOpts<'a> {
    format: &'a str,
    max_depth: Option<usize>,
    quiet: bool,
    deny_functions: Vec<&'a str>,
    allow_functions: Vec<&'a str>,
    out_path: Option<&'a str>,
}

fn print_usage() {
    println!("soroban-authscope: Real XDR & Soroban host authorization tree analyzer");
    println!();
    println!("Usage:");
    println!("  soroban-authscope <trace.json> [options]");
    println!("  soroban-authscope xdr <base64-or-file> [options]");
    println!("  soroban-authscope host-capture [options]");
    println!();
    println!("Options:");
    println!("  --format <text|markdown|json|sarif>  Output report format");
    println!("  --max-depth <N>                      Maximum allowed nested sub-invocation depth");
    println!("  --deny-function <fn_name>            Fail if any node in the auth tree invokes <fn_name> (repeatable)");
    println!("  --allow-function <fn_name>           Restrict auth tree so ONLY listed functions are allowed (repeatable)");
    println!("  --out <path>                         Write rendered report to file");
    println!("  -q, --quiet                          Suppress tree output on PASS");
}

fn collect_disallowed_nodes<'a>(
    node: &'a InvocationNode,
    allow_functions: &[&str],
    out: &mut Vec<&'a InvocationNode>,
) {
    if !allow_functions
        .iter()
        .any(|allowed| *allowed == node.function.function_name)
    {
        out.push(node);
    }
    for sub in &node.sub_invocations {
        collect_disallowed_nodes(sub, allow_functions, out);
    }
}

fn apply_policy_filters(
    root: &InvocationNode,
    res: Result<DiagnosticReport, DiagnosticReport>,
    deny_functions: &[&str],
    allow_functions: &[&str],
) -> Result<DiagnosticReport, DiagnosticReport> {
    if deny_functions.is_empty() && allow_functions.is_empty() {
        return res;
    }
    let mut report = match res {
        Ok(r) => r,
        Err(r) => r,
    };
    for &denied in deny_functions {
        let filter = InvocationFilter::new().with_function(denied);
        let hits = filter.find_matches(root);
        for hit in hits {
            report.violations.push(AuthMismatch::InvalidFunctionIdentifier {
                contract: hit.function.contract.0.clone(),
                function: format!("denied by policy: {}", hit.function.function_name),
            });
        }
    }
    if !allow_functions.is_empty() {
        let mut disallowed = Vec::new();
        collect_disallowed_nodes(root, allow_functions, &mut disallowed);
        for hit in disallowed {
            report.violations.push(AuthMismatch::InvalidFunctionIdentifier {
                contract: hit.function.contract.0.clone(),
                function: format!("not in allowlist: {}", hit.function.function_name),
            });
        }
    }
    if report.violations.is_empty() {
        Ok(report)
    } else {
        Err(report)
    }
}

fn emit_result(
    root: &InvocationNode,
    res: &Result<DiagnosticReport, DiagnosticReport>,
    opts: &CliOpts<'_>,
) {
    let report = match res {
        Ok(r) => r,
        Err(r) => r,
    };
    let rendered = match opts.format {
        "markdown" => MarkdownReporter::format(report),
        "json" => serde_json::to_string_pretty(report).unwrap(),
        "sarif" => {
            let sarif = SarifReporter::generate(report);
            serde_json::to_string_pretty(&sarif).unwrap()
        }
        _ => {
            let mut buf = String::new();
            if !opts.quiet {
                buf.push_str(&TreeVisualizer::format_ascii(root));
                buf.push('\n');
            }
            match res {
                Ok(r) => {
                    if !opts.quiet {
                        buf.push_str(&format!(
                            "Status: PASS (All {} invocation nodes strictly authorized)",
                            r.total_nodes_scanned
                        ));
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
            buf
        }
    };

    if let Some(p) = opts.out_path {
        if let Err(e) = fs::write(p, format!("{rendered}\n")) {
            eprintln!("Error writing report to '{}': {}", p, e);
            process::exit(1);
        }
    }
    if !rendered.is_empty() {
        println!("{rendered}");
    }
}

fn parse_opts(args: &[String]) -> CliOpts<'_> {
    let mut format = "text";
    let mut max_depth = None;
    let mut quiet = false;
    let mut deny_functions = Vec::new();
    let mut allow_functions = Vec::new();
    let mut out_path = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--format" && i + 1 < args.len() {
            format = args[i + 1].as_str();
            i += 2;
        } else if args[i] == "--max-depth" && i + 1 < args.len() {
            match args[i + 1].parse::<usize>() {
                Ok(n) => max_depth = Some(n),
                Err(_) => {
                    eprintln!(
                        "Error: --max-depth expects an integer, got '{}'",
                        args[i + 1]
                    );
                    process::exit(1);
                }
            }
            i += 2;
        } else if args[i] == "--deny-function" && i + 1 < args.len() {
            deny_functions.push(args[i + 1].as_str());
            i += 2;
        } else if args[i] == "--allow-function" && i + 1 < args.len() {
            allow_functions.push(args[i + 1].as_str());
            i += 2;
        } else if args[i] == "--out" && i + 1 < args.len() {
            out_path = Some(args[i + 1].as_str());
            i += 2;
        } else if args[i] == "--quiet" || args[i] == "-q" {
            quiet = true;
            i += 1;
        } else {
            i += 1;
        }
    }
    CliOpts {
        format,
        max_depth,
        quiet,
        deny_functions,
        allow_functions,
        out_path,
    }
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
            let opts = parse_opts(&args[3..]);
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
            if let Some(d) = opts.max_depth {
                scope = scope.with_max_depth(d);
            }
            let res = apply_policy_filters(&root, scope.analyze(&root), &opts.deny_functions, &opts.allow_functions);
            emit_result(&root, &res, &opts);
            if res.is_err() {
                process::exit(2);
            }
        }
        "host-capture" => {
            let opts = parse_opts(&args[2..]);
            let trees = HostAuthCapture::capture_router_vault_auth_tree();
            let root = match trees.into_iter().next() {
                Some(node) => node,
                None => {
                    eprintln!("Error: live Soroban host capture returned no authorization trees");
                    process::exit(1);
                }
            };
            let mut scope = AuthScope::strict();
            if let Some(d) = opts.max_depth {
                scope = scope.with_max_depth(d);
            }
            let res = apply_policy_filters(&root, scope.analyze(&root), &opts.deny_functions, &opts.allow_functions);
            emit_result(&root, &res, &opts);
            if res.is_err() {
                process::exit(2);
            }
        }
        file_path => {
            let opts = parse_opts(&args[2..]);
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
            if let Some(d) = opts.max_depth {
                scope = scope.with_max_depth(d);
            }
            let res = apply_policy_filters(&root, scope.analyze(&root), &opts.deny_functions, &opts.allow_functions);
            emit_result(&root, &res, &opts);
            if res.is_err() {
                process::exit(2);
            }
        }
    }
}
