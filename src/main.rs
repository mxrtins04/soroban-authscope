mod entry_cli;

#[cfg(feature = "legacy-mock-demo")]
use soroban_authscope::HostAuthCapture;
use soroban_authscope::{
    AuthMismatch, AuthScope, DiagnosticReport, InvocationFilter, InvocationNode, MarkdownReporter,
    TraceParser, TreeVisualizer,
};
use std::env;
use std::fs;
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
    println!("soroban-authscope: pre-signing policy gate for Soroban authorization XDR");
    println!();
    println!("Usage:");
    println!("  soroban-authscope inspect <xdr-file|->");
    println!("  soroban-authscope check <xdr-file|-> --policy <policy.json>");
    println!("  soroban-authscope inspect-tx <tx-envelope-file|->");
    println!("  soroban-authscope check-tx <tx-envelope-file|-> --policy <policy.json> [--allow-non-soroban]");
    println!("  soroban-authscope --version | -V");
    println!("  soroban-authscope --help | -h");
    println!("  soroban-authscope xdr <base64-or-file>");
    println!("  soroban-authscope <trace.json> [options]");
    #[cfg(feature = "legacy-mock-demo")]
    println!("  soroban-authscope host-capture [options]");
    println!();
    println!("Legacy trace and mock capture options:");
    println!("  --format <text|markdown|json>  Output report format");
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
            report
                .violations
                .push(AuthMismatch::InvalidFunctionIdentifier {
                    contract: hit.function.contract.0.clone(),
                    function: format!("denied by policy: {}", hit.function.function_name),
                });
        }
    }
    if !allow_functions.is_empty() {
        let mut disallowed = Vec::new();
        collect_disallowed_nodes(root, allow_functions, &mut disallowed);
        for hit in disallowed {
            report
                .violations
                .push(AuthMismatch::InvalidFunctionIdentifier {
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
    source: &str,
) {
    let report = match res {
        Ok(r) => r,
        Err(r) => r,
    };
    let mut rendered = match opts.format {
        "markdown" => MarkdownReporter::format(report),
        "json" => {
            let mut body = serde_json::to_value(report).unwrap();
            body["source"] = serde_json::json!(source);
            body["credential_verification"] = serde_json::json!("not_checked");
            body["runtime_authorization"] = serde_json::json!("not_checked");
            serde_json::to_string_pretty(&body).unwrap()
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
                            "Status: PASS (Trace checks passed for {} reported nodes)",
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

    if opts.format != "json" && !rendered.is_empty() {
        rendered =
            format!("Source: {source}. Credential and runtime checks: not_checked.\n{rendered}");
    }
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
    let mut format_set = false;
    let mut max_depth = None;
    let mut quiet = false;
    let mut deny_functions = Vec::new();
    let mut allow_functions = Vec::new();
    let mut out_path = None;
    let mut args = args.iter();
    while let Some(option) = args.next() {
        let invalid = || -> ! {
            eprintln!("Invalid, duplicate, or incomplete legacy option: {option}");
            process::exit(1);
        };
        let mut value = || {
            args.next()
                .filter(|item| !item.starts_with('-'))
                .map(String::as_str)
                .unwrap_or_else(|| invalid())
        };
        match option.as_str() {
            "--format" if !format_set => {
                format_set = true;
                format = value();
                if !matches!(format, "markdown" | "json" | "text") {
                    invalid();
                }
            }
            "--max-depth" if max_depth.is_none() => {
                max_depth = Some(value().parse::<usize>().unwrap_or_else(|_| invalid()));
            }
            "--deny-function" => deny_functions.push(value()),
            "--allow-function" => allow_functions.push(value()),
            "--out" if out_path.is_none() => out_path = Some(value()),
            "--quiet" | "-q" if !quiet => quiet = true,
            _ => invalid(),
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
    let args = env::args_os()
        .map(std::ffi::OsString::into_string)
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_else(|_| {
            eprintln!("command-line arguments must be valid UTF-8");
            process::exit(1);
        });
    if args.len() < 2 || (args.len() == 2 && (args[1] == "--help" || args[1] == "-h")) {
        print_usage();
        process::exit(0);
    }
    if args[1] == "--help" || args[1] == "-h" {
        eprintln!("--help does not accept additional arguments");
        process::exit(1);
    }
    if args[1] == "--version" || args[1] == "-V" {
        if args.len() != 2 {
            eprintln!("--version does not accept additional arguments");
            process::exit(1);
        }
        println!("soroban-authscope {}", env!("CARGO_PKG_VERSION"));
        process::exit(0);
    }

    match args[1].as_str() {
        "inspect" | "check" | "inspect-tx" | "check-tx" | "xdr" => {
            process::exit(i32::from(entry_cli::execute(&args[1], &args[2..])));
        }
        #[cfg(feature = "legacy-mock-demo")]
        "host-capture" => {
            let opts = parse_opts(&args[2..]);
            let mut trees = HostAuthCapture::capture_router_vault_auth_tree();
            if trees.len() != 1 {
                eprintln!(
                    "Expected one mock SDK demo authorization tree, got {}",
                    trees.len()
                );
                process::exit(1);
            }
            let root = trees.remove(0);
            let mut scope = AuthScope::strict();
            if let Some(d) = opts.max_depth {
                scope = scope.with_max_depth(d);
            }
            let res = apply_policy_filters(
                &root,
                scope.analyze(&root),
                &opts.deny_functions,
                &opts.allow_functions,
            );
            emit_result(&root, &res, &opts, "mock_sdk_capture");
            if res.is_err() {
                process::exit(2);
            }
        }
        #[cfg(not(feature = "legacy-mock-demo"))]
        "host-capture" => {
            eprintln!(
                "The legacy mock host-capture demo is disabled by default; rebuild with --features legacy-mock-demo to run it."
            );
            process::exit(1);
        }
        file_path => {
            let opts = parse_opts(&args[2..]);
            let content = match entry_cli::read_input(file_path) {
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
            let res = apply_policy_filters(
                &root,
                scope.analyze(&root),
                &opts.deny_functions,
                &opts.allow_functions,
            );
            emit_result(&root, &res, &opts, "user_supplied_trace");
            if res.is_err() {
                process::exit(2);
            }
        }
    }
}
