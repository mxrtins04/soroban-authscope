use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use stellar_xdr::{
    Int128Parts, ScAddress, ScVal, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
    SorobanAuthorizedInvocation, SorobanCredentials, SorobanDelegateSignature, UInt128Parts,
};

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub contract: String,
    pub function: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateSpec {
    pub address: String,
    #[serde(default)]
    pub nested_delegates: Vec<DelegateSpec>,
}

/// CAP-0084 muxed-contract invocation target: a base contract plus its 64-bit mux ID.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MuxedTarget {
    pub contract: String,
    pub id: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum CredentialKind {
    SourceAccount,
    Address,
    AddressV2,
    AddressWithDelegates,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum NumericType {
    U32,
    I32,
    U64,
    I64,
    U128,
    I128,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    id: String,
    condition: Condition,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Condition {
    AllowContracts {
        contracts: Vec<String>,
    },
    DenyContracts {
        contracts: Vec<String>,
    },
    AllowFunctions {
        calls: Vec<Call>,
    },
    DenyFunctions {
        calls: Vec<Call>,
    },
    Credential {
        kind: CredentialKind,
        address: Option<String>,
        #[serde(default)]
        delegates: Option<Vec<DelegateSpec>>,
    },
    /// Opts in to CAP-0084 `MuxedContract` invocation targets. Without this rule every muxed
    /// target is unsupported (fail closed); with it, only the listed `(contract, id)` pairs pass,
    /// and the base contract is still subject to every contract/function rule.
    MuxedContracts {
        targets: Vec<MuxedTarget>,
    },
    MaxDepth {
        depth: usize,
    },
    RequireCall {
        path: Vec<usize>,
        call: Call,
        args: Vec<ScVal>,
        child_count: usize,
    },
    ArgBounds {
        path: Vec<usize>,
        arg_index: usize,
        value_type: NumericType,
        #[serde(default)]
        min: Option<String>,
        #[serde(default)]
        max: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    schema_version: u32,
    rules: Vec<Rule>,
}

pub struct Policy(Vec<Rule>);

#[derive(Debug, Serialize)]
pub struct Finding<'a> {
    pub rule_id: &'a str,
    pub path: Vec<usize>,
    pub calls: Vec<Call>,
    pub message: String,
}

#[derive(Debug, thiserror::Error)]
#[error("policy cannot evaluate {reason} at invocation path {path:?}")]
pub struct Unsupported {
    pub path: Vec<usize>,
    pub reason: &'static str,
}

fn valid_address(address: &str, contract_only: bool) -> bool {
    match address.parse::<ScAddress>() {
        Ok(parsed @ ScAddress::Contract(_)) => parsed.to_string() == address,
        Ok(parsed @ ScAddress::Account(_)) if !contract_only => parsed.to_string() == address,
        _ => false,
    }
}

fn valid_delegate_tree(delegates: &[DelegateSpec], depth: usize) -> bool {
    if depth > 16 {
        return false;
    }
    delegates.iter().all(|delegate| {
        valid_address(&delegate.address, false)
            && valid_delegate_tree(&delegate.nested_delegates, depth + 1)
    })
}

fn extract_delegates(
    delegates: &[SorobanDelegateSignature],
    depth: usize,
) -> Result<Vec<DelegateSpec>, Unsupported> {
    if depth > 16 {
        return Err(Unsupported {
            path: vec![],
            reason: "delegate tree exceeds maximum supported nesting depth",
        });
    }
    let mut out = Vec::with_capacity(delegates.len());
    for delegate in delegates {
        if !matches!(
            delegate.address,
            ScAddress::Account(_) | ScAddress::Contract(_)
        ) {
            return Err(Unsupported {
                path: vec![],
                reason: "delegate address other than account or contract",
            });
        }
        out.push(DelegateSpec {
            address: delegate.address.to_string(),
            nested_delegates: extract_delegates(delegate.nested_delegates.as_slice(), depth + 1)?,
        });
    }
    Ok(out)
}

fn valid_bounds(value_type: NumericType, min: Option<&str>, max: Option<&str>) -> bool {
    if min.is_none() && max.is_none() {
        return false;
    }
    macro_rules! check_bounds {
        ($ty:ty) => {{
            let parsed_min = match min {
                Some(raw) => match raw.parse::<$ty>() {
                    Ok(v) => Some(v),
                    Err(_) => return false,
                },
                None => None,
            };
            let parsed_max = match max {
                Some(raw) => match raw.parse::<$ty>() {
                    Ok(v) => Some(v),
                    Err(_) => return false,
                },
                None => None,
            };
            match (parsed_min, parsed_max) {
                (Some(lo), Some(hi)) => lo <= hi,
                _ => true,
            }
        }};
    }
    match value_type {
        NumericType::U32 => check_bounds!(u32),
        NumericType::I32 => check_bounds!(i32),
        NumericType::U64 => check_bounds!(u64),
        NumericType::I64 => check_bounds!(i64),
        NumericType::U128 => check_bounds!(u128),
        NumericType::I128 => check_bounds!(i128),
    }
}

fn check_numeric_bound(
    val: &ScVal,
    arg_index: usize,
    value_type: NumericType,
    min: Option<&str>,
    max: Option<&str>,
) -> Option<String> {
    macro_rules! eval_bound {
        ($observed:expr, $ty:ty) => {{
            let observed: $ty = $observed;
            if let Some(raw_min) = min {
                let lo = raw_min.parse::<$ty>().expect("validated min bound");
                if observed < lo {
                    return Some(format!(
                        "argument {arg_index} value {observed} is below minimum {lo}"
                    ));
                }
            }
            if let Some(raw_max) = max {
                let hi = raw_max.parse::<$ty>().expect("validated max bound");
                if observed > hi {
                    return Some(format!(
                        "argument {arg_index} value {observed} exceeds maximum {hi}"
                    ));
                }
            }
            None
        }};
    }
    match (value_type, val) {
        (NumericType::U32, ScVal::U32(v)) => eval_bound!(*v, u32),
        (NumericType::I32, ScVal::I32(v)) => eval_bound!(*v, i32),
        (NumericType::U64, ScVal::U64(v)) => eval_bound!(*v, u64),
        (NumericType::I64, ScVal::I64(v)) => eval_bound!(*v, i64),
        (NumericType::U128, ScVal::U128(UInt128Parts { hi, lo })) => {
            let observed = (u128::from(*hi) << 64) | u128::from(*lo);
            eval_bound!(observed, u128)
        }
        (NumericType::I128, ScVal::I128(Int128Parts { hi, lo })) => {
            let observed = (i128::from(*hi) << 64) | i128::from(*lo);
            eval_bound!(observed, i128)
        }
        _ => Some(format!(
            "argument {arg_index} has unexpected ScVal type for {value_type:?} bound"
        )),
    }
}

fn valid_symbol(name: &[u8]) -> bool {
    (1..=32).contains(&name.len()) && name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn valid_call(call: &Call) -> bool {
    valid_address(&call.contract, true) && valid_symbol(call.function.as_bytes())
}

fn unique<T: Ord>(values: impl IntoIterator<Item = T>) -> bool {
    let mut seen = BTreeSet::new();
    values.into_iter().all(|value| seen.insert(value))
}

impl Policy {
    fn muxed_targets(&self) -> Option<&[MuxedTarget]> {
        self.0.iter().find_map(|rule| match &rule.condition {
            Condition::MuxedContracts { targets } => Some(targets.as_slice()),
            _ => None,
        })
    }

    pub fn from_json(json: &str) -> Result<Self, String> {
        if json.len() > crate::xdr_decoder::MAX_INPUT_BYTES {
            return Err("policy exceeds the input byte limit".into());
        }
        let file: PolicyFile = serde_json::from_str(json).map_err(|e| e.to_string())?;
        if file.schema_version != 1 || !(1..=64).contains(&file.rules.len()) {
            return Err("expected schema_version 1 and 1 to 64 rules".into());
        }

        let mut ids = BTreeSet::new();
        let mut singleton = BTreeSet::new();
        let mut required_paths = BTreeSet::new();
        let mut bounded_args = BTreeSet::new();
        for rule in &file.rules {
            if !valid_symbol(rule.id.as_bytes()) || !ids.insert(&rule.id) {
                return Err(format!("invalid or duplicate rule ID {:?}", rule.id));
            }
            let condition_type = match &rule.condition {
                Condition::AllowContracts { .. } => "allow_contracts",
                Condition::DenyContracts { .. } => "deny_contracts",
                Condition::AllowFunctions { .. } => "allow_functions",
                Condition::DenyFunctions { .. } => "deny_functions",
                Condition::Credential { .. } => "credential",
                Condition::MuxedContracts { .. } => "muxed_contracts",
                Condition::MaxDepth { .. } => "max_depth",
                Condition::RequireCall { .. } => "require_call",
                Condition::ArgBounds { .. } => "arg_bounds",
            };
            let valid = match &rule.condition {
                Condition::AllowContracts { contracts }
                | Condition::DenyContracts { contracts } => {
                    !contracts.is_empty()
                        && unique(contracts)
                        && contracts.iter().all(|address| valid_address(address, true))
                }
                Condition::AllowFunctions { calls } | Condition::DenyFunctions { calls } => {
                    !calls.is_empty() && unique(calls) && calls.iter().all(valid_call)
                }
                Condition::Credential {
                    kind,
                    address,
                    delegates,
                } => match (kind, address, delegates) {
                    (CredentialKind::SourceAccount, None, None) => true,
                    (CredentialKind::Address | CredentialKind::AddressV2, Some(address), None) => {
                        valid_address(address, false)
                    }
                    (CredentialKind::AddressWithDelegates, Some(address), Some(delegates)) => {
                        valid_address(address, false)
                            && !delegates.is_empty()
                            && valid_delegate_tree(delegates, 0)
                    }
                    _ => false,
                },
                Condition::MuxedContracts { targets } => {
                    !targets.is_empty()
                        && unique(targets)
                        && targets.iter().all(|t| valid_address(&t.contract, true))
                }
                Condition::MaxDepth { depth } => *depth <= 64,
                Condition::RequireCall { path, call, .. } => {
                    path.len() <= 64 && required_paths.insert(path) && valid_call(call)
                }
                Condition::ArgBounds {
                    path,
                    arg_index,
                    value_type,
                    min,
                    max,
                } => {
                    path.len() <= 64
                        && bounded_args.insert((path, *arg_index))
                        && valid_bounds(*value_type, min.as_deref(), max.as_deref())
                }
            };
            let repeatable = matches!(condition_type, "require_call" | "arg_bounds");
            if !valid || (!repeatable && !singleton.insert(condition_type)) {
                return Err(format!(
                    "invalid or duplicate {condition_type} condition in rule {:?}",
                    rule.id
                ));
            }
        }
        Ok(Self(file.rules))
    }

    pub fn evaluate<'a>(
        &'a self,
        entry: &SorobanAuthorizationEntry,
    ) -> Result<Vec<Finding<'a>>, Unsupported> {
        let allows_delegated_credentials = self.0.iter().any(|rule| {
            matches!(
                rule.condition,
                Condition::Credential {
                    kind: CredentialKind::AddressWithDelegates,
                    ..
                }
            )
        });
        let (kind, address, observed_delegates) = match &entry.credentials {
            SorobanCredentials::SourceAccount => (CredentialKind::SourceAccount, None, None),
            SorobanCredentials::Address(data) => {
                (CredentialKind::Address, Some(&data.address), None)
            }
            SorobanCredentials::AddressV2(data) => {
                (CredentialKind::AddressV2, Some(&data.address), None)
            }
            SorobanCredentials::AddressWithDelegates(data) => {
                if !allows_delegated_credentials {
                    return Err(Unsupported {
                        path: vec![],
                        reason: "delegated credentials",
                    });
                }
                let delegates = extract_delegates(data.delegates.as_slice(), 0)?;
                (
                    CredentialKind::AddressWithDelegates,
                    Some(&data.address_credentials.address),
                    Some(delegates),
                )
            }
        };
        if address.is_some_and(|a| !matches!(a, ScAddress::Account(_) | ScAddress::Contract(_))) {
            return Err(Unsupported {
                path: vec![],
                reason: "credential address other than account or contract",
            });
        }
        let address = address.map(ToString::to_string);

        let mut findings = Vec::new();
        let mut traversal = Traversal {
            policy: self,
            findings: &mut findings,
            path: Vec::new(),
            calls: Vec::new(),
            matched: BTreeSet::new(),
        };
        traversal.visit(&entry.root_invocation)?;
        for rule in &self.0 {
            match &rule.condition {
                Condition::Credential {
                    kind: expected,
                    address: expected_address,
                    delegates: expected_delegates,
                } => {
                    if expected != &kind || expected_address != &address {
                        traversal.findings.push(Finding {
                            rule_id: &rule.id,
                            path: vec![],
                            calls: vec![call_at(&entry.root_invocation, &[], self.muxed_targets())?],
                            message: format!(
                                "expected {expected:?} credentials with address {expected_address:?}, got {kind:?} {address:?}"
                            ),
                        });
                    } else if expected_delegates != &observed_delegates {
                        traversal.findings.push(Finding {
                            rule_id: &rule.id,
                            path: vec![],
                            calls: vec![call_at(&entry.root_invocation, &[], self.muxed_targets())?],
                            message: "declared delegate tree differs from the required delegate specification".into(),
                        });
                    }
                }
                Condition::RequireCall { path, call, .. }
                    if !traversal.matched.contains(&rule.id) =>
                {
                    traversal.findings.push(Finding {
                        rule_id: &rule.id,
                        path: path.clone(),
                        calls: vec![],
                        message: format!(
                            "missing required call {}::{}",
                            call.contract, call.function
                        ),
                    });
                }
                Condition::ArgBounds { path, .. } if !traversal.matched.contains(&rule.id) => {
                    traversal.findings.push(Finding {
                        rule_id: &rule.id,
                        path: path.clone(),
                        calls: vec![],
                        message: format!(
                            "missing invocation at path {path:?} for numeric bound check"
                        ),
                    });
                }
                _ => {}
            }
        }
        Ok(findings)
    }
}

fn call_at(
    invocation: &SorobanAuthorizedInvocation,
    path: &[usize],
    muxed_targets: Option<&[MuxedTarget]>,
) -> Result<Call, Unsupported> {
    let unsupported = |reason| Unsupported {
        path: path.to_vec(),
        reason,
    };
    let args = match &invocation.function {
        SorobanAuthorizedFunction::ContractFn(args) => args,
        SorobanAuthorizedFunction::CreateContractHostFn(_) => {
            return Err(unsupported("CreateContractHostFn"))
        }
        SorobanAuthorizedFunction::CreateContractV2HostFn(_) => {
            return Err(unsupported("CreateContractV2HostFn"))
        }
    };
    let contract = match (&args.contract_address, muxed_targets) {
        (ScAddress::Contract(_), _) => args.contract_address.to_string(),
        (ScAddress::MuxedContract(muxed), Some(allowed)) => {
            let base = ScAddress::Contract(muxed.contract_id.clone()).to_string();
            let target = MuxedTarget {
                contract: base.clone(),
                id: muxed.id,
            };
            if !allowed.contains(&target) {
                return Err(unsupported(
                    "muxed contract target absent from muxed_contracts",
                ));
            }
            base
        }
        (ScAddress::MuxedContract(_), None) => {
            return Err(unsupported(
                "muxed contract target without muxed_contracts rule",
            ))
        }
        _ => return Err(unsupported("invocation target other than a contract")),
    };
    let symbol = args.function_name.0.as_slice();
    let function = std::str::from_utf8(symbol)
        .ok()
        .filter(|_| valid_symbol(symbol))
        .ok_or_else(|| unsupported("function symbol outside the policy identifier subset"))?;
    Ok(Call {
        contract,
        function: function.into(),
    })
}

struct Traversal<'a, 'b> {
    policy: &'a Policy,
    findings: &'b mut Vec<Finding<'a>>,
    path: Vec<usize>,
    calls: Vec<Call>,
    matched: BTreeSet<&'a String>,
}

impl<'a> Traversal<'a, '_> {
    fn visit(&mut self, node: &SorobanAuthorizedInvocation) -> Result<(), Unsupported> {
        let call = call_at(node, &self.path, self.policy.muxed_targets())?;
        let SorobanAuthorizedFunction::ContractFn(data) = &node.function else {
            return Err(Unsupported {
                path: self.path.clone(),
                reason: "non-contract invocation",
            });
        };
        self.calls.push(call.clone());
        for rule in &self.policy.0 {
            let message = match &rule.condition {
                Condition::AllowContracts { contracts } if !contracts.contains(&call.contract) => {
                    Some("contract absent from allowlist".into())
                }
                Condition::DenyContracts { contracts } if contracts.contains(&call.contract) => {
                    Some("contract present in denylist".into())
                }
                Condition::AllowFunctions { calls } if !calls.contains(&call) => {
                    Some("contract and function pair absent from allowlist".into())
                }
                Condition::DenyFunctions { calls } if calls.contains(&call) => {
                    Some("contract and function pair present in denylist".into())
                }
                Condition::MaxDepth { depth } if self.path.len() > *depth => Some(format!(
                    "invocation depth {} exceeds {depth}",
                    self.path.len()
                )),
                Condition::RequireCall {
                    path,
                    call: expected,
                    args,
                    child_count,
                } if path == &self.path => {
                    self.matched.insert(&rule.id);
                    if expected != &call {
                        Some(format!(
                            "expected {}::{}",
                            expected.contract, expected.function
                        ))
                    } else {
                        if node.sub_invocations.len() != *child_count {
                            self.finding(
                                &rule.id,
                                format!(
                                    "expected {child_count} child invocations, got {}",
                                    node.sub_invocations.len()
                                ),
                            );
                        }
                        if data.args.len() != args.len() {
                            self.finding(
                                &rule.id,
                                format!(
                                    "expected {} arguments, got {}",
                                    args.len(),
                                    data.args.len()
                                ),
                            );
                        }
                        for (index, (value, expected)) in data.args.iter().zip(args).enumerate() {
                            if value != expected {
                                self.finding(
                                    &rule.id,
                                    format!(
                                        "argument {index} differs from the required typed value"
                                    ),
                                );
                            }
                        }
                        None
                    }
                }
                Condition::ArgBounds {
                    path,
                    arg_index,
                    value_type,
                    min,
                    max,
                } if path == &self.path => {
                    self.matched.insert(&rule.id);
                    match data.args.get(*arg_index) {
                        None => Some(format!(
                            "expected at least {} arguments for numeric bound check, got {}",
                            arg_index + 1,
                            data.args.len()
                        )),
                        Some(val) => check_numeric_bound(
                            val,
                            *arg_index,
                            *value_type,
                            min.as_deref(),
                            max.as_deref(),
                        ),
                    }
                }
                _ => None,
            };
            if let Some(message) = message {
                self.finding(&rule.id, message);
            }
        }

        for (index, child) in node.sub_invocations.iter().enumerate() {
            self.path.push(index);
            self.visit(child)?;
            self.path.pop();
        }
        self.calls.pop();
        Ok(())
    }

    fn finding(&mut self, rule_id: &'a str, message: String) {
        self.findings.push(Finding {
            rule_id,
            path: self.path.clone(),
            calls: self.calls.clone(),
            message,
        });
    }
}
