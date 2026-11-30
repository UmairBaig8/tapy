use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::drivers::cli::tokenize_args;
use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Zero-dependency AWS Cloud driver (`aws://[profile@][service[/resource]]`) powered by your
/// existing authenticated `aws` CLI (SSO, IAM roles, `~/.aws/credentials`) with strict 3-tier safety gating.
pub struct AwsDriver;

impl TargetDriver for AwsDriver {
    fn name(&self) -> &'static str {
        "aws"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("aws://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let parsed = parse_aws_uri(uri);
        let prof = parsed.profile.as_deref();
        let ident = run_aws(&["sts", "get-caller-identity", "--output", "table"], prof)?;

        let extra = match parsed.service.as_deref() {
            Some("ec2") => run_ec2_list(prof).unwrap_or_default(),
            Some("s3") => run_s3_ls(parsed.resource.as_deref(), prof).unwrap_or_default(),
            Some("lambda") => run_lambda_list(prof).unwrap_or_default(),
            Some("logs") => {
                if let Some(ref group) = parsed.resource {
                    run_logs_tail(group, "15m", prof).unwrap_or_default()
                } else {
                    run_log_groups(prof).unwrap_or_default()
                }
            }
            Some("ecs") => run_ecs_clusters(prof).unwrap_or_default(),
            Some("rds") => run_rds_list(prof).unwrap_or_default(),
            Some("alarms") => run_alarms_list(prof).unwrap_or_default(),
            Some("cost") => run_cost_mtd(prof).unwrap_or_default(),
            _ => String::new(),
        };

        let mut details = format!("--- Caller Identity ---\n{ident}\n");
        if !extra.is_empty() {
            details.push_str(&format!("\n--- {} ---\n{extra}\n", parsed.service.as_deref().unwrap_or("Overview")));
        }

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary: format!(
                "AWS ({}{})",
                prof.map(|p| format!("profile={p}, ")).unwrap_or_default(),
                parsed.service.as_deref().unwrap_or("account")
            ),
            capabilities: vec![
                "whoami | ec2 | s3 [bucket/prefix] | lambda | logs <group> [since] | log_groups | ecs | rds | alarms | cost | raw <describe/list/get ...> (read)"
                    .into(),
                "ec2_start <id> | ec2_stop <id> | ec2_reboot <id> | lambda_invoke <fn> [json] | s3_cp <src dst> | ecs_redeploy <cluster service> (mutate)"
                    .into(),
                "ec2_terminate <id> | s3_rm <s3://...> | rds_delete <id> | lambda_delete <fn> (destructive)"
                    .into(),
            ],
            details: truncate(&details, 3200),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        classify_aws_action(&req.action, &req.payload)
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let parsed = parse_aws_uri(&req.uri);
        let prof = parsed.profile.as_deref();
        let action = req.action.trim().to_ascii_lowercase();
        let tier = classify_aws_action(&action, &req.payload);
        let payload = req.payload.trim();

        let output = match action.as_str() {
            "whoami" | "identity" => {
                run_aws(&["sts", "get-caller-identity", "--output", "table"], prof)?
            }
            "ec2" => run_ec2_list(prof)?,
            "s3" => {
                let target = if !payload.is_empty() {
                    Some(payload)
                } else {
                    parsed.resource.as_deref()
                };
                run_s3_ls(target, prof)?
            }
            "lambda" => run_lambda_list(prof)?,
            "log_groups" => run_log_groups(prof)?,
            "logs" => {
                let mut parts = payload.split_whitespace();
                let (group, since) = if let Some(ref res) = parsed.resource {
                    let s = parts.next().unwrap_or("15m");
                    (res.clone(), s.to_string())
                } else {
                    let g = parts.next().ok_or_else(|| {
                        "aws logs requires a log group in URI (`aws://logs/my-group`) or payload"
                            .to_string()
                    })?;
                    let s = parts.next().unwrap_or("15m");
                    (g.to_string(), s.to_string())
                };
                run_logs_tail(&group, &since, prof)?
            }
            "ecs" => run_ecs_clusters(prof)?,
            "rds" => run_rds_list(prof)?,
            "alarms" => run_alarms_list(prof)?,
            "cost" => run_cost_mtd(prof)?,
            "ec2_start" => {
                require_payload(payload, "ec2_start requires an instance ID (e.g. i-0abc123)")?;
                run_aws(&["ec2", "start-instances", "--instance-ids", payload], prof)?
            }
            "ec2_stop" => {
                require_payload(payload, "ec2_stop requires an instance ID")?;
                run_aws(&["ec2", "stop-instances", "--instance-ids", payload], prof)?
            }
            "ec2_reboot" => {
                require_payload(payload, "ec2_reboot requires an instance ID")?;
                run_aws(&["ec2", "reboot-instances", "--instance-ids", payload], prof)?
            }
            "ec2_terminate" => {
                require_payload(payload, "ec2_terminate requires an instance ID")?;
                run_aws(
                    &["ec2", "terminate-instances", "--instance-ids", payload],
                    prof,
                )?
            }
            "s3_cp" => {
                let toks = tokenize_args(payload);
                if toks.len() < 2 {
                    return Err("s3_cp payload: `<source> <destination>`".into());
                }
                let mut args = vec!["s3".to_string(), "cp".to_string()];
                args.extend(toks);
                run_aws_vec(&args, prof)?
            }
            "s3_rm" => {
                require_payload(payload, "s3_rm requires an s3:// target URI")?;
                let toks = tokenize_args(payload);
                let mut args = vec!["s3".to_string(), "rm".to_string()];
                args.extend(toks);
                run_aws_vec(&args, prof)?
            }
            "lambda_invoke" => {
                let mut parts = payload.splitn(2, char::is_whitespace);
                let fn_name = parts
                    .next()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "lambda_invoke payload: `<function_name> [json_payload]`".to_string())?;
                let body = parts.next().map(str::trim).unwrap_or("{}");
                let out_file = std::env::temp_dir()
                    .join(format!("tapy-lambda-out-{}.json", std::process::id()));
                let out_path = out_file.display().to_string();
                let meta = run_aws(
                    &[
                        "lambda",
                        "invoke",
                        "--function-name",
                        fn_name,
                        "--cli-binary-format",
                        "raw-in-base64-out",
                        "--payload",
                        body,
                        &out_path,
                    ],
                    prof,
                )?;
                let resp = std::fs::read_to_string(&out_file).unwrap_or_default();
                let _ = std::fs::remove_file(&out_file);
                format!("{meta}\n\nResponse:\n{resp}")
            }
            "lambda_delete" => {
                require_payload(payload, "lambda_delete requires a function name")?;
                run_aws(&["lambda", "delete-function", "--function-name", payload], prof)?
            }
            "rds_delete" => {
                require_payload(payload, "rds_delete requires a DB instance identifier")?;
                run_aws(
                    &[
                        "rds",
                        "delete-db-instance",
                        "--db-instance-identifier",
                        payload,
                    ],
                    prof,
                )?
            }
            "ecs_redeploy" => {
                let toks = tokenize_args(payload);
                if toks.len() < 2 {
                    return Err("ecs_redeploy payload: `<cluster> <service>`".into());
                }
                run_aws(
                    &[
                        "ecs",
                        "update-service",
                        "--cluster",
                        &toks[0],
                        "--service",
                        &toks[1],
                        "--force-new-deployment",
                    ],
                    prof,
                )?
            }
            "raw" => {
                let toks = tokenize_args(payload);
                if toks.is_empty() {
                    return Err("aws raw requires subcommand arguments (e.g. 'ec2 describe-vpcs')".into());
                }
                run_aws_vec(&toks, prof)?
            }
            other => {
                return Err(format!(
                    "Unsupported aws action '{other}'. Use whoami, ec2, s3, lambda, logs, log_groups, ecs, rds, alarms, cost, ec2_start, ec2_stop, ec2_terminate, s3_cp, s3_rm, lambda_invoke, ecs_redeploy, or raw."
                ));
            }
        };

        Ok(ActionResult {
            ok: true,
            tier,
            output: truncate(&output, 4000),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAwsUri {
    pub profile: Option<String>,
    pub service: Option<String>,
    pub resource: Option<String>,
}

pub fn parse_aws_uri(uri: &str) -> ParsedAwsUri {
    let rest = uri.strip_prefix("aws://").unwrap_or("").trim();
    let (profile, after_prof) = match rest.split_once('@') {
        Some((p, r)) if !p.trim().is_empty() && !p.contains('/') => {
            (Some(p.trim().to_string()), r.trim_start_matches('/'))
        }
        _ => (None, rest.trim_start_matches('/')),
    };

    if after_prof.is_empty() {
        return ParsedAwsUri {
            profile,
            service: None,
            resource: None,
        };
    }

    let mut parts = after_prof.splitn(2, '/');
    let service = parts
        .next()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let resource = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);

    ParsedAwsUri {
        profile,
        service,
        resource,
    }
}

pub fn classify_aws_action(action: &str, payload: &str) -> SafetyTier {
    match action.trim().to_ascii_lowercase().as_str() {
        "whoami" | "identity" | "ec2" | "s3" | "lambda" | "logs" | "log_groups" | "ecs" | "rds"
        | "alarms" | "cost" => SafetyTier::Read,
        "ec2_terminate" | "s3_rm" | "rds_delete" | "lambda_delete" | "ecs_delete" | "delete" => {
            SafetyTier::Destructive
        }
        "raw" => classify_raw_aws(payload),
        _ => SafetyTier::Mutate,
    }
}

pub fn classify_raw_aws(payload: &str) -> SafetyTier {
    let toks = tokenize_args(payload);
    if toks.is_empty() {
        return SafetyTier::Mutate;
    }
    let lowered: Vec<String> = toks.iter().map(|t| t.to_ascii_lowercase()).collect();

    for t in &lowered {
        if t == "rm"
            || t == "rb"
            || t == "--delete"
            || t == "terminate"
            || t.starts_with("delete-")
            || t.starts_with("terminate-")
            || t.starts_with("remove-")
            || t.starts_with("purge-")
            || t.starts_with("destroy-")
            || t.starts_with("deregister-")
            || t.starts_with("revoke-")
        {
            return SafetyTier::Destructive;
        }
    }

    // Must explicitly match a known read-only AWS verb on the subcommand (index 1).
    if let Some(verb) = lowered.get(1) {
        if verb == "ls"
            || verb == "tail"
            || verb == "get-caller-identity"
            || verb.starts_with("describe-")
            || verb.starts_with("list-")
            || verb.starts_with("get-")
            || verb.starts_with("head-")
            || verb.starts_with("filter-")
        {
            return SafetyTier::Read;
        }
    }

    SafetyTier::Mutate
}

fn require_payload(payload: &str, msg: &str) -> Result<(), String> {
    if payload.trim().is_empty() {
        Err(msg.to_string())
    } else {
        Ok(())
    }
}

fn run_ec2_list(profile: Option<&str>) -> Result<String, String> {
    run_aws(
        &[
            "ec2",
            "describe-instances",
            "--query",
            "Reservations[].Instances[].[InstanceId,State.Name,InstanceType,PublicIpAddress,Tags[?Key=='Name']|[0].Value]",
            "--output",
            "table",
        ],
        profile,
    )
}

fn run_s3_ls(target: Option<&str>, profile: Option<&str>) -> Result<String, String> {
    match target {
        Some(t) if !t.trim().is_empty() => {
            let clean = t.trim().trim_start_matches("s3://");
            let s3_uri = format!("s3://{clean}");
            run_aws(&["s3", "ls", &s3_uri], profile)
        }
        _ => run_aws(&["s3", "ls"], profile),
    }
}

fn run_lambda_list(profile: Option<&str>) -> Result<String, String> {
    run_aws(
        &[
            "lambda",
            "list-functions",
            "--query",
            "Functions[].[FunctionName,Runtime,MemorySize,LastModified]",
            "--output",
            "table",
        ],
        profile,
    )
}

fn run_log_groups(profile: Option<&str>) -> Result<String, String> {
    run_aws(
        &[
            "logs",
            "describe-log-groups",
            "--limit",
            "25",
            "--query",
            "logGroups[].[logGroupName,storedBytes]",
            "--output",
            "table",
        ],
        profile,
    )
}

fn run_logs_tail(group: &str, since: &str, profile: Option<&str>) -> Result<String, String> {
    let normalized_group = if group.starts_with('/') {
        group.to_string()
    } else {
        format!("/{group}")
    };
    // Try as-given first if it doesn't look like a leading-slash path, or fallback to leading slash.
    match run_aws(
        &["logs", "tail", group, "--since", since, "--format", "short"],
        profile,
    ) {
        Ok(out) => Ok(out),
        Err(_) if !group.starts_with('/') => run_aws(
            &[
                "logs",
                "tail",
                &normalized_group,
                "--since",
                since,
                "--format",
                "short",
            ],
            profile,
        ),
        Err(e) => Err(e),
    }
}

fn run_ecs_clusters(profile: Option<&str>) -> Result<String, String> {
    run_aws(&["ecs", "list-clusters", "--output", "table"], profile)
}

fn run_rds_list(profile: Option<&str>) -> Result<String, String> {
    run_aws(
        &[
            "rds",
            "describe-db-instances",
            "--query",
            "DBInstances[].[DBInstanceIdentifier,Engine,DBInstanceStatus,DBInstanceClass]",
            "--output",
            "table",
        ],
        profile,
    )
}

fn run_alarms_list(profile: Option<&str>) -> Result<String, String> {
    run_aws(
        &[
            "cloudwatch",
            "describe-alarms",
            "--state-value",
            "ALARM",
            "--query",
            "MetricAlarms[].[AlarmName,StateValue,MetricName,StateReason]",
            "--output",
            "table",
        ],
        profile,
    )
}

fn run_cost_mtd(profile: Option<&str>) -> Result<String, String> {
    let (start, end) = current_month_start_and_tomorrow();
    let period = format!("Start={start},End={end}");
    run_aws(
        &[
            "ce",
            "get-cost-and-usage",
            "--time-period",
            &period,
            "--granularity",
            "MONTHLY",
            "--metrics",
            "UnblendedCost",
            "--output",
            "table",
        ],
        profile,
    )
}

/// Pure-Rust civil date converter (Howard Hinnant's algorithm) for AWS Cost Explorer MTD window.
pub fn current_month_start_and_tomorrow() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days_today = secs.div_euclid(86_400);
    let (y, m, _) = civil_from_days(days_today);
    let (y2, m2, d2) = civil_from_days(days_today + 1);
    (
        format!("{y:04}-{m:02}-01"),
        format!("{y2:04}-{m2:02}-{d2:02}"),
    )
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m as u32, d as u32)
}

fn run_aws(args: &[&str], profile: Option<&str>) -> Result<String, String> {
    let v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    run_aws_vec(&v, profile)
}

fn run_aws_vec(args: &[String], profile: Option<&str>) -> Result<String, String> {
    let mut cmd = Command::new("aws");
    cmd.env("AWS_PAGER", "");
    cmd.arg("--no-cli-pager");
    if let Some(p) = profile {
        cmd.args(["--profile", p]);
    }
    cmd.args(args);

    let out = cmd
        .output()
        .map_err(|e| format!("failed running AWS CLI `aws` ({e}). Install with `brew install awscli` and run `aws configure` or `aws sso login`."))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        return Err(if stderr.is_empty() {
            format!("aws CLI exited with {}", out.status)
        } else {
            stderr
        });
    }
    Ok(if stdout.is_empty() {
        "(none)".to_string()
    } else {
        stdout
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_aws_uris_computes_dates_and_enforces_cloud_safety() {
        assert_eq!(
            parse_aws_uri("aws://"),
            ParsedAwsUri {
                profile: None,
                service: None,
                resource: None,
            }
        );
        assert_eq!(
            parse_aws_uri("aws://prod@logs/aws/lambda/api"),
            ParsedAwsUri {
                profile: Some("prod".into()),
                service: Some("logs".into()),
                resource: Some("aws/lambda/api".into()),
            }
        );
        assert_eq!(
            parse_aws_uri("aws://s3/my-bucket/reports"),
            ParsedAwsUri {
                profile: None,
                service: Some("s3".into()),
                resource: Some("my-bucket/reports".into()),
            }
        );

        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_454), (2026, 1, 1));

        assert_eq!(classify_aws_action("ec2", ""), SafetyTier::Read);
        assert_eq!(classify_aws_action("cost", ""), SafetyTier::Read);
        assert_eq!(classify_aws_action("raw", "ec2 describe-vpcs"), SafetyTier::Read);
        assert_eq!(classify_aws_action("ec2_stop", "i-123"), SafetyTier::Mutate);
        assert_eq!(classify_aws_action("raw", "s3 sync . s3://b"), SafetyTier::Mutate);
        assert_eq!(classify_aws_action("ec2_terminate", "i-123"), SafetyTier::Destructive);
        assert_eq!(classify_aws_action("s3_rm", "s3://b/key"), SafetyTier::Destructive);
        assert_eq!(
            classify_aws_action("raw", "s3 sync . s3://b --delete"),
            SafetyTier::Destructive
        );
        assert_eq!(
            classify_aws_action("raw", "rds delete-db-instance --db-instance-identifier prod"),
            SafetyTier::Destructive
        );
    }
}
