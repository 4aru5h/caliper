mod print;
mod ui;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use caliper_core::{AssessmentProject, Month, MonthlyNotes, Presence, Status, write_atomically};
use caliper_crawler::CrawlProgress;
use caliper_engine::jobs::{
    Job, JobProgress, NetworkRequest, RecheckRequest, ReconRequest, Results,
};
use caliper_engine::scan::{ScanError, ScanRequest, parse_address};
use caliper_reporter::Style;
use chrono::{Local, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = "caliper",
    version,
    about = "Security checks for websites, email domains and office networks",
    after_help = "Only scan what you own or have written permission to test.",
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Shorthand: `caliper https://example.com` runs a scan directly.
    #[command(flatten)]
    direct_scan: DirectScanArgs,

    /// Nerd Mode: show every technical detail, such as requests, headers,
    /// certificates, DNS records and CVSS vectors.
    #[arg(long, global = true)]
    nerd: bool,
}

#[derive(Debug, Args)]
struct DirectScanArgs {
    /// Address of the site to scan (shorthand for `caliper scan <URL>`).
    url: Option<String>,

    #[command(flatten)]
    opts: ScanOptions,
}

/// Who allows a scan.
#[derive(Debug, Args)]
struct Permission {
    /// Name of the person who authorized this scan. Asked for if absent.
    #[arg(long)]
    authorized_by: Option<String>,

    /// Where the permission is written down, such as a contract or email.
    #[arg(long)]
    auth_ref: Option<String>,
}

/// A session for an authenticated scan. Give it through the environment
/// variables when you can, which keeps it out of your shell history.
#[derive(Debug, Default, Args)]
struct Session {
    /// A request header carrying a session for the site, as `Name: value`,
    /// such as `Authorization: Bearer …`. Sent only to the site's own
    /// addresses over HTTPS, and never saved, printed or reported. Defaults
    /// to the CALIPER_AUTH_HEADER environment variable.
    #[arg(long, value_name = "HEADER", value_parser = secret)]
    auth_header: Option<Secret>,

    /// Session cookies for the site, as `name=value; other=value`, sent and
    /// kept out of the results as the header is. Defaults to the
    /// CALIPER_AUTH_COOKIE environment variable.
    #[arg(long, value_name = "COOKIES", value_parser = secret)]
    cookie: Option<Secret>,
}

/// A value never shown, even in debug output.
#[derive(Clone)]
struct Secret(String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

fn secret(text: &str) -> Result<Secret, String> {
    Ok(Secret(text.to_owned()))
}

impl Session {
    fn is_default(&self) -> bool {
        self.auth_header.is_none() && self.cookie.is_none()
    }

    /// The flags, or else the environment variables.
    fn credentials(&self) -> Result<Option<caliper_crawler::Credentials>, String> {
        self.credentials_from(|name| std::env::var(name).ok())
    }

    fn credentials_from(
        &self,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<caliper_crawler::Credentials>, String> {
        let header = match &self.auth_header {
            Some(Secret(text)) => Some(text.clone()),
            None => env("CALIPER_AUTH_HEADER"),
        };
        let cookie = match &self.cookie {
            Some(Secret(text)) => Some(text.clone()),
            None => env("CALIPER_AUTH_COOKIE"),
        };
        caliper_crawler::Credentials::new(header.as_deref(), cookie.as_deref())
            .map_err(|error| format!("the session for an authenticated scan: {error}"))
    }
}

/// Says that a scan carries a session, without showing it.
fn announce_session(credentials: Option<&caliper_crawler::Credentials>, origin: &str) {
    if credentials.is_some() {
        ui::warning(&format!(
            "Scanning signed in: the session is sent only to {} over HTTPS and is not saved",
            ui::clean(origin)
        ));
    }
}

/// Which project the results go in.
#[derive(Debug, Args)]
struct Destination {
    /// Project file to create or update (defaults to one named after the target).
    #[arg(short, long)]
    out: Option<PathBuf>,

    /// Add this to the project given with `--out`, although that is about
    /// other things. Use it only for the same client.
    #[arg(long, alias = "add-site", requires = "out")]
    add: bool,

    /// Client's name, for a new project.
    #[arg(long)]
    client: Option<String>,

    /// Report title, for a new project.
    #[arg(long)]
    name: Option<String>,
}

#[derive(Debug, Args)]
// Without this, `caliper --max-pages 5` would ignore the option.
#[group(requires = "url", multiple = true)]
struct ScanOptions {
    #[command(flatten)]
    permission: Permission,

    #[command(flatten)]
    destination: Destination,

    #[command(flatten)]
    session: Session,

    /// Another address to include in the scan (repeatable).
    #[arg(long = "allow-origin")]
    extra_origins: Vec<String>,

    /// Maximum number of pages to fetch.
    #[arg(long, default_value_t = 50)]
    max_pages: u32,

    /// How many links to follow from the first page.
    #[arg(long, default_value_t = 3)]
    max_depth: usize,

    /// Delay between requests in milliseconds.
    #[arg(long, default_value_t = 250)]
    delay_ms: u64,

    /// Requests in flight at once, from 1 to 16 (more counts as 16). Each
    /// still waits for the delay, so this doesn't ask the site any faster;
    /// it only stops slow answers from holding the others up.
    #[arg(long, default_value_t = caliper_crawler::DEFAULT_CONCURRENCY)]
    concurrency: usize,

    /// Skip JavaScript files, and the checks for keys and libraries in them.
    #[arg(long)]
    no_scripts: bool,

    /// Don't ask for the short list of files sites leave public by mistake,
    /// such as /.env, /.git/HEAD and backups.
    #[arg(long)]
    no_file_checks: bool,

    /// Don't ask the WordPress directory for the newest plugin versions.
    #[arg(long)]
    no_wordpress_lookup: bool,

    /// Don't ask the GraphQL endpoints and API descriptions that the site's
    /// code names, or the cloud storage it refers to, their one read-only
    /// question each.
    #[arg(long)]
    no_api_checks: bool,

    /// Also open up to 5 pages in the installed Edge or Chrome, to see links,
    /// scripts and forms that the pages' own scripts add. Slower.
    #[arg(long)]
    deep: bool,
}

/// What a domain check may do beyond asking DNS about the domain.
#[derive(Debug, Clone, Copy, Args)]
struct DomainReach {
    /// Visit subdomains whose alias points to a hosting service (one GET /
    /// each), to confirm that the service no longer holds them.
    #[arg(long)]
    check_takeovers: bool,

    /// Visit every subdomain found (up to 50) and read its certificate, to
    /// find forgotten test, old and admin sites. Needs permission for all of
    /// the domain's subdomains.
    #[arg(long)]
    include_subdomains: bool,

    /// Ask DNS about up to 40 domains that look like this one, such as
    /// examp1e.com, to see which are registered.
    #[arg(long)]
    check_lookalikes: bool,
}

impl DomainReach {
    /// What the authorization covers, in words.
    fn describe(self, domain: &str) -> String {
        if self.include_subdomains || self.check_takeovers {
            format!("{domain} and its subdomains")
        } else {
            domain.to_owned()
        }
    }
}

impl ScanOptions {
    /// Whether nothing was set, as options without a site would be ignored.
    fn is_default(&self) -> bool {
        let Self {
            permission,
            destination,
            session,
            extra_origins,
            max_pages,
            max_depth,
            delay_ms,
            no_scripts,
            no_file_checks,
            no_wordpress_lookup,
            no_api_checks,
            deep,
            concurrency,
        } = self;
        permission.authorized_by.is_none()
            && permission.auth_ref.is_none()
            && session.is_default()
            && destination.out.is_none()
            && !destination.add
            && destination.client.is_none()
            && destination.name.is_none()
            && extra_origins.is_empty()
            && (*max_pages, *max_depth, *delay_ms, *no_scripts) == (50, 3, 250, false)
            && !*no_file_checks
            && !*no_wordpress_lookup
            && !*no_api_checks
            && !*deep
            && *concurrency == caliper_crawler::DEFAULT_CONCURRENCY
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ReportFormat {
    Html,
    Pdf,
    Sarif,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run a full audit: website crawl (up to 50 pages), email/DNS recon, and optional port scan.
    Audit {
        /// Website URL or domain, such as example.com or https://example.com.
        #[arg(value_name = "TARGET")]
        url: String,

        /// Also scan open ports on the target host's resolved IPv4 address.
        #[arg(long)]
        ports: bool,

        /// Also scan an authorized network range (e.g. 192.168.1.0/24) or single IP.
        #[arg(long)]
        network: Option<String>,

        /// A DKIM selector to try besides the common ones (repeatable).
        #[arg(long = "selector")]
        selectors: Vec<String>,

        /// Don't look for subdomains in the public list of certificates.
        #[arg(long)]
        no_subdomains: bool,

        #[command(flatten)]
        reach: DomainReach,

        /// Export a report right after the audit (.pdf, .html or .sarif).
        #[arg(long)]
        report: Option<PathBuf>,

        /// Also scan up to N of the domain's live subdomain websites in full
        /// (at most 10). Visits the subdomains first, so it needs permission
        /// for the domain and all its subdomains.
        #[arg(long, value_name = "N", default_value_t = 0)]
        audit_subdomains: usize,

        #[command(flatten)]
        opts: ScanOptions,
    },

    /// Scan a website you are authorized to test.
    Scan {
        /// Address of the site, such as https://example.com.
        url: String,

        #[command(flatten)]
        opts: ScanOptions,
    },

    /// Check a domain's email protection and DNS, using public sources only.
    Recon {
        /// The domain, such as example.com.
        domain: String,

        /// A DKIM selector to try besides the common ones (repeatable).
        #[arg(long = "selector")]
        selectors: Vec<String>,

        /// Don't look for subdomains in the public list of certificates.
        #[arg(long)]
        no_subdomains: bool,

        #[command(flatten)]
        reach: DomainReach,

        #[command(flatten)]
        permission: Permission,

        #[command(flatten)]
        destination: Destination,
    },

    /// List the devices and services on a network you are authorized to test.
    Network {
        /// A private range such as 192.168.1.0/24, or one public address.
        range: String,

        #[command(flatten)]
        permission: Permission,

        #[command(flatten)]
        destination: Destination,
    },

    /// Check only the open findings of a project again, without a full scan.
    Recheck {
        /// The project file.
        project: PathBuf,

        #[command(flatten)]
        permission: Permission,

        #[command(flatten)]
        session: Session,
    },

    /// Export a report. It is in plain language unless you add `--nerd`.
    Report {
        /// The project file.
        project: PathBuf,

        /// File to write. Its ending (.html, .pdf or .sarif) decides the format.
        #[arg(short, long)]
        out: PathBuf,

        /// Output format, if the file's ending doesn't say.
        #[arg(short, long, value_enum)]
        format: Option<ReportFormat>,

        /// One page for the owner about a month, such as 2026-12 (defaults to
        /// this month).
        #[arg(long, value_name = "MONTH", num_args = 0..=1, conflicts_with = "nerd")]
        monthly: Option<Option<Month>>,

        /// The verification certificate: the score before and after, every
        /// finding a later scan found fixed, and a SHA-256 digest of it all.
        #[arg(long, conflicts_with = "monthly")]
        proof: bool,
    },

    /// List a project's findings, numbered for `confirm` and `dismiss`.
    #[command(alias = "inspect")]
    Show {
        /// The project file.
        project: PathBuf,
    },

    /// Mark findings as real, by their numbers in `caliper show`.
    Confirm {
        project: PathBuf,
        #[arg(required = true)]
        numbers: Vec<usize>,
    },

    /// Mark findings as false alarms, which leaves them out of reports.
    Dismiss {
        project: PathBuf,
        #[arg(required = true)]
        numbers: Vec<usize>,
    },

    /// Mark confirmed or dismissed findings as still to review.
    Reopen {
        project: PathBuf,
        #[arg(required = true)]
        numbers: Vec<usize>,
    },

    /// Add a finding you verified by hand, such as one from a manual test.
    Add {
        project: PathBuf,

        /// A short title, such as "Unrestricted file upload on /careers".
        #[arg(long)]
        title: String,

        /// The CVSS 3.1 vector, such as AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N.
        /// Leave out for an informational finding.
        #[arg(long)]
        vector: Option<String>,

        /// What the problem is and how it was found.
        #[arg(long, default_value = "")]
        description: String,

        /// Where it was seen: a web address, dns:example.com?type=TXT or
        /// tcp://192.168.1.5:445.
        #[arg(long)]
        location: Option<String>,

        /// What was seen there, such as the steps that showed it.
        #[arg(long, default_value = "", requires = "location")]
        detail: String,

        /// A link to more information (repeatable).
        #[arg(long = "reference")]
        references: Vec<String>,

        /// The CWE number, such as 434 for unrestricted file upload.
        #[arg(long)]
        cwe: Option<u32>,
    },

    /// Delete findings you added by hand, by their numbers in `caliper show`.
    #[command(alias = "remove")]
    Delete {
        project: PathBuf,
        #[arg(required = true)]
        numbers: Vec<usize>,
    },

    /// Install the data that WordPress versions are checked against.
    #[command(name = "update-data")]
    UpdateData {
        /// Your Wordfence Intelligence API key, free from wordfence.com.
        /// Or set WORDFENCE_API_KEY.
        #[arg(long, env = "WORDFENCE_API_KEY", hide_env_values = true)]
        wordfence_key: Option<String>,

        /// Install a feed downloaded some other way, instead of downloading it.
        #[arg(long, conflicts_with = "wordfence_key")]
        from_file: Option<PathBuf>,

        /// Install a copy of CISA's catalog of exploited vulnerabilities that
        /// was downloaded some other way, instead of downloading it.
        #[arg(long)]
        kev_from_file: Option<PathBuf>,

        /// Install release dates saved by another Caliper (its
        /// eol-data.json), instead of asking endoflife.date.
        #[arg(long)]
        eol_from_file: Option<PathBuf>,

        /// Install server vulnerabilities saved by another Caliper (its
        /// stack-vulnerabilities.json), instead of asking OSV.
        #[arg(long)]
        stack_from_file: Option<PathBuf>,
    },

    /// Set what reports say about the client and you. Without options, shows it.
    Set {
        project: PathBuf,

        /// The client's name.
        #[arg(long)]
        client: Option<String>,

        /// The report's title.
        #[arg(long)]
        title: Option<String>,

        /// Your name or company.
        #[arg(long = "by")]
        prepared_by: Option<String>,

        /// How the client can reach you.
        #[arg(long)]
        contact: Option<String>,
    },

    /// Set your agency's branding, which every new project takes for its
    /// reports. Without options, shows it.
    Config {
        /// Your name or your company's, as reports say "prepared by".
        #[arg(long = "by")]
        prepared_by: Option<String>,

        /// How clients can reach you.
        #[arg(long)]
        contact: Option<String>,

        /// Your logo: a PNG, JPEG or SVG file of at most 512 KB. It is
        /// embedded, so the file can move afterwards.
        #[arg(long, value_name = "FILE")]
        logo: Option<PathBuf>,

        /// Show the saved branding (the default without other options).
        #[arg(long)]
        show: bool,

        /// Remove the saved branding.
        #[arg(long, conflicts_with_all = ["prepared_by", "contact", "logo"])]
        clear: bool,
    },

    /// Write a month's notes for the owner report. Without options, shows them.
    Notes {
        project: PathBuf,

        /// Such as 2026-12. This month if absent.
        #[arg(long)]
        month: Option<Month>,

        /// Staff training, such as a phishing drill and how it went.
        #[arg(long)]
        training: Option<String>,

        /// Account reviews, such as removing old staff accounts.
        #[arg(long)]
        accounts: Option<String>,

        /// Backups, such as a test restore.
        #[arg(long)]
        backups: Option<String>,

        /// Something the owner needs to decide.
        #[arg(long)]
        decisions: Option<String>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let nerd = cli.nerd;

    let result = match cli.command {
        Some(Commands::Audit {
            url: target,
            ports,
            network,
            selectors,
            no_subdomains,
            reach,
            report,
            audit_subdomains,
            opts,
        }) => {
            run_audit(
                target,
                ports,
                network,
                selectors,
                (!no_subdomains, reach, audit_subdomains),
                report,
                opts,
                nerd,
            )
            .await
        }
        Some(Commands::Scan { url, opts }) => run_scan(url, opts, nerd).await,
        Some(Commands::Recon {
            domain,
            selectors,
            no_subdomains,
            reach,
            permission,
            destination,
        }) => {
            let request = ReconRequest {
                domain,
                selectors,
                subdomains: !no_subdomains,
                check_takeovers: reach.check_takeovers,
                include_subdomains: reach.include_subdomains,
                lookalikes: reach.check_lookalikes,
                ..ReconRequest::default()
            };
            run_recon(request, reach, permission, destination, nerd).await
        }
        Some(Commands::Network {
            range,
            permission,
            destination,
        }) => run_network(range, permission, destination, nerd).await,
        Some(Commands::Recheck {
            project,
            permission,
            session,
        }) => run_recheck(&project, permission, &session, nerd).await,
        Some(Commands::Report {
            project,
            out,
            format,
            monthly,
            proof,
        }) => {
            let kind = match monthly {
                _ if proof => ReportKind::Proof,
                Some(month) => {
                    ReportKind::Owner(month.unwrap_or_else(|| Month::of(Local::now().date_naive())))
                }
                None if nerd => ReportKind::Full(Style::Technical),
                None => ReportKind::Full(Style::Simple),
            };
            run_report(project, out, format, kind).await
        }
        Some(Commands::Show { project }) => run_show(&project, nerd),
        Some(Commands::Confirm { project, numbers }) => {
            run_status(&project, &numbers, Status::Confirmed)
        }
        Some(Commands::Dismiss { project, numbers }) => {
            run_status(&project, &numbers, Status::Dismissed)
        }
        Some(Commands::Reopen { project, numbers }) => run_status(&project, &numbers, Status::Open),
        Some(Commands::Add {
            project,
            title,
            vector,
            description,
            location,
            detail,
            references,
            cwe,
        }) => {
            let text = caliper_engine::manual::FindingText {
                title,
                description,
                vector: vector.unwrap_or_default(),
                location: location.unwrap_or_default(),
                detail,
                references,
                cwe,
            };
            run_add(&project, &text)
        }
        Some(Commands::Delete { project, numbers }) => run_delete(&project, &numbers),
        Some(Commands::UpdateData {
            wordfence_key,
            from_file,
            kev_from_file,
            eol_from_file,
            stack_from_file,
        }) => {
            let files = (kev_from_file, eol_from_file, stack_from_file);
            run_update_data(wordfence_key, from_file, files).await
        }
        Some(Commands::Set {
            project,
            client,
            title,
            prepared_by,
            contact,
        }) => run_set(&project, client, title, prepared_by, contact),
        Some(Commands::Config {
            prepared_by,
            contact,
            logo,
            show: _,
            clear,
        }) => run_config(prepared_by, contact, logo, clear),
        Some(Commands::Notes {
            project,
            month,
            training,
            accounts,
            backups,
            decisions,
        }) => {
            let month = month.unwrap_or_else(|| Month::of(Local::now().date_naive()));
            let notes = [training, accounts, backups, decisions];
            run_notes(&project, month, notes)
        }
        None => match cli.direct_scan.url {
            Some(url) => {
                if !looks_like_target_shorthand(&url) {
                    Err(format!(
                        "unrecognized command `{url}` (use `caliper --help` for commands, or pass a full URL like `https://example.com`)"
                    ))
                } else {
                    run_scan(url, cli.direct_scan.opts, nerd).await
                }
            }
            None if !cli.direct_scan.opts.is_default() => {
                Err("scan options need the address of a site to scan".to_owned())
            }
            None => {
                overview();
                Ok(())
            }
        },
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            ui::error(&message);
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_audit(
    raw_target: String,
    scan_ports: bool,
    extra_network: Option<String>,
    selectors: Vec<String>,
    (subdomains, mut reach, audit_subdomains): (bool, DomainReach, usize),
    report_out: Option<PathBuf>,
    opts: ScanOptions,
    nerd: bool,
) -> Result<(), String> {
    let url = parse_address(&raw_target).map_err(|error| error.to_string())?;
    let host = url.host_str().unwrap_or_default().to_owned();
    let domain = raw_target.parse::<caliper_core::DomainName>().ok();
    let max = caliper_engine::audit::MAX_AUDITED_SUBDOMAINS;
    if audit_subdomains > max {
        return Err(format!(
            "--audit-subdomains can scan at most {max} subdomains"
        ));
    }
    if audit_subdomains > 0 && domain.is_none() {
        return Err("--audit-subdomains needs a domain name, not an address".to_owned());
    }
    if audit_subdomains > 0 && !subdomains {
        return Err("--audit-subdomains finds subdomains in the public list of certificates, so it can't be used with --no-subdomains".to_owned());
    }
    // Live subdomains are found by visiting them, under the same permission.
    if audit_subdomains > 0 {
        reach.include_subdomains = true;
    }

    let mut network_ranges: Vec<String> = Vec::new();
    if scan_ports {
        let port = url.port_or_known_default().unwrap_or(443);
        let addrs = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|error| format!("could not resolve {host} for port scan: {error}"))?;
        let ip = addrs
            .filter_map(|addr| match addr {
                std::net::SocketAddr::V4(v4) => Some(*v4.ip()),
                std::net::SocketAddr::V6(_) => None,
            })
            .next()
            .ok_or_else(|| format!("{host} has no IPv4 address to port-scan"))?;
        network_ranges.push(ip.to_string());
    }
    if let Some(range) = extra_network
        && !network_ranges.contains(&range)
    {
        network_ranges.push(range);
    }

    let Destination {
        out,
        add,
        client,
        name,
    } = opts.destination;
    let out = out.unwrap_or_else(|| caliper_engine::scan::project_file_name(&url));
    let session = opts.session.credentials()?;

    // The session goes to the site given only, never to subdomains found
    // later, which are other sites.
    let make_site = |site: String, authorized_by: String, add_to_project: bool, signed_in: bool| {
        let credentials = if signed_in { session.clone() } else { None };
        ScanRequest {
            url: site,
            authorized_by,
            auth_ref: opts.permission.auth_ref.clone(),
            client: client.clone(),
            name: name.clone(),
            extra_origins: opts.extra_origins.clone(),
            max_pages: opts.max_pages,
            max_depth: opts.max_depth,
            delay_ms: opts.delay_ms,
            fetch_scripts: !opts.no_scripts,
            probe_files: !opts.no_file_checks,
            wordpress_lookup: !opts.no_wordpress_lookup,
            api_checks: !opts.no_api_checks,
            deep: opts.deep,
            concurrency: opts.concurrency,
            add_to_project,
            credentials,
        }
        .prepare()
        .map(|scan| Job::Website(Box::new(scan)))
    };
    let make_web = |authorized_by: String| make_site(raw_target.clone(), authorized_by, add, true);

    // Validate all stages and destination file before asking for authorization.
    let check_web = make_web("not asked yet".to_owned()).map_err(|error| error.to_string())?;
    check_web.check_file(&out).map_err(|error| match &error {
        ScanError::DifferentAsset { .. } => {
            format!("{error}; if it belongs to the same client, use `--add`")
        }
        _ => error.to_string(),
    })?;
    if let Some(domain) = &domain {
        ReconRequest {
            domain: domain.to_string(),
            selectors: selectors.clone(),
            subdomains,
            check_takeovers: reach.check_takeovers,
            include_subdomains: reach.include_subdomains,
            lookalikes: reach.check_lookalikes,
            authorized_by: "not asked yet".to_owned(),
            auth_ref: opts.permission.auth_ref.clone(),
            client: client.clone(),
            name: name.clone(),
            add_to_project: true,
        }
        .prepare()
        .map_err(|error| error.to_string())?;
    }
    for range in &network_ranges {
        NetworkRequest {
            range: range.clone(),
            authorized_by: "not asked yet".to_owned(),
            auth_ref: opts.permission.auth_ref.clone(),
            client: client.clone(),
            name: name.clone(),
            add_to_project: true,
        }
        .prepare()
        .map_err(|error| error.to_string())?;
    }

    let mut scope_parts = vec![url.to_string()];
    if let Some(domain) = &domain {
        scope_parts.push(format!("domain {}", reach.describe(domain.as_str())));
        if audit_subdomains > 0 {
            scope_parts.push(format!(
                "full website scans of up to {audit_subdomains} live subdomains"
            ));
        }
    }
    for range in &network_ranges {
        scope_parts.push(format!("ports on {range}"));
    }
    let scope_desc = scope_parts.join(", ");
    announce_session(session.as_ref(), &url.origin().ascii_serialization());
    let authorized_by = authorized(opts.permission.authorized_by.as_deref(), &scope_desc)?;

    // 1 & 2. The website crawl and the domain's email and DNS checks ask
    // different servers, so they run side by side. Results are saved
    // website first, then domain, as before.
    let web_job = make_web(authorized_by.clone()).map_err(|error| error.to_string())?;
    let recon_job = match &domain {
        Some(domain) => Some(Job::Domain(
            ReconRequest {
                domain: domain.to_string(),
                selectors,
                subdomains,
                check_takeovers: reach.check_takeovers,
                include_subdomains: reach.include_subdomains,
                lookalikes: reach.check_lookalikes,
                authorized_by: authorized_by.clone(),
                auth_ref: opts.permission.auth_ref.clone(),
                client: client.clone(),
                name: name.clone(),
                add_to_project: true,
            }
            .prepare()
            .map_err(|error| error.to_string())?,
        )),
        None => None,
    };
    let (web_results, recon_results) = match &recon_job {
        Some(recon_job) => {
            let (web, recon) = run_job_pair(&web_job, recon_job, nerd).await?;
            (web?, Some(recon))
        }
        None => (run_job(&web_job, nerd).await?, None),
    };
    let mut final_project = web_job
        .save(&out, web_results)
        .map_err(|error| error.to_string())?;
    if let (Some(recon_job), Some(results)) = (recon_job, recon_results) {
        match results {
            Ok(results) => {
                final_project = recon_job
                    .save(&out, results)
                    .map_err(|error| error.to_string())?;
            }
            Err(error) => ui::warning(&format!("Domain recon skipped: {error}")),
        }
    }

    // Full scans of the live subdomain websites the domain check visited,
    // one after another, added to the same project.
    if audit_subdomains > 0
        && let Some(domain) = &domain
    {
        let recon = final_project
            .domains
            .iter()
            .find(|known| known.name == *domain)
            .and_then(|known| known.scan.as_ref());
        let sites = recon.map_or_else(Vec::new, |scan| {
            caliper_engine::audit::live_subdomain_sites(scan, domain, &host, audit_subdomains)
        });
        if sites.is_empty() {
            ui::warning("No live subdomain websites were found to scan");
        }
        for site in sites {
            let site_job = make_site(site.to_string(), authorized_by.clone(), true, false)
                .map_err(|error| error.to_string())?;
            match run_job(&site_job, nerd).await {
                Ok(results) => {
                    final_project = site_job
                        .save(&out, results)
                        .map_err(|error| error.to_string())?;
                }
                Err(error) if error == "stopped" => return Err(error),
                Err(error) => ui::warning(&format!("Scan of {site} skipped: {error}")),
            }
        }
    }

    // 3. Authorized TCP port & service audit (if --ports or --network was requested)
    for range in network_ranges {
        let net_job = Job::Network(
            NetworkRequest {
                range: range.clone(),
                authorized_by: authorized_by.clone(),
                auth_ref: opts.permission.auth_ref.clone(),
                client: client.clone(),
                name: name.clone(),
                add_to_project: true,
            }
            .prepare()
            .map_err(|error| error.to_string())?,
        );
        match run_job(&net_job, nerd).await {
            Ok(results) => {
                final_project = net_job
                    .save(&out, results)
                    .map_err(|error| error.to_string())?;
            }
            Err(error) if error == "stopped" => return Err(error),
            Err(error) => ui::warning(&format!("Network scan of {range} skipped: {error}")),
        }
    }

    println!();
    show(&final_project, nerd);
    next_steps(&out);

    if let Some(report_path) = report_out {
        let kind = if nerd {
            ReportKind::Full(Style::Technical)
        } else {
            ReportKind::Full(Style::Simple)
        };
        run_report(out, report_path, None, kind).await?;
    }
    Ok(())
}

async fn run_scan(url: String, opts: ScanOptions, nerd: bool) -> Result<(), String> {
    let Destination {
        out,
        add,
        client,
        name,
    } = opts.destination;
    let target = parse_address(&url).map_err(|error| error.to_string())?;
    let session = opts.session.credentials()?;
    let build = |authorized_by| {
        let scan = ScanRequest {
            url: url.clone(),
            authorized_by,
            auth_ref: opts.permission.auth_ref.clone(),
            client: client.clone(),
            name: name.clone(),
            extra_origins: opts.extra_origins.clone(),
            max_pages: opts.max_pages,
            max_depth: opts.max_depth,
            delay_ms: opts.delay_ms,
            fetch_scripts: !opts.no_scripts,
            probe_files: !opts.no_file_checks,
            wordpress_lookup: !opts.no_wordpress_lookup,
            api_checks: !opts.no_api_checks,
            deep: opts.deep,
            concurrency: opts.concurrency,
            add_to_project: add,
            credentials: session.clone(),
        }
        .prepare()?;
        Ok(Job::Website(Box::new(scan)))
    };
    let asked = opts.permission.authorized_by.as_deref();
    announce_session(session.as_ref(), &target.origin().ascii_serialization());
    run_new(build, target.as_str(), asked, out, nerd).await
}

async fn run_recon(
    request: ReconRequest,
    reach: DomainReach,
    permission: Permission,
    destination: Destination,
    nerd: bool,
) -> Result<(), String> {
    let name = reach.describe(request.domain.trim());
    let build = |authorized_by| {
        let request = ReconRequest {
            authorized_by,
            auth_ref: permission.auth_ref.clone(),
            client: destination.client.clone(),
            name: destination.name.clone(),
            add_to_project: destination.add,
            ..request.clone()
        };
        request.prepare().map(Job::Domain)
    };
    let asked = permission.authorized_by.as_deref();
    run_new(build, &name, asked, destination.out, nerd).await
}

async fn run_network(
    range: String,
    permission: Permission,
    destination: Destination,
    nerd: bool,
) -> Result<(), String> {
    let build = |authorized_by| {
        let request = NetworkRequest {
            range: range.clone(),
            authorized_by,
            auth_ref: permission.auth_ref.clone(),
            client: destination.client.clone(),
            name: destination.name.clone(),
            add_to_project: destination.add,
        };
        request.prepare().map(Job::Network)
    };
    let asked = permission.authorized_by.as_deref();
    run_new(build, &range, asked, destination.out.clone(), nerd).await
}

/// Runs a scan whose results go in a new project, or in one for its target.
///
/// `build` is first called with a placeholder, so that mistakes are reported
/// before anyone is asked for authorization.
async fn run_new(
    build: impl Fn(String) -> Result<Job, ScanError>,
    target: &str,
    authorized_by: Option<&str>,
    out: Option<PathBuf>,
    nerd: bool,
) -> Result<(), String> {
    let check = build("not asked yet".to_owned()).map_err(|error| error.to_string())?;
    let out = out.or_else(|| check.default_file()).ok_or(
        "choose a project file with `--out`; many offices use the same addresses, so it can't be named after them",
    )?;
    check.check_file(&out).map_err(|error| match &error {
        ScanError::DifferentAsset { .. } => {
            format!("{error}; if it belongs to the same client, use `--add`")
        }
        _ => error.to_string(),
    })?;

    let authorized_by = authorized(authorized_by, target)?;
    let job = build(authorized_by).map_err(|error| error.to_string())?;
    let results = run_job(&job, nerd).await?;
    let project = job.save(&out, results).map_err(|error| error.to_string())?;
    println!();
    show(&project, nerd);
    next_steps(&out);
    Ok(())
}

async fn run_recheck(
    path: &Path,
    permission: Permission,
    session: &Session,
    nerd: bool,
) -> Result<(), String> {
    let credentials = session.credentials()?;
    let load = || {
        AssessmentProject::load(path)
            .map_err(|error| format!("failed to load {}: {error}", path.display()))
    };
    let before = load()?;
    let request = |authorized_by| RecheckRequest {
        authorized_by,
        auth_ref: permission.auth_ref.clone(),
        credentials: credentials.clone(),
    };
    // Reports that there is nothing to do before asking for authorization.
    let check = request("not asked yet".to_owned()).prepare(&before);
    let target = check.map_err(|error| error.to_string())?;
    let target = Job::Recheck(target).target();
    if credentials.is_some() {
        ui::warning(
            "Rechecking signed in: the session is sent only to the sites' own HTTPS addresses and is not saved",
        );
    }
    let authorized_by = authorized(permission.authorized_by.as_deref(), &target)?;
    let job = request(authorized_by)
        .prepare(&before)
        .map_err(|error| error.to_string())?;
    let job = Job::Recheck(job);

    let results = run_job(&job, nerd).await?;
    for warning in &results.warnings {
        ui::warning(&format!("Not checked: {warning}"));
    }
    let after = job.save(path, results).map_err(|error| error.to_string())?;

    for old in &before.findings {
        let Some(new) = after.findings.iter().find(|new| new.id == old.id) else {
            continue;
        };
        if old.presence != Presence::Gone && new.presence == Presence::Gone {
            let title =
                caliper_core::advice::plain(new).map_or(new.title.as_str(), |plain| plain.title);
            ui::success(&format!("Fixed: {title}"));
        }
    }
    let open = after.findings.iter().filter(|finding| {
        finding.presence != Presence::Gone && finding.status != Status::Dismissed
    });
    println!(
        "{} still open. See them with `caliper show {}`",
        open.count(),
        quoted(path)
    );
    Ok(())
}

async fn run_job(job: &Job, nerd: bool) -> Result<Results, String> {
    let target = job.target();
    let spinner = ui::Spinner::start(&format!("Scanning {target}"));
    let mut counts = Counts::default();
    let mut on_progress = |event| show_progress(&spinner, &mut counts, &target, event, nerd);
    let results = tokio::select! {
        results = job.run(&mut on_progress) => Some(results),
        _ = tokio::signal::ctrl_c() => None,
    };
    let elapsed = spinner.elapsed();
    spinner.finish();
    let Some(results) = results else {
        return Err("stopped".to_owned());
    };
    let results = results.map_err(describe_scan_error)?;
    ui::success(&format!(
        "Scanned {target} in {:.1}s{}",
        elapsed.as_secs_f64(),
        counts.describe()
    ));
    Ok(results)
}

/// Runs two jobs side by side under one spinner. The outer error is only
/// "stopped"; each job's own result is given back for the caller to judge.
async fn run_job_pair(
    first: &Job,
    second: &Job,
    nerd: bool,
) -> Result<(Result<Results, String>, Result<Results, String>), String> {
    let (first_target, second_target) = (first.target(), second.target());
    let target = format!("{first_target} and {second_target}");
    let spinner = ui::Spinner::start(&format!("Scanning {target}"));
    let mut counts = Counts::default();
    let mut on_progress = |event| show_progress(&spinner, &mut counts, &target, event, nerd);
    let results = tokio::select! {
        results = Job::run_pair(first, second, &mut on_progress) => Some(results),
        _ = tokio::signal::ctrl_c() => None,
    };
    let elapsed = spinner.elapsed();
    spinner.finish();
    let Some((first, second)) = results else {
        return Err("stopped".to_owned());
    };
    let (first, second) = (
        first.map_err(describe_scan_error),
        second.map_err(describe_scan_error),
    );
    // Only what succeeded is called scanned; the caller reports a failure.
    if let Some(scanned) = succeeded(&first_target, &second_target, first.is_ok(), second.is_ok()) {
        // The counts are the first job's pages, so they mean nothing if it failed.
        let counts = if first.is_ok() {
            counts.describe()
        } else {
            String::new()
        };
        ui::success(&format!(
            "Scanned {scanned} in {:.1}s{counts}",
            elapsed.as_secs_f64(),
        ));
    }
    Ok((first, second))
}

/// What to call scanned after two jobs ran side by side, given which
/// succeeded. `None` if neither did.
fn succeeded(first: &str, second: &str, first_ok: bool, second_ok: bool) -> Option<String> {
    match (first_ok, second_ok) {
        (true, true) => Some(format!("{first} and {second}")),
        (true, false) => Some(first.to_owned()),
        (false, true) => Some(second.to_owned()),
        (false, false) => None,
    }
}

fn describe_scan_error(error: ScanError) -> String {
    match &error {
        ScanError::RedirectedOutOfScope { destination } => format!(
            "{error} with `--allow-origin {}`",
            destination.origin().ascii_serialization()
        ),
        _ => error.to_string(),
    }
}

/// What a scan has looked at so far.
#[derive(Default)]
struct Counts {
    pages: usize,
    scripts: usize,
    addresses: usize,
    devices: usize,
}

impl Counts {
    fn describe(&self) -> String {
        let mut parts = Vec::new();
        if self.pages > 0 {
            parts.push(plural(self.pages, "page", "pages"));
        }
        if self.scripts > 0 {
            parts.push(plural(self.scripts, "script", "scripts"));
        }
        if self.addresses > 0 {
            parts.push(plural(self.addresses, "address", "addresses"));
            parts.push(plural(self.devices, "device", "devices"));
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!(" · {}", parts.join(", "))
        }
    }
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// Updates the spinner, and in Nerd Mode prints a line for each request.
fn show_progress(
    spinner: &ui::Spinner,
    counts: &mut Counts,
    target: &str,
    event: JobProgress,
    nerd: bool,
) {
    match event {
        JobProgress::Crawl(CrawlProgress::PageFetched {
            url,
            status,
            pages_crawled,
            max_pages,
        }) => {
            counts.pages = pages_crawled;
            if nerd {
                spinner.println(&format!("  {status} {url}"));
            }
            spinner.update(&format!(
                "Scanning {target} · {pages_crawled} of up to {max_pages} pages"
            ));
        }
        JobProgress::Crawl(CrawlProgress::ScriptFetched {
            url,
            scripts_fetched,
        }) => {
            counts.scripts = scripts_fetched;
            if nerd {
                spinner.println(&format!("  script {url}"));
            }
            spinner.update(&format!(
                "Scanning {target} · {} · {}",
                plural(counts.pages, "page", "pages"),
                plural(scripts_fetched, "script", "scripts")
            ));
        }
        JobProgress::Crawl(CrawlProgress::RequestError { url, message, .. }) => {
            if nerd {
                spinner.println(&format!("  failed {url}: {message}"));
            }
        }
        // The summary lists these.
        JobProgress::Crawl(CrawlProgress::CoverageWarning { .. }) => {}
        JobProgress::Crawl(CrawlProgress::Step(step)) => {
            spinner.update(&format!("Scanning {target} · {}", step.to_lowercase()));
        }
        JobProgress::Network(progress) => {
            counts.addresses = progress.addresses_done;
            counts.devices = progress.devices;
            if progress.addresses == 1 && progress.ports_total > 0 {
                spinner.update(&format!(
                    "Scanning {target} · {} of {} ports",
                    progress.ports_done, progress.ports_total
                ));
            } else if progress.addresses_done == 0 && progress.ports_done > 0 {
                spinner.update(&format!(
                    "Scanning {target} · 0 of {} addresses · {} ports checked",
                    progress.addresses, progress.ports_done
                ));
            } else {
                spinner.update(&format!(
                    "Scanning {target} · {} of {} addresses · {}",
                    progress.addresses_done,
                    progress.addresses,
                    plural(progress.devices, "device", "devices")
                ));
            }
        }
        JobProgress::Step(step) => spinner.update(&step),
    }
}

/// Prints a project and its findings.
fn show(project: &AssessmentProject, nerd: bool) {
    let text = print::summary(project, nerd, ui::Paint::auto(), ui::width());
    anstream::print!("{text}");
    let versions_found = project.websites.iter().any(|website| {
        let software = website.scan.iter().flat_map(|scan| &scan.software);
        software.into_iter().any(|item| item.version.is_some())
    });
    let has_cves = project
        .findings
        .iter()
        .any(|finding| finding.presence != Presence::Gone && !finding.cves().is_empty());
    if has_cves && caliper_engine::kev_data::status().is_none() {
        println!();
        ui::warning(
            "Some findings name CVEs, but they weren't checked against CISA's list of \
             vulnerabilities exploited in real attacks, as it isn't installed. Run \
             `caliper update-data`, then `caliper recheck`.",
        );
    }
    if versions_found && caliper_engine::wordpress_data::status().is_none() {
        println!();
        ui::warning(
            "WordPress versions were found, but they weren't checked for published \
             vulnerabilities, as that data isn't installed. Run `caliper update-data`, then \
             `caliper recheck`.",
        );
    }
}

fn quoted(path: &Path) -> String {
    let text = path.display().to_string();
    if text.contains(' ') {
        format!("\"{text}\"")
    } else {
        text
    }
}

fn next_steps(path: &Path) {
    let paint = ui::Paint::auto();
    let file = quoted(path);
    println!();
    anstream::println!("{} {}", paint.paint(ui::DIM, "Saved to"), file);
    anstream::println!("{}", paint.paint(ui::DIM, "Next:"));
    let steps = [
        (
            format!("caliper dismiss {file} <numbers>"),
            "leave false alarms out of reports",
        ),
        (
            format!("caliper report {file} -o report.pdf"),
            "export the report",
        ),
        (
            format!("caliper recheck {file}"),
            "confirm fixes later, in seconds",
        ),
    ];
    let term_width = ui::width();
    let width = steps
        .iter()
        .map(|(command, _)| command.len())
        .max()
        .unwrap_or(0);
    let max_meaning = steps
        .iter()
        .map(|(_, meaning)| meaning.len())
        .max()
        .unwrap_or(0);
    let fits_one_line = 2 + width + 2 + max_meaning <= term_width;
    for (command, meaning) in steps {
        if fits_one_line {
            let command = format!("{command:<width$}");
            anstream::println!(
                "  {}  {}",
                paint.paint(ui::CYAN, &command),
                paint.paint(ui::DIM, meaning)
            );
        } else {
            anstream::println!("  {}", paint.paint(ui::CYAN, &command));
            anstream::println!("    {}", paint.paint(ui::DIM, meaning));
        }
    }
}

/// What `caliper` prints on its own.
fn overview() {
    let paint = ui::Paint::auto();
    let term_width = ui::width();
    let col = 28;
    let desc_width = term_width.saturating_sub(2 + col).max(30);
    let heading = |text: &str| paint.paint(ui::BOLD, text);
    let command = |name: &str, meaning: &str| {
        anstream::println!(
            "  {}{}",
            paint.paint(ui::CYAN, &format!("{name:<col$}")),
            ui::wrap(meaning, desc_width, 2 + col)
        );
    };
    anstream::println!(
        "{} {}\nSecurity checks for websites, email domains and office networks.\n",
        heading("caliper"),
        env!("CARGO_PKG_VERSION")
    );
    anstream::println!(
        "{} caliper <url>  or  caliper <command> [options]\n",
        heading("Usage:")
    );
    anstream::println!("{}", heading("Scan"));
    command(
        "audit <target>",
        "Full audit: website (up to 50 pages), email/DNS, plus --ports",
    );
    command(
        "<url>",
        "Scan a website, such as caliper https://example.com",
    );
    command(
        "recon <domain>",
        "Check email protection and DNS, from public sources only",
    );
    command(
        "network <range> -o <file>",
        "List the devices and services on a network",
    );
    command("recheck <project>", "Check only the open findings again");
    command(
        "update-data",
        "Install CISA's list of exploited vulnerabilities, and WordPress data (free Wordfence key)",
    );
    anstream::println!("\n{}", heading("Review"));
    command("show <project>", "List the findings, numbered");
    command("confirm <project> <n>...", "Mark findings as real");
    command(
        "dismiss <project> <n>...",
        "Mark false alarms, which reports leave out",
    );
    command(
        "add <project> --title ...",
        "Add a finding you verified by hand",
    );
    command(
        "set <project>",
        "Set the client, title, your name and contact",
    );
    command(
        "notes <project>",
        "Write this month's notes for the owner report",
    );
    command(
        "config --by ... --logo ...",
        "Set your branding for every new project",
    );
    anstream::println!("\n{}", heading("Report"));
    command("report <project> -o <file>", "Export a PDF or HTML report");
    command("  --nerd", "the technical report");
    command("  --monthly", "this month's one page for the owner");
    command("  --proof", "the verification certificate after fixes");
    anstream::println!("\n{}", heading("Options"));
    command("--nerd", "Show every technical detail");
    command(
        "-h, --help",
        "Help for any command, such as caliper scan --help",
    );
    anstream::println!(
        "\n{}",
        paint.paint(
            ui::YELLOW,
            "Only scan what you own or have written permission to test."
        )
    );
}

#[derive(Debug, Clone, Copy)]
enum ReportKind {
    Full(Style),
    Owner(Month),
    Proof,
}

async fn run_report(
    project_path: PathBuf,
    out: PathBuf,
    format: Option<ReportFormat>,
    kind: ReportKind,
) -> Result<(), String> {
    if is_same_file(&project_path, &out) {
        return Err(format!(
            "refusing to overwrite project file {} with a report; choose a different --out path",
            project_path.display()
        ));
    }

    let format = match format {
        Some(f) => f,
        None => infer_report_format(&out)?,
    };
    let project = AssessmentProject::load(&project_path)
        .map_err(|e| format!("failed to load {}: {e}", project_path.display()))?;

    let spinner = ui::Spinner::start(&format!("Writing {}", out.display()));
    let written = tokio::select! {
        written = write_report(&project, &out, format, kind) => Some(written),
        _ = tokio::signal::ctrl_c() => None,
    };
    spinner.finish();
    let Some(written) = written else {
        return Err("stopped".to_owned());
    };
    written?;
    ui::success(&format!("Wrote {}", out.display()));
    if matches!(kind, ReportKind::Proof) {
        println!(
            "  Verification digest (SHA-256): {}",
            caliper_reporter::proof_digest(&project)
        );
    }
    Ok(())
}

async fn write_report(
    project: &AssessmentProject,
    out: &Path,
    format: ReportFormat,
    kind: ReportKind,
) -> Result<(), String> {
    let now = Utc::now();
    let html = || match kind {
        ReportKind::Full(style) => caliper_reporter::render_html(project, now, style),
        ReportKind::Owner(month) => caliper_reporter::render_owner(project, month, now),
        ReportKind::Proof => caliper_reporter::render_proof(project, now),
    };
    match format {
        ReportFormat::Html => {
            let html = html();
            write_atomically(out, html.as_bytes())
                .map_err(|e| format!("failed to write {}: {e}", out.display()))?;
        }
        ReportFormat::Sarif => {
            let sarif = caliper_reporter::render_sarif(project);
            write_atomically(out, sarif.as_bytes())
                .map_err(|e| format!("failed to write {}: {e}", out.display()))?;
        }
        ReportFormat::Pdf => {
            let html = html();
            let pdf_out = out.to_owned();
            tokio::task::spawn_blocking(move || caliper_reporter::export_pdf(&html, &pdf_out))
                .await
                .map_err(|e| format!("PDF export task failed: {e}"))?
                .map_err(|e| e.to_string())?;
        }
    }

    Ok(())
}

fn is_same_file(a: &Path, b: &Path) -> bool {
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b)) {
        return ca == cb;
    }
    a == b
}

fn infer_report_format(path: &Path) -> Result<ReportFormat, String> {
    let lower_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    if lower_name.ends_with(".pdf") {
        Ok(ReportFormat::Pdf)
    } else if lower_name.ends_with(".sarif") || lower_name.ends_with(".sarif.json") {
        Ok(ReportFormat::Sarif)
    } else if lower_name.ends_with(".html") || lower_name.ends_with(".htm") {
        Ok(ReportFormat::Html)
    } else {
        Err(format!(
            "cannot infer report format from `{}`; use `.html`, `.pdf`, or `.sarif` (or pass `--format`)",
            path.display()
        ))
    }
}

fn looks_like_target_shorthand(raw: &str) -> bool {
    let s = raw.trim();
    s.contains("://") || s.contains('.') || s.contains(':') || s.eq_ignore_ascii_case("localhost")
}

/// The name of whoever authorized the scan, asking for it if necessary.
fn authorized(given: Option<&str>, target: &str) -> Result<String, String> {
    if let Some(name) = given.map(str::trim).filter(|name| !name.is_empty()) {
        return Ok(name.to_owned());
    }
    if !ui::is_interactive() {
        return Err("say who authorized the scan with `--authorized-by NAME`".to_owned());
    }
    ui::warning("Only scan what you own or have written permission to test.");
    let question = format!("Who authorized this scan of {}?", ui::clean(target));
    ui::ask(&question)
        .ok_or_else(|| "stopped: a scan needs the name of whoever authorized it".to_owned())
}

fn load(path: &Path) -> Result<AssessmentProject, String> {
    AssessmentProject::load(path)
        .map_err(|error| format!("could not open {}: {error}", path.display()))
}

fn save(project: &AssessmentProject, path: &Path) -> Result<(), String> {
    project
        .save(path)
        .map(drop)
        .map_err(|error| format!("could not save {}: {error}", path.display()))
}

fn run_show(path: &Path, nerd: bool) -> Result<(), String> {
    show(&load(path)?, nerd);
    Ok(())
}

/// Sets the review status of findings, by their numbers in `caliper show`.
fn run_status(path: &Path, numbers: &[usize], status: Status) -> Result<(), String> {
    let mut project = load(path)?;
    let listed: Vec<String> = print::numbered(&project)
        .iter()
        .map(|finding| finding.id.clone())
        .collect();
    let mut changed = Vec::new();
    for &number in numbers {
        let id = number
            .checked_sub(1)
            .and_then(|index| listed.get(index))
            .ok_or_else(|| {
                format!(
                    "there is no finding {number}; see `caliper show {}`",
                    quoted(path)
                )
            })?;
        let finding = project
            .findings
            .iter_mut()
            .find(|finding| finding.id == *id)
            .expect("listed");
        finding.status = status;
        let title = caliper_core::advice::plain(finding)
            .map_or(finding.title.clone(), |plain| plain.title.to_owned());
        changed.push((number, title));
    }
    save(&project, path)?;
    let verb = match status {
        Status::Confirmed => "Confirmed",
        Status::Dismissed => "Dismissed",
        Status::Open => "Reopened",
    };
    for (number, title) in changed {
        ui::success(&format!("{verb} {number}: {title}"));
    }
    Ok(())
}

fn run_add(path: &Path, text: &caliper_engine::manual::FindingText) -> Result<(), String> {
    let mut project = load(path)?;
    let id = caliper_engine::manual::add(&mut project, text).map_err(|error| error.to_string())?;
    save(&project, path)?;
    let number = print::numbered(&project)
        .iter()
        .position(|finding| finding.id == id)
        .map_or(0, |index| index + 1);
    let finding = project.findings.iter().find(|finding| finding.id == id);
    let score = finding.map_or(String::new(), |finding| match finding.cvss {
        Some(_) => format!(", {} {}", finding.severity(), finding.score()),
        None => ", informational".to_owned(),
    });
    ui::success(&format!("Added {number}: {}{score}", text.title.trim()));
    Ok(())
}

fn run_delete(path: &Path, numbers: &[usize]) -> Result<(), String> {
    let mut project = load(path)?;
    let listed: Vec<String> = print::numbered(&project)
        .iter()
        .map(|finding| finding.id.clone())
        .collect();
    let mut ids = Vec::new();
    for &number in numbers {
        let id = number
            .checked_sub(1)
            .and_then(|index| listed.get(index))
            .ok_or_else(|| {
                format!(
                    "there is no finding {number}; see `caliper show {}`",
                    quoted(path)
                )
            })?;
        ids.push((number, id.clone()));
    }
    let mut deleted = Vec::new();
    for (number, id) in ids {
        let finding = caliper_engine::manual::remove(&mut project, &id)
            .map_err(|error| format!("finding {number}: {error}"))?;
        deleted.push((number, finding.title));
    }
    save(&project, path)?;
    for (number, title) in deleted {
        ui::success(&format!("Deleted {number}: {title}"));
    }
    Ok(())
}

/// Installs CISA's catalog of exploited vulnerabilities, which needs no key,
/// and WordPress vulnerability data if a Wordfence key or file is given.
async fn run_update_data(
    key: Option<String>,
    file: Option<PathBuf>,
    (kev_file, eol_file, stack_file): (Option<PathBuf>, Option<PathBuf>, Option<PathBuf>),
) -> Result<(), String> {
    use caliper_engine::{kev_data, stack_data, wordpress_data};
    let mut failures = Vec::new();

    // Release dates and server vulnerabilities, both public and keyless.
    let eol = match eol_file {
        Some(file) => stack_data::import_eol(&file),
        None => {
            let spinner =
                ui::Spinner::start("Downloading release support dates from endoflife.date");
            let installed = tokio::select! {
                installed = stack_data::download_eol() => Some(installed),
                _ = tokio::signal::ctrl_c() => None,
            };
            spinner.finish();
            installed.ok_or("stopped")?
        }
    };
    match eol {
        Ok(installed) => {
            ui::success(&format!(
                "Installed support dates for {} release series of {} products",
                installed.entries, installed.products
            ));
            if !installed.missing.is_empty() {
                println!(
                    "Not available, so the built-in dates are used for: {}",
                    installed.missing.join(", ")
                );
            }
            println!("Saved to {}", installed.path.display());
        }
        Err(error) => failures.push(format!("release dates: {error}")),
    }
    let stack = match stack_file {
        Some(file) => stack_data::import_stack(&file),
        None => {
            let spinner =
                ui::Spinner::start("Downloading server software vulnerabilities from OSV");
            let installed = tokio::select! {
                installed = stack_data::download_stack() => Some(installed),
                _ = tokio::signal::ctrl_c() => None,
            };
            spinner.finish();
            installed.ok_or("stopped")?
        }
    };
    match stack {
        Ok(installed) => {
            ui::success(&format!(
                "Installed {} vulnerabilities in {} server products and frameworks",
                installed.entries, installed.products
            ));
            if !installed.missing.is_empty() {
                println!("Not available: {}", installed.missing.join(", "));
            }
            println!("Saved to {}", installed.path.display());
        }
        Err(error) => failures.push(format!("server vulnerabilities: {error}")),
    }

    let kev = match kev_file {
        Some(file) => kev_data::import(&file),
        None => {
            let spinner =
                ui::Spinner::start("Downloading CISA's list of exploited vulnerabilities");
            let installed = tokio::select! {
                installed = kev_data::download() => Some(installed),
                _ = tokio::signal::ctrl_c() => None,
            };
            spinner.finish();
            installed.ok_or("stopped")?
        }
    };
    match kev {
        Ok(installed) => {
            ui::success(&format!(
                "Installed CISA's list of {} vulnerabilities exploited in real attacks{}",
                installed.vulnerabilities,
                installed
                    .version
                    .map(|version| format!(" (version {version})"))
                    .unwrap_or_default()
            ));
            println!("Saved to {}", installed.path.display());
        }
        Err(error) => failures.push(format!("CISA's list: {error}")),
    }

    let wordpress = match (file, key) {
        (Some(file), _) => Some(wordpress_data::import(&file)),
        (None, Some(key)) => {
            let spinner = ui::Spinner::start("Downloading vulnerability data from Wordfence");
            let installed = tokio::select! {
                installed = wordpress_data::download(&key) => Some(installed),
                _ = tokio::signal::ctrl_c() => None,
            };
            spinner.finish();
            Some(installed.ok_or("stopped")?)
        }
        (None, None) => {
            println!(
                "WordPress data wasn't updated. To check WordPress plugins and themes, give your \
                 free Wordfence Intelligence API key with `--wordfence-key KEY` or the \
                 WORDFENCE_API_KEY variable."
            );
            None
        }
    };
    match wordpress {
        Some(Ok(installed)) => {
            ui::success(&format!(
                "Installed {} vulnerabilities in {} plugins, themes and WordPress versions",
                installed.advisories, installed.software
            ));
            println!("Saved to {}", installed.path.display());
        }
        Some(Err(error)) => failures.push(format!("WordPress data: {error}")),
        None => {}
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

/// Saves or shows the agency's branding.
fn run_config(
    prepared_by: Option<String>,
    contact: Option<String>,
    logo: Option<PathBuf>,
    clear: bool,
) -> Result<(), String> {
    use caliper_engine::profile::{self, Profile};
    let file = profile::path();
    if clear {
        if Profile::clear(&file)? {
            ui::success("Removed the saved branding");
        } else {
            ui::success("There was no saved branding");
        }
        return Ok(());
    }
    let mut saved = Profile::load_from(&file)?.unwrap_or_default();
    if prepared_by.is_some() || contact.is_some() || logo.is_some() {
        if let Some(prepared_by) = prepared_by {
            saved.prepared_by = prepared_by.trim().to_owned();
        }
        if let Some(contact) = contact {
            saved.contact = contact.trim().to_owned();
        }
        if let Some(logo) = logo {
            saved.logo = Some(profile::logo_from_file(&logo)?);
        }
        saved.save_to(&file)?;
        ui::success("Saved. New projects will use this branding.");
    }
    let paint = ui::Paint::auto();
    let logo = saved.logo.as_deref().map(|logo| {
        let kind = logo
            .strip_prefix("data:image/")
            .and_then(|rest| rest.split(';').next())
            .unwrap_or("image")
            .replace("svg+xml", "SVG")
            .to_ascii_uppercase();
        let size = caliper_reporter::logo_size(logo).unwrap_or(0);
        format!("{kind}, {} KB", size.div_ceil(1024))
    });
    for (label, value) in [
        (
            "by",
            Some(saved.prepared_by.clone()).filter(|v| !v.is_empty()),
        ),
        (
            "contact",
            Some(saved.contact.clone()).filter(|v| !v.is_empty()),
        ),
        ("logo", logo),
    ] {
        let value = match value {
            Some(value) => ui::clean(&value),
            None => paint.paint(ui::DIM, "not set"),
        };
        anstream::println!(
            "  {}  {value}",
            paint.paint(ui::DIM, &format!("{label:<8}"))
        );
    }
    anstream::println!(
        "  {}  {}",
        paint.paint(ui::DIM, &format!("{:<8}", "file")),
        paint.paint(ui::DIM, &file.display().to_string())
    );
    Ok(())
}

fn run_set(
    path: &Path,
    client: Option<String>,
    title: Option<String>,
    prepared_by: Option<String>,
    contact: Option<String>,
) -> Result<(), String> {
    let mut project = load(path)?;
    let changing =
        client.is_some() || title.is_some() || prepared_by.is_some() || contact.is_some();
    if changing {
        if let Some(client) = client {
            project.client = client;
        }
        if let Some(title) = title {
            project.name = title;
        }
        if let Some(prepared_by) = prepared_by {
            project.report.prepared_by = prepared_by;
        }
        if let Some(contact) = contact {
            project.report.contact = contact;
        }
        save(&project, path)?;
        ui::success("Saved");
    }
    let paint = ui::Paint::auto();
    for (label, value) in [
        ("client", &project.client),
        ("title", &project.name),
        ("by", &project.report.prepared_by),
        ("contact", &project.report.contact),
    ] {
        let value = if value.is_empty() {
            paint.paint(ui::DIM, "not set")
        } else {
            ui::clean(value)
        };
        anstream::println!(
            "  {}  {value}",
            paint.paint(ui::DIM, &format!("{label:<8}"))
        );
    }
    Ok(())
}

/// So that the monthly report fits on one page.
const MAX_NOTE: usize = 200;

fn run_notes(path: &Path, month: Month, changes: [Option<String>; 4]) -> Result<(), String> {
    let mut project = load(path)?;
    let mut notes = project.months.get(&month).cloned().unwrap_or_default();
    let changing = changes.iter().any(Option::is_some);
    let MonthlyNotes {
        training,
        accounts,
        backups,
        decisions,
    } = &mut notes;
    for (note, change) in [training, accounts, backups, decisions]
        .into_iter()
        .zip(changes)
    {
        if let Some(text) = change {
            if text.chars().count() > MAX_NOTE {
                return Err(format!(
                    "each note can be at most {MAX_NOTE} characters, so the report fits on one page"
                ));
            }
            *note = text;
        }
    }
    if changing {
        project.months.insert(month, notes.clone());
        save(&project, path)?;
        ui::success(&format!("Saved the notes for {}", month.describe()));
    }
    let paint = ui::Paint::auto();
    anstream::println!("{}", paint.paint(ui::BOLD, &month.describe()));
    for (label, value) in [
        ("training", &notes.training),
        ("accounts", &notes.accounts),
        ("backups", &notes.backups),
        ("decisions", &notes.decisions),
    ] {
        let value = if value.is_empty() {
            paint.paint(ui::DIM, "nothing recorded")
        } else {
            ui::clean(value)
        };
        anstream::println!(
            "  {}  {value}",
            paint.paint(ui::DIM, &format!("{label:<10}"))
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::{Authorization, ScanTarget};
    use caliper_engine::scan::project_file_name;
    use url::Url;

    #[test]
    fn running_without_arguments_shows_the_overview() {
        let cli = Cli::try_parse_from(["caliper"]).unwrap();
        assert!(cli.command.is_none() && cli.direct_scan.url.is_none());
        assert!(Cli::try_parse_from(["caliper", "--nerd"]).unwrap().nerd);
        // These would otherwise be ignored.
        for ignored in [
            &["--max-pages", "5"][..],
            &["--authorized-by", "x"],
            &["--add"],
        ] {
            let command = ["caliper"].iter().chain(ignored);
            let unused = Cli::try_parse_from(command).map(|cli| cli.direct_scan.opts.is_default());
            assert!(!unused.unwrap_or(false), "{ignored:?}");
        }
        assert!(Cli::try_parse_from(["caliper", "example.com", "--no-open"]).is_err());
        assert!(Cli::try_parse_from(["caliper", "example.com", "--max-pages", "5"]).is_ok());
        assert!(
            Cli::try_parse_from(["caliper", "scan", "example.com", "--max-pages", "5"]).is_ok()
        );
    }

    #[test]
    fn nerd_mode_works_with_every_command() {
        for command in [
            &["audit", "example.com", "--ports", "--max-pages", "50"][..],
            &["scan", "example.com"][..],
            &["example.com"],
            &["recon", "example.com", "--selector", "a", "--no-subdomains"],
            &["network", "192.168.1.0/24", "--out", "x"],
            &["recheck", "x"],
            &["inspect", "x"],
            &["report", "x", "--out", "y.pdf"],
        ] {
            let command = ["caliper"].iter().chain(command).chain(&["--nerd"]);
            assert!(Cli::try_parse_from(command).unwrap().nerd);
        }
    }

    #[test]
    fn a_failed_part_of_an_audit_is_never_called_scanned() {
        let pair = |a, b| succeeded("https://example.com/", "example.com", a, b);
        assert_eq!(
            pair(true, true).unwrap(),
            "https://example.com/ and example.com"
        );
        assert_eq!(
            pair(false, true).unwrap(),
            "example.com",
            "the website failed"
        );
        assert_eq!(pair(true, false).unwrap(), "https://example.com/");
        assert_eq!(pair(false, false), None);
    }

    #[test]
    fn subdomain_audits_take_a_count() {
        let parsed =
            Cli::try_parse_from(["caliper", "audit", "example.com", "--audit-subdomains", "3"]);
        assert!(matches!(
            parsed.unwrap().command,
            Some(Commands::Audit {
                audit_subdomains: 3,
                ..
            })
        ));
        let plain = Cli::try_parse_from(["caliper", "audit", "example.com"]).unwrap();
        assert!(matches!(
            plain.command,
            Some(Commands::Audit {
                audit_subdomains: 0,
                ..
            })
        ));
    }

    #[test]
    fn the_monthly_report_takes_an_optional_month() {
        let monthly = |arguments: &[&str]| {
            let command = ["caliper", "report", "x", "--out", "y.pdf"];
            let cli = Cli::try_parse_from(command.iter().chain(arguments)).ok()?;
            match cli.command {
                Some(Commands::Report { monthly, .. }) => monthly,
                _ => None,
            }
        };
        assert_eq!(monthly(&["--monthly"]), Some(None));
        let proof = Cli::try_parse_from(["caliper", "report", "x", "--proof", "-o", "proof.pdf"]);
        assert!(matches!(
            proof.unwrap().command,
            Some(Commands::Report { proof: true, .. })
        ));
        let both = [
            "caliper",
            "report",
            "x",
            "--proof",
            "--monthly",
            "-o",
            "a.pdf",
        ];
        assert!(Cli::try_parse_from(both).is_err());
        let december = "2026-12".parse().unwrap();
        assert_eq!(monthly(&["--monthly", "2026-12"]), Some(Some(december)));
        for bad in [&["--monthly", "december"][..], &["--monthly", "--nerd"]] {
            assert_eq!(monthly(bad), None);
        }
    }

    #[test]
    fn a_session_is_taken_from_flags_or_the_environment_and_never_shown() {
        let cli = Cli::try_parse_from([
            "caliper",
            "scan",
            "https://app.example.com",
            "--auth-header",
            "Authorization: Bearer flag-token-123456",
            "--cookie",
            "sid=flag-cookie-654321",
        ])
        .unwrap();
        let shown = format!("{cli:?}");
        assert!(
            !shown.contains("flag-token") && !shown.contains("flag-cookie"),
            "{shown}"
        );
        let Some(Commands::Scan { opts, .. }) = cli.command else {
            panic!("a scan");
        };
        assert!(!opts.is_default());
        let from_env = |name: &str| match name {
            "CALIPER_AUTH_HEADER" => Some("X-Api-Key: env-key-abcdef".to_owned()),
            "CALIPER_AUTH_COOKIE" => Some("sid=env-cookie-abcdef".to_owned()),
            _ => None,
        };
        let credentials = opts.session.credentials_from(from_env).unwrap().unwrap();
        assert!(
            credentials.appears_in("flag-token-123456"),
            "flags come first"
        );
        assert!(!credentials.appears_in("env-key-abcdef"));

        let none = Session::default();
        let credentials = none.credentials_from(from_env).unwrap().unwrap();
        assert!(
            credentials.appears_in("env-key-abcdef") && credentials.appears_in("env-cookie-abcdef")
        );
        assert!(none.credentials_from(|_| None).unwrap().is_none());

        let error = Session {
            auth_header: Some(Secret("Bearer no-name-here".into())),
            cookie: None,
        }
        .credentials_from(|_| None)
        .unwrap_err();
        assert!(
            !error.contains("no-name-here"),
            "errors never repeat it: {error}"
        );

        // Recheck takes it too; and a session alone is still a scan option.
        assert!(
            Cli::try_parse_from(["caliper", "recheck", "x.caliper.json", "--cookie", "a=b"])
                .is_ok()
        );
        assert!(
            Cli::try_parse_from(["caliper", "--cookie", "a=bcdefg"])
                .is_ok_and(|cli| !cli.direct_scan.opts.is_default())
        );
    }

    #[tokio::test]
    async fn mistakes_are_reported_before_asking_for_authorization() {
        let nobody = || Permission {
            authorized_by: None,
            auth_ref: None,
        };
        let nowhere = || Destination {
            out: None,
            add: false,
            client: None,
            name: None,
        };
        let scan = run_network("8.8.8.0/24".into(), nobody(), nowhere(), false);
        assert!(scan.await.unwrap_err().contains("one at a time"));
        let scan = run_network("10.0.0.0/24".into(), nobody(), nowhere(), false);
        assert!(scan.await.unwrap_err().contains("`--out`"));
        let request = ReconRequest {
            domain: "localhost".into(),
            ..ReconRequest::default()
        };
        let reach = DomainReach {
            check_takeovers: false,
            include_subdomains: false,
            check_lookalikes: false,
        };
        let scan = run_recon(request, reach, nobody(), nowhere(), false);
        assert!(scan.await.unwrap_err().contains("not a domain name"));
    }

    #[test]
    fn opt_in_checks_are_off_unless_asked_for() {
        let cli = Cli::try_parse_from(["caliper", "scan", "https://example.com"]).unwrap();
        let Some(Commands::Scan { opts, .. }) = cli.command else {
            panic!("not a scan");
        };
        assert!(!opts.deep && !opts.no_api_checks);
        let cli = Cli::try_parse_from([
            "caliper",
            "recon",
            "example.com",
            "--check-takeovers",
            "--include-subdomains",
            "--check-lookalikes",
        ])
        .unwrap();
        let Some(Commands::Recon { reach, .. }) = cli.command else {
            panic!("not a recon");
        };
        assert!(reach.check_takeovers && reach.include_subdomains && reach.check_lookalikes);
        assert_eq!(
            reach.describe("example.com"),
            "example.com and its subdomains"
        );
        let cli = Cli::try_parse_from(["caliper", "audit", "example.com", "--deep"]).unwrap();
        let Some(Commands::Audit { opts, reach, .. }) = cli.command else {
            panic!("not an audit");
        };
        assert!(opts.deep && !reach.check_lookalikes);
        assert_eq!(reach.describe("example.com"), "example.com");
        assert!(
            Cli::try_parse_from(["caliper", "--deep"])
                .is_ok_and(|cli| !cli.direct_scan.opts.is_default()),
            "a scan option without a site is caught"
        );
    }

    #[test]
    fn parses_direct_url_shorthand() {
        let cli = Cli::try_parse_from(["caliper", "https://4aru5h.in"]).unwrap();
        assert!(cli.command.is_none());
        assert_eq!(cli.direct_scan.url.as_deref(), Some("https://4aru5h.in"));
    }

    #[test]
    fn rejects_bare_word_typos_as_shorthand() {
        assert!(!looks_like_target_shorthand("reprt"));
        assert!(!looks_like_target_shorthand("serv"));
        assert!(looks_like_target_shorthand("4aru5h.in"));
        assert!(looks_like_target_shorthand("localhost"));
        assert!(looks_like_target_shorthand("localhost:8080"));
        assert!(looks_like_target_shorthand("https://4aru5h.in"));
    }

    #[test]
    fn parses_subcommands_normally() {
        let cli = Cli::try_parse_from(["caliper", "inspect", "4aru5h.in.caliper.json"]).unwrap();
        assert!(matches!(cli.command, Some(Commands::Show { .. })));

        // There is no app to serve any more. This is refused before anything runs.
        let cli = Cli::try_parse_from(["caliper", "serve"]).unwrap();
        assert!(cli.command.is_none() && !looks_like_target_shorthand("serve"));

        let cli = Cli::try_parse_from([
            "caliper",
            "report",
            "4aru5h.in.caliper.json",
            "--out",
            "report.pdf",
        ])
        .unwrap();
        assert!(matches!(cli.command, Some(Commands::Report { .. })));
    }

    #[test]
    fn defaults_bare_host_to_https_and_gitignored_filename() {
        let url = parse_address("4aru5h.in").unwrap();
        assert_eq!(url.as_str(), "https://4aru5h.in/");
        assert_eq!(
            project_file_name(&url),
            PathBuf::from("4aru5h.in.caliper.json")
        );
    }

    #[tokio::test]
    async fn report_refuses_to_overwrite_its_own_project_file_and_plain_json() {
        let dir = tempfile::tempdir().unwrap();
        let proj_path = dir.path().join("client.caliper.json");
        let target = ScanTarget::new(
            Url::parse("https://example.com/").unwrap(),
            Authorization {
                confirmed_by: "Test".into(),
                confirmed_at: Utc::now(),
                reference: None,
            },
        )
        .unwrap();
        let project = AssessmentProject::new("Audit", "Client", target);
        project.save(&proj_path).unwrap();
        let original = fs::read_to_string(&proj_path).unwrap();

        let err = run_report(
            proj_path.clone(),
            proj_path.clone(),
            None,
            ReportKind::Full(Style::Simple),
        )
        .await
        .unwrap_err();
        assert!(err.contains("refusing to overwrite"));
        assert_eq!(fs::read_to_string(&proj_path).unwrap(), original);

        assert!(infer_report_format(Path::new("out.json")).is_err());
        assert!(matches!(
            infer_report_format(Path::new("out.sarif")),
            Ok(ReportFormat::Sarif)
        ));
        assert!(matches!(
            infer_report_format(Path::new("out.sarif.json")),
            Ok(ReportFormat::Sarif)
        ));
        assert!(matches!(
            infer_report_format(Path::new("out.html")),
            Ok(ReportFormat::Html)
        ));
        assert!(matches!(
            infer_report_format(Path::new("out.pdf")),
            Ok(ReportFormat::Pdf)
        ));
    }
}
