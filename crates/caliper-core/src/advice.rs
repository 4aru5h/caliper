//! Findings in plain language, and fixes to copy for the client's server.
//!
//! These are worked out when a finding is shown and never saved, so better
//! wording also reaches older projects.

use serde::Serialize;

use crate::{AssessmentProject, Asset, Finding, ScanSnapshot, Source};

/// Roughly how much work a fix takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Effort {
    Minutes,
    Hours,
    Days,
}

impl Effort {
    pub fn describe(self) -> &'static str {
        match self {
            Self::Minutes => "A few minutes",
            Self::Hours => "A few hours",
            Self::Days => "A few days, with planning",
        }
    }
}

/// A finding for someone who doesn't work in security.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Plain {
    pub title: &'static str,
    /// What it means for the business.
    pub impact: &'static str,
    pub effort: Effort,
}

/// Explains a finding from an automated check in plain language.
///
/// `None` for manual findings, and for those the auditor has reworded, as
/// their own words should be shown instead.
pub fn plain(finding: &Finding) -> Option<Plain> {
    if finding.edited || finding.source == Source::Manual {
        return None;
    }
    let kind = finding.kind();
    let check = kind.split_once('#').map_or(kind, |(check, _)| check);
    // Some checks, such as that for libraries, have a key for each item.
    PLAIN
        .iter()
        .find(|(id, ..)| *id == kind)
        .or_else(|| PLAIN.iter().find(|(id, ..)| *id == check))
        .map(|&(_, title, impact, effort)| Plain {
            title,
            impact,
            effort,
        })
}

use Effort::{Days, Hours, Minutes};

const PLAIN: &[(&str, &str, &str, Effort)] = &[
    // Websites
    (
        "transport.cleartext-http",
        "The website doesn't use a secure connection",
        "Anyone on the same network as a visitor, such as public Wi-Fi, can read or change what they see and type.",
        Hours,
    ),
    (
        "headers.hsts-missing",
        "Browsers aren't told to always use the secure connection",
        "Someone on the same network as a visitor could push them onto an unprotected copy of the site.",
        Minutes,
    ),
    (
        "headers.csp",
        "Nothing limits which scripts can run on the site",
        "If an attacker manages to add a script to a page, the browser will run it. It could steal what visitors type.",
        Days,
    ),
    (
        "headers.clickjacking-protection-missing",
        "Other websites can display this site inside their own pages",
        "A fake page could trick visitors into clicking buttons on this site without realizing it.",
        Minutes,
    ),
    (
        "headers.xcto-missing",
        "Browsers may guess file types on this site",
        "A harmless-looking file could be run as a program by a visitor's browser.",
        Minutes,
    ),
    (
        "headers.referrer-policy-missing",
        "Page addresses may be shared with other websites",
        "When visitors follow a link, the other site may see which page they came from, including private parts of its address.",
        Minutes,
    ),
    (
        "headers.permissions-policy-missing",
        "Browser features like camera and microphone aren't locked down",
        "If an attacker injects code or embeds a malicious frame, the page hasn't restricted sensitive browser APIs.",
        Minutes,
    ),
    (
        "headers.coop-missing",
        "The site doesn't isolate its browser tabs from other websites",
        "In some cross-site attacks, another tab can interact with or inspect state from this site's window.",
        Minutes,
    ),
    (
        "headers.cache-control-sensitive",
        "Login pages may be saved in shared browser caches",
        "On a shared computer or proxy, sensitive login page responses could remain cached after a user leaves.",
        Minutes,
    ),
    (
        "site.robots-sensitive-paths",
        "The site's robots.txt lists sensitive internal paths",
        "Attackers read robots.txt first to find admin panels, backups and internal endpoints.",
        Minutes,
    ),
    (
        "headers.server-disclosure",
        "The site reveals which software it runs",
        "Attackers can look up known weaknesses for that exact version.",
        Minutes,
    ),
    (
        "cookies.flags#missing-secure",
        "Some cookies can travel over an unprotected connection",
        "Someone on the same network could copy a visitor's cookies.",
        Hours,
    ),
    (
        "cookies.flags#missing-httponly",
        "Login cookies can be read by scripts",
        "A malicious script on the site could steal a login and act as that person.",
        Hours,
    ),
    (
        "cookies.flags#missing-samesite",
        "Cookies have no rule about use by other websites",
        "In some browsers, another site could make requests as a logged-in visitor.",
        Hours,
    ),
    (
        "cors.misconfiguration#reflected-origin-credentials",
        "Any website can read a logged-in visitor's data from this site",
        "If a logged-in customer opens a malicious page, it can read their private data here.",
        Hours,
    ),
    (
        "cors.misconfiguration#null-origin",
        "The site trusts requests whose source is hidden",
        "A malicious page can hide where it comes from and read data from this site.",
        Hours,
    ),
    (
        "cors.misconfiguration",
        "The rules for sharing data with other websites are too open",
        "Other websites may be able to read information from this site.",
        Hours,
    ),
    (
        "forms.hygiene#insecure-action",
        "A form sends private details without protection",
        "Someone on the same network could read what visitors submit.",
        Hours,
    ),
    (
        "forms.hygiene#password-over-get",
        "A login form puts passwords in the page address",
        "Passwords can end up in browser histories and server logs, where others can read them.",
        Hours,
    ),
    (
        "forms.hygiene#missing-csrf-token",
        "A form may accept requests made by other websites",
        "Another site might be able to submit this form as a logged-in visitor. A developer should confirm this.",
        Hours,
    ),
    (
        "libraries.vulnerable",
        "The site uses outdated code with known security problems",
        "The problems are public, so attackers know what to look for.",
        Hours,
    ),
    (
        "exposure.files#env",
        "The site's settings file, with its passwords, can be downloaded",
        "Anyone can read the database password and other keys in it, and use them to take over the site or its data. Treat them as stolen.",
        Hours,
    ),
    (
        "exposure.files#git",
        "The site's source code and its history can be downloaded",
        "Attackers can study the code for weaknesses, and find passwords that were ever saved in it.",
        Hours,
    ),
    (
        "exposure.files#svn",
        "The site's source code can be downloaded",
        "Attackers can study the code for weaknesses and passwords.",
        Hours,
    ),
    (
        "exposure.files#backup",
        "A backup of the site can be downloaded",
        "It may hold the site's code, its passwords and customers' data. Anyone who guesses the address can take a copy.",
        Hours,
    ),
    (
        "exposure.files#wp-config-backup",
        "A copy of the WordPress settings, with the database password, is public",
        "Anyone can read the database password and the keys that protect logins. Treat them as stolen.",
        Hours,
    ),
    (
        "exposure.files#htpasswd",
        "A file of passwords is public",
        "The scrambled passwords in it can be cracked on an attacker's own computer.",
        Hours,
    ),
    (
        "exposure.files#aws-credentials",
        "Cloud account keys are public",
        "Anyone can use them to reach the company's cloud services and run up bills. Treat them as stolen.",
        Hours,
    ),
    (
        "exposure.files#sftp-config",
        "The login to the web server is public",
        "Anyone who reads it can log in to the server and change the site.",
        Hours,
    ),
    (
        "exposure.files#phpinfo",
        "A test page shows how the server is set up",
        "It lists software versions and settings that help attackers plan an attack.",
        Minutes,
    ),
    (
        "exposure.files#server-status",
        "The web server's live activity page is public",
        "Anyone can watch which pages visitors open, including private addresses.",
        Minutes,
    ),
    (
        "exposure.files#actuator",
        "The application's settings can be read by anyone",
        "They often include passwords and keys to other systems.",
        Hours,
    ),
    (
        "exposure.files#ds-store",
        "A hidden file lists the names of files on the server",
        "It reveals files that aren't linked anywhere, such as backups or private documents.",
        Minutes,
    ),
    (
        "exposure.files#debug-log",
        "The site's error log is public",
        "It shows how the site is built, and sometimes visitors' details.",
        Minutes,
    ),
    (
        "exposure.files#directory-listing",
        "Anyone can browse the files in some folders",
        "Files that were never meant to be found, such as uploads or backups, can be listed and downloaded.",
        Minutes,
    ),
    (
        "forms.file-upload",
        "The site accepts file uploads, which need a manual test",
        "Upload forms are a common way into websites. Caliper doesn't upload files, so a person should test them.",
        Hours,
    ),
    (
        "wordpress.vulnerable",
        "The site runs WordPress software with known security holes",
        "These holes are public, and attackers scan for sites that haven't updated, often within days.",
        Minutes,
    ),
    (
        "wordpress.outdated",
        "Some WordPress software is out of date",
        "Updates often fix security problems before they are announced.",
        Minutes,
    ),
    (
        "wordpress.withdrawn",
        "The site uses a WordPress plugin that is no longer offered",
        "It gets no more fixes, and plugins are often withdrawn because of a security problem.",
        Hours,
    ),
    (
        "wordpress.user-list",
        "The site publishes its login names",
        "Attackers only need to guess passwords, as the names are given away.",
        Minutes,
    ),
    (
        "wordpress.xmlrpc",
        "An old WordPress feature makes password guessing faster",
        "It lets attackers try hundreds of passwords at once, which login limits often miss.",
        Minutes,
    ),
    (
        "scripts.exposed-source-map",
        "The site's original source code can be downloaded",
        "Anyone can study how the site works, which makes weaknesses easier to find.",
        Minutes,
    ),
    (
        "scripts.hardcoded-secret#google-api-key",
        "A Google key is visible in the site's code",
        "This is often normal, but without limits on the key, others could use it at your expense.",
        Minutes,
    ),
    (
        "scripts.hardcoded-secret",
        "A secret key is visible in the site's code",
        "Anyone can copy it and use the account it belongs to. Treat it as stolen.",
        Hours,
    ),
    (
        "subresources.integrity#mixed-content",
        "Secure pages load some files without protection",
        "Someone on the same network could replace those files and change the page.",
        Hours,
    ),
    (
        "subresources.integrity#missing-sri",
        "Files from other companies are loaded without a check",
        "If one of those companies is hacked, the harmful code would run on this site too.",
        Hours,
    ),
    (
        "tls.posture#legacy-protocol",
        "The site uses an old form of encryption",
        "It has known weaknesses that could let someone read protected traffic.",
        Hours,
    ),
    (
        "tls.posture#cert-expired",
        "The site's security certificate has expired",
        "Visitors see a warning and may leave, and their connection can't be trusted.",
        Minutes,
    ),
    (
        "tls.posture#cert-expiring-soon",
        "The site's security certificate expires soon",
        "If it isn't renewed in time, visitors will see a warning instead of the site.",
        Minutes,
    ),
    // Domains
    (
        "email.spf#missing",
        "There is no list of who may send email for this domain",
        "Scammers can more easily send email that appears to come from your company.",
        Hours,
    ),
    (
        "email.spf#multiple",
        "The list of approved email senders is broken",
        "There are two lists, so mail servers ignore both. Fake email is easier to send, and real email may be lost.",
        Minutes,
    ),
    (
        "email.spf#allows-everyone",
        "Anyone in the world is approved to send email as this domain",
        "Scammers can send email as your company, and it passes this check.",
        Minutes,
    ),
    (
        "email.spf#neutral",
        "The list of approved email senders doesn't reject anyone",
        "Mail servers aren't told what to do with fake email from your company.",
        Minutes,
    ),
    (
        "email.spf#too-many-lookups",
        "The list of approved email senders is too long to work",
        "Mail servers give up part-way, so your real email may be rejected or marked as spam.",
        Hours,
    ),
    (
        "email.dmarc#monitor-only",
        "Fake email from this domain is noticed but not blocked",
        "Scammers can still send invoices or payment requests that appear to come from your company.",
        Days,
    ),
    (
        "email.dmarc#subdomains-unprotected",
        "Fake email from this domain's subdomains isn't blocked",
        "Scammers can use addresses such as billing@accounts.yourcompany.com.",
        Hours,
    ),
    (
        "email.dmarc",
        "Anyone can send email that appears to come from this company",
        "Mail servers aren't told to block fakes, so customers and staff could get convincing fake invoices or payment requests.",
        Hours,
    ),
    (
        "email.dkim#weak-key",
        "The signature on the company's email is too weak",
        "With enough effort, someone could forge email that looks genuine.",
        Minutes,
    ),
    (
        "dns.mta-sts#missing",
        "Inbound email encryption isn't enforced",
        "An attacker on the network could downgrade incoming email connections to plain text.",
        Hours,
    ),
    (
        "dns.tlsrpt#missing",
        "No reporting for failed email encryption",
        "If another mail server fails to send encrypted email to this domain, nobody is notified.",
        Minutes,
    ),
    (
        "dns.caa",
        "Any provider may issue security certificates for this domain",
        "Naming your provider makes it harder for someone to get a certificate in your name.",
        Minutes,
    ),
    (
        "dns.dnssec",
        "The domain's address records aren't signed",
        "In rare attacks, visitors could be sent to a fake site without noticing.",
        Hours,
    ),
    // Networks
    (
        "network.docker-api",
        "The Docker container engine is exposed without encryption",
        "Anyone who can reach port 2375 can run arbitrary containers and take full control of the server.",
        Minutes,
    ),
    (
        "network.etcd",
        "A cluster configuration store is reachable on the network",
        "If authentication is not enforced, anyone who reaches it could read secrets or alter cluster state.",
        Hours,
    ),
    (
        "network.cleartext-mail",
        "Email accounts can be accessed without encryption",
        "Anyone on the same network can read email passwords and messages.",
        Hours,
    ),
    (
        "network.directory",
        "The company directory service is open to the internet",
        "Attackers can probe for user accounts and internal structure over an unencrypted connection.",
        Hours,
    ),
    (
        "network.exposed-dashboard",
        "A development or admin web server is open to the internet",
        "Internal dashboards and staging apps often lack strong authentication or HTTPS.",
        Hours,
    ),
    (
        "network.cleartext-login#telnet",
        "A device is managed over an unprotected connection",
        "Anyone on the same network can read the password and take control of the device.",
        Hours,
    ),
    (
        "network.cleartext-login#ftp",
        "Files are shared over an unprotected connection",
        "Anyone on the same network can read the password and the files.",
        Hours,
    ),
    (
        "network.remote-access",
        "A computer can be controlled remotely",
        "Criminals often break in this way and lock a company's files. Only people who need it should be able to reach it.",
        Hours,
    ),
    (
        "network.database",
        "A database can be reached from other devices",
        "One infected computer, or one guessed password, could expose all of its data.",
        Hours,
    ),
    (
        "network.file-sharing",
        "Shared folders can be reached from the internet",
        "Some of the most damaging ransomware has spread this way.",
        Hours,
    ),
    (
        "network.plain-login",
        "A device has a login page without protection",
        "Anyone on the same network can read the password when someone signs in.",
        Hours,
    ),
    (
        "network.certificate",
        "A device's security certificate has expired",
        "Staff get used to ignoring warnings, which makes a real attack easier to miss.",
        Hours,
    ),
    (
        "network.outdated",
        "A device may be running old software",
        "If it is out of date, it may have security problems that attackers know about. Someone should confirm the version.",
        Hours,
    ),
];

/// Web server or hosting software whose settings we know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stack {
    Nginx,
    Apache,
    Cloudflare,
    Vercel,
    Netlify,
}

impl Stack {
    const ALL: [Self; 5] = [
        Self::Nginx,
        Self::Apache,
        Self::Cloudflare,
        Self::Vercel,
        Self::Netlify,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Nginx => "Nginx",
            Self::Apache => "Apache",
            Self::Cloudflare => "Cloudflare",
            Self::Vercel => "Vercel",
            Self::Netlify => "Netlify",
        }
    }

    /// What the site's responses say it runs on. A site can use several, such
    /// as Cloudflare in front of Nginx.
    pub fn detect(scan: &ScanSnapshot, in_scope: impl Fn(&url::Url) -> bool) -> Vec<Self> {
        let mut pages = scan.pages.iter().filter(|page| in_scope(&page.url));
        let mut found = [false; Self::ALL.len()];
        for page in pages.by_ref() {
            for (stack, found) in Self::ALL.into_iter().zip(&mut found) {
                let (server, header) = match stack {
                    Self::Nginx => ("nginx", None),
                    Self::Apache => ("apache", None),
                    Self::Cloudflare => ("cloudflare", Some("cf-ray")),
                    Self::Vercel => ("vercel", Some("x-vercel-id")),
                    Self::Netlify => ("netlify", Some("x-nf-request-id")),
                };
                // `nginx/1.24.0 (Ubuntu)`, but not `Apache-Coyote/1.1`, which
                // is Tomcat and has other settings.
                let is_server = |value: &str| {
                    let name = value.split(['/', ' ']).next().unwrap_or_default();
                    name.eq_ignore_ascii_case(server)
                };
                *found |= page.header("server").any(is_server)
                    || header.is_some_and(|name| page.header(name).next().is_some());
            }
        }
        let detected = Self::ALL.into_iter().zip(found);
        detected
            .filter_map(|(stack, found)| found.then_some(stack))
            .collect()
    }
}

/// Settings to copy that fix a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Fix {
    pub stack: &'static str,
    /// Where the settings go.
    pub place: &'static str,
    pub snippet: String,
    /// What to do after applying it, if there is more.
    pub note: Option<&'static str>,
}

/// Fixes for `finding` on the software its website runs on. Empty if that is
/// unknown, or if the fix isn't a matter of settings.
pub fn fixes(project: &AssessmentProject, finding: &Finding) -> Vec<Fix> {
    let Some(Asset::Website(website)) = finding.asset.as_deref().and_then(|id| project.asset(id))
    else {
        return Vec::new();
    };
    let Some(scan) = &website.scan else {
        return Vec::new();
    };
    Stack::detect(scan, |url| website.target.in_scope(url))
        .into_iter()
        .filter_map(|stack| fix(stack, finding.kind()))
        .collect()
}

fn fix(stack: Stack, kind: &str) -> Option<Fix> {
    let check = kind.split_once('#').map_or(kind, |(check, _)| check);
    let (name, value) = match check {
        "headers.hsts-missing" => ("Strict-Transport-Security", "max-age=31536000"),
        // Reports problems without blocking anything, as a policy that nobody
        // has tested can break the site.
        "headers.csp" => (
            "Content-Security-Policy-Report-Only",
            "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
        ),
        "headers.clickjacking-protection-missing" => ("X-Frame-Options", "SAMEORIGIN"),
        "headers.xcto-missing" => ("X-Content-Type-Options", "nosniff"),
        "headers.referrer-policy-missing" => ("Referrer-Policy", "strict-origin-when-cross-origin"),
        "headers.permissions-policy-missing" => (
            "Permissions-Policy",
            "geolocation=(), microphone=(), camera=()",
        ),
        "headers.coop-missing" => ("Cross-Origin-Opener-Policy", "same-origin"),
        "headers.server-disclosure" => return hide_version(stack),
        _ => return None,
    };
    let (place, snippet) = match stack {
        Stack::Nginx => (
            "In the `server` block, and in any `location` block that has its own `add_header`",
            format!(
                "add_header {name} \"{value}\" always;\n\n# Then check and reload:\n# nginx -t && nginx -s reload"
            ),
        ),
        Stack::Apache => (
            "In the site's `<VirtualHost>` or `.htaccess`",
            format!(
                "# Needs mod_headers: a2enmod headers\n<IfModule mod_headers.c>\n  Header always set {name} \"{value}\"\n</IfModule>"
            ),
        ),
        Stack::Cloudflare => (
            "Rules > Transform Rules > Modify Response Header, for all incoming requests",
            format!("Set static\nHeader name: {name}\nValue: {value}"),
        ),
        Stack::Vercel => (
            "In `vercel.json`",
            format!(
                "{{\n  \"headers\": [{{ \"source\": \"/(.*)\", \"headers\": [\n    {{ \"key\": \"{name}\", \"value\": \"{value}\" }}\n  ] }}]\n}}"
            ),
        ),
        Stack::Netlify => (
            "In `netlify.toml`",
            format!("[[headers]]\n  for = \"/*\"\n  [headers.values]\n    {name} = \"{value}\""),
        ),
    };
    let note = (check == "headers.csp").then_some(
        "This only reports problems in the browser's console and blocks nothing, so the finding stays open. \
         Once the site works with no reports, rename the header to `Content-Security-Policy` to enforce it.",
    );
    Some(Fix {
        stack: stack.name(),
        place,
        snippet,
        note,
    })
}

fn hide_version(stack: Stack) -> Option<Fix> {
    let (place, snippet) = match stack {
        Stack::Nginx => (
            "In the `http` block",
            "server_tokens off;\n# If another program behind Nginx adds it:\nproxy_hide_header X-Powered-By;",
        ),
        Stack::Apache => (
            "In the main configuration, as `.htaccess` can't change it",
            "ServerTokens Prod\nServerSignature Off\n# Needs mod_headers:\nHeader always unset X-Powered-By",
        ),
        Stack::Cloudflare => (
            "Rules > Transform Rules > Modify Response Header, for all incoming requests",
            "Remove\nHeader name: X-Powered-By",
        ),
        Stack::Vercel => (
            "In `next.config.js`, if the site uses Next.js",
            "module.exports = {\n  poweredByHeader: false,\n};",
        ),
        // Netlify's own header can't be turned off and has no version.
        Stack::Netlify => return None,
    };
    Some(Fix {
        stack: stack.name(),
        place,
        snippet: snippet.to_owned(),
        note: None,
    })
}
