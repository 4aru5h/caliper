//! Findings in plain language.
//!
//! These are worked out when a finding is shown and never saved, so better
//! wording also reaches older projects.

use serde::Serialize;

use crate::{Finding, Source};

/// A finding for someone who doesn't work in security.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Plain {
    pub title: &'static str,
    /// What it means for the business.
    pub impact: &'static str,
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
        .map(|&(_, title, impact)| Plain { title, impact })
}

const PLAIN: &[(&str, &str, &str)] = &[
    // Websites
    (
        "transport.cleartext-http",
        "The website doesn't use a secure connection",
        "Anyone on the same network as a visitor, such as public Wi-Fi, can read or change what they see and type.",
    ),
    (
        "headers.hsts-missing",
        "Browsers aren't told to always use the secure connection",
        "Someone on the same network as a visitor could push them onto an unprotected copy of the site.",
    ),
    (
        "headers.csp",
        "Nothing limits which scripts can run on the site",
        "If an attacker manages to add a script to a page, the browser will run it. It could steal what visitors type.",
    ),
    (
        "headers.clickjacking-protection-missing",
        "Other websites can display this site inside their own pages",
        "A fake page could trick visitors into clicking buttons on this site without realizing it.",
    ),
    (
        "headers.xcto-missing",
        "Browsers may guess file types on this site",
        "A harmless-looking file could be run as a program by a visitor's browser.",
    ),
    (
        "headers.referrer-policy-missing",
        "Page addresses may be shared with other websites",
        "When visitors follow a link, the other site may see which page they came from, including private parts of its address.",
    ),
    (
        "headers.permissions-policy-missing",
        "Browser features like camera and microphone aren't locked down",
        "If an attacker injects code or embeds a malicious frame, the page hasn't restricted sensitive browser APIs.",
    ),
    (
        "headers.coop-missing",
        "The site doesn't isolate its browser tabs from other websites",
        "In some cross-site attacks, another tab can interact with or inspect state from this site's window.",
    ),
    (
        "headers.cache-control-sensitive",
        "Login pages may be saved in shared browser caches",
        "On a shared computer or proxy, sensitive login page responses could remain cached after a user leaves.",
    ),
    (
        "site.robots-sensitive-paths",
        "The site's robots.txt lists sensitive internal paths",
        "Attackers read robots.txt first to find admin panels, backups and internal endpoints.",
    ),
    (
        "headers.server-disclosure",
        "The site reveals which software it runs",
        "Attackers can look up known weaknesses for that exact version.",
    ),
    (
        "cookies.flags#missing-secure",
        "Some cookies can travel over an unprotected connection",
        "Someone on the same network could copy a visitor's cookies.",
    ),
    (
        "cookies.flags#missing-httponly",
        "Login cookies can be read by scripts",
        "A malicious script on the site could steal a login and act as that person.",
    ),
    (
        "cookies.flags#missing-samesite",
        "Cookies have no rule about use by other websites",
        "In some browsers, another site could make requests as a logged-in visitor.",
    ),
    (
        "cors.misconfiguration#reflected-origin-credentials",
        "Any website can read a logged-in visitor's data from this site",
        "If a logged-in customer opens a malicious page, it can read their private data here.",
    ),
    (
        "cors.misconfiguration#null-origin",
        "The site trusts requests whose source is hidden",
        "A malicious page can hide where it comes from and read data from this site.",
    ),
    (
        "cors.misconfiguration",
        "The rules for sharing data with other websites are too open",
        "Other websites may be able to read information from this site.",
    ),
    (
        "forms.hygiene#insecure-action",
        "A form sends private details without protection",
        "Someone on the same network could read what visitors submit.",
    ),
    (
        "forms.hygiene#password-over-get",
        "A login form puts passwords in the page address",
        "Passwords can end up in browser histories and server logs, where others can read them.",
    ),
    (
        "forms.hygiene#missing-csrf-token",
        "A form may accept requests made by other websites",
        "Another site might be able to submit this form as a logged-in visitor. A developer should confirm this.",
    ),
    (
        "libraries.vulnerable",
        "The site uses outdated code with known security problems",
        "The problems are public, so attackers know what to look for.",
    ),
    (
        "exposure.files#env",
        "The site's settings file, with its passwords, can be downloaded",
        "Anyone can read the database password and other keys in it, and use them to take over the site or its data. Treat them as stolen.",
    ),
    (
        "exposure.files#git",
        "The site's source code and its history can be downloaded",
        "Attackers can study the code for weaknesses, and find passwords that were ever saved in it.",
    ),
    (
        "exposure.files#svn",
        "The site's source code can be downloaded",
        "Attackers can study the code for weaknesses and passwords.",
    ),
    (
        "exposure.files#backup",
        "A backup of the site can be downloaded",
        "It may hold the site's code, its passwords and customers' data. Anyone who guesses the address can take a copy.",
    ),
    (
        "exposure.files#wp-config-backup",
        "A copy of the WordPress settings, with the database password, is public",
        "Anyone can read the database password and the keys that protect logins. Treat them as stolen.",
    ),
    (
        "exposure.files#htpasswd",
        "A file of passwords is public",
        "The scrambled passwords in it can be cracked on an attacker's own computer.",
    ),
    (
        "exposure.files#aws-credentials",
        "Cloud account keys are public",
        "Anyone can use them to reach the company's cloud services and run up bills. Treat them as stolen.",
    ),
    (
        "exposure.files#sftp-config",
        "The login to the web server is public",
        "Anyone who reads it can log in to the server and change the site.",
    ),
    (
        "exposure.files#phpinfo",
        "A test page shows how the server is set up",
        "It lists software versions and settings that help attackers plan an attack.",
    ),
    (
        "exposure.files#server-status",
        "The web server's live activity page is public",
        "Anyone can watch which pages visitors open, including private addresses.",
    ),
    (
        "exposure.files#actuator",
        "The application's settings can be read by anyone",
        "They often include passwords and keys to other systems.",
    ),
    (
        "exposure.files#ds-store",
        "A hidden file lists the names of files on the server",
        "It reveals files that aren't linked anywhere, such as backups or private documents.",
    ),
    (
        "exposure.files#debug-log",
        "The site's error log is public",
        "It shows how the site is built, and sometimes visitors' details.",
    ),
    (
        "exposure.files#directory-listing",
        "Anyone can browse the files in some folders",
        "Files that were never meant to be found, such as uploads or backups, can be listed and downloaded.",
    ),
    (
        "exposure.files#npmrc",
        "A key to the company's code packages is public",
        "Anyone can download private code packages with it, and often publish harmful versions of them. Treat it as stolen.",
    ),
    (
        "exposure.files#ide-project",
        "A developer's project file is public",
        "It lists the site's files and settings, which gives attackers a map of the application.",
    ),
    (
        "exposure.files#shell-history",
        "A list of commands typed on the server is public",
        "Such lists often include passwords and server names typed by administrators.",
    ),
    (
        "exposure.files#ssh-private-key",
        "A key that logs in to a server is public",
        "If a server still accepts it, anyone can log in to that server. Treat it as stolen.",
    ),
    (
        "exposure.files#docker-compose",
        "The description of the site's systems is public",
        "It lists every service behind the site and often their passwords.",
    ),
    (
        "exposure.files#config-backup",
        "A settings file is public",
        "Settings files hold database logins and other secrets. Treat them as stolen.",
    ),
    (
        "exposure.files#app-log",
        "The application's error log is public",
        "It shows how the site is built, and often visitors' requests and personal details.",
    ),
    (
        "exposure.files#database-admin",
        "The database's admin page is open to the internet",
        "Automated tools try common passwords on these pages all day. One correct guess gives full control of the data.",
    ),
    (
        "exposure.debug-errors#werkzeug",
        "The site's debug console is switched on",
        "It shows the site's code, and offers a way to run commands on the server once a short PIN is known.",
    ),
    (
        "exposure.debug-errors",
        "Error pages show how the site is built",
        "When something breaks, the site shows code, file paths and versions that tell attackers where to aim.",
    ),
    (
        "forms.file-upload",
        "The site accepts file uploads, which need a manual test",
        "Upload forms are a common way into websites. Caliper doesn't upload files, so a person should test them.",
    ),
    (
        "wordpress.vulnerable",
        "The site runs WordPress software with known security holes",
        "These holes are public, and attackers scan for sites that haven't updated, often within days.",
    ),
    (
        "wordpress.outdated",
        "Some WordPress software is out of date",
        "Updates often fix security problems before they are announced.",
    ),
    (
        "wordpress.withdrawn",
        "The site uses a WordPress plugin that is no longer offered",
        "It gets no more fixes, and plugins are often withdrawn because of a security problem.",
    ),
    (
        "wordpress.user-list",
        "The site publishes its login names",
        "Attackers only need to guess passwords, as the names are given away.",
    ),
    (
        "wordpress.xmlrpc",
        "An old WordPress feature makes password guessing faster",
        "It lets attackers try hundreds of passwords at once, which login limits often miss.",
    ),
    (
        "scripts.exposed-source-map",
        "The site's original source code can be downloaded",
        "Anyone can study how the site works, which makes weaknesses easier to find.",
    ),
    (
        "api.openapi-exposed",
        "The site publishes a full map of its API",
        "Attackers get a list of every address and parameter the API accepts, which makes weak spots much faster to find.",
    ),
    (
        "api.graphql-introspection",
        "The site's API describes all of its data to anyone who asks",
        "Attackers can read the full list of data and actions behind the site, including ones the site itself never uses.",
    ),
    (
        "cloud.firebase-open",
        "The site's Firebase database can be read by anyone",
        "Anyone on the internet can download what the database holds, such as customers' details or orders, without logging in.",
    ),
    (
        "cloud.bucket-listing",
        "A cloud storage folder the site uses lists its files to anyone",
        "Anyone can see and download every file in it, including ones never linked from the site, such as invoices, exports or backups.",
    ),
    (
        "cloud.supabase-service-role",
        "The site's code holds the master key to its database",
        "This key skips every access rule. Anyone who copies it from the site can read, change or delete all of the data. Treat it as stolen.",
    ),
    (
        "scripts.hardcoded-secret#razorpay-key-id",
        "A Razorpay key ID is visible in the site's code",
        "This is normal for payment forms and gives no access by itself. It matters only if the matching secret is exposed too.",
    ),
    (
        "scripts.hardcoded-secret#possible-secret",
        "Something that looks like a password or key is in the site's code",
        "If it is a real credential, anyone can copy it and use what it unlocks. A person should confirm what it is.",
    ),
    (
        "site.email-addresses",
        "The site lists staff email addresses",
        "This is often intended. Scammers use these addresses to choose whom to impersonate and whom to send fake invoices to.",
    ),
    (
        "stack.vulnerable",
        "The server runs a software version with known security holes",
        "These holes are public, and attackers scan the internet for servers that still have them. Someone should confirm the version, as some vendors fix problems without changing it.",
    ),
    (
        "stack.end-of-life",
        "The server runs software that no longer gets security fixes",
        "New security holes in it are never fixed, and attackers look for such versions. Someone should confirm whether the host still patches it.",
    ),
    (
        "subresources.unregistered-host",
        "Pages load code from a web address anyone can buy",
        "Whoever registers that address next can run their own code on this site and read what visitors type, including passwords and card details.",
    ),
    (
        "scripts.hardcoded-secret#google-api-key",
        "A Google key is visible in the site's code",
        "This is often normal, but without limits on the key, others could use it at your expense.",
    ),
    (
        "scripts.hardcoded-secret",
        "A secret key is visible in the site's code",
        "Anyone can copy it and use the account it belongs to. Treat it as stolen.",
    ),
    (
        "subresources.integrity#mixed-content",
        "Secure pages load some files without protection",
        "Someone on the same network could replace those files and change the page.",
    ),
    (
        "subresources.integrity#missing-sri",
        "Files from other companies are loaded without a check",
        "If one of those companies is hacked, the harmful code would run on this site too.",
    ),
    (
        "tls.posture#legacy-protocol",
        "The site uses an old form of encryption",
        "It has known weaknesses that could let someone read protected traffic.",
    ),
    (
        "tls.posture#weak-cipher",
        "The site agrees to use broken encryption",
        "Someone who can watch or steer a visitor's connection may be able to read what is sent.",
    ),
    (
        "tls.posture#cert-expired",
        "The site's security certificate has expired",
        "Visitors see a warning and may leave, and their connection can't be trusted.",
    ),
    (
        "tls.posture#cert-expiring-soon",
        "The site's security certificate expires soon",
        "If it isn't renewed in time, visitors will see a warning instead of the site.",
    ),
    // Domains
    (
        "email.spf#missing",
        "There is no list of who may send email for this domain",
        "Scammers can more easily send email that appears to come from your company.",
    ),
    (
        "email.spf#multiple",
        "The list of approved email senders is broken",
        "There are two lists, so mail servers ignore both. Fake email is easier to send, and real email may be lost.",
    ),
    (
        "email.spf#allows-everyone",
        "Anyone in the world is approved to send email as this domain",
        "Scammers can send email as your company, and it passes this check.",
    ),
    (
        "email.spf#neutral",
        "The list of approved email senders doesn't reject anyone",
        "Mail servers aren't told what to do with fake email from your company.",
    ),
    (
        "email.spf#too-many-lookups",
        "The list of approved email senders is too long to work",
        "Mail servers give up part-way, so your real email may be rejected or marked as spam.",
    ),
    (
        "email.dmarc#monitor-only",
        "Fake email from this domain is noticed but not blocked",
        "Scammers can still send invoices or payment requests that appear to come from your company.",
    ),
    (
        "email.dmarc#subdomains-unprotected",
        "Fake email from this domain's subdomains isn't blocked",
        "Scammers can use addresses such as billing@accounts.yourcompany.com.",
    ),
    (
        "email.dmarc",
        "Anyone can send email that appears to come from this company",
        "Mail servers aren't told to block fakes, so customers and staff could get convincing fake invoices or payment requests.",
    ),
    (
        "email.dkim#weak-key",
        "The signature on the company's email is too weak",
        "With enough effort, someone could forge email that looks genuine.",
    ),
    (
        "email.spf#broken-include",
        "The list of approved email senders points to names that don't exist",
        "Mail servers count these as errors and may give up on the list, so real email can be rejected and fake email isn't stopped.",
    ),
    (
        "email.bimi#unenforced",
        "The company's email logo can't be shown yet",
        "Inboxes show the logo only for domains that block fake email, so customers can't use it to tell real messages from fakes.",
    ),
    (
        "email.bimi#invalid",
        "The company's email logo record is broken",
        "Inboxes ignore it, so the logo that helps customers spot real messages isn't shown.",
    ),
    (
        "dns.mta-sts-policy#unreachable",
        "The rule that protects incoming email can't be read",
        "Other mail servers can't fetch it, so they fall back to delivering email without guaranteed encryption.",
    ),
    (
        "dns.mta-sts-policy#invalid",
        "The rule that protects incoming email is broken",
        "Other mail servers ignore it, so incoming email isn't guaranteed to be encrypted.",
    ),
    (
        "dns.mta-sts-policy#testing",
        "Incoming email encryption is only being tested",
        "Mail servers report problems but still deliver without encryption, so someone on the network could read or change incoming email.",
    ),
    (
        "dns.mta-sts-policy#mx-mismatch",
        "The rule that protects incoming email doesn't name the real mail servers",
        "Mail servers that follow the rule may refuse to deliver the company's email.",
    ),
    (
        "dns.takeover",
        "A subdomain points to a service the company no longer uses",
        "Anyone could sign up to that service and put their own pages on the company's address, such as a fake login or payment page.",
    ),
    (
        "dns.dangling",
        "A subdomain still points to an unused hosting address",
        "The hosting provider checks domain ownership so a stranger cannot easily claim it, but cleaning up unused DNS records prevents future accidents.",
    ),
    (
        "email.spf#void-lookups",
        "The domain's email sender list has too many dead lookups",
        "Mail servers stop checking SPF after too many empty lookups, which can cause legitimate emails to be rejected or let spoofed mail slip through.",
    ),
    (
        "email.spf#broad-range",
        "The domain's email sender list trusts millions of unrelated servers",
        "Trusting a huge IP range lets strangers hosted on those networks send email that passes as coming from your company.",
    ),
    // Wave 3 web checks
    (
        "headers.csp-bypass#bypass-host",
        "The site's script policy trusts a shared host attackers can abuse",
        "Allowing a broad CDN or public storage domain in the script policy lets an attacker bypass it and run their own script in visitors' browsers.",
    ),
    (
        "headers.csp-bypass#script-data-blob",
        "The site's script policy allows inline data or blob scripts",
        "An attacker who finds an injection flaw can run code through a data or blob URL even though a script policy is present.",
    ),
    (
        "headers.csp-bypass#base-uri",
        "The site's script policy doesn't lock down relative link addresses",
        "An injected base tag could redirect relative script paths to an attacker's server.",
    ),
    (
        "headers.csp-bypass#object-src",
        "The site's script policy doesn't block legacy browser plugins",
        "Blocking embedded plugin objects closes a classic way attackers bypass script restrictions.",
    ),
    (
        "headers.cross-origin-isolation#corp-missing",
        "Signed-in pages don't restrict other sites from loading their resources",
        "Adding a Cross-Origin-Resource-Policy header stops malicious pages from embedding or probing sensitive responses.",
    ),
    (
        "headers.cross-origin-isolation#coep-missing",
        "Signed-in pages don't enforce cross-origin embedder isolation",
        "Adding a Cross-Origin-Embedder-Policy header isolates the browser process from untrusted cross-site content.",
    ),
    (
        "headers.cross-origin-isolation",
        "Signed-in pages don't isolate themselves from other browser tabs",
        "Adding cross-origin isolation headers makes it harder for malicious sites to probe sensitive data in visitors' browsers.",
    ),
    (
        "headers.http-methods#trace",
        "The server allows HTTP TRACE diagnostic requests",
        "Diagnostic TRACE requests echo back what the browser sent, which can expose headers in older browser or proxy bugs.",
    ),
    (
        "headers.http-methods#write",
        "The server advertises file-modifying HTTP methods",
        "Advertising PUT, DELETE or WebDAV methods suggests visitors may be able to modify or remove files if access controls are weak.",
    ),
    (
        "cookies.flags#broad-domain",
        "Session cookies are shared with every subdomain",
        "Any test, marketing or compromised subdomain on the same domain receives visitors' login cookies for the main site.",
    ),
    (
        "scripts.hydration-leak#secret",
        "A secret key is embedded in the page's initial data",
        "The server serialized a secret key directly into the page HTML, so anyone viewing the page can copy and use it.",
    ),
    (
        "scripts.hydration-leak#email",
        "Internal email addresses are embedded in the page's initial data",
        "Server-rendered page state exposes email addresses that aren't meant to be public.",
    ),
    (
        "scripts.hydration-leak#internal-address",
        "Internal server addresses are embedded in the page's initial data",
        "The page leaks private network hostnames or internal IP addresses that help attackers map the backend.",
    ),
    (
        "scripts.jwt#privileged-claims",
        "A privileged access token is embedded in public page code",
        "A decoded token in the frontend carries admin or service-level roles, letting anyone inspect or abuse its privileges.",
    ),
    (
        "scripts.jwt#alg-none",
        "An unsigned access token is embedded in public page code",
        "A token using `alg: none` carries no cryptographic signature, so an attacker can forge its contents if the server accepts it.",
    ),
    (
        "scripts.jwt#no-expiry",
        "A non-expiring access token is embedded in public page code",
        "A token with no expiry time remains valid indefinitely if leaked or copied.",
    ),
    (
        "exposure.files#actuator-health",
        "The application's internal health details are public",
        "The health endpoint lists internal services and database components that help attackers map the infrastructure.",
    ),
    (
        "exposure.files#metrics",
        "Server performance metrics are open to the internet",
        "Public metrics endpoints reveal internal routes, software versions and traffic patterns.",
    ),
    (
        "exposure.files#debug-dashboard",
        "A live developer debugging dashboard is open to the internet",
        "Anyone on the internet can inspect recent requests, queries, session tokens and server internals in real time.",
    ),
    (
        "dns.lookalike",
        "A domain that looks like the company's is registered",
        "It may belong to the company. If not, scammers can use it for email and websites that customers mistake for the real ones.",
    ),
    (
        "subdomains.forgotten",
        "A test, old or admin site is open to the internet",
        "Sites like these are often forgotten, left without updates and protected less well than the main site.",
    ),
    (
        "subdomains.certificate#expired",
        "A subdomain's security certificate has expired",
        "Visitors see a warning, and staff get used to ignoring warnings, which makes a real attack easier to miss.",
    ),
    (
        "subdomains.certificate#expiring-soon",
        "A subdomain's security certificate expires soon",
        "If it isn't renewed in time, visitors will see a warning instead of the site.",
    ),
    (
        "dns.mta-sts#missing",
        "Inbound email encryption isn't enforced",
        "An attacker on the network could downgrade incoming email connections to plain text.",
    ),
    (
        "dns.tlsrpt#missing",
        "No reporting for failed email encryption",
        "If another mail server fails to send encrypted email to this domain, nobody is notified.",
    ),
    (
        "dns.caa",
        "Any provider may issue security certificates for this domain",
        "Naming your provider makes it harder for someone to get a certificate in your name.",
    ),
    (
        "dns.dnssec",
        "The domain's address records aren't signed",
        "In rare attacks, visitors could be sent to a fake site without noticing.",
    ),
    // Networks
    (
        "network.docker-api",
        "The Docker container engine is exposed without encryption",
        "Anyone who can reach port 2375 can run arbitrary containers and take full control of the server.",
    ),
    (
        "network.etcd",
        "A cluster configuration store is reachable on the network",
        "If authentication is not enforced, anyone who reaches it could read secrets or alter cluster state.",
    ),
    (
        "network.cleartext-mail",
        "Email accounts can be accessed without encryption",
        "Anyone on the same network can read email passwords and messages.",
    ),
    (
        "network.directory",
        "The company directory service is open to the internet",
        "Attackers can probe for user accounts and internal structure over an unencrypted connection.",
    ),
    (
        "network.exposed-dashboard",
        "A development or admin web server is open to the internet",
        "Internal dashboards and staging apps often lack strong authentication or HTTPS.",
    ),
    (
        "network.cleartext-login#telnet",
        "A device is managed over an unprotected connection",
        "Anyone on the same network can read the password and take control of the device.",
    ),
    (
        "network.cleartext-login#ftp",
        "Files are shared over an unprotected connection",
        "Anyone on the same network can read the password and the files.",
    ),
    (
        "network.remote-access",
        "A computer can be controlled remotely",
        "Criminals often break in this way and lock a company's files. Only people who need it should be able to reach it.",
    ),
    (
        "network.open-database",
        "A database answers anyone without a password",
        "Anyone who can reach it can read, change or delete all its data. Automated tools find these quickly and often hold the data for ransom.",
    ),
    (
        "network.smb-signing",
        "Office file sharing can be tricked into accepting a stolen login",
        "An attacker on the network can pass a colleague's login on to this computer and act as them.",
    ),
    (
        "network.database",
        "A database can be reached from other devices",
        "One infected computer, or one guessed password, could expose all of its data.",
    ),
    (
        "network.file-sharing",
        "Shared folders can be reached from the internet",
        "Some of the most damaging ransomware has spread this way.",
    ),
    (
        "network.plain-login",
        "A device has a login page without protection",
        "Anyone on the same network can read the password when someone signs in.",
    ),
    (
        "network.certificate",
        "A device's security certificate has expired",
        "Staff get used to ignoring warnings, which makes a real attack easier to miss.",
    ),
    (
        "network.outdated",
        "A device may be running old software",
        "If it is out of date, it may have security problems that attackers know about. Someone should confirm the version.",
    ),
];
