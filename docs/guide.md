# Caliper

Caliper checks the security of a business's website, email domain and office network, and turns the results into reports you can hand to the client.

It scores each finding with CVSS v3.1, and explains what is wrong in plain language. It runs as a CLI or native desktop app, and exports reports as PDF, HTML or SARIF.

**Only scan what you own or have written permission to test.** Caliper asks who authorized each scan and records the name in the report.

Caliper comes as two programs that share everything: `caliper`, for the terminal, and **Caliper Desktop** (`caliper-desktop`), a desktop app with the same scans, review and reports in a window.

## The desktop app

Start `caliper-desktop`. It has six tabs:

| Tab | What it is for |
|---|---|
| Dashboard | Where to start, or the open project at a glance: findings by severity, what was checked, and rechecking after fixes |
| New scan | Choose a full audit, a website, an email domain or an office network, say who authorized it, and watch each request as it runs |
| Findings | Every finding in a table you can sort and filter. Select one to read what is wrong, what it means for the business, and where it was seen. Confirm, dismiss, edit, or add a finding you verified by hand. |
| Site map | Every request the scan made, with its headers, forms and files, plus the WordPress software, DNS records and devices that were found |
| Report | The client's details, this month's notes, and exporting the report as a PDF, HTML or SARIF |
| Settings | Where projects are saved, and the WordPress vulnerability data |

Findings are in plain language. **Technical details**, at the top right, shows CVSS vectors and the IDs of the checks instead. The app saves after every change and picks up changes made by `caliper` in the terminal, so you can use both on the same project. Open a project by passing its file to the program, such as `caliper-desktop client.caliper.json`, or choosing it as the program to open `.json` files with.

## Try it on a demo site

`vulnerable_site` is a made-up WordPress site with deliberate problems: a public `.env`, a Git folder, a database dump, an old plugin, leaked keys and more. It answers only on your own computer, and its secrets are fake.

```
cargo run -p caliper-engine --example vulnerable_site          # serves http://127.0.0.1:8088
caliper http://127.0.0.1:8088 --authorized-by "Demo Owner"
```

The [screenshots](screenshots/README.md) show this demo in the terminal and in the desktop app.

## Getting started

Scan a website:

```
caliper https://example.com
```

Caliper asks who authorized the scan, shows its progress, then lists what it found and what to do next. Run `caliper` on its own for a summary of the commands.

| Scan | What it does |
|---|---|
| Website | Crawls the site and checks how it is configured |
| Email and domain | Looks up the domain's public DNS records, to see whether email can be faked in its name. Nothing is sent to the domain's own servers. |
| Office network | Connects to common ports on each address, and reads what answers |

Each website and domain gets its own project file, such as `example.com.caliper.json`, in the folder you started Caliper from. If you start it by double-clicking the program, projects go in a `Caliper` folder in your home folder. A network has no project of its own, as many offices use the same addresses, so a new one is named after the client.

To keep a client's website, domain and network together, give the scans the same project with `--out` and `--add`, for example `caliper recon example.com --out example.com.caliper.json`.

### Scanning again

Scanning something again updates its project. Your edits, review decisions and manual findings are kept, and each finding is compared with the previous scan:

| Label | Meaning |
|---|---|
| New | The previous scan didn't report it |
| Fixed | The scan looked in the same places and no longer found it |
| Not rechecked | The scan didn't reach every place where it was seen, so it may still be there. It stays in the report. |

After a fix, `caliper recheck PROJECT` looks only where the open findings were seen, which takes seconds rather than a full scan. It confirms fixes, but leaves anything new for the next full scan.

Projects from earlier versions are converted the first time they are changed. The original is kept beside the project, with `.v1.bak` or `.v2.bak` added to its name. Older versions of Caliper can't open a converted project.

### Reviewing and reporting

1. `caliper show PROJECT` lists the findings, numbered. The numbers don't change when you review them.
2. `caliper confirm PROJECT 1 3` marks findings as real, and `caliper dismiss PROJECT 2` leaves false alarms out of reports. `caliper reopen` undoes either.
3. `caliper set PROJECT --client "Acme Ltd" --by "Your Name" --contact you@example.com` sets what the reports say, and `caliper notes PROJECT --training "..."` writes this month's notes for the owner report.
4. `caliper report PROJECT -o report.pdf` writes the report.

| Report | For |
|---|---|
| Simple | The client: what each problem is and what it means for the business |
| Technical | Developers and auditors: CVSS vectors, full evidence, DNS records, devices and responses |
| Monthly, for the owner | One page in plain language: what was checked this month, what changed, and the work you did, such as staff training |

Dismissed findings are left out of the reports. Findings you haven't reviewed are included and marked as automated.

PDF export uses Microsoft Edge, Google Chrome or Chromium, so one of them must be installed. Set `CALIPER_BROWSER` to its path if Caliper can't find it.

### Nerd Mode

Caliper speaks plain language by default. **Nerd Mode**, `--nerd` on any command, shows everything: CVSS vectors, requests, redirects, headers, certificate chains, DNS records and devices.

## Command line

| Command | What it does |
|---|---|
| `caliper` | Summarizes the commands |
| `caliper example.com` | Scans a website from the terminal |
| `caliper recon example.com` | Checks a domain's email protection and DNS |
| `caliper network 192.168.1.0/24 --out client.caliper.json` | Lists the devices and services on a network |
| `caliper recheck PROJECT` | Checks only the open findings again |
| `caliper report PROJECT --out report.pdf` | Exports the simple report (`.pdf`, `.html` or `.sarif`). Add `--nerd` for the technical one, or `--monthly [2026-12]` for the owner's page. |
| `caliper show PROJECT` | Lists the findings, numbered |
| `caliper confirm`, `dismiss` or `reopen PROJECT N...` | Sets the review status of findings |
| `caliper add PROJECT --title ... --vector ...` | Adds a finding you verified by hand, with its score, place and what you saw |
| `caliper delete PROJECT N...` | Deletes findings you added by hand |
| `caliper update-data [--wordfence-key KEY]` | Installs CISA's list of exploited vulnerabilities, and the WordPress vulnerability data if you give a key (see below) |
| `caliper set PROJECT` | Shows or sets the client, title, your name and contact |
| `caliper notes PROJECT` | Shows or writes this month's notes for the owner report |

Add `--nerd` to any of them for every technical detail.

Useful options when scanning:

| Option | Default | Meaning |
|---|---|---|
| `--authorized-by NAME` | asks you | Who confirmed permission to scan |
| `--out FILE` | named after what is scanned | Project file to create or update. Required for a network. |
| `--add` | off | Add to the project in `--out`, although it is about other things. Use it only for the same client. |
| `--client NAME` | | The client's name, for a new project |
| `--allow-origin URL` | none | Another address to include in a website scan; can be repeated |
| `--max-pages N` | 50 | Page limit of a website scan |
| `--max-depth N` | 3 | How many links to follow from the first page |
| `--delay-ms N` | 250 | Pause between requests |
| `--selector NAME` | | A DKIM selector to try besides the common ones |
| `--no-subdomains` | | Don't look for subdomains in the public log of certificates |
| `--no-file-checks` | | Don't ask for files left public by mistake |
| `--no-wordpress-lookup` | | Don't ask the WordPress directory for the newest plugin versions |
| `--no-api-checks` | | Don't ask the GraphQL endpoints, API descriptions and cloud storage that the site's code names |
| `--deep` | off | Also open up to 5 pages in the installed Edge or Chrome, to see links, scripts and forms that their scripts add |
| `--check-takeovers` | off | Visit subdomains whose alias points to a hosting service, to confirm a takeover risk |
| `--include-subdomains` | off | Visit every subdomain found (up to 50) and read its certificate. Needs permission for all of them. |
| `--check-lookalikes` | off | Ask DNS about up to 40 domains that look like this one |

`caliper --help` lists everything.

## What it checks

**Websites**
- HTTPS, HSTS and the TLS certificate
- Content security policy, clickjacking protection and other security headers
- Cookie flags
- Cross-origin access (CORS)
- Forms that send data insecurely or lack CSRF tokens
- Mixed content and third-party scripts without integrity hashes
- Exposed source maps, and keys left in JavaScript
- JavaScript libraries with published vulnerabilities
- Files left public by mistake: `.env`, `.git`, `.svn`, backups and database dumps, copies of `wp-config.php`, `.htpasswd`, cloud and deployment credentials, `phpinfo()`, Apache's `server-status`, Spring's `actuator/env`, `.DS_Store`, WordPress's debug log, and folder listings. About 20 to 30 ordinary requests to a fixed list of addresses. A file counts only if its contents prove what it is, as many sites answer every address with their home page, and only the names of the settings in it are recorded, never their values.
- WordPress, its plugins and themes, and their versions, read from file addresses, the generator tag, plugin readme files and theme style sheets. Versions with published vulnerabilities, out-of-date versions, plugins withdrawn from the WordPress directory, the REST API listing login names, and XML-RPC.
- Upload forms, which are pointed out for testing by hand
- The site's API: the paths its code calls, the pages a Next.js build lists, public OpenAPI (Swagger) descriptions, and GraphQL schemas that anyone can read. Each GraphQL endpoint gets one `GET` asking for the names of its types, nothing else.
- Cloud storage and databases that the site's own code names: Firebase databases anyone can read, and S3, Google Cloud and Azure storage that lists its files. Each gets one `GET` for at most five names; no file is downloaded. These are the only addresses outside the scope that Caliper asks anything, and `caliper show` and the report say which.
- Keys in pages and scripts, including Razorpay, Cashfree, MSG91, Brevo, Zoho, Gupshup, Supabase master keys (decoded locally, never used), AWS, Stripe, GitHub, Slack, database addresses with passwords and private keys. Values found by their name must look random, so placeholders don't count. Only the first characters are ever recorded.
- The software behind the site, such as nginx, Apache, IIS, PHP, Next.js, Laravel, Django, Drupal, Magento, Grafana and phpMyAdmin, and versions with well-known serious vulnerabilities. OpenSSH versions are read from network scans.
- Email addresses at the company's own domain that the site publishes

The checks only read what the site returns. Caliper never submits forms, guesses passwords or sends attack payloads, and it skips links that look like actions, such as `/logout` or `?remove_item=`.

**Email and domains**
- SPF: missing, duplicated, too permissive, or needing more than 10 lookups
- DMARC: missing, not blocking fake email, or leaving subdomains unprotected
- DKIM keys that are too short. Not finding a key is never reported as DKIM being off, because keys can have any name.
- CAA records and DNSSEC
- SPF records that include lists that don't exist, a permanent error under RFC 7208
- The MTA-STS policy file, when the domain says it has one: whether it can be fetched, is valid, enforces encryption and names the real mail servers. This is the one file a domain check fetches by default; it is published for every mail server to read.
- BIMI logo records that are broken or can't be shown
- Subdomains named in public certificates (crt.sh, or CertSpotter if crt.sh doesn't answer), and subdomains whose DNS alias points to a hosting service that no longer holds them. These are found with DNS. With `--check-takeovers`, subdomains that point to services such as GitHub Pages or Heroku get one visit, to see the service's page for unclaimed addresses.
- With `--include-subdomains`: forgotten test, old and admin sites, and expired certificates
- With `--check-lookalikes`: registered domains that look like the company's, found with DNS alone

**Office networks**
- Telnet and FTP, which send passwords unencrypted
- Remote Desktop, VNC and databases that other devices can reach
- Windows file sharing open to the internet
- Login pages without HTTPS, and expired certificates
- Software versions that look old. These say "possibly outdated; confirm", as vendors often fix problems without changing the version.

A network scan accepts a private range of up to 1,024 addresses, or one public address. It makes at most 64 connections at once and 2 per device. It never tries a password, and sends nothing at all to printers or databases.

### What it can't tell you

- It doesn't log in, so it sees only public pages.
- It reads links in the HTML. Pages that a single-page app builds in the browser may be missed, unless you add `--deep`.
- It can't test for flaws such as SQL injection, broken access control or unsafe file uploads, because that means sending input meant to make the site misbehave. Check for those by hand and add what you find with `caliper add` or **Add finding** in the app.
- It recognizes common libraries by their address or header comment. Libraries bundled without either are missed.
- A network scan misses devices that answer on none of the ports it tries, and sees only what is reachable from where it runs.

The report lists anything a scan left out, such as pages beyond the limit. A report with no findings doesn't prove that anything is secure.

### Attack chains

Some findings are much worse together, so reports, `caliper show` and the app group them into attack chains, such as weak email protection plus published staff addresses (invoice fraud), a vulnerable WordPress plugin plus a public list of login names (site takeover), or a leaked key plus an open API or cloud store (data exposure). A chain goes away when any of its findings is fixed or dismissed.

### Exploited vulnerabilities

`caliper update-data` downloads CISA's [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), which is public and needs no key. Findings whose CVEs are on it are marked "Actively exploited in the wild (CISA KEV)" everywhere. Install it again now and then, and run `caliper recheck` to mark existing findings.

### WordPress vulnerability data

Known vulnerabilities in WordPress, plugins and themes come from [Wordfence Intelligence](https://www.wordfence.com/products/wordfence-intelligence/), whose feed needs a free API key. Install it once, and again every week or two:

```
caliper update-data --wordfence-key YOUR_KEY
```

This installs CISA's list too.

or under Settings in the app. The key is used for the download and not stored. Without the data, WordPress software is still recognized and reported when it is out of date or withdrawn, but not matched against published vulnerabilities.

## Your data

Everything stays on your computer. A domain check asks your computer's DNS servers, and the public certificate search at crt.sh, about the domain. A website scan asks the WordPress directory (api.wordpress.org) for the newest versions of the plugins and themes it finds, sending only their names, never the site's address; turn that off with `--no-wordpress-lookup`. Project files contain confidential findings, so keep them out of version control. Cookie values, page source and unmasked keys are never saved.

## Building from source

Needs the current stable [Rust](https://rustup.rs) (tested with 1.100), and the Visual Studio C++ build tools on Windows.

```
cargo install --path crates/caliper-cli
cargo install --path crates/caliper-desktop
```

On Linux the desktop app needs the X11 or Wayland development libraries, such as `libxkbcommon-dev`, `libwayland-dev` and `libgl1-mesa-dev`.

For development:

```
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p caliper-reporter --example sample -- FOLDER      # writes a sample report
cargo run -p caliper-auditor --example update_advisories      # refreshes the library vulnerabilities
```

Library vulnerability data comes from [OSV](https://osv.dev), which includes the GitHub Advisory Database (CC BY 4.0). The embedded fonts, Plus Jakarta Sans and IBM Plex Mono, use the SIL Open Font License; see `assets/fonts`.

## License

Caliper is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). Commercial use needs a separate license from the author.
