# Caliper user guide

Caliper checks the security of a business's website, email domain and office network, and turns the results into reports you can hand to the client.

It scores each finding with CVSS v3.1, and explains it in plain language with an estimate of the work to fix it. It runs entirely in the terminal, and exports reports as PDF, HTML or SARIF.

**Only scan what you own or have written permission to test.** Caliper asks who authorized each scan and records the name in the report.

Caliper comes as two programs that share everything: `caliper`, for the terminal, and **Caliper Desktop** (`caliper-desktop`), a desktop app with the same scans, review and reports in a window.

## The desktop app

Start `caliper-desktop`. It has six tabs:

| Tab | What it is for |
|---|---|
| Dashboard | Where to start, or the open project at a glance: findings by severity, what was checked, and rechecking after fixes |
| New scan | Choose a full audit, a website, an email domain or an office network, say who authorized it, and watch each request as it runs |
| Findings | Every finding in a table you can sort and filter. Select one to read what it means, how much work the fix is, where it was seen and the settings that fix it. Confirm, dismiss, edit, or add a finding you verified by hand. |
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

The [screenshots](../screenshots/README.md) show this demo in the terminal and in the desktop app.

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
| Simple | The client: what each problem means, and how much work the fix is |
| Technical | Developers and auditors: CVSS vectors, evidence, settings to copy, DNS records, devices and responses |
| Monthly, for the owner | One page in plain language: what was checked this month, what changed, and the work you did, such as staff training |

Dismissed findings are left out of the reports. Findings you haven't reviewed are included and marked as automated.

PDF export uses Microsoft Edge, Google Chrome or Chromium, so one of them must be installed. Set `CALIPER_BROWSER` to its path if Caliper can't find it.

### Nerd Mode

Caliper speaks plain language by default. **Nerd Mode**, `--nerd` on any command, shows everything: CVSS vectors, requests, redirects, headers, certificate chains, DNS records and devices.

For a website on Nginx, Apache, Cloudflare, Vercel or Netlify, findings about security headers come with the settings to copy.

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
| `caliper update-data --wordfence-key KEY` | Installs the WordPress vulnerability data (see below) |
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

The checks only read what the site returns. Caliper never submits forms, guesses passwords or sends attack payloads, and it skips links that look like actions, such as `/logout` or `?remove_item=`.

**Email and domains**
- SPF: missing, duplicated, too permissive, or needing more than 10 lookups
- DMARC: missing, not blocking fake email, or leaving subdomains unprotected
- DKIM keys that are too short. Not finding a key is never reported as DKIM being off, because keys can have any name.
- CAA records and DNSSEC
- Subdomains named in public certificates. They are listed, never contacted.

**Office networks**
- Telnet and FTP, which send passwords unencrypted
- Remote Desktop, VNC and databases that other devices can reach
- Windows file sharing open to the internet
- Login pages without HTTPS, and expired certificates
- Software versions that look old. These say "possibly outdated; confirm", as vendors often fix problems without changing the version.

A network scan accepts a private range of up to 1,024 addresses, or one public address. It makes at most 64 connections at once and 2 per device. It never tries a password, and sends nothing at all to printers or databases.

### What it can't tell you

- It doesn't log in, so it sees only public pages.
- It reads links in the HTML. Pages that a single-page app builds in the browser may be missed.
- It can't test for flaws such as SQL injection, broken access control or unsafe file uploads, because that means sending input meant to make the site misbehave. Check for those by hand and add what you find with `caliper add` or **Add finding** in the app.
- It recognizes common libraries by their address or header comment. Libraries bundled without either are missed.
- A network scan misses devices that answer on none of the ports it tries, and sees only what is reachable from where it runs.

The report lists anything a scan left out, such as pages beyond the limit. A report with no findings doesn't prove that anything is secure.

### WordPress vulnerability data

Known vulnerabilities in WordPress, plugins and themes come from [Wordfence Intelligence](https://www.wordfence.com/products/wordfence-intelligence/), whose feed needs a free API key. Install it once, and again every week or two:

```
caliper update-data --wordfence-key YOUR_KEY
```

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

Library vulnerability data comes from [OSV](https://osv.dev), which includes the GitHub Advisory Database (CC BY 4.0). The embedded fonts, Plus Jakarta Sans and IBM Plex Mono, use the SIL Open Font License; see `../assets/fonts`.
