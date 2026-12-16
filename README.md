# Caliper

Caliper checks the security of a business's website, email domain and office network, and turns the results into a report the owner can read. Each finding comes with a CVSS 3.1 score, a plain-language explanation of what is wrong, and where it was seen.

It comes as a command-line tool, `caliper`, and a desktop app, `caliper-desktop`. Both use the same engine and project files. Both are written in Rust.

![Findings in the desktop app](screenshots/gui-04-findings.png)

**Only scan what you own or have written permission to test.** Caliper asks who authorized every scan and records it in the report.

## What it finds

- **Websites:** exposed files (`.env`, `.git`, backups, database dumps), public OpenAPI/Swagger specs and GraphQL introspection, open cloud storage (Firebase, S3, GCS, Azure Blob) and Supabase master keys, WordPress and server-stack CVEs (with CISA KEV actively-exploited tagging), outdated JavaScript libraries, entropy-filtered secrets in scripts (including AWS, Stripe, Razorpay, Cashfree, MSG91, Brevo, Zoho, Gupshup), CORS, TLS, cookies, security headers, insecure forms, and optional `--deep` headless DOM rendering
- **Email & DNS:** whether anyone can send email in the company's name (SPF incl. >10 lookup & broken includes, DMARC, DKIM, BIMI, MTA-STS policy file), CAA, DNSSEC, passive subdomain discovery (crt.sh + CertSpotter backup), dangling-CNAME subdomain takeovers (`--check-takeovers`), and optional lookalike-domain checks (`--check-lookalikes`)
- **Office networks:** exposed remote access, databases, file sharing, unencrypted logins, OpenSSH banners, and admin panels
- **Attack chains:** correlates related open findings (such as spoofable email + published addresses, or leaked credentials + exposed APIs) into plain-English attack paths

Caliper is non-destructive. It sends ordinary, low-volume requests, and never sends exploit payloads, guesses passwords or submits forms. Flaws that need that kind of testing, such as unsafe file uploads, are pointed out for a person to test. What that person finds can then be added to the report.

## Install

Download the program for Windows, macOS or Linux from [Releases](../../releases). Or build it with [Rust](https://rustup.rs):

```
cargo install --path crates/caliper-cli
cargo install --path crates/caliper-desktop
```

## Use

```
caliper https://example.com                       # scan a website
caliper audit example.com --report report.pdf     # website, email and DNS, then a PDF report
caliper show example.com.caliper.json             # list the findings
caliper report example.com.caliper.json -o report.pdf
```

Or start `caliper-desktop`, choose **New scan**, and review the results under **Findings**.

To try it safely, run the deliberately vulnerable demo site on your own computer, then scan it:

```
cargo run -p caliper-engine --example vulnerable_site
caliper http://127.0.0.1:8088 --authorized-by "Demo Owner"
```

Run `caliper update-data` once to install the free [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) actively-exploited catalog (no API key needed). For WordPress plugin/theme CVE matching, pass a free [Wordfence Intelligence](https://www.wordfence.com/products/wordfence-intelligence/) key: `caliper update-data --wordfence-key KEY`.

## More

- [User guide](docs/guide.md): every command and option, what each check does, and what Caliper can't tell you
- [Screenshots](screenshots/README.md) of the CLI and the desktop app

## License

Caliper is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). You can read, run and change it for personal, educational, research or non-profit use. Commercial use, such as running it for paying clients or building it into a product, needs a separate license from the author: open an issue to ask.

The bundled fonts, Plus Jakarta Sans and IBM Plex Mono, use the SIL Open Font License (see `assets/fonts`). Library vulnerability data comes from [OSV](https://osv.dev), which includes the GitHub Advisory Database (CC BY 4.0).
