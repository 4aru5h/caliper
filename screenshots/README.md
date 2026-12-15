# Screenshots

Caliper scanning **Harbor Lane Bakery**, a made-up WordPress site that is vulnerable on purpose. It runs on your own computer (127.0.0.1) only, and every password and key in it is fake. No real site was scanned.

To run the same demo:

```
cargo run -p caliper-engine --example vulnerable_site          # serves http://127.0.0.1:8088
caliper http://127.0.0.1:8088 --authorized-by "Demo Owner" --client "Harbor Lane Bakery (demo)"
```

The WordPress plugin match (CVE-2020-35489 in Contact Form 7 5.3.1) needs vulnerability data. These screenshots used a one-record demo feed holding that published advisory. With a Wordfence key, `caliper update-data` installs the full list.

| File | Shows |
|---|---|
| `cli-02-scan-results.png` | A scan's results in the terminal: 32 findings, most severe first, each in plain language with the work to fix it |
| `cli-03-nerd-mode.png` | `--nerd`: the CVE match, CVSS vectors, CWE numbers and evidence. The `.env` evidence lists setting names only, never their values. |
| `gui-04-findings.png` | The desktop app's findings, sorted by score, with the vulnerable WordPress plugin selected |
| `gui-06-settings-to-copy.png` | A finding explained in plain language, with Nginx settings to copy, chosen because the site's responses say it runs Nginx |
