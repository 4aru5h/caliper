//! The only requests a domain check sends to the domain's own web servers.
//!
//! - The MTA-STS policy, a file that the domain publishes for every mail
//!   server in the world to read.
//! - With `--check-takeovers`, one `GET /` to each subdomain whose alias
//!   points to a hosting service, to see that service's page for unclaimed
//!   addresses.
//! - With `--include-subdomains`, one `GET /` to each subdomain found, and the
//!   certificate it presents.
//!
//! Redirects are never followed, as one could lead anywhere.

use std::time::Duration;

use caliper_core::WebAnswer;
use reqwest::redirect::Policy;
use reqwest::{Client, ClientBuilder};
use url::Url;

/// How much of a page is read: enough for its title or a hosting service's
/// error page.
const MAX_PAGE_BYTES: usize = 64 * 1024;
/// How much of a policy file is kept. RFC 8461 policies are a few lines.
const MAX_POLICY_BYTES: usize = 16 * 1024;
const PATIENCE: Duration = Duration::from_secs(10);

fn client_settings() -> ClientBuilder {
    Client::builder()
        .user_agent(concat!(
            "CaliperSecurityAudit/",
            env!("CARGO_PKG_VERSION"),
            " (+non-destructive-posture-check)"
        ))
        .timeout(PATIENCE)
        .redirect(Policy::none())
}

/// Sends the requests above.
pub struct WebClient {
    client: Client,
    /// Whether certificates are read too. Tests turn this off, as their
    /// servers speak plain HTTP.
    certificates: bool,
    /// `https` normally; tests use `http`.
    secure_scheme: &'static str,
}

impl WebClient {
    pub fn new() -> Result<Self, reqwest::Error> {
        Ok(Self {
            client: client_settings().build()?,
            certificates: true,
            secure_scheme: "https",
        })
    }

    #[cfg(test)]
    /// The same, but all traffic goes to `proxy` over plain HTTP, so a test
    /// can see it.
    pub(crate) fn through(proxy: &str) -> Self {
        let proxy = reqwest::Proxy::all(proxy).unwrap();
        Self {
            client: client_settings().proxy(proxy).build().unwrap(),
            certificates: false,
            secure_scheme: "http",
        }
    }

    /// Where a domain's MTA-STS policy lives.
    pub fn policy_url(&self, domain: &str) -> Option<Url> {
        Url::parse(&format!(
            "{}://mta-sts.{domain}/.well-known/mta-sts.txt",
            self.secure_scheme
        ))
        .ok()
    }

    /// The front page of a host, over the secure scheme or plain HTTP.
    pub fn front_page(&self, host: &str, secure: bool) -> Option<Url> {
        let scheme = if secure { self.secure_scheme } else { "http" };
        Url::parse(&format!("{scheme}://{host}/")).ok()
    }

    /// Fetches a policy file, keeping its text.
    pub async fn policy(&self, url: Url) -> WebAnswer {
        self.get(url, true, MAX_POLICY_BYTES).await
    }

    /// Fetches a page, keeping its title and `Server` header but not its text.
    /// Returns the start of the text separately, for matching error pages.
    pub async fn page(&self, url: Url) -> (WebAnswer, String) {
        let mut answer = self.get(url, true, MAX_PAGE_BYTES).await;
        let text = answer.text.take().unwrap_or_default();
        answer.title = title(&text);
        if self.certificates
            && answer.url.scheme() == "https"
            && let Some(host) = answer.url.host_str()
        {
            let port = answer.url.port_or_known_default().unwrap_or(443);
            answer.certificate = caliper_crawler::tls::peek_certificate(host, port, PATIENCE)
                .await
                .ok();
        }
        (answer, text)
    }

    async fn get(&self, url: Url, keep_text: bool, limit: usize) -> WebAnswer {
        let mut response = match self.client.get(url.clone()).send().await {
            Ok(response) => response,
            Err(error) => {
                let reason = if caliper_crawler::find_rustls_cause(&error).is_some() {
                    "its certificate was rejected".to_owned()
                } else if error.is_timeout() {
                    "it didn't answer in time".to_owned()
                } else if error.is_connect() {
                    "nothing answered at that address".to_owned()
                } else {
                    "the request failed".to_owned()
                };
                return WebAnswer::failed(url, reason);
            }
        };
        let status = response.status().as_u16();
        let server = response.headers().get("server").map(|value| {
            String::from_utf8_lossy(value.as_bytes())
                .chars()
                .take(200)
                .collect()
        });
        let mut body = Vec::new();
        if keep_text {
            while let Ok(Some(chunk)) = response.chunk().await {
                let room = limit.saturating_sub(body.len());
                body.extend_from_slice(&chunk[..chunk.len().min(room)]);
                if body.len() >= limit {
                    break;
                }
            }
        }
        WebAnswer {
            url,
            status,
            error: None,
            title: None,
            server,
            certificate: None,
            unclaimed: None,
            text: keep_text.then(|| String::from_utf8_lossy(&body).into_owned()),
        }
    }
}

/// The text of a page's `<title>`, shortened.
fn title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let start = start + lower[start..].find('>')? + 1;
    let end = start + lower[start..].find("</title")?;
    let words: Vec<&str> = html.get(start..end)?.split_whitespace().collect();
    let title: String = words.join(" ").chars().take(120).collect();
    (!title.is_empty()).then_some(title)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_titles_without_trusting_them() {
        assert_eq!(
            title("<html><TITLE>\n Staging \n Login</title>").as_deref(),
            Some("Staging Login")
        );
        assert_eq!(title("<title></title>"), None);
        assert_eq!(title("no title"), None);
        assert_eq!(
            title("\u{130}\u{130}<title>\u{130}x</title>").as_deref(),
            Some("\u{130}x")
        );
    }
}
