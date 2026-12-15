//! A deliberately vulnerable website, for demonstrating and testing Caliper.
//!
//! "Harbor Lane Bakery" is made up. Every password and key below is fake, and
//! nothing here can be exploited: the pages are fixed text that only look like
//! a badly maintained WordPress site. It listens on 127.0.0.1 only.
//!
//! ```text
//! cargo run -p caliper-engine --example vulnerable_site            # port 8088
//! cargo run -p caliper-engine --example vulnerable_site -- 9000
//! caliper http://127.0.0.1:8088 --authorized-by "Demo Owner"
//! ```

use axum::Router;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};

const HOME: &str = r#"<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8">
<title>Harbor Lane Bakery | Fresh bread in Bandra</title>
<meta name="generator" content="WordPress 6.1.1" />
<link rel="stylesheet" href="/wp-content/themes/astra/style.css?ver=2.5.0">
<script src="/assets/js/jquery-1.12.4.min.js"></script>
<script src="/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.3.1"></script>
<script src="/assets/js/app.js"></script>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@4.0.0/dist/js/bootstrap.min.js"></script>
</head><body>
<header><h1>Harbor Lane Bakery</h1><nav>
<a href="/menu">Menu</a> <a href="/order">Order online</a> <a href="/careers">Careers</a> <a href="/my-account">My account</a>
</nav></header>
<main><p>Sourdough, pav and cakes, baked every morning since 1998.</p></main>
</body></html>"#;

const MENU: &str = r#"<!DOCTYPE html><html><head><title>Menu | Harbor Lane Bakery</title></head>
<body><h1>Menu</h1><ul><li>Sourdough loaf</li><li>Ladi pav</li><li>Plum cake</li></ul>
<a href="/">Home</a></body></html>"#;

const ORDER: &str = r#"<!DOCTYPE html><html><head><title>Order online | Harbor Lane Bakery</title></head>
<body><h1>Order online</h1>
<form method="post" action="/order">
<input type="text" name="name"><input type="tel" name="phone"><textarea name="items"></textarea>
<button>Place order</button></form></body></html>"#;

const CAREERS: &str = r#"<!DOCTYPE html><html><head><title>Careers | Harbor Lane Bakery</title></head>
<body><h1>Join our team</h1>
<form method="post" action="/careers/apply" enctype="multipart/form-data">
<input type="text" name="full_name"><input type="email" name="email">
<input type="file" name="resume"><button>Apply</button></form></body></html>"#;

const ACCOUNT: &str = r#"<!DOCTYPE html><html><head><title>My account | Harbor Lane Bakery</title></head>
<body><h1>Log in</h1>
<form method="get" action="/my-account/login">
<input type="text" name="username"><input type="password" name="password"><button>Log in</button>
</form></body></html>"#;

/// A bundle with a fake key written into it, the way real ones leak.
const APP_JS: &str = concat!(
    "/* Harbor Lane Bakery storefront */\n",
    "var stripe = Stripe('sk_",
    "live_DEMOonlyNOTaREALkey000000');\n",
    "function addToCart(id) { return fetch('/cart?add=' + id); }\n",
    "//# sourceMappingURL=app.js.map\n"
);

const SOURCE_MAP: &str = r#"{"version":3,"file":"app.js","sources":["src/cart.ts","src/stripe.ts"],"names":[],"mappings":"AAAA"}"#;

const JQUERY: &str =
    "/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */\n!function(){}();\n";

const ENV: &str = concat!(
    "APP_NAME=HarborLane\n",
    "APP_ENV=production\n",
    "DB_HOST=127.0.0.1\n",
    "DB_DATABASE=harborlane_wp\n",
    "DB_USERNAME=harborlane\n",
    "DB_PASSWORD=demo-only-not-a-real-password\n",
    "STRIPE_SECRET_KEY=sk_",
    "live_DEMOonlyNOTaREALkey000000\n",
    "MAIL_PASSWORD=demo-only-not-a-real-password\n"
);

const BACKUP: &str = "-- MySQL dump 10.13  Distrib 8.0.32, for Linux (x86_64)\n\
-- Host: localhost    Database: harborlane_wp\n\
CREATE TABLE `wp_users` (`ID` bigint, `user_login` varchar(60), `user_pass` varchar(255));\n\
INSERT INTO `wp_users` VALUES (1,'admin','$P$DEMOonlyNOTaREALhash000000');\n";

const WP_CONFIG: &str = "<?php\n\
define( 'DB_NAME', 'harborlane_wp' );\n\
define( 'DB_USER', 'harborlane' );\n\
define( 'DB_PASSWORD', 'demo-only-not-a-real-password' );\n\
define( 'DB_HOST', 'localhost' );\n";

const PHPINFO: &str = r#"<!DOCTYPE html><html><head><title>PHP 7.4.3 - phpinfo()</title></head>
<body><h1 class="p">PHP Version 7.4.3</h1><table><tr><td>System</td><td>Linux bakery-web 5.4.0</td></tr></table></body></html>"#;

const LISTING: &str = r#"<!DOCTYPE html><html><head><title>Index of /wp-content/uploads</title></head>
<body><h1>Index of /wp-content/uploads</h1><pre>
<a href="2023/">2023/</a>
<a href="2024/">2024/</a>
<a href="staff-salaries-2024.xlsx">staff-salaries-2024.xlsx</a>
</pre></body></html>"#;

const CF7_README: &str = "=== Contact Form 7 ===\n\
Contributors: takayukister\n\
Stable tag: 5.3.1\n\
\n\
== Changelog ==\n\
\n\
= 5.3.1 =\n\
* Minor fixes\n";

const THEME_STYLE: &str =
    "/*\nTheme Name: Astra\nAuthor: Brainstorm Force\nVersion: 2.5.0\n*/\nbody{margin:0}\n";

const USERS: &str =
    r#"[{"id":1,"name":"Admin","slug":"admin"},{"id":2,"name":"Priya Nair","slug":"priya"}]"#;

const ROBOTS: &str =
    "User-agent: *\nDisallow: /wp-admin/\nDisallow: /backup/\nSitemap: /sitemap.xml\n";

const NOT_FOUND: &str = r#"<!DOCTYPE html><html><head><title>Page not found | Harbor Lane Bakery</title></head>
<body><h1>Oops, that page is gone</h1><a href="/">Back to the bakery</a></body></html>"#;

async fn serve(uri: Uri, request_headers: HeaderMap) -> Response {
    let html = "text/html; charset=UTF-8";
    let text = "text/plain";
    let (status, content_type, body): (StatusCode, &str, &str) = match uri.path() {
        "/" => (StatusCode::OK, html, HOME),
        "/menu" => (StatusCode::OK, html, MENU),
        "/order" => (StatusCode::OK, html, ORDER),
        "/careers" => (StatusCode::OK, html, CAREERS),
        "/my-account" => (StatusCode::OK, html, ACCOUNT),
        "/assets/js/app.js" => (StatusCode::OK, "application/javascript", APP_JS),
        "/assets/js/app.js.map" => (StatusCode::OK, "application/json", SOURCE_MAP),
        "/assets/js/jquery-1.12.4.min.js" => (StatusCode::OK, "application/javascript", JQUERY),
        "/wp-content/plugins/contact-form-7/includes/js/index.js" => (
            StatusCode::OK,
            "application/javascript",
            "/* contact form */\n",
        ),
        "/wp-content/plugins/contact-form-7/readme.txt" => (StatusCode::OK, text, CF7_README),
        "/wp-content/themes/astra/style.css" => (StatusCode::OK, "text/css", THEME_STYLE),
        "/wp-content/uploads/" => (StatusCode::OK, html, LISTING),
        "/wp-json/wp/v2/users" => (StatusCode::OK, "application/json", USERS),
        "/xmlrpc.php" => (
            StatusCode::METHOD_NOT_ALLOWED,
            text,
            "XML-RPC server accepts POST requests only.",
        ),
        "/.env" => (StatusCode::OK, text, ENV),
        "/.git/HEAD" => (StatusCode::OK, text, "ref: refs/heads/main\n"),
        "/backup.sql" => (StatusCode::OK, "application/sql", BACKUP),
        "/wp-config.php.bak" => (StatusCode::OK, text, WP_CONFIG),
        "/phpinfo.php" => (StatusCode::OK, html, PHPINFO),
        "/robots.txt" => (StatusCode::OK, text, ROBOTS),
        _ => (StatusCode::NOT_FOUND, html, NOT_FOUND),
    };
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::SERVER,
        HeaderValue::from_static("nginx/1.18.0 (Ubuntu)"),
    );
    headers.insert("x-powered-by", HeaderValue::from_static("PHP/7.4.3"));
    if content_type == html {
        headers.insert(
            header::SET_COOKIE,
            HeaderValue::from_static("PHPSESSID=demo0session0id; path=/"),
        );
    }
    // Trusts whichever site asks, with the visitor's cookies.
    if let Some(origin) = request_headers.get(header::ORIGIN) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
    }
    response
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|port| port.parse().ok())
        .unwrap_or(8088);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("the port is free");
    println!("Harbor Lane Bakery (deliberately vulnerable demo) on http://127.0.0.1:{port}/");
    println!("It answers only on this computer. Press Ctrl+C to stop.");
    axum::serve(listener, Router::new().fallback(serve))
        .await
        .expect("the demo site runs");
}
