/// What to do once a port has accepted a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// Send nothing and read nothing. For services that only answer commands,
    /// and for printers, which may print whatever they receive.
    Quiet,
    /// Send nothing, but read the greeting.
    Greeting,
    /// Ask for the front page.
    Http,
    /// Read the certificate, then ask for the front page.
    Https,
    /// Ask Windows file sharing which versions it speaks and whether it
    /// requires signing. Nothing is signed in to or opened.
    Smb,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Port {
    pub number: u16,
    /// What usually runs there.
    pub name: &'static str,
    pub probe: Probe,
}

const fn port(number: u16, name: &'static str, probe: Probe) -> Port {
    Port {
        number,
        name,
        probe,
    }
}

/// Every port that is ever tried, the likeliest to answer first.
pub const PORTS: &[Port] = &[
    port(443, "HTTPS", Probe::Https),
    port(80, "HTTP", Probe::Http),
    port(445, "Windows file sharing", Probe::Smb),
    port(22, "SSH", Probe::Greeting),
    port(3389, "Remote Desktop", Probe::Quiet),
    port(139, "Windows file sharing (old)", Probe::Quiet),
    port(8080, "HTTP", Probe::Http),
    port(8443, "HTTPS", Probe::Https),
    port(8000, "HTTP", Probe::Http),
    port(3000, "HTTP (dev/app)", Probe::Http),
    port(5000, "HTTP (dev/app)", Probe::Http),
    port(8081, "HTTP (alt)", Probe::Http),
    port(8888, "HTTP (alt)", Probe::Http),
    port(9000, "HTTP (admin/app)", Probe::Http),
    port(9090, "HTTP (admin/metrics)", Probe::Http),
    port(23, "Telnet", Probe::Greeting),
    port(21, "FTP", Probe::Greeting),
    port(25, "Mail server", Probe::Greeting),
    port(587, "Mail submission", Probe::Greeting),
    port(465, "SMTPS", Probe::Quiet),
    port(110, "POP3", Probe::Greeting),
    port(143, "IMAP", Probe::Greeting),
    port(993, "IMAPS", Probe::Quiet),
    port(995, "POP3S", Probe::Quiet),
    port(53, "DNS", Probe::Quiet),
    port(389, "LDAP", Probe::Quiet),
    port(636, "LDAPS", Probe::Quiet),
    port(5900, "VNC", Probe::Greeting),
    port(2375, "Docker API (unencrypted)", Probe::Http),
    port(2379, "etcd", Probe::Quiet),
    port(6443, "Kubernetes API", Probe::Https),
    port(3306, "MySQL", Probe::Greeting),
    port(5432, "PostgreSQL", Probe::Quiet),
    port(1433, "SQL Server", Probe::Quiet),
    port(1521, "Oracle Database", Probe::Quiet),
    port(27017, "MongoDB", Probe::Quiet),
    port(6379, "Redis", Probe::Quiet),
    port(9200, "Elasticsearch", Probe::Http),
    port(5984, "CouchDB", Probe::Http),
    port(5601, "Kibana", Probe::Http),
    port(11211, "Memcached", Probe::Quiet),
    port(9100, "Printer", Probe::Quiet),
    port(515, "Printer", Probe::Quiet),
    port(631, "Printer", Probe::Quiet),
];
