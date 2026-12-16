use std::time::Duration;

use caliper_core::{DnsAnswer, RecordKind};
use hickory_resolver::TokioResolver;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{RData, RecordType};

use crate::ReconError;

/// Something that answers DNS questions.
pub trait Resolve: Sync {
    fn lookup(&self, name: &str, kind: RecordKind) -> impl Future<Output = DnsAnswer> + Send;
}

/// The DNS servers that this computer is set up to use.
pub struct SystemResolver(TokioResolver);

impl SystemResolver {
    pub fn new() -> Result<Self, ReconError> {
        let failed = |error: NetError| ReconError::Resolver(error.to_string());
        let mut builder = TokioResolver::builder_tokio().map_err(failed)?;
        let options = builder.options_mut();
        options.timeout = Duration::from_secs(3);
        options.attempts = 2;
        builder.build().map(Self).map_err(failed)
    }
}

impl Resolve for SystemResolver {
    async fn lookup(&self, name: &str, kind: RecordKind) -> DnsAnswer {
        let wanted = match kind {
            RecordKind::Txt => RecordType::TXT,
            RecordKind::Mx => RecordType::MX,
            RecordKind::Ns => RecordType::NS,
            RecordKind::Caa => RecordType::CAA,
            RecordKind::Ds => RecordType::DS,
            RecordKind::A => RecordType::A,
            RecordKind::Cname => RecordType::CNAME,
        };
        // The dot stops the resolver from adding the local network's suffix.
        match self.0.lookup(format!("{name}."), wanted).await {
            Ok(answer) => {
                let records: Vec<_> = answer
                    .answers()
                    .iter()
                    // Aliases that led to the answer are listed too.
                    .filter(|record| record.record_type() == wanted)
                    .map(|record| text(&record.data))
                    .collect();
                if records.is_empty() {
                    DnsAnswer::NoRecords
                } else {
                    DnsAnswer::Records(records)
                }
            }
            // A server that failed or refused can be reported this way too,
            // which must not be taken to mean that there is no record.
            Err(NetError::Dns(DnsError::NoRecordsFound(answer))) => match answer.response_code {
                ResponseCode::NoError => DnsAnswer::NoRecords,
                ResponseCode::NXDomain => DnsAnswer::NoSuchName,
                _ => DnsAnswer::Failed,
            },
            Err(_) => DnsAnswer::Failed,
        }
    }
}

fn text(data: &RData) -> String {
    match data {
        // Long records are split into parts, which belong together.
        RData::TXT(record) => {
            let bytes: Vec<u8> = record.txt_data.iter().flatten().copied().collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        other => other.to_string(),
    }
}
