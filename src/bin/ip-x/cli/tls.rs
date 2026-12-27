use super::output::{csv_field, opt_u64, push_csv_cert_metadata, push_csv_error, push_csv_unresolved_row};
use super::{CsvRow, ProbeFlowConfig, run_probe_flow};
use clap::ArgMatches;
use ip_x::model::TlsObservation;
use ip_x::report::render_tls;
use ip_x::style::Style;
use ip_x::tls as ip_tls;
use std::process::ExitCode;

pub(super) async fn run_tls(sub_m: &ArgMatches, style: Style) -> ExitCode {
    let insecure = sub_m.get_flag("insecure");
    let protocol = super::parse_tls_protocol(sub_m);
    let expectation = match super::parse_tls_expectation(sub_m) {
        Ok(expectation) => expectation,
        Err(err) => return super::usage_error(err),
    };
    let expect = expectation.map(|expectation| {
        Box::new(move |obs: &TlsObservation| expectation.violation(obs)) as super::ExpectCheck<TlsObservation>
    });
    run_probe_flow(
        sub_m,
        ProbeFlowConfig {
            style,
            render: render_tls,
            sort_key: |obs: &TlsObservation| obs.destination,
            failed: |obs: &TlsObservation| !obs.success,
            fatal_failure: None,
            csv_render: Some(render_tls_csv),
            expect,
            probe: move |host: String, dest: std::net::SocketAddr, timeout: std::time::Duration| async move {
                let trust = if insecure {
                    ip_tls::TlsTrust::Insecure
                } else {
                    ip_tls::TlsTrust::SystemRoots
                };
                let options = ip_tls::TlsProbeOptions::new(&host, timeout)
                    .protocol(protocol)
                    .trust(trust);
                ip_tls::probe_with_options(dest, options).await
            },
        },
    )
    .await
}

fn render_tls_csv(rows: &[CsvRow<'_, TlsObservation>]) -> String {
    let mut out = String::from(
        "host,destination,sni,success,version,cipher,alpn,subject,issuer,serial_number,signature_algorithm,public_key_algorithm,public_key_bits,issuer_chain,not_before_utc,not_after_utc,sans,covers,latency_ms,failure_kind,failure_message,error\n",
    );
    for row in rows {
        match row {
            CsvRow::Target { target: host, results } => {
                for o in *results {
                    out.push_str(&csv_field(host));
                    out.push(',');
                    out.push_str(&csv_field(&o.destination.to_string()));
                    out.push(',');
                    out.push_str(&csv_field(&o.sni));
                    out.push(',');
                    out.push(if o.success { '1' } else { '0' });
                    out.push(',');
                    out.push_str(&csv_field(o.version.as_deref().unwrap_or("")));
                    out.push(',');
                    out.push_str(&csv_field(o.cipher.as_deref().unwrap_or("")));
                    out.push(',');
                    out.push_str(&csv_field(o.alpn.as_deref().unwrap_or("")));
                    out.push(',');
                    let cert = o.certificate.as_ref();
                    out.push_str(&csv_field(cert.map_or("", |c| c.subject.as_str())));
                    out.push(',');
                    out.push_str(&csv_field(cert.map_or("", |c| c.issuer.as_str())));
                    push_csv_cert_metadata(&mut out, cert);
                    out.push(',');
                    out.push_str(&csv_field(cert.and_then(|c| c.not_before_utc.as_deref()).unwrap_or("")));
                    out.push(',');
                    out.push_str(&csv_field(cert.and_then(|c| c.not_after_utc.as_deref()).unwrap_or("")));
                    out.push(',');
                    out.push_str(&csv_field(&cert.map_or_default(|c| c.sans.join(";"))));
                    out.push(',');
                    out.push_str(match cert {
                        Some(c) if c.covers_hostname(&o.sni) => "yes",
                        Some(_) => "no",
                        None => "",
                    });
                    out.push(',');
                    out.push_str(&csv_field(&opt_u64(o.latency_ms)));
                    out.push(',');
                    out.push_str(&csv_field(o.failure.as_ref().map_or("", |e| e.kind.as_str())));
                    out.push(',');
                    out.push_str(&csv_field(o.failure.as_ref().map_or("", |e| e.message.as_str())));
                    push_csv_error(&mut out, None);
                    out.push('\n');
                }
            }
            CsvRow::Unresolved { target: host, error } => push_csv_unresolved_row(&mut out, host, 20, error),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ip_x::model::{CertificateSummary, FailureKind, ProbeError, TlsObservation};

    fn obs(destination: &str, success: bool, version: Option<&str>) -> TlsObservation {
        TlsObservation {
            destination: destination.parse().unwrap(),
            sni: "example.com".into(),
            success,
            version: version.map(str::to_string),
            cipher: Some("AES_256_GCM".into()),
            alpn: Some("h2".into()),
            certificate: success.then(|| CertificateSummary {
                subject: "CN=example.com".into(),
                issuer: "CN=CA".into(),
                not_before_utc: None,
                not_after_utc: Some("2027-01-01T00:00:00Z".into()),
                sans: vec!["example.com".into()],
                ip_sans: Vec::new(),
                issuer_chain: vec![CertificateSummary {
                    subject: "CN=Intermediate".into(),
                    issuer: "CN=Root".into(),
                    not_before_utc: None,
                    not_after_utc: None,
                    sans: Vec::new(),
                    ip_sans: Vec::new(),
                    issuer_chain: Vec::new(),
                    serial_number: None,
                    signature_algorithm: None,
                    public_key_algorithm: None,
                    public_key_bits: None,
                }],
                serial_number: Some("01:ab".into()),
                signature_algorithm: Some("sha256WithRSAEncryption".into()),
                public_key_algorithm: Some("RSA".into()),
                public_key_bits: Some(2048),
            }),
            latency_ms: success.then_some(7),
            failure: (!success).then(|| ProbeError {
                kind: FailureKind::ConnectionRefused,
                message: "connection refused".into(),
                stage: None,
            }),
        }
    }

    #[test]
    fn render_tls_csv_emits_handshake_details() {
        let results = [
            obs("192.0.2.1:443", true, Some("TLSv1.3")),
            obs("192.0.2.2:443", false, None),
        ];
        let out = render_tls_csv(&[CsvRow::Target {
            target: "example.com",
            results: &results,
        }]);
        let mut lines = out.lines();
        assert_eq!(
            lines.next(),
            Some(
                "host,destination,sni,success,version,cipher,alpn,subject,issuer,serial_number,signature_algorithm,public_key_algorithm,public_key_bits,issuer_chain,not_before_utc,not_after_utc,sans,covers,latency_ms,failure_kind,failure_message,error"
            )
        );
        assert_eq!(
            lines.next(),
            Some(
                "example.com,192.0.2.1:443,example.com,1,TLSv1.3,AES_256_GCM,h2,CN=example.com,CN=CA,01:ab,sha256WithRSAEncryption,RSA,2048,CN=Intermediate,,2027-01-01T00:00:00Z,example.com,yes,7,,,"
            )
        );
        assert_eq!(
            lines.next(),
            Some(
                "example.com,192.0.2.2:443,example.com,0,,AES_256_GCM,h2,,,,,,,,,,,,,connection_refused,connection refused,"
            )
        );
        assert!(lines.next().is_none());
    }
}
