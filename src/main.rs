/*
 * Copyright (c) 2026 Chris Kruger <montdidier@users.noreply.github.com>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

mod config;
mod verify;

use clap::Parser;
use config::Config;
use mail_auth::MessageAuthenticator;
use opensmtpd_filter::{Address, Direction, Filter, FilterResponse, Session, SmtpFilterRunner};
use std::collections::HashMap;
use std::process::ExitCode;
use std::io;
use tracing::{info, warn};
use verify::{format_auth_results, format_received_spf, verify_message, VerificationResult};

struct DkimVerifyFilter {
    config: Config,
    authenticator: MessageAuthenticator,
    rt: tokio::runtime::Runtime,
    message_lines: HashMap<u64, Vec<Vec<u8>>>,
    pending_results: HashMap<u64, VerificationResult>,
}

impl DkimVerifyFilter {
    fn source_ip(session: &Session) -> Option<String> {
        session.src.as_ref().and_then(|a| match a {
            Address::Ip(addr) => Some(addr.ip().to_string()),
            Address::Unix(_) => None,
        })
    }
}

impl Filter for DkimVerifyFilter {
    fn on_filter_data_line(&mut self, session: &Session, line: &[u8]) -> Vec<Vec<u8>> {
        let reqid = session.reqid;

        if line != b"." {
            self.message_lines
                .entry(reqid)
                .or_default()
                .push(line.to_vec());
            return vec![];
        }

        let lines = self.message_lines.remove(&reqid).unwrap_or_default();
        let raw_message = build_raw_message(&lines);

        let mail_from = session.mailfrom.as_deref();
        let helo_domain = session.identity.as_deref();
        let source_ip = Self::source_ip(session);

        let result = self.rt.block_on(verify_message(
            &self.authenticator,
            &raw_message,
            mail_from,
            helo_domain,
            source_ip.as_deref(),
        ));

        let auth_header = format_auth_results(&self.config.hostname, &result);
        let received_spf_header = format_received_spf(&self.config.hostname, &result.spf);
        info!(
            "reqid={:016x} dkim={} spf={} aligned={} verification complete",
            reqid, result.dkim.result, result.spf.result, result.alignment_pass
        );

        if self.config.reject_on_fail {
            self.pending_results.insert(reqid, result);
        }

        let mut output = Vec::with_capacity(lines.len() + 3);
        output.push(auth_header.into_bytes());
        output.push(received_spf_header.into_bytes());
        output.extend(lines);
        output.push(b".".to_vec());
        output
    }

    fn on_filter_commit(&mut self, session: &Session) -> FilterResponse {
        if let Some(result) = self.pending_results.remove(&session.reqid) {
            let dkim_pass = result.dkim.result == "pass";
            let spf_pass = result.spf.result == "pass";
            if !dkim_pass || !spf_pass || !result.alignment_pass {
                warn!(
                    "reqid={:016x} dkim_domain={:?} rejecting message: authentication failed",
                    session.reqid, result.dkim.domain
                );
                return FilterResponse::Reject {
                    code: 550,
                    message: self.config.reject_message.clone(),
                };
            }
        }
        FilterResponse::Proceed
    }

    fn on_report_link_disconnect(&mut self, session: &Session, _direction: Direction) {
        self.message_lines.remove(&session.reqid);
        self.pending_results.remove(&session.reqid);
    }
}

fn main() -> ExitCode {
    let config = Config::parse();

    tracing_subscriber::fmt()
        .with_max_level(config.log_level)
        .with_writer(io::stderr)
        .with_ansi(false)
        .init();

    info!(
        "starting filter, hostname={}, reject_on_fail={}",
        config.hostname, config.reject_on_fail
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("failed to create tokio runtime");

    let authenticator = rt.block_on(async { MessageAuthenticator::new_system_conf() })
                          .expect("failed to create mail_auth::Authenticator");

    let reject_on_fail = config.reject_on_fail;

    let filter = DkimVerifyFilter {
        config,
        authenticator,
        rt,
        message_lines: HashMap::new(),
        pending_results: HashMap::new(),
    };

    let mut runner = SmtpFilterRunner::new(filter);
    runner
        .register_filter_data_line()
        .register_report_tx_mail(Direction::Incoming)
        .register_report_identify(Direction::Incoming)
        .register_report_connect(Direction::Incoming);

    if reject_on_fail {
        runner.register_filter_commit();
    }

    runner.run()
}

fn build_raw_message(lines: &[Vec<u8>]) -> Vec<u8> {
    let mut raw = Vec::new();
    for line in lines {
        // smtpd hands filters dot-stuffed lines (RFC 5321 §4.5.2); undo it for verification
        let line = line.strip_prefix(b".").unwrap_or(line);
        raw.extend_from_slice(line);
        raw.extend_from_slice(b"\r\n");
    }
    raw
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_raw_message_unstuffs_leading_dot() {
        let lines = ["Subject: x", "", "..composed { }", "...", "plain"].map(|l| l.as_bytes().to_vec());
        assert_eq!(
            build_raw_message(&lines),
            b"Subject: x\r\n\r\n.composed { }\r\n..\r\nplain\r\n"
        );
    }

    #[test]
    fn test_build_raw_message_preserves_8bit_bytes() {
        let lines = [b"Subject: x".to_vec(), b"".to_vec(), b"Caf\xe9".to_vec()];
        assert_eq!(
            build_raw_message(&lines),
            b"Subject: x\r\n\r\nCaf\xe9\r\n"
        );
    }
}
