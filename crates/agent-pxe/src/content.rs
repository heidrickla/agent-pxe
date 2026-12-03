//! What TFTP and HTTP serve on one interface: generated vendor configs first, then the mounted
//! directories, and the event sinks that tag each transfer with its interface and the MAC behind
//! the peer address.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use pxe_http::HttpEvent;
use pxe_model::Mac;
use pxe_tftp::TftpEvent;
use serde_json::json;
use served_root::{Content, ContentRequest, Lookup};

use crate::config::{VendorConfig, template_values};
use crate::events::Events;
use crate::host::Host;

/// Generated configs for third-party chains (`grub.cfg`), rendered per request with the
/// arrival interface's address and the requester's MAC.
pub struct Generated {
    pub interface: String,
    pub configs: Arc<Vec<VendorConfig>>,
    pub http_port: u16,
    pub host: Arc<dyn Host>,
}

impl core::fmt::Debug for Generated {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Generated")
            .field("interface", &self.interface)
            .finish_non_exhaustive()
    }
}

impl Content for Generated {
    fn lookup(&self, request: &ContentRequest<'_>) -> Lookup {
        let Some(config) = self
            .configs
            .iter()
            .find(|c| c.path.as_slice() == request.components)
        else {
            return Lookup::Pass;
        };
        let Some(server) = self.host.address(&self.interface) else {
            return Lookup::NotFound;
        };
        let mac = match request.peer {
            IpAddr::V4(ip) if config.template.uses("mac") => {
                self.host
                    .neighbour(ip, &self.interface, crate::host::soon())
            }
            _ => None,
        };
        match config
            .template
            .render(&template_values(server, mac, self.http_port))
        {
            Some(text) => Lookup::Document {
                bytes: text.into_bytes(),
                content_type: "text/plain; charset=utf-8",
            },
            None => Lookup::NotFound,
        }
    }
}

/// Tags transfer events with the interface and the peer's MAC.
pub struct Sink {
    pub interface: String,
    pub host: Arc<dyn Host>,
    pub events: Arc<dyn Events>,
}

impl core::fmt::Debug for Sink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sink")
            .field("interface", &self.interface)
            .finish_non_exhaustive()
    }
}

impl Sink {
    fn mac(&self, peer: SocketAddr) -> Option<Mac> {
        match peer.ip() {
            IpAddr::V4(ip) => self
                .host
                .neighbour(ip, &self.interface, crate::host::soon()),
            IpAddr::V6(_) => None,
        }
    }

    fn emit(&self, kind: &str, peer: SocketAddr, detail: serde_json::Value) {
        self.events
            .emit(kind, Some(&self.interface), self.mac(peer), detail);
    }
}

impl pxe_tftp::EventSink for Sink {
    fn emit(&self, event: TftpEvent) {
        let kind = event.kind();
        match event {
            TftpEvent::Started {
                peer,
                path,
                size,
                blksize,
                windowsize,
            } => self.emit(
                kind,
                peer,
                json!({ "peer": peer.to_string(), "path": path, "size": size, "blksize": blksize, "windowsize": windowsize }),
            ),
            TftpEvent::Done { peer, path, bytes } => self.emit(
                kind,
                peer,
                json!({ "peer": peer.to_string(), "path": path, "bytes": bytes }),
            ),
            TftpEvent::Error {
                peer,
                path,
                code,
                message,
            }
            | TftpEvent::ClientAbort {
                peer,
                path,
                code,
                message,
            } => self.emit(
                kind,
                peer,
                json!({ "peer": peer.to_string(), "path": path, "code": code, "message": message }),
            ),
            TftpEvent::Busy { peer } => self.emit(kind, peer, json!({ "peer": peer.to_string() })),
            TftpEvent::RecvFailed { message } | TftpEvent::ListenerFailed { message } => {
                self.events.emit(
                    kind,
                    Some(&self.interface),
                    None,
                    json!({ "message": message }),
                );
            }
            TftpEvent::SpawnFailed { peer, message } => self.emit(
                kind,
                peer,
                json!({ "peer": peer.to_string(), "message": message }),
            ),
            TftpEvent::Refused { peer, path } => self.emit(
                kind,
                peer,
                json!({ "peer": peer.to_string(), "path": path }),
            ),
        }
    }
}

impl pxe_http::EventSink for Sink {
    fn emit(&self, event: HttpEvent) {
        match event {
            HttpEvent::Served {
                peer,
                method,
                path,
                status,
                bytes,
            } => self.emit(
                "http-fetch",
                peer,
                json!({ "peer": peer.to_string(), "method": method, "path": path, "status": status, "bytes": bytes }),
            ),
            HttpEvent::HeaderTimeout { peer } => {
                self.emit("http-header-timeout", peer, json!({ "peer": peer.to_string() }));
            }
            HttpEvent::IdleClosed { peer } => {
                self.emit("http-idle", peer, json!({ "peer": peer.to_string() }));
            }
            HttpEvent::WriteFailed {
                peer,
                path,
                message,
            } => self.emit(
                "http-error",
                peer,
                json!({ "peer": peer.to_string(), "path": path, "message": message }),
            ),
            HttpEvent::StreamEnded {
                peer,
                kind,
                subject,
                end,
                bytes,
            } => self.emit(
                if kind == pxe_http::ReportKind::Log {
                    "log-stream-ended"
                } else {
                    "capture-ended"
                },
                peer,
                json!({ "peer": peer.to_string(), "subject": format!("{subject:?}"), "end": format!("{end:?}"), "bytes": bytes }),
            ),
            HttpEvent::Busy { peer } => {
                self.emit("http-busy", peer, json!({ "peer": peer.to_string() }));
            }
            HttpEvent::AcceptFailed { message } => self.events.emit(
                "http-accept-failed",
                Some(&self.interface),
                None,
                json!({ "message": message }),
            ),
            HttpEvent::ListenerFailed { message } => self.events.emit(
                "http-listener-failed",
                Some(&self.interface),
                None,
                json!({ "message": message }),
            ),
            HttpEvent::SpawnFailed { peer, message } => self.emit(
                "http-spawn-failed",
                peer,
                json!({ "peer": peer.to_string(), "message": message }),
            ),
            HttpEvent::Refused { peer } => {
                self.emit("http-refused", peer, json!({ "peer": peer.to_string() }));
            }
        }
    }
}

/// Reports have no store before milestone 6, so every reporting route is refused.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoReports;

impl pxe_http::Reports for NoReports {
    fn open(&self, _report: &pxe_http::Report) -> Result<Box<dyn pxe_http::Intake>, u16> {
        Err(404)
    }

    fn open_stream(&self, _report: &pxe_http::Report) -> Result<pxe_http::Stream, u16> {
        Err(404)
    }
}
