//! HTTP/1.1 request parser, response writer, static file serving with ranges and the router
//! (a subset of RFC 9110 and RFC 9112).
//!
//! GET and HEAD go to the [`served_root::Site`]: dynamic content first, then the mounted
//! roots. POST and PUT go only to the reporting routes, each with its own body cap, through
//! [`report::Reports`].

pub mod date;
pub mod range;
pub mod report;
pub mod request;
pub mod server;

pub use report::{Intake, Report, ReportKind, Reports, Response, Stream, StreamEnd, Subject};
pub use server::{
    Admission, Config, ConfigError, EventSink, HttpEvent, Server, Spawner, admit_all, spawn_thread,
};
