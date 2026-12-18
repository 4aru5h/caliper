//! Runs every kind of Caliper scan, from a request to a saved project, and
//! the edits and exports that follow. The command line and the desktop app
//! both use it, so they follow the same rules.

pub mod audit;
pub mod jobs;
pub mod kev_data;
pub mod manual;
pub mod profile;
mod redact;
pub mod report;
pub mod scan;
pub mod stack_data;
pub mod wordpress_data;
