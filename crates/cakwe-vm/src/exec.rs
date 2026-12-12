//! A process to start in the guest.
//!
//! This crate owns the request type instead of re-exporting the one from
//! `krun-init-blob`: upstream's host controller (and its `ExecRequest`) is
//! `#[cfg(unix)]`, so a Windows build has no upstream type to re-export.
//! The fields mirror the guest exec spec. On Unix the request converts to
//! the upstream type for `Controller::exec_pipes`; on Windows it converts
//! to the `krun-init-common` wire type directly.

use std::sync::Arc;

/// One guest stream that a process writes to.
///
/// The enum is `#[non_exhaustive]`. The crate can add a stream later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutputStream {
    /// The guest standard output stream.
    Stdout,
    /// The guest standard error stream.
    Stderr,
}

/// The sink that receives guest output chunks during a run.
///
/// A reader thread calls the sink for each chunk. Each stream has one
/// reader thread. Chunks from one stream arrive in the order the guest
/// wrote the bytes. The byte slice is valid only during the call.
///
/// The sink must not block for long. The sink must not panic.
pub type OutputSink = Arc<dyn Fn(OutputStream, &[u8]) + Send + Sync>;

/// The size of a guest pseudo-terminal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowSize {
    /// Terminal rows.
    pub rows: u16,
    /// Terminal columns.
    pub cols: u16,
}

/// Describes a process to start in the guest.
///
/// The first argument is `argv[0]`; without one, the program path is used.
#[derive(Clone, Default)]
pub struct ExecRequest {
    pub(crate) program: String,
    pub(crate) args: Vec<String>,
    pub(crate) env: Vec<String>,
    pub(crate) cwd: Option<String>,
    pub(crate) uid: Option<u32>,
    pub(crate) gid: Option<u32>,
    pub(crate) additional_gids: Vec<u32>,
    pub(crate) umask: Option<u32>,
    pub(crate) tty: Option<WindowSize>,
}

impl std::fmt::Debug for ExecRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExecRequest")
            .field("program", &self.program)
            .field("args", &self.args)
            .field(
                "env_keys",
                &self
                    .env
                    .iter()
                    .map(|entry| entry.split('=').next().unwrap_or_default())
                    .collect::<Vec<_>>(),
            )
            .field("cwd", &self.cwd)
            .field("uid", &self.uid)
            .field("gid", &self.gid)
            .field("additional_gids", &self.additional_gids)
            .field("umask", &self.umask)
            .field("tty", &self.tty)
            .finish()
    }
}

impl ExecRequest {
    /// Start describing a process; `program` is the path of the executable
    /// inside the guest.
    pub fn new(program: &str) -> Self {
        Self {
            program: program.to_owned(),
            ..Self::default()
        }
    }

    /// Append an argument. The first one is `argv[0]`; without any, the
    /// program path is used.
    pub fn arg(&mut self, arg: &str) -> &mut Self {
        self.args.push(arg.to_owned());
        self
    }

    /// Append an environment variable (`"KEY=value"`). The process gets
    /// exactly the variables given here.
    pub fn env_var(&mut self, var: &str) -> &mut Self {
        self.env.push(var.to_owned());
        self
    }

    /// Set the working directory.
    pub fn cwd(&mut self, dir: &str) -> &mut Self {
        self.cwd = Some(dir.to_owned());
        self
    }

    /// Set the user id the process runs as in the guest.
    pub fn uid(&mut self, uid: u32) -> &mut Self {
        self.uid = Some(uid);
        self
    }

    /// Set the group id the process runs as in the guest.
    pub fn gid(&mut self, gid: u32) -> &mut Self {
        self.gid = Some(gid);
        self
    }

    /// Append a supplementary group.
    pub fn additional_gid(&mut self, gid: u32) -> &mut Self {
        self.additional_gids.push(gid);
        self
    }

    /// Set the process umask in the guest.
    pub fn umask(&mut self, umask: u32) -> &mut Self {
        self.umask = Some(umask);
        self
    }

    /// Give the process a pseudo-terminal of this size instead of pipes.
    pub fn window_size(&mut self, rows: u16, cols: u16) -> &mut Self {
        self.tty = Some(WindowSize { rows, cols });
        self
    }
}

#[cfg(unix)]
impl ExecRequest {
    /// Convert to the upstream request type for `Controller::exec_pipes`.
    pub(crate) fn to_upstream(&self) -> krun_init_blob::ExecRequest {
        let mut request = krun_init_blob::ExecRequest::new(&self.program);
        for arg in &self.args {
            request = request.arg(arg);
        }
        for var in &self.env {
            request = request.env_var(var);
        }
        if let Some(cwd) = &self.cwd {
            request = request.cwd(cwd);
        }
        if let Some(uid) = self.uid {
            request = request.uid(uid);
        }
        if let Some(gid) = self.gid {
            request = request.gid(gid);
        }
        for gid in &self.additional_gids {
            request = request.additional_gid(*gid);
        }
        if let Some(umask) = self.umask {
            request = request.umask(umask);
        }
        if let Some(size) = self.tty {
            request = request.window_size(size.rows, size.cols);
        }
        request
    }
}

#[cfg(windows)]
impl ExecRequest {
    /// Convert to the wire exec spec of the guest control protocol.
    pub(crate) fn to_spec(&self) -> krun_init_common::control::ExecSpec {
        krun_init_common::control::ExecSpec {
            program: self.program.clone(),
            args: self.args.clone(),
            env: self.env.clone(),
            cwd: self.cwd.clone(),
            uid: self.uid,
            gid: self.gid,
            additional_gids: self.additional_gids.clone(),
            umask: self.umask,
            tty: self.tty.map(|size| krun_init_common::control::WindowSize {
                rows: size.rows,
                cols: size.cols,
            }),
        }
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<ExecRequest>();
};
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_keeps_program_first_and_fields_in_order() {
        let mut request = ExecRequest::new("/bin/echo");
        request
            .arg("echo")
            .arg("hello")
            .env_var("A=1")
            .env_var("B=2")
            .cwd("/work");

        assert_eq!(request.program, "/bin/echo");
        assert_eq!(request.args, ["echo", "hello"]);
        assert_eq!(request.env, ["A=1", "B=2"]);
        assert_eq!(request.cwd.as_deref(), Some("/work"));
        assert_eq!(request.uid, None);
    }

    #[test]
    fn builder_accepts_identity_fields() {
        let mut request = ExecRequest::new("/bin/id");
        request
            .arg("id")
            .uid(1000)
            .gid(100)
            .additional_gid(10)
            .additional_gid(20)
            .umask(0o22)
            .window_size(24, 80);

        assert_eq!(request.uid, Some(1000));
        assert_eq!(request.gid, Some(100));
        assert_eq!(request.additional_gids, [10, 20]);
        assert_eq!(request.umask, Some(0o22));
        assert_eq!(request.tty, Some(WindowSize { rows: 24, cols: 80 }));
    }
}

#[cfg(test)]
mod debug_tests {
    use super::ExecRequest;

    #[test]
    fn debug_output_redacts_environment_values() {
        let mut request = ExecRequest::new("/bin/echo");
        request.env_var("TOKEN=super-secret-value");
        let text = format!("{request:?}");
        assert!(
            !text.contains("super-secret-value"),
            "the debug output must not contain the secret: {text}"
        );
        assert!(
            text.contains("TOKEN"),
            "the debug output keeps the key: {text}"
        );
    }
}
