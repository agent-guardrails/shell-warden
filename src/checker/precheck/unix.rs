//! Direct-child controller for macOS and Linux. It owns and reaps only the
//! child it spawns. No thread or descendant-held pipe can delay its deadline.

use super::{Capture, NonzeroExit, PreCheck, Reason};
use std::ffi::CString;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const POLL_SLICE: Duration = Duration::from_millis(10);
const CLEANUP_ALLOWANCE: Duration = Duration::from_millis(100);
const IO_CHUNK: usize = 4096;

pub(super) fn run_one(check: &PreCheck, request: &[u8]) -> Result<Option<NonzeroExit>, Reason> {
    let deadline = Instant::now() + Duration::from_millis(check.timeout_ms.into());
    own_child_reaping()?;
    let mut child = spawn(check)?;
    let (status, mut stdout, capture) = match drive(&mut child, request, deadline) {
        Ok(completed) => completed,
        Err(reason) => {
            kill_and_reap(&mut child)?;
            return Err(reason);
        }
    };

    finish(status, &mut stdout, capture)
}

fn finish(
    status: ExitStatus,
    stdout: &mut impl Read,
    mut capture: Capture,
) -> Result<Option<NonzeroExit>, Reason> {
    match status.code() {
        Some(0) => Ok(None),
        Some(code) => {
            // The child is already reaped. Take only the remaining bounded
            // capture currently available; a helper may keep the pipe open.
            capture_remaining(stdout, &mut capture)?;
            Ok(Some(NonzeroExit { code, capture }))
        }
        None => Err(Reason::SignalExit),
    }
}

fn spawn(check: &PreCheck) -> Result<Child, Reason> {
    let mut command = Command::new(check.command.first().ok_or(Reason::SpawnFailed)?);
    command
        .args(&check.command[1..])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    // Prepare everything that allocates before forking. Use execve with the
    // literal path, not execvp, which can run a shell on an ENOEXEC file.
    let args = check
        .command
        .iter()
        .map(|s| CString::new(s.as_str()).map_err(|_| Reason::SpawnFailed))
        .collect::<Result<Vec<_>, _>>()?;
    if args.len() > 32 {
        return Err(Reason::SpawnFailed);
    }
    // SAFETY: the post-fork closure uses only local pointer arrays and the
    // async-signal-safe execve call. The C strings outlive that call.
    unsafe {
        command.pre_exec(move || {
            let mut argv = [std::ptr::null(); 33];
            for (slot, arg) in argv.iter_mut().zip(&args) {
                *slot = arg.as_ptr();
            }
            let envp = [std::ptr::null()];
            libc::execve(argv[0], argv.as_ptr(), envp.as_ptr());
            Err(io::Error::last_os_error())
        });
    }
    command.spawn().map_err(|_| Reason::SpawnFailed)
}

fn own_child_reaping() -> Result<(), Reason> {
    // An ignored SIGCHLD inherited across exec can auto-reap the direct
    // child. This one-shot checker is the only waiter for its own children.
    // SAFETY: the mask and disposition storage are initialized for sigaction.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = libc::SIG_DFL;
        if libc::sigemptyset(&mut action.sa_mask) != 0
            || libc::sigaction(libc::SIGCHLD, &action, std::ptr::null_mut()) != 0
        {
            return Err(Reason::CleanupFailed);
        }
    }
    Ok(())
}

fn drive(
    child: &mut Child,
    mut request: &[u8],
    deadline: Instant,
) -> Result<(ExitStatus, ChildStdout, Capture), Reason> {
    let mut input = child.stdin.take();
    let mut output = child.stdout.take().ok_or(Reason::IoError)?;
    let mut output_open = true;
    let mut capture = Capture::default();
    nonblocking(input.as_ref().ok_or(Reason::IoError)?.as_raw_fd())?;
    nonblocking(output.as_raw_fd())?;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Reason::Timeout);
        }
        match child.try_wait() {
            Ok(Some(status)) => return Ok((status, output, capture)),
            Ok(None) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Reason::IoError),
        }

        let mut fds = [
            interest(input.as_ref().map(AsRawFd::as_raw_fd), libc::POLLOUT),
            interest(output_open.then(|| output.as_raw_fd()), libc::POLLIN),
        ];
        poll(&mut fds, remaining.min(POLL_SLICE))?;
        if fds[0].revents != 0
            && let Some(writer) = &mut input
        {
            match writer.write(&request[..request.len().min(IO_CHUNK)]) {
                Ok(n) => {
                    request = &request[n..];
                    if request.is_empty() {
                        input = None;
                    }
                }
                // A script may exit (or deliberately stop reading) before the
                // request is delivered. Its observed exit status still rules.
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => input = None,
                Err(e) if retryable(&e) => {}
                Err(_) => return Err(Reason::IoError),
            }
        }
        if fds[1].revents != 0 {
            let mut bytes = [0; IO_CHUNK];
            match output.read(&mut bytes) {
                Ok(0) => output_open = false,
                Ok(n) => capture.extend(&bytes[..n]),
                Err(e) if retryable(&e) => {}
                Err(_) => return Err(Reason::IoError),
            }
        }
    }
}

fn capture_remaining(stdout: &mut impl Read, capture: &mut Capture) -> Result<(), Reason> {
    let mut bytes = [0; IO_CHUNK];
    while !capture.truncated {
        let read_len = bytes.len().min(capture.remaining() + 1);
        match stdout.read(&mut bytes[..read_len]) {
            Ok(0) => break,
            Ok(n) => capture.extend(&bytes[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(_) => return Err(Reason::IoError),
        }
    }
    Ok(())
}

fn kill_and_reap(child: &mut Child) -> Result<(), Reason> {
    let deadline = Instant::now() + CLEANUP_ALLOWANCE;
    // Even if kill raced normal exit, still consume the exit status. If the
    // process cannot be killed or reaped, don't claim cleanup succeeded.
    let _ = child.kill();
    reap_until(child, deadline)
}

fn reap_until(child: &mut Child, deadline: Instant) -> Result<(), Reason> {
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Reason::CleanupFailed),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Reason::CleanupFailed);
        }
        std::thread::sleep(remaining.min(Duration::from_millis(1)));
    }
}

fn nonblocking(fd: RawFd) -> Result<(), Reason> {
    // SAFETY: the fd is alive; these fcntl commands take no pointer.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        Err(Reason::IoError)
    } else {
        Ok(())
    }
}

fn interest(fd: Option<RawFd>, events: i16) -> libc::pollfd {
    libc::pollfd {
        fd: fd.unwrap_or(-1),
        events,
        revents: 0,
    }
}

fn poll(fds: &mut [libc::pollfd], duration: Duration) -> Result<(), Reason> {
    let millis = duration.as_nanos().div_ceil(1_000_000) as libc::c_int;
    // SAFETY: these pollfds remain live and writable; the wait is bounded.
    if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) } < 0 {
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(Reason::IoError);
        }
        for fd in fds {
            fd.revents = 0;
        }
    }
    Ok(())
}

fn retryable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checker::precheck::apply_outcome;
    use serde_json::{Value, json};
    use std::os::unix::process::ExitStatusExt;

    fn failure_wire(outcome: Result<Option<NonzeroExit>, Reason>) -> Value {
        let check = PreCheck {
            id: "scope".into(),
            command: vec!["/bin/cat".into()],
            timeout_ms: 500,
            message: "Use the configured scope.".into(),
        };
        let failure = apply_outcome(&check, "message:call", outcome).unwrap_err();
        serde_json::from_slice(&failure.to_wire().unwrap()).unwrap()
    }

    #[test]
    fn final_read_error_discards_partial_stdout_and_uses_config_fallback() {
        struct BrokenRead;
        impl Read for BrokenRead {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("diagnostic pipe failed"))
            }
        }
        let mut stdout = (&b"Partial script explanation."[..]).chain(BrokenRead);
        let status = ExitStatus::from_raw(9 << 8);
        let mut capture = Capture::default();
        capture.extend(b"Output before exit. ");

        let outcome = finish(status, &mut stdout, capture);

        assert_eq!(
            failure_wire(outcome),
            json!({
                "protocol": "shell-warden.precheck-failure.v1", "invocationId": "message:call",
                "checkId": "scope", "reason": "io-error",
                "message": "Check scope failed (I/O failed):\nUse the configured scope."
            })
        );
    }

    #[test]
    fn unreaped_at_cleanup_deadline_blocks_with_config_fallback() {
        let mut child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        // Keep stdin open so the child remains alive at the expired deadline.
        let outcome = reap_until(&mut child, Instant::now()).map(|()| None);
        child.kill().unwrap();
        child.wait().unwrap();

        assert_eq!(
            failure_wire(outcome),
            json!({
                "protocol": "shell-warden.precheck-failure.v1", "invocationId": "message:call",
                "checkId": "scope", "reason": "cleanup-failed",
                "message": "Check scope failed (cleanup failed):\nUse the configured scope."
            })
        );
    }
}
