use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub enum JobEvent {
    NewProcess {
        pid: u32,
        image_path: Option<PathBuf>,
    },
    ExitProcess {
        pid: u32,
    },
    AbnormalExit {
        pid: u32,
    },
    ActiveProcessZero,
}

#[cfg(windows)]
pub struct JobSupervisor {
    job: windows_sys::Win32::Foundation::HANDLE,
    iocp: windows_sys::Win32::Foundation::HANDLE,
    root_process: Option<windows_sys::Win32::Foundation::HANDLE>,
}

#[cfg(windows)]
unsafe impl Send for JobSupervisor {}

#[cfg(windows)]
impl JobSupervisor {
    pub fn new() -> Result<Self> {
        use std::ptr;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::IO::CreateIoCompletionPort;
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectAssociateCompletionPortInformation, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };

        unsafe {
            let job = CreateJobObjectW(ptr::null(), ptr::null());
            if job.is_null() {
                bail!(
                    "CreateJobObjectW failed: {}",
                    std::io::Error::last_os_error()
                );
            }

            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &limits as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                CloseHandle(job);
                bail!("SetInformationJobObject(KILL_ON_JOB_CLOSE) failed: {err}");
            }

            let iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 1);
            if iocp.is_null() {
                let err = std::io::Error::last_os_error();
                CloseHandle(job);
                bail!("CreateIoCompletionPort failed: {err}");
            }

            let assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
                CompletionKey: 0xC1A0_5E1D_usize as *mut core::ffi::c_void,
                CompletionPort: iocp,
            };
            let ok2 = SetInformationJobObject(
                job,
                JobObjectAssociateCompletionPortInformation,
                &assoc as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
            );
            if ok2 == 0 {
                let err = std::io::Error::last_os_error();
                CloseHandle(iocp);
                CloseHandle(job);
                bail!("SetInformationJobObject(AssociateCompletionPort) failed: {err}");
            }

            Ok(Self {
                job,
                iocp,
                root_process: None,
            })
        }
    }

    /// Spawn `exe` with `CREATE_SUSPENDED`, assign it to the Job Object while frozen,
    /// invoke `on_before_resume(exe_path, pid)` (so WFP filters are verified/attached before
    /// the first instruction runs), then resume the main thread.
    pub fn spawn_and_supervise<F>(
        &mut self,
        exe: &Path,
        args: &[String],
        cwd: Option<&Path>,
        env: &BTreeMap<String, String>,
        on_before_resume: F,
    ) -> Result<u32>
    where
        F: FnOnce(&Path, u32) -> Result<()>,
    {
        use std::ptr;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        use windows_sys::Win32::System::Threading::{
            CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, PROCESS_INFORMATION,
            ResumeThread, STARTUPINFOW, TerminateProcess,
        };

        let cmd_line = build_command_line(exe, args);
        let mut cmd_w: Vec<u16> = cmd_line.encode_utf16().chain(std::iter::once(0)).collect();
        let app_w: Vec<u16> = exe
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let cwd_w: Option<Vec<u16>> =
            cwd.map(|p| p.to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect());
        let env_block = build_unicode_env_block(env);

        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

        let ok = unsafe {
            CreateProcessW(
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1, // Inherit console stdio handles so interactive Claude Code works seamlessly.
                CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                env_block.as_ptr() as *const core::ffi::c_void,
                cwd_w.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                &si,
                &mut pi,
            )
        };
        if ok == 0 {
            bail!(
                "CreateProcessW failed for '{}': {}",
                exe.display(),
                std::io::Error::last_os_error()
            );
        }

        let assign_ok = unsafe { AssignProcessToJobObject(self.job, pi.hProcess) };
        if assign_ok == 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            bail!("AssignProcessToJobObject failed: {err}");
        }

        if let Err(e) = on_before_resume(exe, pi.dwProcessId) {
            unsafe {
                TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            return Err(e).context("pre-resume security gate failed");
        }

        let prev_suspend = unsafe { ResumeThread(pi.hThread) };
        unsafe { CloseHandle(pi.hThread) };
        if prev_suspend == u32::MAX {
            let err = std::io::Error::last_os_error();
            unsafe {
                TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hProcess);
            }
            bail!("ResumeThread failed: {err}");
        }

        self.root_process = Some(pi.hProcess);
        Ok(pi.dwProcessId)
    }

    /// Poll one Job Object IOCP event with timeout in milliseconds.
    pub fn poll_event(&self, timeout_ms: u32) -> Option<JobEvent> {
        use std::ptr;
        use windows_sys::Win32::System::IO::GetQueuedCompletionStatus;
        use windows_sys::Win32::System::SystemServices::{
            JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS, JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO,
            JOB_OBJECT_MSG_EXIT_PROCESS, JOB_OBJECT_MSG_NEW_PROCESS,
        };

        let mut msg_id = 0u32;
        let mut key = 0usize;
        let mut overlapped = ptr::null_mut();
        let ok = unsafe {
            GetQueuedCompletionStatus(
                self.iocp,
                &mut msg_id,
                &mut key,
                &mut overlapped,
                timeout_ms,
            )
        };
        if ok == 0 {
            return None;
        }
        let pid = overlapped as usize as u32;
        match msg_id {
            JOB_OBJECT_MSG_NEW_PROCESS => Some(JobEvent::NewProcess {
                pid,
                image_path: query_process_image_path(pid),
            }),
            JOB_OBJECT_MSG_EXIT_PROCESS => Some(JobEvent::ExitProcess { pid }),
            JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS => Some(JobEvent::AbnormalExit { pid }),
            JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO => Some(JobEvent::ActiveProcessZero),
            _ => None,
        }
    }

    /// Terminate the entire process tree immediately.
    pub fn terminate_all(&self, exit_code: u32) {
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;
        unsafe {
            TerminateJobObject(self.job, exit_code);
        }
    }

    /// Check if root process has exited; returns Some(exit_code) when finished.
    pub fn try_wait_root(&self) -> Option<u32> {
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};

        let handle = self.root_process?;
        let state = unsafe { WaitForSingleObject(handle, 0) };
        if state == WAIT_OBJECT_0 {
            let mut code = 0u32;
            unsafe { GetExitCodeProcess(handle, &mut code) };
            Some(code)
        } else {
            None
        }
    }
}

#[cfg(windows)]
impl Drop for JobSupervisor {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        unsafe {
            if let Some(h) = self.root_process.take() {
                CloseHandle(h);
            }
            if !self.iocp.is_null() {
                CloseHandle(self.iocp);
            }
            if !self.job.is_null() {
                // Closing the Job Object triggers JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
                CloseHandle(self.job);
            }
        }
    }
}

#[cfg(windows)]
pub fn query_process_image_path(pid: u32) -> Option<PathBuf> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok != 0 && len > 0 {
            Some(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
        } else {
            None
        }
    }
}

fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

pub fn build_command_line(exe: &Path, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push(quote_windows_arg(&exe.to_string_lossy()));
    for a in args {
        parts.push(quote_windows_arg(a));
    }
    parts.join(" ")
}

/// Build a UTF-16 double-null-terminated environment block sorted case-insensitively
/// as required by `CreateProcessW` with `CREATE_UNICODE_ENVIRONMENT`.
pub fn build_unicode_env_block(env: &BTreeMap<String, String>) -> Vec<u16> {
    let mut pairs: Vec<(&String, &String)> = env.iter().collect();
    pairs.sort_by(|(a, _), (b, _)| a.to_ascii_uppercase().cmp(&b.to_ascii_uppercase()));
    let mut block = Vec::new();
    for (k, v) in pairs {
        block.extend(k.encode_utf16());
        block.push('=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    block.push(0);
    if block.len() == 1 {
        block.push(0);
    }
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_windows_args_correctly() {
        let cmd = build_command_line(
            Path::new(r"C:\Program Files\Claude\claude.exe"),
            &[
                "--flag".into(),
                "hello \"world\"".into(),
                r"C:\dir\".into(),
                r"C:\my dir\".into(),
            ],
        );
        assert_eq!(
            cmd,
            r#""C:\Program Files\Claude\claude.exe" --flag "hello \"world\"" C:\dir\ "C:\my dir\\""#
        );
    }

    #[test]
    fn builds_double_nul_unicode_env_block() {
        let mut env = BTreeMap::new();
        env.insert("TZ".into(), "Europe/Berlin".into());
        env.insert("LANG".into(), "en_US.UTF-8".into());
        let block = build_unicode_env_block(&env);
        assert!(block.ends_with(&[0, 0]));
        let text = String::from_utf16_lossy(&block);
        assert!(text.contains("LANG=en_US.UTF-8\0TZ=Europe/Berlin\0\0"));
    }
}
