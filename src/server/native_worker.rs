use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{err_json, ok_json, route_params, server_info};
use crate::config::QSignConfig;
use crate::qsec::SharedVmAssets;
use crate::session::SessionManager;

const FRAME_LIMIT: u64 = 64 * 1024 * 1024;
pub(crate) const ENGINE: &str = "reqsign-rust-native-arm64";
type Response = (u16, Vec<u8>);

#[derive(Deserialize, Serialize)]
struct Request {
    method: String,
    path: String,
    params: HashMap<String, String>,
    #[serde(default)]
    req_id: Option<u64>,
}

#[derive(Deserialize, Serialize)]
struct Reply {
    status: u16,
    body: Vec<u8>,
    registered: bool,
    active: bool,
}

fn read_frame<T: DeserializeOwned>(stream: &mut BufReader<UnixStream>) -> Result<Option<T>> {
    let mut bytes = Vec::new();
    if stream.take(FRAME_LIMIT).read_until(b'\n', &mut bytes)? == 0 {
        return Ok(None);
    }
    if bytes.last() != Some(&b'\n') {
        bail!("Incomplete or oversized native worker frame");
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}

fn write_frame(stream: &mut UnixStream, frame: &impl Serialize) -> Result<()> {
    serde_json::to_writer(&mut *stream, frame)?;
    stream.write_all(b"\n")?;
    Ok(())
}

pub(crate) fn run_worker(base_path: PathBuf, apk_path: Option<PathBuf>, uin: i64) -> Result<()> {
    // The parent passes one end of a full-duplex Unix socket as stdin.
    let mut stream = BufReader::new(unsafe { UnixStream::from_raw_fd(libc::STDIN_FILENO) });
    let mut cfg: QSignConfig =
        read_frame(&mut stream)?.context("Missing native worker configuration")?;
    crate::logging::init(&cfg.service.log, cfg.service.debug)?;
    cfg.service.debug = crate::logging::runtime_debug_enabled();
    log::debug!(target: "native_worker", "Starting worker uin={uin}");
    let assets = SharedVmAssets::load(base_path, apk_path, &cfg)?;
    let mgr = Arc::new(SessionManager::new_native_worker(cfg, assets));
    while let Some(request) = read_frame::<Request>(&mut stream)? {
        let _req_scope = request.req_id.map(crate::logging::RequestScope::enter);
        let request_uin = request
            .params
            .get("uin")
            .and_then(|value| value.parse().ok());
        let (status, body) = if request_uin == Some(uin) {
            route_params(&request.method, &request.path, &request.params, &mgr)
        } else {
            err_json(
                1,
                "Request does not belong to this native worker.",
                Value::Null,
            )
        };
        // Only the process can release partially initialized Android libraries and JNI state.
        let init_failed = mgr.native_init_failed();
        write_frame(
            stream.get_mut(),
            &Reply {
                status,
                body,
                registered: !init_failed && mgr.registered_count() != 0,
                active: !init_failed && mgr.active_vm_count() != 0,
            },
        )?;
        if init_failed {
            break;
        }
    }
    Ok(())
}

struct Worker {
    child: Child,
    stream: BufReader<UnixStream>,
}

impl Worker {
    fn spawn(program: &Path, mgr: &SessionManager, uin: i64) -> Result<Self> {
        let (local, remote) = UnixStream::pair()?;
        let timeout = Some(Duration::from_secs(60));
        local.set_read_timeout(timeout)?;
        local.set_write_timeout(timeout)?;
        let remote: OwnedFd = remote.into();
        let mut command = Command::new(program);
        command
            .arg("--native-worker")
            .arg(uin.to_string())
            .arg("--basePath")
            .arg(&mgr.assets.base_path)
            .arg("--apk-source")
            .arg(&mgr.assets.apk_path)
            .stdin(Stdio::from(remote))
            .stdout(Stdio::null());
        let mut worker = Self {
            child: command.spawn()?,
            stream: BufReader::new(local),
        };
        write_frame(worker.stream.get_mut(), &mgr.config)?;
        log::info!(target: "native_worker", "Started worker uin={uin} pid={} qua={}", worker.child.id(), mgr.config.qq.protocol.qua);
        Ok(worker)
    }

    fn request(&mut self, request: &Request) -> Result<Reply> {
        let send_err = write_frame(self.stream.get_mut(), request).err();
        if let Some(error) = send_err {
            return Err(self.annotate_exit(error));
        }
        match read_frame(&mut self.stream) {
            Ok(Some(reply)) => Ok(reply),
            Ok(None) => Err(self.annotate_exit(anyhow::anyhow!("Native worker closed its socket"))),
            Err(error) => Err(self.annotate_exit(error)),
        }
    }

    fn annotate_exit(&mut self, error: anyhow::Error) -> anyhow::Error {
        if let Ok(Some(status)) = self.child.try_wait() {
            return anyhow::anyhow!(
                "{error:#} (pid={} exited: {})",
                self.child.id(),
                format_exit_status(status)
            );
        }
        error
    }
}

fn format_exit_status(status: ExitStatus) -> String {
    if let Some(code) = status.code() {
        format!("exit={code}")
    } else if let Some(signal) = status.signal() {
        format!("signal={signal}")
    } else {
        status.to_string()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let status = match self.child.try_wait() {
            Ok(Some(status)) => Some(status),
            _ => {
                let _ = self.child.kill();
                self.child.wait().ok()
            }
        };
        if let Some(status) = status {
            log::debug!(
                target: "native_worker",
                "Stopped worker pid={} ({})",
                self.child.id(),
                format_exit_status(status)
            );
        } else {
            log::debug!(target: "native_worker", "Stopped worker pid={}", self.child.id());
        }
    }
}

#[derive(Default)]
struct Account {
    worker: Mutex<Option<Worker>>,
    registered: AtomicBool,
    active: AtomicBool,
}

impl Account {
    fn update(&self, registered: bool, active: bool) {
        self.registered.store(registered, Ordering::Relaxed);
        self.active.store(active, Ordering::Relaxed);
    }
}

pub(crate) struct Router {
    program: PathBuf,
    accounts: Mutex<HashMap<i64, Arc<Account>>>,
}

impl Router {
    pub(crate) fn new() -> Result<Self> {
        Ok(Self {
            program: std::env::current_exe()?,
            accounts: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn is_registered(&self, uin: i64) -> bool {
        self.accounts
            .lock()
            .unwrap()
            .get(&uin)
            .is_some_and(|account| account.registered.load(Ordering::Relaxed))
    }

    pub(crate) fn route(
        &self,
        method: &str,
        path: &str,
        params: HashMap<String, String>,
        mgr: &Arc<SessionManager>,
    ) -> Response {
        if (method, path) == ("GET", "/") {
            let accounts = self.accounts.lock().unwrap();
            let registered = accounts
                .values()
                .filter(|account| account.registered.load(Ordering::Relaxed))
                .count();
            let active = accounts
                .values()
                .filter(|account| account.active.load(Ordering::Relaxed))
                .count();
            return server_info(mgr, ENGINE, registered, active);
        }

        let may_create = match (method, path) {
            ("GET" | "POST", "/register") => true,
            (
                "GET" | "POST",
                "/sign" | "/energy" | "/custom_energy" | "/get_byte" | "/lite_sign" | "/attach"
                | "/get_tlv553",
            )
            | ("GET", "/est" | "/friend_sign" | "/group_sign") => mgr.config.service.auto_register,
            ("GET" | "POST", "/destroy" | "/submit" | "/request_token")
            | ("GET", "/cmd_whitelist") => false,
            _ => return route_params(method, path, &params, mgr),
        };
        let Some(uin) = params.get("uin").and_then(|value| value.parse().ok()) else {
            return route_params(method, path, &params, mgr);
        };
        if let Err(error) = mgr.check_account(uin) {
            return err_json(1, error.to_string(), Value::Null);
        }
        let account = {
            let mut accounts = self.accounts.lock().unwrap();
            if may_create {
                Some(Arc::clone(accounts.entry(uin).or_default()))
            } else {
                accounts.get(&uin).cloned()
            }
        };
        let Some(account) = account else {
            return route_params(method, path, &params, mgr);
        };
        let request = Request {
            method: method.to_owned(),
            path: path.to_owned(),
            params,
            req_id: crate::logging::current_request_id(),
        };
        let mut worker = account.worker.lock().unwrap();
        let result = if request.path == "/register" && worker.is_some() {
            // A new process resets library state. Keep the previous one until registration succeeds.
            Worker::spawn(&self.program, mgr, uin).and_then(|mut replacement| {
                let reply = replacement.request(&request)?;
                if reply.registered {
                    *worker = Some(replacement);
                    account.update(reply.registered, reply.active);
                    let (status, body) = ok_json("The QQ has already loaded an instance, so this time it is deleting the existing instance and creating a new one.", "");
                    return Ok(Reply { status, body, ..reply });
                }
                Ok(reply)
            })
        } else if worker.is_none() && !may_create {
            let (status, body) = route_params(&request.method, &request.path, &request.params, mgr);
            Ok(Reply {
                status,
                body,
                registered: false,
                active: false,
            })
        } else {
            self.forward(&request, &mut worker, &account, mgr, uin)
        };
        if worker.is_none() {
            let mut accounts = self.accounts.lock().unwrap();
            if Arc::strong_count(&account) == 2 {
                accounts.remove(&uin);
            }
        }
        match result {
            Ok(reply) => (reply.status, reply.body),
            Err(error) => {
                log::error!(target: "native_worker", "Account {uin} worker failed: {error:#}");
                err_json(-1, format!("Native worker failed: {error:#}"), Value::Null)
            }
        }
    }

    fn forward(
        &self,
        request: &Request,
        worker: &mut Option<Worker>,
        account: &Account,
        mgr: &SessionManager,
        uin: i64,
    ) -> Result<Reply> {
        if worker.is_none() {
            *worker = Some(Worker::spawn(&self.program, mgr, uin)?);
        }
        match worker.as_mut().unwrap().request(request) {
            Ok(reply) => {
                account.update(reply.registered, reply.active);
                if !reply.registered {
                    *worker = None;
                }
                Ok(reply)
            }
            Err(error) => {
                account.update(false, false);
                *worker = None;
                Err(error)
            }
        }
    }
}
