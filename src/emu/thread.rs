use anyhow::{Context, Result, anyhow};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use super::dynarmic::{CpuContext, Dynarmic, PROT_READ, PROT_WRITE, reg};
use super::elf::ArmAbi;
use super::jni::JniBridge;
use super::syscall::SyscallState;
use super::{AndroidEmulator, CALL_RETURN_ADDR, SYS_DATA_BASE};

const STACK_SIZE: usize = 2 * 1024 * 1024;
const STACK_BASE: u64 = 0x20_0000_0000;
const TLS_SIZE: u64 = 0x400;
const THREAD_SLICE: usize = 24_000_000;
const EMU_WAIT_GRACE: Duration = Duration::from_secs(5);
const MAX_WAIT: Duration = Duration::from_secs(60);

const ESRCH: i64 = 3;
const EAGAIN: i64 = 11;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;
const EDEADLK: i64 = 35;
const ETIMEDOUT: i64 = 110;

#[derive(Clone, Copy)]
enum Wait {
    Futex {
        address: u64,
        mask: u32,
        deadline: Option<Instant>,
    },
    Cond {
        address: u64,
        deadline: Option<Instant>,
    },
    Join(u64),
}

impl Wait {
    fn deadline(self) -> Option<Instant> {
        match self {
            Self::Futex { deadline, .. } | Self::Cond { deadline, .. } => deadline,
            Self::Join(_) => None,
        }
    }

    fn timeout_ret(self) -> u64 {
        match self {
            Self::Cond { .. } => ETIMEDOUT as u64,
            _ => (-ETIMEDOUT) as u64,
        }
    }

    fn expired(self, now: Instant) -> bool {
        self.deadline().is_some_and(|deadline| deadline <= now)
    }
}

struct GuestThread {
    pc: u64,
    argument: u64,
    region: u64,
    tid: u32,
    cpu: Option<CpuContext>,
    wait: Option<Wait>,
}

impl GuestThread {
    fn handle(&self) -> u64 {
        self.region + TLS_SIZE
    }
}

pub(super) struct GuestThreads {
    next_tid: u32,
    tasks: VecDeque<GuestThread>,
    completed: HashMap<u64, u64>,
    detached: HashSet<u64>,
    yield_requested: bool,
    wait_requested: Option<Wait>,
    caller_wait: Option<Wait>,
}

impl GuestThreads {
    pub(super) fn new(pid: u32) -> Self {
        Self {
            next_tid: pid + 1,
            tasks: VecDeque::new(),
            completed: HashMap::new(),
            detached: HashSet::new(),
            yield_requested: false,
            wait_requested: None,
            caller_wait: None,
        }
    }

    pub(super) fn create(
        &mut self,
        uc: &Dynarmic,
        syscall: &SyscallState,
        out: u64,
        pc: u64,
    ) -> i64 {
        if out == 0 || pc == 0 {
            return EINVAL;
        }
        let slot = u64::from(self.next_tid - syscall.vfs.pid);
        let base = match uc.abi() {
            ArmAbi::Arm32 => 0x8000_0000,
            ArmAbi::Arm64 => STACK_BASE,
        };
        let region = base + slot * STACK_SIZE as u64;
        if uc.abi() == ArmAbi::Arm32 && region >= 0xF000_0000 {
            return EAGAIN;
        }
        if uc
            .mem_map(region, STACK_SIZE, PROT_READ | PROT_WRITE)
            .is_err()
        {
            return EAGAIN;
        }
        let thread = GuestThread {
            pc,
            argument: uc.reg_read_u64(reg::X3).unwrap_or(0),
            region,
            tid: self.next_tid,
            cpu: None,
            wait: None,
        };
        let pthread = thread.handle();
        let word = uc.abi().word_size();
        // Bionic's pthread_self, TLS slots, and recursive mutex owner use this layout.
        let initialize = || -> Result<()> {
            uc.write_word(region, region)?;
            uc.write_word(region + word, pthread)?;
            uc.write_word(region + 2 * word, pthread + 0x100)?;
            uc.write_word(region + 5 * word, uc.read_word(SYS_DATA_BASE + 5 * word)?)?;
            uc.write_u32(pthread + 2 * word, thread.tid)?;
            uc.write_u32(pthread + 2 * word + 4, syscall.vfs.pid)?;
            uc.write_word(out, pthread)
        };
        if initialize().is_err() {
            let _ = uc.mem_unmap(region, STACK_SIZE);
            return EFAULT;
        }
        self.next_tid += 1;
        if syscall.debug {
            log::debug!(target: "emu::thread", "pthread_create(start={pc:#x}) -> tid={}",
                thread.tid
            );
        }
        self.tasks.push_back(thread);
        self.yield_to_threads(uc);
        0
    }

    pub(super) fn join(&mut self, uc: &Dynarmic, thread: u64, result: u64) -> i64 {
        let current = uc.reg_read_u64(reg::TPIDR_EL0).unwrap_or(0) + TLS_SIZE;
        if current == thread {
            return EDEADLK;
        }
        if self.detached.contains(&thread) {
            return EINVAL;
        }
        if let Some(value) = self.completed.get(&thread) {
            if result != 0 && uc.write_word(result, *value).is_err() {
                return EFAULT;
            }
            self.completed.remove(&thread);
            return 0;
        }
        if !self.tasks.iter().any(|task| task.handle() == thread) {
            return ESRCH;
        }
        // Re-enter pthread_join after the target finishes so it can supply its return value.
        let pc = uc.reg_read_u64(reg::PC).unwrap_or(0);
        let _ = uc.reg_write_u64(reg::PC, pc - 4);
        self.wait_requested = Some(Wait::Join(thread));
        self.yield_to_threads(uc);
        thread as i64
    }

    pub(super) fn detach(&mut self, uc: &Dynarmic, thread: u64) -> i64 {
        let current = uc.reg_read_u64(reg::TPIDR_EL0).unwrap_or(0) + TLS_SIZE;
        if self.completed.remove(&thread).is_some() {
            return 0;
        }
        if current != thread && !self.tasks.iter().any(|task| task.handle() == thread) {
            return ESRCH;
        }
        if self.detached.insert(thread) {
            0
        } else {
            EINVAL
        }
    }

    fn yield_to_threads(&mut self, uc: &Dynarmic) {
        self.yield_requested = true;
        let _ = uc.emu_stop();
    }

    fn wake(&mut self, limit: u32, matches: impl Fn(Wait) -> bool) -> u32 {
        let mut count = 0;
        for waiting in std::iter::once(&mut self.caller_wait)
            .chain(self.tasks.iter_mut().map(|thread| &mut thread.wait))
        {
            if count == limit {
                break;
            }
            if waiting.is_some_and(&matches) {
                *waiting = None;
                count += 1;
            }
        }
        count
    }

    pub(super) fn cond_wait(&mut self, uc: &Dynarmic, cond: u64) -> i64 {
        self.wait_requested = Some(Wait::Cond {
            address: cond,
            deadline: None,
        });
        self.yield_to_threads(uc);
        0
    }

    pub(super) fn cond_timedwait(
        &mut self,
        syscall: &SyscallState,
        uc: &Dynarmic,
        cond: u64,
        abstime: u64,
    ) -> i64 {
        let deadline = if abstime == 0 {
            None
        } else {
            let word = uc.abi().word_size();
            let seconds = uc.read_word(abstime).unwrap_or(0);
            let nanos = uc.read_word(abstime + word).unwrap_or(0);
            if seconds > i64::MAX as u64 || nanos >= 1_000_000_000 {
                return EINVAL;
            }
            let target = Duration::new(seconds, nanos as u32);
            let now_real = syscall.clock_time(0);
            let now_mono = syscall.clock_time(1);
            let remaining = if target > now_real {
                target.saturating_sub(now_real)
            } else if target > now_mono {
                target.saturating_sub(now_mono)
            } else {
                return ETIMEDOUT;
            };
            Instant::now().checked_add(remaining)
        };
        self.wait_requested = Some(Wait::Cond {
            address: cond,
            deadline,
        });
        self.yield_to_threads(uc);
        0
    }

    pub(super) fn cond_wake(&mut self, uc: &Dynarmic, cond: u64, all: bool) -> i64 {
        let limit = if all { u32::MAX } else { 1 };
        let count = self.wake(
            limit,
            |wait| matches!(wait, Wait::Cond { address, .. } if address == cond),
        );
        if count != 0 {
            self.yield_to_threads(uc);
        }
        0
    }

    pub(super) fn futex(&mut self, syscall: &SyscallState, uc: &Dynarmic) -> i64 {
        let address = uc.reg_read_u64(reg::X0).unwrap_or(0);
        let operation = uc.reg_read_u64(reg::X1).unwrap_or(0) as u32;
        let value = uc.reg_read_u64(reg::X2).unwrap_or(0) as u32;
        let timeout = uc.reg_read_u64(reg::X3).unwrap_or(0);
        let op = operation & 0x7f;
        let mask = if op == 9 || op == 10 {
            uc.reg_read_u64(reg::X5).unwrap_or(0) as u32
        } else {
            u32::MAX
        };
        if !address.is_multiple_of(4) || mask == 0 {
            return -EINVAL;
        }
        match op {
            0 | 9 => {
                match uc.read_u32(address) {
                    Err(_) => return -EFAULT,
                    Ok(current) if current != value => return -EAGAIN,
                    Ok(_) => {}
                }
                let deadline = if timeout == 0 {
                    None
                } else {
                    let (Ok(seconds), Ok(nanos)) = (
                        uc.read_word(timeout),
                        uc.read_word(timeout + uc.abi().word_size()),
                    ) else {
                        return -EFAULT;
                    };
                    if seconds > i64::MAX as u64 || nanos >= 1_000_000_000 {
                        return -EINVAL;
                    }
                    let duration = Duration::new(seconds, nanos as u32);
                    let remaining = if op == 9 {
                        let clock = u64::from(operation & 0x100 == 0);
                        duration.saturating_sub(syscall.clock_time(clock))
                    } else {
                        duration
                    };
                    Instant::now().checked_add(remaining)
                };
                self.wait_requested = Some(Wait::Futex {
                    address,
                    mask,
                    deadline,
                });
                self.yield_to_threads(uc);
                0
            }
            1 | 10 => {
                let count = self.wake(value, |wait| {
                    matches!(wait, Wait::Futex { address: addr, mask: bits, .. } if addr == address && bits & mask != 0)
                });
                if count != 0 {
                    self.yield_to_threads(uc);
                }
                i64::from(count)
            }
            _ => -38,
        }
    }

    fn finish(&mut self, thread: &GuestThread, value: u64) {
        let handle = thread.handle();
        if !self.detached.remove(&handle) {
            self.completed.insert(handle, value);
            self.wake(
                1,
                |wait| matches!(wait, Wait::Join(target) if target == handle),
            );
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.tasks
            .iter()
            .filter_map(|thread| thread.wait?.deadline())
            .chain(self.caller_wait.and_then(Wait::deadline))
            .min()
    }
}

impl<B: JniBridge> AndroidEmulator<B> {
    pub(super) fn execute_guest_call(&mut self, mut pc: u64) -> Result<()> {
        loop {
            self.ctx.threads.yield_requested = false;
            self.uc.emu_start(pc, CALL_RETURN_ADDR, 0, 0)?;
            if !self.ctx.threads.yield_requested {
                return Ok(());
            }
            pc = self.uc.resume_address()?;
            self.ctx.threads.caller_wait = self.ctx.threads.wait_requested.take();
            let result = self.schedule_threads();
            self.ctx.threads.caller_wait = None;
            result?;
        }
    }

    fn schedule_threads(&mut self) -> Result<()> {
        let limit = Instant::now() + MAX_WAIT;
        self.run_threads()?;
        while let Some(wait) = self.ctx.threads.caller_wait {
            let now = Instant::now();
            if now >= limit {
                return Err(anyhow!("Timed out waiting for guest threads"));
            }
            let all_waiting = self
                .ctx
                .threads
                .tasks
                .iter()
                .all(|thread| thread.wait.is_some());
            // Honor real deadlines immediately when all guest threads are blocked; while
            // runnable emulated threads are still computing, grant a bounded grace window
            // so short native timeouts do not spuriously expire under JIT overhead.
            let expired = if all_waiting {
                wait.expired(now)
            } else {
                wait.deadline()
                    .is_some_and(|deadline| deadline + EMU_WAIT_GRACE <= now)
            };
            if expired {
                self.uc.reg_write_u64(reg::X0, wait.timeout_ret())?;
                break;
            }
            if all_waiting {
                let deadline = self.ctx.threads.next_deadline().ok_or_else(|| {
                    anyhow!(
                        "Guest thread deadlock at PC {:#x}",
                        self.uc.reg_read_u64(reg::PC).unwrap_or(0)
                    )
                })?;
                std::thread::sleep(deadline.min(limit).saturating_duration_since(now));
            }
            self.run_threads()?;
        }
        Ok(())
    }

    pub(super) fn run_threads(&mut self) -> Result<()> {
        let now = Instant::now();
        if self
            .ctx
            .threads
            .tasks
            .iter()
            .all(|task| task.wait.is_some_and(|wait| !wait.expired(now)))
        {
            return Ok(());
        }
        let caller_cpu = self.uc.save_context()?;
        let caller_fault = self.ctx.last_mem_fault.take();
        let caller_stop = self.ctx.syscall.stop_reason.take();
        let result = self.run_thread_slices();
        self.ctx.jni_context.jni.select_thread(0);
        self.ctx.syscall.current_tid = self.ctx.syscall.vfs.pid;
        self.ctx.syscall.stop_reason = caller_stop;
        self.ctx.last_mem_fault = caller_fault;
        result.and(self.uc.context_restore(&caller_cpu))
    }

    fn run_thread_slices(&mut self) -> Result<()> {
        let had_caller_wait = self.ctx.threads.caller_wait.is_some();
        for _ in 0..self.ctx.threads.tasks.len() {
            if had_caller_wait && self.ctx.threads.caller_wait.is_none() {
                break;
            }
            let mut thread = self.ctx.threads.tasks.pop_front().unwrap();
            if thread
                .wait
                .is_some_and(|wait| !wait.expired(Instant::now()))
            {
                self.ctx.threads.tasks.push_back(thread);
                continue;
            }
            let timed_out_ret = thread.wait.take().map(Wait::timeout_ret);
            let result = self.run_thread(&mut thread, timed_out_ret);
            if thread.pc == CALL_RETURN_ADDR || result.is_err() {
                let value = self.uc.reg_read_u64(reg::X0).unwrap_or(0);
                self.ctx.jni_context.jni.select_thread(0);
                self.ctx.jni_context.jni.release_thread_refs(thread.tid);
                self.ctx.threads.finish(&thread, value);
                self.uc.mem_unmap(thread.region, STACK_SIZE)?;
            } else {
                self.ctx.threads.tasks.push_back(thread);
            }
            result?;
        }
        Ok(())
    }

    fn run_thread(&mut self, thread: &mut GuestThread, timed_out_ret: Option<u64>) -> Result<()> {
        if let Some(cpu) = &thread.cpu {
            self.uc.context_restore(cpu)?;
        } else {
            self.uc
                .reg_write_u64(reg::SP, thread.region + STACK_SIZE as u64)?;
            self.uc.reg_write_u64(reg::TPIDR_EL0, thread.region)?;
            self.uc.reg_write_u64(reg::X0, thread.argument)?;
            self.uc.reg_write_u64(reg::LR, CALL_RETURN_ADDR)?;
        }
        if let Some(ret) = timed_out_ret {
            self.uc.reg_write_u64(reg::X0, ret)?;
        }
        self.ctx.jni_context.jni.select_thread(thread.tid);
        self.ctx.syscall.current_tid = thread.tid;
        self.ctx.syscall.stop_reason = None;
        self.ctx.last_mem_fault = None;
        self.ctx.threads.yield_requested = false;
        let result = self
            .uc
            .emu_start(thread.pc, CALL_RETURN_ADDR, 0, THREAD_SLICE);
        thread.pc = self.uc.resume_address()?;
        thread.wait = self.ctx.threads.wait_requested.take();
        let place = || self.format_addr(thread.pc);
        result.with_context(|| format!("Guest thread {} at {}", thread.tid, place()))?;
        if let Some(reason) = &self.ctx.syscall.stop_reason {
            return Err(anyhow!(
                "Guest thread {} stopped at {}: {reason}",
                thread.tid,
                place()
            ));
        }
        if thread.pc != CALL_RETURN_ADDR {
            if let Some(cpu) = &thread.cpu {
                self.uc.context_save(cpu)?;
            } else {
                thread.cpu = Some(self.uc.save_context()?);
            }
        }
        Ok(())
    }
}
