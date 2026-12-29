use crate::{CoreId, Result, ZenonError};

const IOPRIO_WHO_PROCESS: libc::c_int = 1;
const IOPRIO_CLASS_IDLE: libc::c_int = 3;
const IOPRIO_CLASS_SHIFT: libc::c_int = 13;

pub fn pin_thread_to_core(core: CoreId) -> Result<()> {
    // SAFETY: cpu_set_t is a plain POD struct initialized via CPU_ZERO / CPU_SET.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        libc::CPU_SET(core.0 as usize, &mut set);
        if libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) != 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

pub fn configure_frontline_thread(core: CoreId) -> Result<()> {
    pin_thread_to_core(core)
}

pub fn configure_logistics_thread(core: CoreId) -> Result<()> {
    pin_thread_to_core(core)?;
    // SAFETY: `sched_param` is POD; `SCHED_IDLE` sets lowest CPU priority without root, and
    // `SYS_ioprio_set` targets the calling thread (`pid = 0`).
    unsafe {
        let param = libc::sched_param { sched_priority: 0 };
        let _ = libc::sched_setscheduler(0, libc::SCHED_IDLE, &param);
        let ioprio = IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT;
        let _ = libc::syscall(libc::SYS_ioprio_set, IOPRIO_WHO_PROCESS, 0, ioprio);
    }
    Ok(())
}
