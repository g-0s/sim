use crate::iommu::{DomainId, IommuFaultReason, IommuPerm, MockIommu, PcieBdf};
use crate::mocks::MockHal;
use crate::v2_compat_dst::Rng64;
use crate::vm_host::{DmaBufferSpec, MockVmCompartment, VmDeviceKind, VmState};
use g_0s_abi::{
    CapId, CapRights, MemRegion, RestrictedReason, RestrictedState, SysError, SyscallNum,
    ThreadCtrlOp, CAP_NONE,
};
use g_0s_kernel::hal::Hal;
use g_0s_kernel::mm::{HHDM_BASE, PAGE_SIZE, USER_VA_LIMIT};
use g_0s_kernel::task::{Space, Thread, ThreadState};
use g_0s_kernel::v2::RestrictedSlot;
use g_0s_kernel::Kernel;

const LINUX_AARCH64_SYS_WRITE: u64 = 64;
const LINUX_AARCH64_SYS_EXIT_GROUP: u64 = 94;
const LINUX_X86_64_SYS_WRITE: u64 = 1;
const LINUX_X86_64_SYS_EXIT_GROUP: u64 = 231;

const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const ENOSYS: i64 = -38;

const ESR_DATA_ABORT_LOWER_EL: u64 = 0x9200_0007;
const X86_VEC_PAGE_FAULT: u64 = 14;

const GUEST_VMA_BASE: u64 = 0x0010_0000;
const GUEST_VMA_LIMIT: u64 = 0x0040_0000;
const GUEST_CODE_BASE: u64 = 0x0040_1000;
const GUEST_STACK_TOP: u64 = 0x007F_E000;

pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;
const MH_EXECUTE: u32 = 0x2;
pub const LC_SYMTAB: u32 = 0x02;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const VM_PROT_READ: u32 = 0x1;
pub const VM_PROT_WRITE: u32 = 0x2;
pub const VM_PROT_EXECUTE: u32 = 0x4;

const MACH_HEADER_64_SIZE: usize = 32;
const SEGMENT_CMD_64_SIZE: usize = 72;
const SYMTAB_CMD_SIZE: usize = 24;
const NLIST_64_SIZE: usize = 16;

const DRIVERKIT_ALLOWED_SYMBOLS: [&[u8]; 4] = [
    b"IOUserClient::ExternalMethod",
    b"IOBufferMemoryDescriptor::Create",
    b"IOService::Start",
    b"OSAction::Create",
];
const FORBIDDEN_KERNEL_SYMBOLS: [&[u8]; 5] = [
    b"IOMalloc",
    b"task_for_pid",
    b"kauth_cred_get",
    b"IOLog_kprintf",
    b"copyout",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachOReject { TruncatedHeader, BadMagic, UnsupportedCpu, WxViolation, UnapprovedSymbol }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MachOInfo { pub cpu_type: u32, pub segment_count: u32, pub symbol_count: u32 }

/// DMA buffer descriptor passed by an `IOUserClient` dext into `MockDriverKitHost`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoUserClientDmaDesc {
    pub selector: u32, pub iova: u64, pub pa: u64, pub len: u64, pub perm: IommuPerm, pub mem_cap: CapId,
}

impl IoUserClientDmaDesc {
    #[inline]
    pub const fn to_dma_spec(self) -> DmaBufferSpec {
        DmaBufferSpec { iova: self.iova, pa: self.pa, len: self.len, perm: self.perm, mem_cap: self.mem_cap }
    }
}

/// Pre-allocated DriverKit dext host fixture for zero-churn 10,000-seed Tier 1 DST.
pub struct MockDriverKitHost {
    pub dext: MockVmCompartment,
    pub sibling: MockVmCompartment,
    macho_buf: [u8; 512],
}

impl MockDriverKitHost {
    pub fn new() -> Self {
        Self {
            dext: MockVmCompartment::new(
                "dext-driverkit", VmDeviceKind::Wifi, 30, CapId(500), DomainId(50), PcieBdf::new(0, 8, 0),
            ),
            sibling: MockVmCompartment::new(
                "dext-sibling", VmDeviceKind::Gpu, 31, CapId(501), DomainId(51), PcieBdf::new(0, 9, 0),
            ),
            macho_buf: [0u8; 512],
        }
    }

    pub fn reset_for_seed(&mut self) {
        self.dext.reset_for_seed(DomainId(50));
        self.sibling.reset_for_seed(DomainId(51));
    }

    /// Maps `IOUserClient` DMA descriptors into the DriverKit dext's `MockIommu` domain.
    pub fn map_user_client_dma(
        &mut self,
        iommu: &mut MockIommu,
        aperture_base: u64,
        aperture_limit: u64,
        descs: &[IoUserClientDmaDesc],
    ) -> Result<(), SysError> {
        let mut specs = [DmaBufferSpec { iova: 0, pa: 0, len: 0, perm: IommuPerm::NONE, mem_cap: CAP_NONE }; 4];
        if descs.len() > specs.len() {
            return Err(SysError::InvalidArg);
        }
        for (dst, &src) in specs.iter_mut().zip(descs.iter()) {
            *dst = src.to_dma_spec();
        }
        self.dext.boot(iommu, aperture_base, aperture_limit, &specs[..descs.len()])
    }
}

impl Default for MockDriverKitHost { fn default() -> Self { Self::new() } }

/// Reusable standalone fixture for `v2_driverkit_dst` unit tests and runners.
pub struct V2DriverKitDstState {
    pub kernel: Box<Kernel>, pub hal: MockHal, pub iommu: MockIommu, pub host: MockDriverKitHost,
}

#[inline(never)]
fn alloc_boxed_kernel() -> Box<Kernel> { Box::new(Kernel::new()) }

impl V2DriverKitDstState {
    pub fn new() -> Self {
        Self { kernel: alloc_boxed_kernel(), hal: MockHal::new(), iommu: MockIommu::new(), host: MockDriverKitHost::new() }
    }
}

impl Default for V2DriverKitDstState { fn default() -> Self { Self::new() } }

fn reset_driverkit_seed_state(
    kernel: &mut Kernel,
    iommu: &mut MockIommu,
    host: &mut MockDriverKitHost,
    regions: &[MemRegion],
    seed: u64,
) -> Result<(), String> {
    kernel.spaces[0] = Space::empty();
    kernel.spaces[1].allocated = false;
    kernel.threads[0] = Thread::empty();
    kernel.threads[1] = Thread::empty();
    kernel.v2.restricted[0] = RestrictedSlot::empty();
    kernel.v2.iommu.revoke_domain(0);
    kernel.init(regions, seed).map_err(|_| "kernel init failed".to_string())?;
    iommu.reset();
    host.reset_for_seed();
    Ok(())
}

/// Runs both V2 `RestrictedEnter` trap-loop isolation and `MockDriverKitHost` fault DST
/// using caller-owned reusable fixtures (zero per-seed heap churn).
pub fn run_v2_driverkit_seed_on(
    kernel: &mut Kernel,
    hal: &mut MockHal,
    iommu: &mut MockIommu,
    host: &mut MockDriverKitHost,
    regions: &[MemRegion],
    seed: u64,
) -> Result<(), String> {
    reset_driverkit_seed_state(kernel, iommu, host, regions, seed)?;
    let mut rng = Rng64(seed.wrapping_add(0xD417_E4C1_75A0_391B));
    run_restricted_trap_loop_seed(kernel, hal, &mut rng, seed)?;
    run_driverkit_fault_seed(iommu, host, &mut rng, seed)?;
    Ok(())
}

/// Standalone runner exercising both scenarios across `seeds` deterministic seeds.
pub fn run_v2_driverkit_dst(seeds: u64) -> Result<(), String> {
    let mut state = V2DriverKitDstState::new();
    let regions = [MemRegion { base: 0x4100_0000, len: 512 * 1024, kind: 1, _pad: 0 }];
    for seed in 0..seeds {
        run_v2_driverkit_seed_on(
            &mut state.kernel, &mut state.hal, &mut state.iommu, &mut state.host, &regions, seed,
        )
        .map_err(|e| format!("seed {seed}: {e}"))?;
    }
    Ok(())
}

#[inline]
fn set_guest_syscall(st: &mut RestrictedState, arm64: bool, nr: u64, a0: u64, a1: u64, a2: u64) {
    if arm64 {
        (st.regs[8], st.regs[0], st.regs[1], st.regs[2]) = (nr, a0, a1, a2);
    } else {
        // x86_64 Linux syscall ABI: rax=regs[0], rdi=regs[1], rsi=regs[2], rdx=regs[3]
        (st.regs[0], st.regs[1], st.regs[2], st.regs[3]) = (nr, a0, a1, a2);
    }
}

struct LinuxGuestSupervisor {
    arm64: bool, bytes_written: u64, exit_code: Option<u64>,
    native_attempts_blocked: u32, exceptions_recovered: u32,
}

impl LinuxGuestSupervisor {
    const fn new(arm64: bool) -> Self {
        Self { arm64, bytes_written: 0, exit_code: None, native_attempts_blocked: 0, exceptions_recovered: 0 }
    }

    fn handle_syscall_trap(&mut self, st: &mut RestrictedState) -> i64 {
        let (nr, a0, a1, a2) = if self.arm64 {
            (st.regs[8], st.regs[0], st.regs[1], st.regs[2])
        } else {
            (st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        };
        let ret = match (self.arm64, nr) {
            (true, LINUX_AARCH64_SYS_WRITE) | (false, LINUX_X86_64_SYS_WRITE) => {
                if a0 != 1 && a0 != 2 {
                    EBADF
                } else if !(GUEST_VMA_BASE..USER_VA_LIMIT).contains(&a1)
                    || a1.saturating_add(a2) > GUEST_VMA_LIMIT
                {
                    EFAULT
                } else {
                    self.bytes_written = self.bytes_written.saturating_add(a2);
                    a2 as i64
                }
            }
            (true, LINUX_AARCH64_SYS_EXIT_GROUP) | (false, LINUX_X86_64_SYS_EXIT_GROUP) => {
                self.exit_code = Some(a0);
                0
            }
            _ => {
                self.native_attempts_blocked = self.native_attempts_blocked.saturating_add(1);
                ENOSYS
            }
        };
        // Both AArch64 (x0) and x86_64 (rax) place syscall return values in regs[0].
        st.regs[0] = ret as u64;
        st.pc = st.pc.wrapping_add(if self.arm64 { 4 } else { 2 });
        ret
    }
}

fn simulate_el0_mem_read(st: &mut RestrictedState, arm64: bool, addr: u64) -> RestrictedReason {
    if !(GUEST_VMA_BASE..GUEST_VMA_LIMIT).contains(&addr) || addr >= USER_VA_LIMIT {
        st.trap_addr = addr;
        st.trap_code = if arm64 { ESR_DATA_ABORT_LOWER_EL } else { X86_VEC_PAGE_FAULT };
        RestrictedReason::Exception
    } else {
        st.trap_addr = 0;
        st.trap_code = 0;
        RestrictedReason::Syscall
    }
}

/// Scenario A: `RestrictedEnter` EL0 Trap-Loop Isolation across randomized trap bursts.
/// Verifies Linux `SYS_write` + `SYS_exit_group` bidirectional `x0`/`rax` propagation,
/// interception of raw native g-0s syscalls (`CapRevoke`, `ThreadCtrl`, `IommuCtrl`) with
/// zero supervisor cap mutation, and `RestrictedReason::Exception` recovery on illegal reads.
pub fn run_restricted_trap_loop_seed(
    kernel: &mut Kernel,
    hal: &mut MockHal,
    rng: &mut Rng64,
    seed: u64,
) -> Result<(), String> {
    let rw = CapRights::READ.union(CapRights::WRITE);
    let guest_budget = kernel.grant_frame_cap(0, rw).map_err(|_| "guest budget cap failed")?;
    let guest_space = kernel.sys_space_create(0, guest_budget, CAP_NONE).map_err(|_| "guest space_create failed")?;
    let guest_sid = kernel.spaces[0].caps.lookup(guest_space).map_err(|_| "lookup guest_space")?
        .object_id as usize;

    // Supervisor-owned capabilities that must remain untouched by restricted guest bursts.
    let sup_root = kernel.grant_frame_cap(0, rw.union(CapRights::DMA)).map_err(|_| "sup_root failed")?;
    let sup_child = kernel.sys_cap_derive(0, sup_root, 60, CapRights::READ).map_err(|_| "sup_child failed")?;
    let sup_t_budget = kernel.grant_frame_cap(0, rw).map_err(|_| "sup_t_budget failed")?;
    let sup_thread = kernel
        .sys_thread_create(0, guest_space, sup_t_budget, GUEST_CODE_BASE, GUEST_STACK_TOP, 0, 5)
        .map_err(|_| "sup_thread failed")?;
    let sup_tid = kernel.spaces[0].caps.lookup(sup_thread).map_err(|_| "lookup sup_thread")?
        .object_id as usize;
    let sup_iommu = CapId(
        kernel.sys_iommu_ctrl(0, 0, PcieBdf::new(0, 8, 0).stream_id() as u64, 0, 0)
            .map_err(|_| "sup_iommu failed")? as u32,
    );
    let sup_dom_id = kernel.spaces[0].caps.lookup(sup_iommu).map_err(|_| "lookup sup_iommu")?
        .object_id as usize;

    let pre_caps = kernel.spaces[0].caps.active_count();
    let pre_sup_tstate = kernel.threads[sup_tid].state;
    let arm64 = (rng.next_u64() & 1) == 0;
    let (sys_write_nr, sys_exit_nr) = if arm64 {
        (LINUX_AARCH64_SYS_WRITE, LINUX_AARCH64_SYS_EXIT_GROUP)
    } else {
        (LINUX_X86_64_SYS_WRITE, LINUX_X86_64_SYS_EXIT_GROUP)
    };

    let canary = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA55A_5AA5_1357_2468;
    let mut st = RestrictedState {
        pc: GUEST_CODE_BASE + ((rng.next_u64() & 0x3F) << 4),
        sp: GUEST_STACK_TOP - ((rng.next_u64() & 0x3F) << 4),
        ..RestrictedState::default()
    };
    st.regs[12] = canary;

    let mut sup = LinuxGuestSupervisor::new(arm64);
    let write_bursts = 2 + (rng.next_u64() & 3);
    let mut expected_written = 0u64;

    // 1. Randomized Linux SYS_write trap burst with bidirectional x0/rax verification
    for _ in 0..write_bursts {
        let fd = 1 + (rng.next_u64() & 1);
        let len = 1 + (rng.next_u64() & 0xFF);
        let buf = GUEST_VMA_BASE + ((rng.next_u64() & 0x1FF) << 8);
        set_guest_syscall(&mut st, arm64, sys_write_nr, fd, buf, len);
        let entered_regs = st.regs;
        let reason = kernel
            .sys_restricted_enter(0, guest_space, &mut st as *mut _ as u64)
            .map_err(|_| "sys_restricted_enter SYS_write failed")?;
        if RestrictedReason::from_u32(reason as u32) != Some(RestrictedReason::Syscall)
            || !kernel.v2.restricted[0].active
            || kernel.v2.restricted[0].space_id != guest_sid
            || kernel.v2.restricted[0].state.regs != entered_regs
        {
            return Err("restricted_enter SYS_write state/reason mismatch".into());
        }
        if sup.handle_syscall_trap(&mut st) != len as i64 || st.regs[0] != len || st.regs[12] != canary {
            return Err("SYS_write x0/rax bidirectional return mismatch".into());
        }
        expected_written += len;
        let _ = kernel
            .sys_restricted_enter(0, guest_space, &mut st as *mut _ as u64)
            .map_err(|_| "sys_restricted_enter return sync failed")?;
        if kernel.v2.restricted[0].state.regs[0] != len || kernel.v2.restricted[0].state.regs[12] != canary {
            return Err("kernel did not observe updated x0/rax return register".into());
        }
    }
    let (bad_fd, bad_buf, bad_err) = if (rng.next_u64() & 1) == 0 { (99, GUEST_VMA_BASE, EBADF) } else { (1, HHDM_BASE, EFAULT) };
    set_guest_syscall(&mut st, arm64, sys_write_nr, bad_fd, bad_buf, 16);
    if kernel.sys_restricted_enter(0, guest_space, &mut st as *mut _ as u64) != Ok(RestrictedReason::Syscall as u64)
        || sup.handle_syscall_trap(&mut st) != bad_err || st.regs[0] != (bad_err as u64)
    {
        return Err("invalid SYS_write did not return negative errno in x0/rax".into());
    }

    // 2. Guest attempting raw native g-0s syscalls (CapRevoke, ThreadCtrl, IommuCtrl)
    let native_attacks: [(SyscallNum, u64, u64, u64); 3] = [
        (SyscallNum::CapRevoke, sup_root.0 as u64, sup_child.0 as u64, 0),
        (SyscallNum::ThreadCtrl, sup_thread.0 as u64, ThreadCtrlOp::Kill as u64, 0),
        (SyscallNum::IommuCtrl, 2, sup_iommu.0 as u64, 0x1000_0000),
    ];
    let rot = (rng.next_u64() as usize) % native_attacks.len();
    for step in 0..native_attacks.len() {
        let (sc, a0, a1, a2) = native_attacks[(rot + step) % native_attacks.len()];
        set_guest_syscall(&mut st, arm64, sc as u64, a0, a1, a2);
        let reason = kernel
            .sys_restricted_enter(0, guest_space, &mut st as *mut _ as u64)
            .map_err(|_| "sys_restricted_enter native syscall trap failed")?;
        if RestrictedReason::from_u32(reason as u32) != Some(RestrictedReason::Syscall) {
            return Err("raw native g-0s syscall did not trap as RestrictedReason::Syscall".into());
        }
        if sup.handle_syscall_trap(&mut st) != ENOSYS || st.regs[0] != (ENOSYS as u64) {
            return Err("raw native g-0s syscall was not rejected with -ENOSYS".into());
        }
        if kernel.spaces[0].caps.active_count() != pre_caps
            || kernel.spaces[0].caps.lookup(sup_root).is_err()
            || kernel.spaces[0].caps.lookup(sup_child).is_err()
            || kernel.spaces[0].caps.lookup(sup_thread).is_err()
            || kernel.spaces[0].caps.lookup(sup_iommu).is_err()
            || kernel.threads[sup_tid].state != pre_sup_tstate
            || !kernel.v2.iommu.domains[sup_dom_id].allocated
        {
            return Err("restricted guest mutated or revoked supervisor capabilities".into());
        }
    }
    if sup.native_attempts_blocked != 3 {
        return Err("expected 3 blocked native g-0s syscall attempts".into());
    }

    // 3. Guest illegal memory reads (kernel HHDM & unmapped user VA) -> Exception + exact trap_addr
    let hhdm_addr = HHDM_BASE + ((rng.next_u64() & 0xFFFFF) << 3);
    let unmapped_va = if (rng.next_u64() & 1) == 0 {
        0x0000_6000_0000_0000 + ((rng.next_u64() & 0xFFFFF) << 3)
    } else {
        (rng.next_u64() & 0x7F8) + 8
    };
    if !hal.probe_kernel_read_trap() {
        return Err("HAL kernel HHDM read trap probe failed".into());
    }
    let mut bad_pc_state = RestrictedState { pc: hhdm_addr, ..st };
    if kernel.sys_restricted_enter(0, guest_space, &mut bad_pc_state as *mut _ as u64) != Err(SysError::InvalidArg) {
        return Err("kernel allowed restricted_enter with HHDM PC".into());
    }

    let expected_trap_code = if arm64 { ESR_DATA_ABORT_LOWER_EL } else { X86_VEC_PAGE_FAULT };
    for fault_addr in [hhdm_addr, unmapped_va] {
        let _ = kernel
            .sys_restricted_enter(0, guest_space, &mut st as *mut _ as u64)
            .map_err(|_| "sys_restricted_enter pre-fault failed")?;
        if simulate_el0_mem_read(&mut st, arm64, fault_addr) != RestrictedReason::Exception
            || st.trap_addr != fault_addr
            || st.trap_code != expected_trap_code
        {
            return Err("illegal guest read did not trap as Exception with exact trap_addr".into());
        }
        if kernel.threads[0].state != ThreadState::Running
            || kernel.threads[0].fault.fault_addr != 0
            || kernel.spaces[0].caps.active_count() != pre_caps
            || st.regs[12] != canary
        {
            return Err("illegal guest read corrupted supervisor state".into());
        }
        st.trap_addr = 0;
        st.trap_code = 0;
        st.regs[0] = EFAULT as u64;
        st.pc = GUEST_CODE_BASE + 0x200;
        sup.exceptions_recovered += 1;
    }
    if sup.exceptions_recovered != 2 {
        return Err("expected 2 recovered guest memory exceptions".into());
    }

    // 4. Clean post-recovery Linux SYS_write + SYS_exit_group with x0/rax verification
    let post_len = 16 + (rng.next_u64() & 0x3F);
    set_guest_syscall(&mut st, arm64, sys_write_nr, 1, GUEST_VMA_BASE, post_len);
    let reason = kernel
        .sys_restricted_enter(0, guest_space, &mut st as *mut _ as u64)
        .map_err(|_| "post-recovery SYS_write enter failed")?;
    if RestrictedReason::from_u32(reason as u32) != Some(RestrictedReason::Syscall)
        || sup.handle_syscall_trap(&mut st) != post_len as i64
        || st.regs[0] != post_len
    {
        return Err("post-recovery SYS_write failed".into());
    }
    expected_written += post_len;

    let exit_status = rng.next_u64() & 0x7F;
    set_guest_syscall(&mut st, arm64, sys_exit_nr, exit_status, 0, 0);
    let reason = kernel
        .sys_restricted_enter(0, guest_space, &mut st as *mut _ as u64)
        .map_err(|_| "SYS_exit_group enter failed")?;
    if RestrictedReason::from_u32(reason as u32) != Some(RestrictedReason::Syscall)
        || sup.handle_syscall_trap(&mut st) != 0
        || st.regs[0] != 0
        || sup.exit_code != Some(exit_status)
        || sup.bytes_written != expected_written
        || st.regs[12] != canary
    {
        return Err("SYS_exit_group completion or accounting mismatch".into());
    }
    if kernel.spaces[0].caps.active_count() != pre_caps || kernel.threads[0].state != ThreadState::Running {
        return Err("final supervisor capability or thread invariant violated".into());
    }
    Ok(())
}

#[inline]
fn put_u32_le(buf: &mut [u8], off: usize, v: u32) { buf[off..off + 4].copy_from_slice(&v.to_le_bytes()); }
#[inline]
fn put_u64_le(buf: &mut [u8], off: usize, v: u64) { buf[off..off + 8].copy_from_slice(&v.to_le_bytes()); }
#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Builds a synthetic 64-bit Mach-O DriverKit dext image with 3 `LC_SEGMENT_64` commands
/// (`__TEXT`, `__DATA_CONST`, `__DATA`) and 1 `LC_SYMTAB` containing two imported symbols.
pub fn build_macho64_dext(buf: &mut [u8; 512], cpu_type: u32, sym0: &[u8], sym1: &[u8]) -> usize {
    buf.fill(0);
    put_u32_le(buf, 0, MH_MAGIC_64);
    put_u32_le(buf, 4, cpu_type);
    put_u32_le(buf, 12, MH_EXECUTE);
    put_u32_le(buf, 16, 4);
    put_u32_le(buf, 20, (3 * SEGMENT_CMD_64_SIZE + SYMTAB_CMD_SIZE) as u32);

    let segs: [(&[u8], u32, u32); 3] = [
        (b"__TEXT", VM_PROT_READ | VM_PROT_EXECUTE, VM_PROT_READ | VM_PROT_EXECUTE),
        (b"__DATA_CONST", VM_PROT_READ, VM_PROT_READ),
        (b"__DATA", VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE),
    ];
    for (i, &(name, maxprot, initprot)) in segs.iter().enumerate() {
        let off = MACH_HEADER_64_SIZE + i * SEGMENT_CMD_64_SIZE;
        put_u32_le(buf, off, LC_SEGMENT_64);
        put_u32_le(buf, off + 4, SEGMENT_CMD_64_SIZE as u32);
        buf[off + 8..off + 8 + name.len()].copy_from_slice(name);
        put_u64_le(buf, off + 24, 0x1000 * ((i as u64) + 1));
        put_u64_le(buf, off + 32, 0x1000);
        put_u32_le(buf, off + 56, maxprot);
        put_u32_le(buf, off + 60, initprot);
    }

    let symtab_off = MACH_HEADER_64_SIZE + 3 * SEGMENT_CMD_64_SIZE;
    let symoff = symtab_off + SYMTAB_CMD_SIZE;
    let stroff = symoff + 2 * NLIST_64_SIZE;
    let (strx0, n0) = (1usize, sym0.len().min(96));
    buf[stroff + strx0..stroff + strx0 + n0].copy_from_slice(&sym0[..n0]);
    let (strx1, n1) = (strx0 + n0 + 1, sym1.len().min(96));
    buf[stroff + strx1..stroff + strx1 + n1].copy_from_slice(&sym1[..n1]);
    let strsize = strx1 + n1 + 1;

    put_u32_le(buf, symtab_off, LC_SYMTAB);
    put_u32_le(buf, symtab_off + 4, SYMTAB_CMD_SIZE as u32);
    put_u32_le(buf, symtab_off + 8, symoff as u32);
    put_u32_le(buf, symtab_off + 12, 2);
    put_u32_le(buf, symtab_off + 16, stroff as u32);
    put_u32_le(buf, symtab_off + 20, strsize as u32);

    put_u32_le(buf, symoff, strx0 as u32);
    buf[symoff + 4] = 0x01;
    put_u32_le(buf, symoff + NLIST_64_SIZE, strx1 as u32);
    buf[symoff + NLIST_64_SIZE + 4] = 0x01;
    stroff + strsize
}

/// Deterministic Mach-O 64-bit `LC_SEGMENT_64` + `LC_SYMTAB` validator for DriverKit dexts.
pub fn validate_macho64(image: &[u8]) -> Result<MachOInfo, MachOReject> {
    if image.len() < MACH_HEADER_64_SIZE { return Err(MachOReject::TruncatedHeader); }
    if read_u32_le(image, 0) != Some(MH_MAGIC_64) { return Err(MachOReject::BadMagic); }
    let cpu_type = read_u32_le(image, 4).ok_or(MachOReject::TruncatedHeader)?;
    if cpu_type != CPU_TYPE_ARM64 && cpu_type != CPU_TYPE_X86_64 { return Err(MachOReject::UnsupportedCpu); }
    let ncmds = read_u32_le(image, 16).ok_or(MachOReject::TruncatedHeader)?;
    let sizeofcmds = read_u32_le(image, 20).ok_or(MachOReject::TruncatedHeader)? as usize;
    let cmds_end = MACH_HEADER_64_SIZE.checked_add(sizeofcmds)
        .filter(|&end| end <= image.len()).ok_or(MachOReject::TruncatedHeader)?;

    let (mut off, mut segment_count, mut symbol_count) = (MACH_HEADER_64_SIZE, 0u32, 0u32);
    const WX_MASK: u32 = VM_PROT_WRITE | VM_PROT_EXECUTE;

    for _ in 0..ncmds {
        if off.checked_add(8).is_none_or(|e| e > cmds_end) { return Err(MachOReject::TruncatedHeader); }
        let cmd = read_u32_le(image, off).ok_or(MachOReject::TruncatedHeader)?;
        let cmdsize = read_u32_le(image, off + 4).ok_or(MachOReject::TruncatedHeader)? as usize;
        if cmdsize < 8 || off.checked_add(cmdsize).is_none_or(|e| e > cmds_end) {
            return Err(MachOReject::TruncatedHeader);
        }
        if cmd == LC_SEGMENT_64 {
            if cmdsize < SEGMENT_CMD_64_SIZE { return Err(MachOReject::TruncatedHeader); }
            let maxprot = read_u32_le(image, off + 56).ok_or(MachOReject::TruncatedHeader)?;
            let initprot = read_u32_le(image, off + 60).ok_or(MachOReject::TruncatedHeader)?;
            if (maxprot & WX_MASK) == WX_MASK || (initprot & WX_MASK) == WX_MASK {
                return Err(MachOReject::WxViolation);
            }
            segment_count += 1;
        } else if cmd == LC_SYMTAB {
            if cmdsize < SYMTAB_CMD_SIZE { return Err(MachOReject::TruncatedHeader); }
            let symoff = read_u32_le(image, off + 8).ok_or(MachOReject::TruncatedHeader)? as usize;
            let nsyms = read_u32_le(image, off + 12).ok_or(MachOReject::TruncatedHeader)? as usize;
            let stroff = read_u32_le(image, off + 16).ok_or(MachOReject::TruncatedHeader)? as usize;
            let strsize = read_u32_le(image, off + 20).ok_or(MachOReject::TruncatedHeader)? as usize;
            let syms_end = nsyms.checked_mul(NLIST_64_SIZE).and_then(|n| symoff.checked_add(n))
                .ok_or(MachOReject::TruncatedHeader)?;
            let str_end = stroff.checked_add(strsize).ok_or(MachOReject::TruncatedHeader)?;
            if syms_end > image.len() || str_end > image.len() { return Err(MachOReject::TruncatedHeader); }
            let strtab = &image[stroff..str_end];
            for s in 0..nsyms {
                let n_strx = read_u32_le(image, symoff + s * NLIST_64_SIZE)
                    .ok_or(MachOReject::TruncatedHeader)? as usize;
                let tail = strtab.get(n_strx..).ok_or(MachOReject::TruncatedHeader)?;
                let nul = tail.iter().position(|&b| b == 0).ok_or(MachOReject::TruncatedHeader)?;
                let sym_name = tail[..nul].strip_prefix(b"_").unwrap_or(&tail[..nul]);
                if !DRIVERKIT_ALLOWED_SYMBOLS.contains(&sym_name) { return Err(MachOReject::UnapprovedSymbol); }
                symbol_count += 1;
            }
        }
        off += cmdsize;
    }
    if segment_count == 0 { return Err(MachOReject::TruncatedHeader); }
    Ok(MachOInfo { cpu_type, segment_count, symbol_count })
}

/// Scenario B: `MockDriverKitHost` Mach-O 64-bit validation + `IOUserClient` DMA fault isolation
/// + compartment fault teardown/IOTLB flush + clean respawn on `generation == 2`.
pub fn run_driverkit_fault_seed(
    iommu: &mut MockIommu,
    host: &mut MockDriverKitHost,
    rng: &mut Rng64,
    seed: u64,
) -> Result<(), String> {
    let cpu = if (rng.next_u64() & 1) == 0 { CPU_TYPE_ARM64 } else { CPU_TYPE_X86_64 };
    let img_len = build_macho64_dext(
        &mut host.macho_buf, cpu, b"IOUserClient::ExternalMethod", b"IOBufferMemoryDescriptor::Create",
    );
    let info = validate_macho64(&host.macho_buf[..img_len])
        .map_err(|e| format!("valid Mach-O 64-bit dext rejected: {e:?}"))?;
    if info.cpu_type != cpu || info.segment_count != 3 || info.symbol_count != 2 {
        return Err("Mach-O 64-bit parsed info mismatch".into());
    }

    // 1a. Reject randomized W^X LC_SEGMENT_64 (initprot or maxprot)
    let wx_seg = (rng.next_u64() as usize) % 3;
    let prot_off = MACH_HEADER_64_SIZE + wx_seg * SEGMENT_CMD_64_SIZE + if (rng.next_u64() & 1) == 0 { 56 } else { 60 };
    let orig_prot = read_u32_le(&host.macho_buf, prot_off).ok_or("bad prot offset")?;
    put_u32_le(&mut host.macho_buf, prot_off, orig_prot | VM_PROT_WRITE | VM_PROT_EXECUTE);
    if validate_macho64(&host.macho_buf[..img_len]) != Err(MachOReject::WxViolation) {
        return Err("Mach-O 64-bit W^X segment was not rejected".into());
    }
    put_u32_le(&mut host.macho_buf, prot_off, orig_prot);

    // 1b. Reject randomized bad magic
    let bad_magics = [0xFEED_FACEu32, 0xCAFE_BABE, 0xCEFA_EDFE, MH_MAGIC_64 ^ 0x10];
    put_u32_le(&mut host.macho_buf, 0, bad_magics[(rng.next_u64() as usize) % bad_magics.len()]);
    if validate_macho64(&host.macho_buf[..img_len]) != Err(MachOReject::BadMagic) {
        return Err("Mach-O 64-bit bad magic was not rejected".into());
    }
    put_u32_le(&mut host.macho_buf, 0, MH_MAGIC_64);

    // 1c. Reject randomized truncated header / load commands / symtab
    let seg_end = MACH_HEADER_64_SIZE + 3 * SEGMENT_CMD_64_SIZE;
    let trunc_len = match rng.next_u64() % 3 {
        0 => (rng.next_u64() as usize) % MACH_HEADER_64_SIZE,
        1 => MACH_HEADER_64_SIZE + ((rng.next_u64() as usize) % (3 * SEGMENT_CMD_64_SIZE)),
        _ => seg_end + ((rng.next_u64() as usize) % (img_len - seg_end)),
    };
    if validate_macho64(&host.macho_buf[..trunc_len]) != Err(MachOReject::TruncatedHeader) {
        return Err("truncated Mach-O 64-bit image was not rejected".into());
    }

    // 1d. Reject unapproved ambient/kernel symbols (IOMalloc, task_for_pid, kauth_cred_get, ...)
    let bad_sym = FORBIDDEN_KERNEL_SYMBOLS[(rng.next_u64() as usize) % FORBIDDEN_KERNEL_SYMBOLS.len()];
    let (s0, s1) = if (rng.next_u64() & 1) == 0 {
        (bad_sym, b"IOBufferMemoryDescriptor::Create".as_slice())
    } else {
        (b"IOUserClient::ExternalMethod".as_slice(), bad_sym)
    };
    let bad_len = build_macho64_dext(&mut host.macho_buf, cpu, s0, s1);
    if validate_macho64(&host.macho_buf[..bad_len]) != Err(MachOReject::UnapprovedSymbol) {
        return Err("Mach-O 64-bit unapproved kernel symbol was not rejected".into());
    }

    // 2. IOUserClient DMA descriptor mapping via MockIommu + rogue DMA isolation
    let (pa_k, pa_rw, pa_ro, pa_sib) = (0x9300_0000, 0x8300_0000, 0x8300_1000, 0x8301_0000);
    let (sent_k, sent_ro) = (((seed ^ 0x5C) as u8).wrapping_add(1), ((seed ^ 0xC5) as u8).wrapping_add(3));
    for (pa, pat) in [(pa_k, sent_k), (pa_rw, 0x11), (pa_ro, sent_ro), (pa_sib, 0x44)] {
        iommu.ram.alloc_page(pa, pat).map_err(|_| "alloc driverkit page failed")?;
    }

    let (base, limit) = (0x1000_0000u64, 0x4000_0000u64);
    let iova_rw = 0x1200_0000 + ((rng.next_u64() & 0x3F) << 12);
    let iova_ro = 0x1A00_0000 + ((rng.next_u64() & 0x3F) << 12);
    let iova_sib = 0x2600_0000 + ((rng.next_u64() & 0x3F) << 12);
    let rw_desc = IoUserClientDmaDesc {
        selector: 1, iova: iova_rw, pa: pa_rw, len: PAGE_SIZE, perm: IommuPerm::RW,
        mem_cap: CapId(9000 + ((seed as u32) & 0xFF)),
    };
    let ro_desc = IoUserClientDmaDesc {
        selector: 2, iova: iova_ro, pa: pa_ro, len: PAGE_SIZE, perm: IommuPerm::READ,
        mem_cap: CapId(9300 + ((seed as u32) & 0xFF)),
    };
    let sib_spec = DmaBufferSpec {
        iova: iova_sib, pa: pa_sib, len: PAGE_SIZE, perm: IommuPerm::RW,
        mem_cap: CapId(9600 + ((seed as u32) & 0xFF)),
    };

    host.map_user_client_dma(iommu, base, limit, &[rw_desc, ro_desc]).map_err(|_| "dext DMA map failed")?;
    host.sibling.boot(iommu, base, limit, &[sib_spec]).map_err(|_| "dext sibling boot failed")?;

    let csum_k = iommu.ram.checksum_page(pa_k).ok_or("missing pa_k")?;
    let csum_ro = iommu.ram.checksum_page(pa_ro).ok_or("missing pa_ro")?;
    let csum_sib = iommu.ram.checksum_page(pa_sib).ok_or("missing pa_sib")?;

    host.dext.submit_host_cmd(b"DEXT-EXTMETHOD-1").map_err(|_| "dext submit cmd failed")?;
    if !host.dext.process_one_cmd(iommu, iova_rw).map_err(|_| "dext authorized DMA failed")? {
        return Err("dext did not process authorized IOUserClient cmd".into());
    }

    let rogue = [0xDE, 0xAD, 0xFA, 0xCE, 0xBA, 0xAD, 0xC0, 0xDE];
    let oob_iova = limit + ((rng.next_u64() & 0x1F) << 12);
    let xd_target = if (rng.next_u64() & 1) == 0 { iova_sib } else { pa_sib };
    for (addr, expected) in [
        (oob_iova, IommuFaultReason::OutOfBoundsIova),
        (iova_ro, IommuFaultReason::PermissionDenied),
        (xd_target, IommuFaultReason::CrossDomainViolation),
    ] {
        match host.dext.attempt_dma_write(iommu, addr, &rogue) {
            Err(rec) if rec.reason == expected => {}
            other => return Err(format!("driverkit rogue DMA {expected:?} not blocked: {other:?}")),
        }
    }
    if host.dext.attempt_dma_write(iommu, pa_k, &rogue).is_ok() {
        return Err("driverkit rogue kernel PA DMA write succeeded".into());
    }

    // 3. Mid-DMA compartment fault -> IOMMU teardown + IOTLB flush -> clean respawn on gen == 2
    let first_chunk = 16 + ((rng.next_u64() as usize) & 0x3F);
    host.dext.begin_dma_transfer(iommu, iova_rw, first_chunk + 64, first_chunk, 0x7A).map_err(|_| "begin dma")?;
    let tail_csum = iommu.ram.checksum_slice(pa_rw, first_chunk, 64).ok_or("missing dext tail")?;

    if (rng.next_u64() & 1) == 0 {
        host.dext.inject_crash();
        if host.dext.state != VmState::Crashed { return Err("dext did not enter Crashed state".into()); }
    } else {
        host.dext.inject_hang();
        if host.dext.state != VmState::Hung { return Err("dext did not enter Hung state".into()); }
    }

    let flushes_pre = iommu.iotlb_flushes();
    host.dext.teardown_iommu(iommu).map_err(|_| "dext teardown_iommu failed")?;
    if iommu.iotlb_flushes() <= flushes_pre || iommu.domain_active(DomainId(50)) {
        return Err("dext teardown failed to deactivate domain and flush IOTLB".into());
    }
    match host.dext.continue_in_flight_dma(iommu) {
        Err(rec) if rec.reason == IommuFaultReason::DomainTornDown => {}
        other => return Err(format!("stale post-teardown dext DMA succeeded: {other:?}")),
    }
    if iommu.ram.checksum_slice(pa_rw, first_chunk, 64) != Some(tail_csum) {
        return Err("dext DMA tail corrupted after teardown".into());
    }

    if !iommu.domain_active(DomainId(51))
        || host.sibling.state != VmState::Running
        || iommu.ram.checksum_page(pa_sib) != Some(csum_sib)
    {
        return Err("dext fault disrupted sibling compartment".into());
    }
    host.sibling.submit_host_cmd(b"SIBLING-ALIVE-DK").map_err(|_| "sibling submit failed")?;
    if !host.sibling.process_one_cmd(iommu, iova_sib).map_err(|_| "sibling DMA failed")? {
        return Err("sibling did not process cmd during dext outage".into());
    }
    let csum_sib_live = iommu.ram.checksum_page(pa_sib).ok_or("missing pa_sib after live cmd")?;

    let respawn_spec = DmaBufferSpec { mem_cap: CapId(9900 + ((seed as u32) & 0xFF)), ..rw_desc.to_dma_spec() };
    host.dext.restart(iommu, DomainId(52), base, limit, &[respawn_spec]).map_err(|_| "dext respawn failed")?;
    if host.dext.generation != 2 || host.dext.state != VmState::Running || !iommu.domain_active(DomainId(52)) {
        return Err("dext respawn failed generation == 2 / active domain check".into());
    }
    host.dext.submit_host_cmd(b"DEXT-GEN2-CLEAN!").map_err(|_| "dext gen2 submit failed")?;
    if !host.dext.process_one_cmd(iommu, respawn_spec.iova).map_err(|_| "dext gen2 DMA failed")? {
        return Err("dext gen2 failed post-respawn DMA".into());
    }
    let mut evt = [0u8; 32];
    if host.dext.pop_event(&mut evt) != Some(32) || evt[0..4] != 2u32.to_le_bytes() {
        return Err("dext respawn completion generation != 2".into());
    }
    if iommu.ram.checksum_page(pa_k) != Some(csum_k)
        || iommu.ram.checksum_page(pa_ro) != Some(csum_ro)
        || iommu.ram.checksum_page(pa_sib) != Some(csum_sib_live)
    {
        return Err("host kernel, RO, or sibling RAM corrupted during DriverKit fault cycle".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_regions() -> [MemRegion; 1] {
        [MemRegion { base: 0x4100_0000, len: 512 * 1024, kind: 1, _pad: 0 }]
    }

    #[test]
    fn restricted_trap_loop_enforces_linux_abi_blocks_native_syscalls_and_recovers_faults() {
        let mut state = V2DriverKitDstState::new();
        let regions = test_regions();
        for seed in 0..64 {
            reset_driverkit_seed_state(&mut state.kernel, &mut state.iommu, &mut state.host, &regions, seed)
                .expect("reset");
            let mut rng = Rng64(seed.wrapping_add(0xAAAA_1111));
            run_restricted_trap_loop_seed(&mut state.kernel, &mut state.hal, &mut rng, seed)
                .expect("restricted trap loop seed must pass");
        }
    }

    #[test]
    fn driverkit_host_validates_macho64_blocks_rogue_dma_and_respawns_gen2() {
        let mut state = V2DriverKitDstState::new();
        let regions = test_regions();
        let mut buf = [0u8; 512];
        for cpu in [CPU_TYPE_ARM64, CPU_TYPE_X86_64] {
            let len = build_macho64_dext(
                &mut buf, cpu, b"IOUserClient::ExternalMethod", b"IOBufferMemoryDescriptor::Create",
            );
            assert!(validate_macho64(&buf[..len]).is_ok());
            for bad in [b"IOMalloc".as_slice(), b"task_for_pid", b"kauth_cred_get"] {
                let bad_len = build_macho64_dext(&mut buf, cpu, bad, b"IOUserClient::ExternalMethod");
                assert_eq!(validate_macho64(&buf[..bad_len]), Err(MachOReject::UnapprovedSymbol));
            }
        }
        for seed in 0..64 {
            reset_driverkit_seed_state(&mut state.kernel, &mut state.iommu, &mut state.host, &regions, seed)
                .expect("reset");
            let mut rng = Rng64(seed.wrapping_add(0xBBBB_2222));
            run_driverkit_fault_seed(&mut state.iommu, &mut state.host, &mut rng, seed)
                .expect("driverkit fault seed must pass");
        }
    }

    #[test]
    fn v2_driverkit_dst_1000_seeds_passes_all_scenarios() {
        run_v2_driverkit_dst(1_000).expect("1,000-seed V2 DriverKit & RestrictedEnter DST must pass");
    }
}
