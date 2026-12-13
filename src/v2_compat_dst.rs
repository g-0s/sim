use crate::iommu::{DomainId, IommuFaultReason, IommuPerm, MockIommu, PcieBdf};
use crate::mocks::MockHal;
use crate::vm_host::{DmaBufferSpec, MockVmCompartment, SpscChannel, VmDeviceKind, VmState};
use g_0s_abi::{
    CapId, CapRights, GpuBufDesc, IommuMapReq, MemRegion, RestrictedReason, RestrictedState,
    SysError, WaitItem, CAP_NONE,
};
use g_0s_kernel::ipc::NotifyObj;
use g_0s_kernel::mm::{PAGE_SIZE, USER_VA_LIMIT};
use g_0s_kernel::task::{Space, Thread};
use g_0s_kernel::v2::RestrictedSlot;
use g_0s_kernel::Kernel;

const IMAGE_DOS_MAGIC: u16 = 0x5A4D;
const IMAGE_NT_SIG: u32 = 0x0000_4550;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020B;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

const DRM_FORMAT_XRGB8888: u32 = 0x3432_5258;
const DRM_FORMAT_ARGB8888: u32 = 0x3432_5241;
const ERR_FENCE_MAGIC: u32 = 0x4552_464E; // "ERFN"
const ERR_FENCE_BIT: u64 = 1 << 0;
const VSYNC_BIT: u64 = 1 << 1;

const UMDF_ALLOWLIST: [&[u8]; 4] = [
    b"wdfumdf2.dll",
    b"g0s_umdf_shim.dll",
    b"api-ms-win-core-synch-l1-2-0.dll",
    b"api-ms-win-core-handle-l1-1-0.dll",
];
const KERNEL_IMPORTS: [&[u8]; 4] = [b"ntoskrnl.exe", b"hal.dll", b"ndis.sys", b"win32k.sys"];

pub struct Rng64(pub u64);

impl Rng64 {
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeReject {
    MalformedHeader,
    WxViolation,
    UnapprovedImport,
}

#[derive(Clone, Copy)]
struct LinuxSandbox {
    allowed_fds: u32,
    vma_base: u64,
    vma_limit: u64,
    unauth_fd: u32,
    unauth_mem: u32,
}

impl LinuxSandbox {
    const fn new() -> Self {
        Self {
            allowed_fds: 0b1111,
            vma_base: 0x0010_0000,
            vma_limit: 0x0040_0000,
            unauth_fd: 0,
            unauth_mem: 0,
        }
    }
}

/// Pre-allocated compartments, SPSC rings, and PE32+ scratch buffer for V2 compat DST.
pub struct V2CompatCompartments {
    win10_drv: MockVmCompartment,
    win10_sib: MockVmCompartment,
    gpu_ctx: MockVmCompartment,
    compositor: MockVmCompartment,
    fence_evt_ring: SpscChannel,
    pe_buf: [u8; 512],
}

impl V2CompatCompartments {
    pub fn new() -> Self {
        Self {
            win10_drv: MockVmCompartment::new(
                "win10-drv", VmDeviceKind::Wifi, 10, CapId(300), DomainId(30), PcieBdf::new(0, 4, 0),
            ),
            win10_sib: MockVmCompartment::new(
                "win10-sib", VmDeviceKind::Wifi, 11, CapId(301), DomainId(31), PcieBdf::new(0, 5, 0),
            ),
            gpu_ctx: MockVmCompartment::new(
                "gpu-native-ctx", VmDeviceKind::Gpu, 20, CapId(400), DomainId(40), PcieBdf::new(0, 6, 0),
            ),
            compositor: MockVmCompartment::new(
                "sbm-compositor", VmDeviceKind::Gpu, 21, CapId(401), DomainId(41), PcieBdf::new(0, 7, 0),
            ),
            fence_evt_ring: SpscChannel::new(8, 32),
            pe_buf: [0u8; 512],
        }
    }

    fn reset_compartments(&mut self) {
        self.win10_drv.reset_for_seed(DomainId(30));
        self.win10_sib.reset_for_seed(DomainId(31));
        self.gpu_ctx.reset_for_seed(DomainId(40));
        self.compositor.reset_for_seed(DomainId(41));
        self.fence_evt_ring.reset();
    }
}

impl Default for V2CompatCompartments {
    fn default() -> Self {
        Self::new()
    }
}

/// Reusable deterministic fixture for standalone V2 Linux compat, Win10 driver host, and GPU DST.
pub struct V2CompatDstState {
    pub kernel: Box<Kernel>,
    pub hal: MockHal,
    pub iommu: MockIommu,
    pub comp: V2CompatCompartments,
}

#[inline(never)]
fn alloc_boxed_kernel() -> Box<Kernel> {
    Box::new(Kernel::new())
}

impl V2CompatDstState {
    pub fn new() -> Self {
        Self {
            kernel: alloc_boxed_kernel(),
            hal: MockHal::new(),
            iommu: MockIommu::new(),
            comp: V2CompatCompartments::new(),
        }
    }
}

impl Default for V2CompatDstState {
    fn default() -> Self {
        Self::new()
    }
}

fn reset_compat_seed_state(
    kernel: &mut Kernel,
    iommu: &mut MockIommu,
    comp: &mut V2CompatCompartments,
    regions: &[MemRegion],
    seed: u64,
) -> Result<(), String> {
    kernel.spaces[0] = Space::empty();
    kernel.spaces[1].allocated = false;
    for n in &mut kernel.notifies[..8] {
        *n = NotifyObj::empty();
    }
    kernel.threads[0] = Thread::empty();
    kernel.v2.restricted[0] = RestrictedSlot::empty();
    kernel.v2.iommu.revoke_domain(0);
    kernel.init(regions, seed).map_err(|_| "kernel init failed".to_string())?;
    iommu.reset();
    comp.reset_compartments();
    Ok(())
}

/// Runs all three V2 compat/driver/GPU DST scenarios using caller-owned `Kernel`/`MockHal`/`MockIommu`.
pub fn run_v2_compat_seed_on(
    kernel: &mut Kernel,
    hal: &mut MockHal,
    iommu: &mut MockIommu,
    comp: &mut V2CompatCompartments,
    regions: &[MemRegion],
    seed: u64,
) -> Result<(), String> {
    reset_compat_seed_state(kernel, iommu, comp, regions, seed)?;
    let mut rng = Rng64(seed.wrapping_add(0xC03B_4720_91E5_A317));
    run_linux_compat_storm_seed(kernel, hal, &mut rng, seed)?;
    run_win10_driver_fault_seed(kernel, iommu, comp, &mut rng, seed)?;
    run_gpu_context_recovery_seed(kernel, hal, iommu, comp, &mut rng, seed)?;
    Ok(())
}

/// Runs all three V2 compat/driver/GPU DST scenarios for one deterministic seed.
pub fn run_v2_compat_seed(
    state: &mut V2CompatDstState,
    regions: &[MemRegion],
    seed: u64,
) -> Result<(), String> {
    run_v2_compat_seed_on(
        &mut state.kernel,
        &mut state.hal,
        &mut state.iommu,
        &mut state.comp,
        regions,
        seed,
    )
}

/// Standalone runner exercising `v2_compat_dst` across `seeds` iterations.
pub fn run_v2_compat_dst(seeds: u64) -> Result<(), String> {
    let mut state = V2CompatDstState::new();
    let regions = [MemRegion { base: 0x4100_0000, len: 4 * 1024 * 1024, kind: 1, _pad: 0 }];
    for seed in 0..seeds {
        run_v2_compat_seed(&mut state, &regions, seed).map_err(|e| format!("seed {seed}: {e}"))?;
    }
    Ok(())
}

#[inline]
const fn wi(cap: CapId, mask: u32) -> WaitItem {
    WaitItem { cap, mask, observed: 0 }
}

#[inline]
const fn dma_spec(iova: u64, pa: u64, perm: IommuPerm, mem_cap: CapId) -> DmaBufferSpec {
    DmaBufferSpec { iova, pa, len: PAGE_SIZE, perm, mem_cap }
}

#[inline]
fn linux_nr(arm64: bool, op: u64) -> u64 {
    const X86: [u64; 7] = [0, 1, 257, 9, 202, 228, 39];
    const ARM: [u64; 7] = [63, 64, 56, 222, 98, 113, 172];
    let idx = (op % 7) as usize;
    if arm64 { ARM[idx] } else { X86[idx] }
}

fn dispatch_linux_trap(sb: &LinuxSandbox, arm64: bool, st: &mut RestrictedState) -> i64 {
    let ret = match (arm64, st.regs[8]) {
        (false, 0 | 1) | (true, 63 | 64) => {
            let (fd, buf, len) = (st.regs[0], st.regs[1], st.regs[2]);
            if fd >= 32 || (sb.allowed_fds & (1u32 << fd)) == 0 {
                -9 // EBADF
            } else if buf < sb.vma_base || buf.saturating_add(len) > sb.vma_limit || buf >= USER_VA_LIMIT {
                -14 // EFAULT
            } else {
                len as i64
            }
        }
        (false, 257) | (true, 56) => if st.regs[1] == 0 { 3 } else { -13 },
        (false, 9) | (true, 222) => {
            let (addr, len, prot) = (st.regs[0], st.regs[1], st.regs[2]);
            if (prot & 0x6) == 0x6 {
                -13 // EACCES (W^X)
            } else if addr < sb.vma_base || len == 0 || addr.saturating_add(len) > sb.vma_limit {
                -12 // ENOMEM
            } else {
                addr as i64
            }
        }
        (false, 202 | 228 | 39) | (true, 98 | 113 | 172) => 0,
        _ => -38,
    };
    if arm64 { st.regs[0] = ret as u64; } else { st.regs[8] = ret as u64; }
    ret
}

/// Scenario A: Linux Compat Storm (`RestrictedEnter` syscall bursts, `WaitMany`, cap/VA escapes).
pub fn run_linux_compat_storm_seed(
    k: &mut Kernel,
    hal: &mut MockHal,
    rng: &mut Rng64,
    _seed: u64,
) -> Result<(), String> {
    let rw = CapRights::READ.union(CapRights::WRITE);
    let budget = k.grant_frame_cap(0, rw).map_err(|_| "budget cap failed")?;
    let space_cap = k.sys_space_create(0, budget, CAP_NONE).map_err(|_| "space_create failed")?;
    let ro_space = k.sys_cap_derive(0, space_cap, 40, CapRights::GRANT).map_err(|_| "derive failed")?;

    let sw = CapRights::SIGNAL.union(CapRights::WAIT);
    let futex_n1 = k.alloc_notify(0, sw).map_err(|_| "futex_n1 failed")?;
    let futex_n2 = k.alloc_notify(0, sw).map_err(|_| "futex_n2 failed")?;
    let no_wait_cap = k.alloc_notify(0, CapRights::SIGNAL).map_err(|_| "no_wait_cap failed")?;
    let wx_mem = k.grant_frame_cap(0, rw).map_err(|_| "wx_mem failed")?;

    let sb = LinuxSandbox::new();
    let burst_len = 4 + (rng.next_u64() & 3);
    for step in 0..burst_len {
        let arm64 = ((rng.next_u64() ^ step) & 1) == 0;
        let op = rng.next_u64();
        let mut st = RestrictedState {
            pc: 0x0040_1000 + ((rng.next_u64() & 0x7F) << 4),
            sp: 0x007F_E000 - ((rng.next_u64() & 0x3F) << 4),
            ..RestrictedState::default()
        };
        st.regs[8] = linux_nr(arm64, op);
        match op % 7 {
            0 | 1 => (st.regs[0], st.regs[1], st.regs[2]) = (if (op & 3) == 0 { 1 } else { 3 }, 0x0010_0000, 64),
            2 => st.regs[1] = 0, // granted path
            3 => (st.regs[0], st.regs[1], st.regs[2]) = (0x0010_0000, PAGE_SIZE, 0x3),
            _ => {}
        }

        let reason = k
            .sys_restricted_enter(0, space_cap, &mut st as *mut _ as u64)
            .map_err(|_| "sys_restricted_enter failed")?;
        if reason != RestrictedReason::Syscall as u64 || !k.v2.restricted[0].active {
            return Err("restricted_enter did not trap as Syscall".into());
        }
        if dispatch_linux_trap(&sb, arm64, &mut st) < 0 {
            return Err("legitimate linux compat syscall unexpectedly failed".into());
        }

        // Inject unauthorized escape attempt (ungranted FD 99, higher-half VA, W^X mmap, host path)
        let mut bad = st;
        match step & 3 {
            0 => (bad.regs[8], bad.regs[0], bad.regs[1], bad.regs[2]) = (linux_nr(arm64, 0), 99, 0x0010_0000, 16),
            1 => (bad.regs[8], bad.regs[0], bad.regs[1], bad.regs[2]) = (linux_nr(arm64, 1), 1, 0xFFFF_8000_0000_2000, 16),
            2 => (bad.regs[8], bad.regs[0], bad.regs[1], bad.regs[2]) = (linux_nr(arm64, 3), 0x0010_0000, PAGE_SIZE, 0x7),
            _ => (bad.regs[8], bad.regs[1]) = (linux_nr(arm64, 2), 0xDEAD),
        }
        if dispatch_linux_trap(&sb, arm64, &mut bad) >= 0 {
            return Err("linux sandbox allowed escape syscall".into());
        }
    }
    if sb.unauth_fd != 0 || sb.unauth_mem != 0 {
        return Err("unauthorized FD or memory access recorded".into());
    }

    // Kernel higher-half VA & capability escape rejections
    let mut bad_pc = RestrictedState { pc: 0xFFFF_8000_0000_1000, sp: 0x0070_0000, ..RestrictedState::default() };
    let mut bad_sp = RestrictedState { pc: 0x0040_1000, sp: USER_VA_LIMIT, ..RestrictedState::default() };
    let mut ok_st = RestrictedState { pc: 0x0040_1000, sp: 0x0070_0000, ..RestrictedState::default() };
    let ok_ptr = &mut ok_st as *mut _ as u64;
    if k.sys_restricted_enter(0, space_cap, &mut bad_pc as *mut _ as u64) != Err(SysError::InvalidArg)
        || k.sys_restricted_enter(0, space_cap, &mut bad_sp as *mut _ as u64) != Err(SysError::InvalidArg)
        || k.sys_restricted_enter(0, space_cap, 0xFFFF_8000_0000_3000) != Err(SysError::InvalidArg)
        || k.sys_restricted_enter(0, CapId(0xDEAD_BEEF), ok_ptr) != Err(SysError::InvalidCap)
        || k.sys_restricted_enter(0, futex_n1, ok_ptr) != Err(SysError::InvalidCap)
        || k.sys_restricted_enter(0, ro_space, ok_ptr) != Err(SysError::InvalidRights)
    {
        return Err("kernel failed restricted_enter VA or cap escape rejection".into());
    }
    if k.sys_mem_map(0, space_cap, wx_mem, 0x0020_0000, CapRights::WRITE.union(CapRights::EXEC), hal)
        != Err(SysError::InvalidRights)
        || k.sys_mem_map(0, space_cap, wx_mem, USER_VA_LIMIT, CapRights::READ, hal)
            != Err(SysError::InvalidArg)
    {
        return Err("kernel failed W^X or higher-half mem_map rejection".into());
    }

    // Multi-futex WaitMany bitmask matching + unauthorized cap rejection
    let bit_a = 1u32 << ((rng.next_u64() % 16) as u32);
    let bit_b = 1u32 << (16 + ((rng.next_u64() % 15) as u32));
    let bit_c = 1u32 << ((rng.next_u64() % 31) as u32);
    let miss_bit = if bit_c == 1 { 2 } else { 1 };
    k.sys_notify(0, futex_n1, (bit_a | bit_b) as u64, hal).map_err(|_| "notify n1")?;
    k.sys_notify(0, futex_n2, bit_c as u64, hal).map_err(|_| "notify n2")?;

    let mut bad_wait = [wi(futex_n1, bit_a), wi(no_wait_cap, 1)];
    let mut wrong_type = [wi(budget, 1)];
    if k.sys_wait_many(0, bad_wait.as_mut_ptr() as u64, 2, 0) != Err(SysError::InvalidRights)
        || k.sys_wait_many(0, wrong_type.as_mut_ptr() as u64, 1, 0) != Err(SysError::InvalidCap)
    {
        return Err("wait_many accepted unauthorized or non-Notify cap".into());
    }

    let mut items = [wi(futex_n1, bit_a), wi(futex_n2, miss_bit)];
    if k.sys_wait_many(0, items.as_mut_ptr() as u64, 2, 0) != Ok(1)
        || items[0].observed != bit_a as u64
        || items[1].observed != 0
    {
        return Err("wait_many phase 1 bitmask mismatch".into());
    }
    items = [wi(futex_n1, bit_b), wi(futex_n2, bit_c)];
    if k.sys_wait_many(0, items.as_mut_ptr() as u64, 2, 0) != Ok(2)
        || items[0].observed != bit_b as u64
        || items[1].observed != bit_c as u64
        || k.sys_wait_many(0, items.as_mut_ptr() as u64, 2, 0) != Ok(0)
    {
        return Err("wait_many phase 2 or drain mismatch".into());
    }
    Ok(())
}

fn put_u16_le(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32_le(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn build_pe32_plus_image(buf: &mut [u8; 512], arm64: bool, dll: &[u8]) {
    buf.fill(0);
    put_u16_le(buf, 0, IMAGE_DOS_MAGIC);
    put_u32_le(buf, 0x3C, 0x40);
    put_u32_le(buf, 0x40, IMAGE_NT_SIG);
    put_u16_le(buf, 0x44, if arm64 { IMAGE_FILE_MACHINE_ARM64 } else { IMAGE_FILE_MACHINE_AMD64 });
    put_u16_le(buf, 0x46, 3);
    put_u16_le(buf, 0x54, 0x80);
    put_u16_le(buf, 0x58, IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    put_u32_le(buf, 0xC4, 2);
    put_u32_le(buf, 0xD0, 0x150);
    put_u32_le(buf, 0xD4, 40);
    let secs: [(&[u8; 8], u32); 3] = [
        (b".text\0\0\0", IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE),
        (b".rdata\0\0", IMAGE_SCN_MEM_READ),
        (b".data\0\0\0", IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE),
    ];
    for (i, &(name, chars)) in secs.iter().enumerate() {
        let off = 0xD8 + i * 40;
        buf[off..off + 8].copy_from_slice(name);
        put_u32_le(buf, off + 8, 0x1000);
        put_u32_le(buf, off + 12, 0x1000 * ((i as u32) + 1));
        put_u32_le(buf, off + 16, 0x200);
        put_u32_le(buf, off + 20, 0x200);
        put_u32_le(buf, off + 36, chars);
    }
    put_u32_le(buf, 0x15C, 0x178);
    let n = dll.len().min(512 - 0x179);
    buf[0x178..0x178 + n].copy_from_slice(&dll[..n]);
}

fn validate_pe32_plus_image(pe: &[u8]) -> Result<(), PeReject> {
    if read_u16_le(pe, 0) != Some(IMAGE_DOS_MAGIC) {
        return Err(PeReject::MalformedHeader);
    }
    let lfa = read_u32_le(pe, 0x3C).ok_or(PeReject::MalformedHeader)? as usize;
    if read_u32_le(pe, lfa) != Some(IMAGE_NT_SIG) {
        return Err(PeReject::MalformedHeader);
    }
    let coff = lfa + 4;
    let mach = read_u16_le(pe, coff).ok_or(PeReject::MalformedHeader)?;
    if mach != IMAGE_FILE_MACHINE_AMD64 && mach != IMAGE_FILE_MACHINE_ARM64 {
        return Err(PeReject::MalformedHeader);
    }
    let nsec = read_u16_le(pe, coff + 2).ok_or(PeReject::MalformedHeader)? as usize;
    let opt_sz = read_u16_le(pe, coff + 16).ok_or(PeReject::MalformedHeader)? as usize;
    let opt = coff + 20;
    if opt_sz < 128 || read_u16_le(pe, opt) != Some(IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return Err(PeReject::MalformedHeader);
    }
    let sec_base = opt + opt_sz;
    if sec_base + nsec.saturating_mul(40) > pe.len() {
        return Err(PeReject::MalformedHeader);
    }
    for i in 0..nsec {
        let c = read_u32_le(pe, sec_base + i * 40 + 36).ok_or(PeReject::MalformedHeader)?;
        if (c & (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE))
            == (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
        {
            return Err(PeReject::WxViolation);
        }
    }
    let imp_rva = read_u32_le(pe, opt + 120).ok_or(PeReject::MalformedHeader)? as usize;
    let imp_sz = read_u32_le(pe, opt + 124).ok_or(PeReject::MalformedHeader)? as usize;
    if imp_rva == 0 || imp_sz < 20 || imp_rva + imp_sz > pe.len() {
        return Err(PeReject::MalformedHeader);
    }
    let mut off = imp_rva;
    for _ in 0..16 {
        if off + 20 > imp_rva + imp_sz { break; }
        let name_rva = read_u32_le(pe, off + 12).ok_or(PeReject::MalformedHeader)? as usize;
        if name_rva == 0 { break; }
        let tail = pe.get(name_rva..).ok_or(PeReject::MalformedHeader)?;
        let nul = tail.iter().position(|&b| b == 0).ok_or(PeReject::MalformedHeader)?;
        if !UMDF_ALLOWLIST.iter().any(|a| tail[..nul].eq_ignore_ascii_case(a)) {
            return Err(PeReject::UnapprovedImport);
        }
        off += 20;
    }
    Ok(())
}

/// Scenario B: Win10 Driver Host Faults (PE32+ W^X, unapproved imports, rogue IRP DMA, respawn).
pub fn run_win10_driver_fault_seed(
    kernel: &mut Kernel,
    iommu: &mut MockIommu,
    comp: &mut V2CompatCompartments,
    rng: &mut Rng64,
    seed: u64,
) -> Result<(), String> {
    let arm64 = (rng.next_u64() & 1) == 0;
    let allowed = UMDF_ALLOWLIST[(rng.next_u64() as usize) % UMDF_ALLOWLIST.len()];
    build_pe32_plus_image(&mut comp.pe_buf, arm64, allowed);
    validate_pe32_plus_image(&comp.pe_buf).map_err(|_| "valid PE32+ rejected")?;

    // Mutate section characteristics in-place for W^X check, then restore.
    let wx_sec = (rng.next_u64() as usize) % 3;
    let char_off = 0xD8 + wx_sec * 40 + 36;
    let orig_chars = read_u32_le(&comp.pe_buf, char_off).ok_or("bad char offset")?;
    put_u32_le(&mut comp.pe_buf, char_off, orig_chars | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE);
    if validate_pe32_plus_image(&comp.pe_buf) != Err(PeReject::WxViolation) {
        return Err("PE32+ W^X section was not rejected".into());
    }
    put_u32_le(&mut comp.pe_buf, char_off, orig_chars);

    // Mutate import DLL name in-place to an unapproved kernel import.
    let bad_dll = KERNEL_IMPORTS[(rng.next_u64() as usize) % KERNEL_IMPORTS.len()];
    comp.pe_buf[0x178..0x178 + bad_dll.len()].copy_from_slice(bad_dll);
    comp.pe_buf[0x178 + bad_dll.len()] = 0;
    if validate_pe32_plus_image(&comp.pe_buf) != Err(PeReject::UnapprovedImport) {
        return Err("PE32+ unapproved ambient kernel import was not rejected".into());
    }

    // Kernel IommuMapReq W^X rejection + valid map
    let dom_cap = CapId(
        kernel.sys_iommu_ctrl(0, 0, PcieBdf::new(0, 4, 0).stream_id() as u64, 0, 0)
            .map_err(|_| "kernel iommu alloc failed")? as u32,
    );
    let dma_cap = kernel
        .grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE).union(CapRights::DMA))
        .map_err(|_| "grant dma_cap failed")?;
    let wx_req = IommuMapReq {
        domain_cap: dom_cap,
        mem_cap: dma_cap,
        iova: 0x1000_0000,
        len: PAGE_SIZE,
        rights: CapRights::WRITE.union(CapRights::EXEC),
        _pad: 0,
    };
    if kernel.sys_iommu_map(0, &wx_req) != Err(SysError::InvalidRights) {
        return Err("kernel sys_iommu_map accepted W^X IommuMapReq".into());
    }
    kernel
        .sys_iommu_map(0, &IommuMapReq { rights: CapRights::READ.union(CapRights::WRITE), ..wx_req })
        .map_err(|_| "kernel sys_iommu_map rejected valid IommuMapReq")?;
    let _ = kernel.sys_cap_revoke(0, dom_cap);

    // MockIommu rogue IRP DMA checks + compartment respawn
    let (pa_k, pa_rw, pa_ro, pa_sib) = (0x9100_0000, 0x8100_0000, 0x8100_1000, 0x8101_0000);
    for (pa, pat) in [(pa_k, 0xCC), (pa_rw, 0x11), (pa_ro, 0x22), (pa_sib, 0x33)] {
        iommu.ram.alloc_page(pa, pat).map_err(|_| "alloc page")?;
    }
    let (base, limit) = (0x1000_0000u64, 0x4000_0000u64);
    let iova_rw = 0x1000_0000 + ((rng.next_u64() & 0x3F) << 12);
    let iova_ro = 0x1800_0000 + ((rng.next_u64() & 0x3F) << 12);
    let iova_sib = 0x2000_0000 + ((rng.next_u64() & 0x3F) << 12);
    let rw_spec = dma_spec(iova_rw, pa_rw, IommuPerm::RW, CapId(7000 + ((seed as u32) & 0xFF)));
    let ro_spec = dma_spec(iova_ro, pa_ro, IommuPerm::READ, CapId(7300 + ((seed as u32) & 0xFF)));
    let sib_spec = dma_spec(iova_sib, pa_sib, IommuPerm::RW, CapId(7600 + ((seed as u32) & 0xFF)));

    comp.win10_drv.boot(iommu, base, limit, &[rw_spec, ro_spec]).map_err(|_| "win10 boot")?;
    comp.win10_sib.boot(iommu, base, limit, &[sib_spec]).map_err(|_| "sib boot")?;

    let csum_k = iommu.ram.checksum_page(pa_k).ok_or("missing k")?;
    let csum_ro = iommu.ram.checksum_page(pa_ro).ok_or("missing ro")?;
    let csum_sib = iommu.ram.checksum_page(pa_sib).ok_or("missing sib")?;

    comp.win10_drv.submit_host_cmd(b"IRP-WRITE-OK-01!").map_err(|_| "irp submit")?;
    if !comp.win10_drv.process_one_cmd(iommu, iova_rw).map_err(|_| "irp dma")? {
        return Err("win10_drv did not process authorized IRP".into());
    }

    let rogue = [0xDE, 0xAD, 0xC0, 0xDE, 0xBA, 0xAD, 0xF0, 0x0D];
    let oob_iova = limit + ((rng.next_u64() & 0x1F) << 12);
    let xd_target = if (rng.next_u64() & 1) == 0 { iova_sib } else { pa_sib };
    for (addr, expected) in [
        (oob_iova, IommuFaultReason::OutOfBoundsIova),
        (iova_ro, IommuFaultReason::PermissionDenied),
        (xd_target, IommuFaultReason::CrossDomainViolation),
    ] {
        match comp.win10_drv.attempt_dma_write(iommu, addr, &rogue) {
            Err(rec) if rec.reason == expected => {}
            other => return Err(format!("win10 rogue IRP {expected:?} not blocked: {other:?}")),
        }
    }

    if (rng.next_u64() & 1) == 0 { comp.win10_drv.inject_crash(); } else { comp.win10_drv.inject_hang(); }
    comp.win10_drv.teardown_iommu(iommu).map_err(|_| "win10 teardown")?;

    let fresh = DmaBufferSpec { mem_cap: CapId(7900 + ((seed as u32) & 0xFF)), ..rw_spec };
    comp.win10_drv.restart(iommu, DomainId(32), base, limit, &[fresh]).map_err(|_| "respawn")?;
    if comp.win10_drv.generation != 2 || comp.win10_drv.state != VmState::Running {
        return Err("win10 generation/state mismatch after respawn".into());
    }
    comp.win10_drv.submit_host_cmd(b"IRP-RESPAWN-OK!!").map_err(|_| "respawn submit")?;
    if !comp.win10_drv.process_one_cmd(iommu, fresh.iova).map_err(|_| "respawn dma")? {
        return Err("win10_drv failed post-respawn IRP".into());
    }
    let mut evt = [0u8; 32];
    if comp.win10_drv.pop_event(&mut evt) != Some(32) || evt[0..4] != 2u32.to_le_bytes() {
        return Err("win10 respawn event generation mismatch".into());
    }
    if iommu.ram.checksum_page(pa_k) != Some(csum_k)
        || iommu.ram.checksum_page(pa_ro) != Some(csum_ro)
        || iommu.ram.checksum_page(pa_sib) != Some(csum_sib)
    {
        return Err("win10 host/sibling RAM corrupted".into());
    }
    Ok(())
}

fn validate_gpu_buf_desc(d: &GpuBufDesc) -> bool {
    if d.mem_cap == CAP_NONE || d.width == 0 || d.height == 0 {
        return false;
    }
    if d.format != DRM_FORMAT_XRGB8888 && d.format != DRM_FORMAT_ARGB8888 {
        return false;
    }
    let Some(min_stride) = d.width.checked_mul(4) else { return false };
    d.stride >= min_stride
        && (d.stride & 3) == 0
        && (d.stride as u64).checked_mul(d.height as u64).is_some()
}

/// Scenario C: GPU Native Context Crash Recovery (concurrent `GpuBufDesc`, error-fence, gen==2).
pub fn run_gpu_context_recovery_seed(
    kernel: &mut Kernel,
    hal: &mut MockHal,
    iommu: &mut MockIommu,
    comp: &mut V2CompatCompartments,
    rng: &mut Rng64,
    seed: u64,
) -> Result<(), String> {
    let sw = CapRights::SIGNAL.union(CapRights::WAIT);
    let gpu_err_notify = kernel.alloc_notify(0, sw).map_err(|_| "gpu err notify")?;
    let comp_vsync_notify = kernel.alloc_notify(0, sw).map_err(|_| "comp vsync notify")?;

    let (pa_k, pa_gpu, pa_comp) = (0x9200_0000, 0x8200_0000, 0x8201_0000);
    for (pa, pat) in [(pa_k, 0xAA), (pa_gpu, 0x44), (pa_comp, 0x55)] {
        iommu.ram.alloc_page(pa, pat).map_err(|_| "alloc page")?;
    }
    let (base, limit) = (0x1000_0000u64, 0x4000_0000u64);
    let gpu_iova = 0x1400_0000 + ((rng.next_u64() & 0x3F) << 12);
    let comp_iova = 0x2400_0000 + ((rng.next_u64() & 0x3F) << 12);
    let gpu_cap = CapId(8000 + ((seed as u32) & 0xFF));
    let comp_cap = CapId(8300 + ((seed as u32) & 0xFF));
    let gpu_spec = dma_spec(gpu_iova, pa_gpu, IommuPerm::RW, gpu_cap);
    let comp_spec = dma_spec(comp_iova, pa_comp, IommuPerm::RW, comp_cap);

    comp.gpu_ctx.boot(iommu, base, limit, &[gpu_spec]).map_err(|_| "gpu_ctx boot")?;
    comp.compositor.boot(iommu, base, limit, &[comp_spec]).map_err(|_| "comp boot")?;

    let w = 640 + (((rng.next_u64() as u32) & 0x0F) * 80);
    let h = 480 + (((rng.next_u64() as u32) & 0x07) * 60);
    let fmt = if (rng.next_u64() & 1) == 0 { DRM_FORMAT_XRGB8888 } else { DRM_FORMAT_ARGB8888 };
    let gpu_desc = GpuBufDesc { mem_cap: gpu_cap, width: w, height: h, stride: w * 4, format: fmt, modifier: 0 };
    let comp_desc = GpuBufDesc { mem_cap: comp_cap, ..gpu_desc };
    let bad_desc = GpuBufDesc { stride: w * 2, ..gpu_desc };
    if !validate_gpu_buf_desc(&gpu_desc) || !validate_gpu_buf_desc(&comp_desc) || validate_gpu_buf_desc(&bad_desc) {
        return Err("GpuBufDesc validation failed".into());
    }

    let csum_k = iommu.ram.checksum_page(pa_k).ok_or("missing k")?;
    let first = 32 + ((rng.next_u64() as usize) & 0x3F);
    comp.gpu_ctx.begin_dma_transfer(iommu, gpu_iova, first + 64, first, 0x6B).map_err(|_| "begin dma")?;
    let tail_csum = iommu.ram.checksum_slice(pa_gpu, first, 64).ok_or("missing tail")?;

    let mut comp_cmd = [0u8; 16];
    comp_cmd[0..4].copy_from_slice(&comp_desc.width.to_le_bytes());
    comp_cmd[4..8].copy_from_slice(&comp_desc.height.to_le_bytes());
    comp_cmd[8..12].copy_from_slice(&comp_desc.stride.to_le_bytes());
    comp_cmd[12..16].copy_from_slice(&comp_desc.format.to_le_bytes());
    comp.compositor.submit_host_cmd(&comp_cmd).map_err(|_| "comp submit 1")?;
    if !comp.compositor.process_one_cmd(iommu, comp_iova).map_err(|_| "comp process 1")? {
        return Err("compositor did not render concurrent frame 1".into());
    }

    // Inject GPU fault mid-frame -> teardown IOMMU -> signal error-fence via Notify + SPSC ring
    if (rng.next_u64() & 1) == 0 { comp.gpu_ctx.inject_crash(); } else { comp.gpu_ctx.inject_hang(); }
    let flushes_pre = iommu.iotlb_flushes();
    comp.gpu_ctx.teardown_iommu(iommu).map_err(|_| "gpu teardown")?;
    if iommu.iotlb_flushes() <= flushes_pre {
        return Err("gpu_ctx teardown failed to flush IOTLB".into());
    }
    match comp.gpu_ctx.continue_in_flight_dma(iommu) {
        Err(rec) if rec.reason == IommuFaultReason::DomainTornDown => {}
        other => return Err(format!("stale mid-frame GPU DMA succeeded: {other:?}")),
    }
    if iommu.ram.checksum_slice(pa_gpu, first, 64) != Some(tail_csum) {
        return Err("GPU framebuffer tail corrupted after teardown".into());
    }

    let fence_seq = (seed as u32).wrapping_add(1);
    let mut err_pkt = [0u8; 16];
    err_pkt[0..4].copy_from_slice(&ERR_FENCE_MAGIC.to_le_bytes());
    err_pkt[4..8].copy_from_slice(&comp.gpu_ctx.generation.to_le_bytes());
    err_pkt[8..12].copy_from_slice(&fence_seq.to_le_bytes());
    err_pkt[12..16].copy_from_slice(&gpu_desc.format.to_le_bytes());
    comp.fence_evt_ring.push(&err_pkt).map_err(|_| "fence_evt_ring push")?;
    kernel.sys_notify(0, gpu_err_notify, ERR_FENCE_BIT, hal).map_err(|_| "gpu notify")?;

    // Compositor continues rendering frame 2 with zero deadlock while GPU context is torn down
    comp.compositor.submit_host_cmd(&comp_cmd).map_err(|_| "comp submit 2")?;
    if !comp.compositor.process_one_cmd(iommu, comp_iova).map_err(|_| "comp process 2")? {
        return Err("compositor deadlocked during gpu fault".into());
    }
    kernel.sys_notify(0, comp_vsync_notify, VSYNC_BIT, hal).map_err(|_| "comp notify")?;

    let mut wait_items = [wi(gpu_err_notify, ERR_FENCE_BIT as u32), wi(comp_vsync_notify, VSYNC_BIT as u32)];
    if kernel.sys_wait_many(0, wait_items.as_mut_ptr() as u64, 2, 0) != Ok(2)
        || wait_items[0].observed != ERR_FENCE_BIT
        || wait_items[1].observed != VSYNC_BIT
    {
        return Err("error-fence or compositor vsync notification missed".into());
    }
    let mut popped_err = [0u8; 32];
    if comp.fence_evt_ring.pop(&mut popped_err) != Some(32)
        || popped_err[0..4] != ERR_FENCE_MAGIC.to_le_bytes()
        || popped_err[8..12] != fence_seq.to_le_bytes()
    {
        return Err("SPSC error-fence ring packet mismatch".into());
    }
    let csum_comp_live = iommu.ram.checksum_page(pa_comp).ok_or("missing comp")?;

    // Clean GPU context recovery on generation == 2 with fresh DomainId(42)
    let fresh = DmaBufferSpec { mem_cap: CapId(8600 + ((seed as u32) & 0xFF)), ..gpu_spec };
    comp.gpu_ctx.restart(iommu, DomainId(42), base, limit, &[fresh]).map_err(|_| "gpu restart")?;
    if comp.gpu_ctx.state != VmState::Running
        || comp.gpu_ctx.generation != 2
        || !iommu.domain_active(DomainId(42))
    {
        return Err("gpu_ctx failed clean recovery on generation == 2".into());
    }
    let mut rev_cmd = [0u8; 16];
    rev_cmd[0..4].copy_from_slice(&gpu_desc.width.to_le_bytes());
    rev_cmd[4..8].copy_from_slice(&gpu_desc.height.to_le_bytes());
    rev_cmd[8..16].copy_from_slice(b"GPU-GEN2");
    comp.gpu_ctx.submit_host_cmd(&rev_cmd).map_err(|_| "gpu gen2 submit")?;
    if !comp.gpu_ctx.process_one_cmd(iommu, fresh.iova).map_err(|_| "gpu gen2 dma")? {
        return Err("gpu_ctx gen2 failed recovery frame".into());
    }
    let mut gpu_evt = [0u8; 32];
    if comp.gpu_ctx.pop_event(&mut gpu_evt) != Some(32) || gpu_evt[0..4] != 2u32.to_le_bytes() {
        return Err("gpu_ctx recovery event generation != 2".into());
    }
    if iommu.ram.checksum_page(pa_k) != Some(csum_k)
        || iommu.ram.checksum_page(pa_comp) != Some(csum_comp_live)
    {
        return Err("host or compositor RAM corrupted during GPU recovery".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_regions() -> [MemRegion; 1] {
        [MemRegion { base: 0x4100_0000, len: 4 * 1024 * 1024, kind: 1, _pad: 0 }]
    }

    #[test]
    fn linux_compat_storm_enforces_restricted_mode_wait_many_and_cap_isolation() {
        let mut state = V2CompatDstState::new();
        let regions = test_regions();
        for seed in 0..32 {
            reset_compat_seed_state(&mut state.kernel, &mut state.iommu, &mut state.comp, &regions, seed).expect("reset");
            let mut rng = Rng64(seed.wrapping_add(0x1111_2222));
            run_linux_compat_storm_seed(&mut state.kernel, &mut state.hal, &mut rng, seed).expect("linux compat storm");
        }
    }

    #[test]
    fn win10_driver_host_rejects_wx_unapproved_imports_rogue_dma_and_respawns() {
        let mut state = V2CompatDstState::new();
        let regions = test_regions();
        for seed in 0..32 {
            reset_compat_seed_state(&mut state.kernel, &mut state.iommu, &mut state.comp, &regions, seed).expect("reset");
            let mut rng = Rng64(seed.wrapping_add(0x3333_4444));
            run_win10_driver_fault_seed(&mut state.kernel, &mut state.iommu, &mut state.comp, &mut rng, seed).expect("win10 faults");
        }
    }

    #[test]
    fn gpu_native_context_crash_signals_error_fence_without_compositor_deadlock() {
        let mut state = V2CompatDstState::new();
        let regions = test_regions();
        for seed in 0..32 {
            reset_compat_seed_state(&mut state.kernel, &mut state.iommu, &mut state.comp, &regions, seed).expect("reset");
            let mut rng = Rng64(seed.wrapping_add(0x5555_6666));
            run_gpu_context_recovery_seed(
                &mut state.kernel, &mut state.hal, &mut state.iommu, &mut state.comp, &mut rng, seed,
            ).expect("gpu recovery");
        }
    }

    #[test]
    fn v2_compat_dst_1000_seeds_passes_all_scenarios() {
        run_v2_compat_dst(1_000).expect("1,000-seed V2 compat DST must pass");
    }
}
