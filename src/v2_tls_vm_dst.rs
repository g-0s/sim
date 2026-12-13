use crate::v2_compat_dst::Rng64;
use g_0s_abi::{
    CapId, CapRights, MemRegion, RestrictedReason, RestrictedState, SysError, VmCtrlOp,
    VmExitInfo, VmExitReason, VmMemRegion, CAP_NONE,
};
use g_0s_kernel::mm::{is_page_aligned, HHDM_BASE, PAGE_SIZE, USER_VA_LIMIT};
use g_0s_kernel::task::{Space, Thread, ThreadState};
use g_0s_kernel::v2::{RestrictedSlot, MAX_VMS};
use g_0s_kernel::Kernel;

const MAX_STAGE2_REGIONS: usize = 16;
const MMIO_BAR_BASE: u64 = 0xFE00_0000;
const MMIO_BAR_LIMIT: u64 = 0xFE10_0000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Stage2Region {
    valid: bool,
    mem_cap: CapId,
    gpa: u64,
    hpa: u64,
    len: u64,
    rights: CapRights,
}

#[derive(Clone, Copy, Debug)]
struct Stage2Vm {
    active: bool,
    regions: [Stage2Region; MAX_STAGE2_REGIONS],
}

impl Stage2Vm {
    const fn empty() -> Self {
        Self {
            active: false,
            regions: [Stage2Region {
                valid: false,
                mem_cap: CAP_NONE,
                gpa: 0,
                hpa: 0,
                len: 0,
                rights: CapRights::NONE,
            }; MAX_STAGE2_REGIONS],
        }
    }
}

/// Deterministic Stage-2 / EPT region table model paired with `Kernel::v2.vms`.
pub struct Stage2Table {
    vms: [Stage2Vm; MAX_VMS],
}

impl Stage2Table {
    pub const fn new() -> Self {
        Self {
            vms: [Stage2Vm::empty(); MAX_VMS],
        }
    }

    pub fn reset(&mut self) {
        self.vms = [Stage2Vm::empty(); MAX_VMS];
    }

    pub fn reset_slot(&mut self, vm_id: usize) {
        if vm_id < MAX_VMS {
            self.vms[vm_id] = Stage2Vm::empty();
        }
    }

    pub fn create_vm(&mut self, vm_id: usize) -> Result<(), SysError> {
        if vm_id >= MAX_VMS {
            return Err(SysError::InvalidCap);
        }
        self.vms[vm_id] = Stage2Vm::empty();
        self.vms[vm_id].active = true;
        Ok(())
    }

    pub fn map_region(&mut self, vm_id: usize, reg: VmMemRegion, hpa: u64) -> Result<(), SysError> {
        if vm_id >= MAX_VMS || !self.vms[vm_id].active {
            return Err(SysError::InvalidCap);
        }
        if reg.rights.violates_wx() {
            return Err(SysError::InvalidRights);
        }
        if reg.len == 0 || reg.gpa.checked_add(reg.len).is_none() {
            return Err(SysError::InvalidArg);
        }
        if !is_page_aligned(reg.gpa | hpa | reg.len) {
            return Err(SysError::NotAligned);
        }
        let end = reg.gpa + reg.len;
        let slot = &mut self.vms[vm_id];
        let mut free_idx = None;
        for (i, existing) in slot.regions.iter().enumerate() {
            if existing.valid {
                let ex_end = existing.gpa + existing.len;
                if reg.gpa < ex_end && existing.gpa < end {
                    return Err(SysError::InvalidArg);
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        let idx = free_idx.ok_or(SysError::TableFull)?;
        slot.regions[idx] = Stage2Region {
            valid: true,
            mem_cap: reg.mem_cap,
            gpa: reg.gpa,
            hpa,
            len: reg.len,
            rights: reg.rights,
        };
        Ok(())
    }

    pub fn unmap_region(&mut self, vm_id: usize, gpa: u64, len: u64) -> Result<(), SysError> {
        if vm_id >= MAX_VMS || !self.vms[vm_id].active {
            return Err(SysError::InvalidCap);
        }
        if len == 0 {
            return Err(SysError::InvalidArg);
        }
        if !is_page_aligned(gpa | len) {
            return Err(SysError::NotAligned);
        }
        for existing in &mut self.vms[vm_id].regions {
            if existing.valid && existing.gpa == gpa && existing.len == len {
                *existing = Stage2Region::default();
                return Ok(());
            }
        }
        Err(SysError::InvalidArg)
    }

    pub fn revoke_vm(&mut self, vm_id: usize) {
        if vm_id < MAX_VMS {
            self.vms[vm_id] = Stage2Vm::empty();
        }
    }

    pub fn active_region_count(&self, vm_id: usize) -> usize {
        if vm_id >= MAX_VMS || !self.vms[vm_id].active {
            return 0;
        }
        self.vms[vm_id].regions.iter().filter(|r| r.valid).count()
    }

    pub fn translate_gpa(&self, vm_id: usize, gpa: u64, req: CapRights) -> Result<u64, SysError> {
        if vm_id >= MAX_VMS || !self.vms[vm_id].active {
            return Err(SysError::InvalidCap);
        }
        for r in &self.vms[vm_id].regions {
            if r.valid && gpa >= r.gpa && gpa < r.gpa + r.len {
                if r.rights.contains(req) {
                    return Ok(r.hpa + (gpa - r.gpa));
                }
                return Err(SysError::InvalidRights);
            }
        }
        Err(SysError::Fault)
    }
}

impl Default for Stage2Table {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy)]
enum GuestAccess {
    Gpa { gpa: u64, req: CapRights, width: u64, write_val: u64 },
    IoPort { port: u16, is_out: bool, width: u64, val: u64 },
    Hypercall { nr: u64, arg: u64 },
    Hlt,
}

fn decode_vm_exit(stage2: &Stage2Table, vm_id: usize, access: GuestAccess) -> Result<u64, VmExitInfo> {
    match access {
        GuestAccess::Gpa { gpa, req, width, write_val } => {
            match stage2.translate_gpa(vm_id, gpa, req) {
                Ok(hpa) => Ok(hpa),
                Err(SysError::Fault) if (MMIO_BAR_BASE..MMIO_BAR_LIMIT).contains(&gpa) => {
                    let is_write = req.contains(CapRights::WRITE);
                    let reason = if is_write {
                        VmExitReason::MmioWrite
                    } else {
                        VmExitReason::MmioRead
                    };
                    Err(VmExitInfo {
                        reason: reason as u32,
                        _pad: 0,
                        gpa,
                        info0: width,
                        info1: if is_write { write_val } else { 0 },
                    })
                }
                Err(_) => Err(VmExitInfo {
                    reason: VmExitReason::Fault as u32,
                    _pad: 0,
                    gpa,
                    info0: req.bits() as u64,
                    info1: width,
                }),
            }
        }
        GuestAccess::IoPort { port, is_out, width, val } => {
            let reason = if is_out {
                VmExitReason::IoPortOut
            } else {
                VmExitReason::IoPortIn
            };
            Err(VmExitInfo {
                reason: reason as u32,
                _pad: 0,
                gpa: 0,
                info0: ((port as u64) << 16) | (width & 0xFFFF),
                info1: if is_out { val } else { 0 },
            })
        }
        GuestAccess::Hypercall { nr, arg } => Err(VmExitInfo {
            reason: VmExitReason::Hypercall as u32,
            _pad: 0,
            gpa: 0,
            info0: nr,
            info1: arg,
        }),
        GuestAccess::Hlt => Err(VmExitInfo {
            reason: VmExitReason::Hlt as u32,
            _pad: 0,
            gpa: 0,
            info0: 0,
            info1: 0,
        }),
    }
}

/// Models hardware TLS register (`tpidr_el0` / `FS_BASE`) across restricted-mode transitions.
struct HardwareTlsModel {
    active_hw_tls: u64,
    sup_tls: [u64; 2],
}

impl HardwareTlsModel {
    const fn new(sup_tls_0: u64, sup_tls_1: u64) -> Self {
        Self {
            active_hw_tls: sup_tls_0,
            sup_tls: [sup_tls_0, sup_tls_1],
        }
    }

    fn enter_and_verify(
        &mut self,
        kernel: &mut Kernel,
        tid: usize,
        space_cap: CapId,
        expected_sid: usize,
        st: &mut RestrictedState,
        mutate_tls_to: Option<u64>,
    ) -> Result<(), String> {
        let saved_sup = self.sup_tls[tid];
        self.active_hw_tls = st.tls;
        let reason = kernel
            .sys_restricted_enter(tid, space_cap, st as *mut _ as u64)
            .map_err(|e| format!("sys_restricted_enter tid={tid} failed: {e:?}"))?;
        if RestrictedReason::from_u32(reason as u32) != Some(RestrictedReason::Syscall) {
            return Err("unexpected restricted exit reason".into());
        }
        let slot = &kernel.v2.restricted[tid];
        if !slot.active || slot.space_id != expected_sid || slot.state.tls != st.tls {
            return Err("restricted slot failed to preserve guest TLS".into());
        }
        if self.active_hw_tls != st.tls {
            return Err("hardware TLS mismatch on restricted entry".into());
        }
        if let Some(new_tls) = mutate_tls_to {
            // Simulate guest `arch_prctl(ARCH_SET_FS)` / `msr tpidr_el0` inside restricted mode.
            self.active_hw_tls = new_tls;
        }
        // Save guest TLS back into RestrictedState and restore supervisor TLS on exit.
        st.tls = self.active_hw_tls;
        self.active_hw_tls = saved_sup;
        if self.active_hw_tls != self.sup_tls[tid] {
            return Err("supervisor TLS was not restored cleanly".into());
        }
        Ok(())
    }

    fn switch_supervisor(&mut self, tid: usize) {
        self.active_hw_tls = self.sup_tls[tid];
    }
}

/// Reusable state for `v2_tls_vm_dst` across 10,000+ zero-churn seeds.
pub struct V2TlsVmDstState {
    pub kernel: Box<Kernel>,
    pub stage2: Stage2Table,
}

#[inline(never)]
fn alloc_boxed_kernel() -> Box<Kernel> {
    Box::new(Kernel::new())
}

impl V2TlsVmDstState {
    pub fn new() -> Self {
        Self {
            kernel: alloc_boxed_kernel(),
            stage2: Stage2Table::new(),
        }
    }
}

impl Default for V2TlsVmDstState {
    fn default() -> Self {
        Self::new()
    }
}

fn reset_tls_vm_seed_state(
    kernel: &mut Kernel,
    stage2: &mut Stage2Table,
    regions: &[MemRegion],
    seed: u64,
) -> Result<(), String> {
    kernel.spaces[0] = Space::empty();
    kernel.spaces[1].allocated = false;
    kernel.spaces[2].allocated = false;
    kernel.threads[0] = Thread::empty();
    kernel.threads[1] = Thread::empty();
    kernel.v2.restricted[0] = RestrictedSlot::empty();
    kernel.v2.restricted[1] = RestrictedSlot::empty();
    kernel.v2.vms.revoke_vm(0);
    kernel.init(regions, seed).map_err(|_| "kernel init failed".to_string())?;
    stage2.reset_slot(0);
    Ok(())
}

fn distinct_user_tls(rng: &mut Rng64, forbidden: &[u64]) -> u64 {
    loop {
        let cand = 0x0010_0000 + ((rng.next_u64() & 0x0FFF_FFFF) << 4);
        if cand < USER_VA_LIMIT && !forbidden.contains(&cand) {
            return cand;
        }
    }
}

/// Scenario A: Guest TLS isolation across concurrent restricted-mode entries.
pub fn run_guest_tls_isolation_seed(
    kernel: &mut Kernel,
    rng: &mut Rng64,
    seed: u64,
) -> Result<(), String> {
    let rw = CapRights::READ.union(CapRights::WRITE);
    let budget_a = kernel.grant_frame_cap(0, rw).map_err(|_| "budget_a failed")?;
    let budget_b = kernel.grant_frame_cap(0, rw).map_err(|_| "budget_b failed")?;
    let space_a = kernel.sys_space_create(0, budget_a, CAP_NONE).map_err(|_| "space_a failed")?;
    let space_b = kernel.sys_space_create(0, budget_b, CAP_NONE).map_err(|_| "space_b failed")?;
    let sid_a = kernel.spaces[0].caps.lookup(space_a).map_err(|_| "lookup a")?.object_id as usize;
    let sid_b = kernel.spaces[0].caps.lookup(space_b).map_err(|_| "lookup b")?.object_id as usize;

    // Activate a second supervisor thread in space 0 so both thread slots execute concurrently.
    kernel.threads[1].state = ThreadState::Running;
    kernel.threads[1].space_id = 0;
    kernel.threads[1].prio = 10;

    let sup_tls_0 = distinct_user_tls(rng, &[]);
    let sup_tls_1 = distinct_user_tls(rng, &[sup_tls_0]);
    let mut tls_a = distinct_user_tls(rng, &[sup_tls_0, sup_tls_1]);
    let mut tls_b = distinct_user_tls(rng, &[sup_tls_0, sup_tls_1, tls_a]);

    let mut st_a = RestrictedState {
        pc: 0x0040_1000 + ((seed & 0xF) << 4),
        sp: 0x007E_0000,
        tls: tls_a,
        ..RestrictedState::default()
    };
    let mut st_b = RestrictedState {
        pc: 0x0040_2000 + ((seed & 0xF) << 4),
        sp: 0x007F_0000,
        tls: tls_b,
        ..RestrictedState::default()
    };

    let mut hw_tls = HardwareTlsModel::new(sup_tls_0, sup_tls_1);
    let steps = 4 + (rng.next_u64() & 3);
    for step in 0..steps {
        let enter_a = ((rng.next_u64() ^ step) & 1) == 0;
        let tid = ((rng.next_u64() >> 1) & 1) as usize;
        let mutate = (rng.next_u64() & 3) == 0;
        if enter_a {
            let next_tls = if mutate {
                Some(distinct_user_tls(rng, &[sup_tls_0, sup_tls_1, tls_a, tls_b]))
            } else {
                None
            };
            hw_tls.enter_and_verify(kernel, tid, space_a, sid_a, &mut st_a, next_tls)?;
            if let Some(nt) = next_tls {
                tls_a = nt;
            }
        } else {
            let next_tls = if mutate {
                Some(distinct_user_tls(rng, &[sup_tls_0, sup_tls_1, tls_a, tls_b]))
            } else {
                None
            };
            hw_tls.enter_and_verify(kernel, tid, space_b, sid_b, &mut st_b, next_tls)?;
            if let Some(nt) = next_tls {
                tls_b = nt;
            }
        }
        if st_a.tls != tls_a || st_b.tls != tls_b || tls_a == tls_b {
            return Err("cross-guest TLS leakage detected".into());
        }
        if hw_tls.active_hw_tls == tls_a || hw_tls.active_hw_tls == tls_b {
            return Err("guest TLS leaked into supervisor hardware register".into());
        }
    }

    // Concurrent occupation of restricted[0] (guest A) and restricted[1] (guest B) must not alias.
    hw_tls.enter_and_verify(kernel, 0, space_a, sid_a, &mut st_a, None)?;
    hw_tls.enter_and_verify(kernel, 1, space_b, sid_b, &mut st_b, None)?;
    if kernel.v2.restricted[0].space_id != sid_a
        || kernel.v2.restricted[0].state.tls != tls_a
        || kernel.v2.restricted[1].space_id != sid_b
        || kernel.v2.restricted[1].state.tls != tls_b
    {
        return Err("concurrent restricted slots aliased guest TLS".into());
    }

    // Rejected restricted_enter (bad PC, bad cap) must not clobber supervisor or guest TLS.
    hw_tls.switch_supervisor(0);
    let mut bad_pc = RestrictedState { pc: HHDM_BASE, tls: tls_a ^ 0x1000, ..st_a };
    if kernel.sys_restricted_enter(0, space_a, &mut bad_pc as *mut _ as u64) != Err(SysError::InvalidArg)
        || kernel.sys_restricted_enter(0, CapId(0xDEAD), &mut st_a as *mut _ as u64) != Err(SysError::InvalidCap)
        || kernel.v2.restricted[0].state.tls != tls_a
        || hw_tls.active_hw_tls != sup_tls_0
    {
        return Err("failed restricted_enter mutated TLS state".into());
    }
    Ok(())
}

/// Scenario B: `VmCap` Stage-2 / EPT region mapping, exit decoding, and revocation teardown.
pub fn run_vm_stage2_revocation_seed(
    kernel: &mut Kernel,
    stage2: &mut Stage2Table,
    rng: &mut Rng64,
    seed: u64,
) -> Result<(), String> {
    if VmCtrlOp::from_u32(VmCtrlOp::Create as u32) != Some(VmCtrlOp::Create)
        || VmCtrlOp::from_u32(VmCtrlOp::MapStage2 as u32) != Some(VmCtrlOp::MapStage2)
        || VmCtrlOp::from_u32(VmCtrlOp::UnmapStage2 as u32) != Some(VmCtrlOp::UnmapStage2)
        || VmCtrlOp::from_u32(VmCtrlOp::Enter as u32) != Some(VmCtrlOp::Enter)
    {
        return Err("VmCtrlOp round-trip mismatch".into());
    }

    let vm_cap = kernel
        .alloc_vm(0, CapRights::CTRL.union(CapRights::READ))
        .map_err(|_| "alloc_vm failed")?;
    let vm_id = kernel.spaces[0].caps.lookup(vm_cap).map_err(|_| "lookup vm_cap")?.object_id as usize;
    let vm_ro = kernel.sys_cap_derive(0, vm_cap, 90, CapRights::READ).map_err(|_| "derive vm_ro failed")?;
    stage2.create_vm(vm_id).map_err(|_| "stage2 create_vm failed")?;

    let mut exit = VmExitInfo::default();
    if kernel.sys_vm_enter(0, vm_ro, &mut exit as *mut _ as u64, 0) != Err(SysError::InvalidRights) {
        return Err("RO vm_cap allowed sys_vm_enter".into());
    }

    let rw = CapRights::READ.union(CapRights::WRITE);
    let rx = CapRights::READ.union(CapRights::EXEC);
    let mem_a = kernel.grant_frame_cap(0, rw.union(CapRights::DMA)).map_err(|_| "mem_a failed")?;
    let mem_b = kernel.grant_frame_cap(0, rx.union(CapRights::DMA)).map_err(|_| "mem_b failed")?;
    let hpa_a = kernel.sys_mem_dma_addr(0, mem_a).map_err(|_| "hpa_a failed")?;
    let hpa_b = kernel.sys_mem_dma_addr(0, mem_b).map_err(|_| "hpa_b failed")?;

    let base_gpa = 0x1000_0000 + ((rng.next_u64() & 0xFF) << 12);
    let len_a = (2 + (rng.next_u64() & 3)) * PAGE_SIZE;

    // 1. W^X rejection
    let wx_rights = CapRights::WRITE.union(CapRights::EXEC).union(CapRights(rng.next_u64() as u32 & 1));
    let wx_reg = VmMemRegion { vm_cap, mem_cap: mem_a, gpa: base_gpa, len: PAGE_SIZE, rights: wx_rights, _pad: 0 };
    if stage2.map_region(vm_id, wx_reg, hpa_a) != Err(SysError::InvalidRights) {
        return Err("W^X Stage-2 mapping was not rejected".into());
    }

    // 2. Alignment and bounds rejections
    let skew = (rng.next_u64() & 0xFFE) | 1;
    let unaligned_gpa = VmMemRegion { vm_cap, mem_cap: mem_a, gpa: base_gpa + skew, len: PAGE_SIZE, rights: rw, _pad: 0 };
    let unaligned_len = VmMemRegion { vm_cap, mem_cap: mem_a, gpa: base_gpa, len: PAGE_SIZE + skew, rights: rw, _pad: 0 };
    let zero_len = VmMemRegion { vm_cap, mem_cap: mem_a, gpa: base_gpa, len: 0, rights: rw, _pad: 0 };
    let overflow = VmMemRegion { vm_cap, mem_cap: mem_a, gpa: u64::MAX - PAGE_SIZE + 1, len: 2 * PAGE_SIZE, rights: rw, _pad: 0 };
    if stage2.map_region(vm_id, unaligned_gpa, hpa_a) != Err(SysError::NotAligned)
        || stage2.map_region(vm_id, unaligned_len, hpa_a) != Err(SysError::NotAligned)
        || stage2.map_region(vm_id, zero_len, hpa_a) != Err(SysError::InvalidArg)
        || stage2.map_region(vm_id, overflow, hpa_a) != Err(SysError::InvalidArg)
    {
        return Err("unaligned or invalid Stage-2 region was accepted".into());
    }

    // 3. Valid mapping + non-overlapping adjacent 4 KiB pages accepted
    let reg_a = VmMemRegion { vm_cap, mem_cap: mem_a, gpa: base_gpa, len: len_a, rights: rw, _pad: 0 };
    let gpa_post = base_gpa + len_a;
    let gpa_pre = base_gpa - PAGE_SIZE;
    let reg_post = VmMemRegion { vm_cap, mem_cap: mem_b, gpa: gpa_post, len: PAGE_SIZE, rights: rx, _pad: 0 };
    let reg_pre = VmMemRegion { vm_cap, mem_cap: mem_b, gpa: gpa_pre, len: PAGE_SIZE, rights: CapRights::READ, _pad: 0 };
    stage2.map_region(vm_id, reg_a, hpa_a).map_err(|_| "map reg_a failed")?;
    stage2.map_region(vm_id, reg_post, hpa_b).map_err(|_| "map adjacent post failed")?;
    stage2.map_region(vm_id, reg_pre, hpa_b).map_err(|_| "map adjacent pre failed")?;

    // 4. Overlap rejection (full, interior subset, enclosing superset, boundary-straddling, left-partial)
    let overlaps = [
        reg_a,
        VmMemRegion { gpa: base_gpa + PAGE_SIZE, len: PAGE_SIZE, ..reg_a },
        VmMemRegion { gpa: base_gpa - PAGE_SIZE, len: len_a + 2 * PAGE_SIZE, ..reg_a },
        VmMemRegion { gpa: gpa_post - PAGE_SIZE, len: 2 * PAGE_SIZE, ..reg_a },
        VmMemRegion { gpa: gpa_pre - PAGE_SIZE, len: 2 * PAGE_SIZE, ..reg_a },
    ];
    for ov in overlaps {
        if stage2.map_region(vm_id, ov, hpa_a) != Err(SysError::InvalidArg) {
            return Err("overlapping Stage-2 region was accepted".into());
        }
    }
    if stage2.active_region_count(vm_id) != 3 {
        return Err("Stage-2 region count corrupted by rejected maps".into());
    }

    // Unmap and re-map post region cleanly.
    stage2.unmap_region(vm_id, gpa_post, PAGE_SIZE).map_err(|_| "unmap post failed")?;
    stage2.map_region(vm_id, reg_post, hpa_b).map_err(|_| "remap post failed")?;

    // 5. Kernel::sys_vm_enter + deterministic MMIO / Hypercall / IoPort / Hlt / Fault exit decoding
    let kick = rng.next_u64() & 1;
    let _ = kernel
        .sys_vm_enter(0, vm_cap, &mut exit as *mut _ as u64, kick)
        .map_err(|_| "sys_vm_enter failed")?;
    if kernel.v2.vms.vms[vm_id].entries != 1 || kernel.v2.vms.vms[vm_id].kicks != kick {
        return Err("VmSlot entry/kick counters mismatch".into());
    }

    let ram_off = (rng.next_u64() & 0x7FF) & !7;
    if decode_vm_exit(
        stage2,
        vm_id,
        GuestAccess::Gpa { gpa: base_gpa + ram_off, req: rw, width: 8, write_val: 0xAA },
    ) != Ok(hpa_a + ram_off)
    {
        return Err("mapped Stage-2 GPA translation failed".into());
    }

    let mmio_gpa = MMIO_BAR_BASE + ((rng.next_u64() & 0xFF) << 4);
    let mmio_r = decode_vm_exit(
        stage2,
        vm_id,
        GuestAccess::Gpa { gpa: mmio_gpa, req: CapRights::READ, width: 4, write_val: 0 },
    )
    .err()
    .ok_or("MMIO read did not exit")?;
    let mmio_w = decode_vm_exit(
        stage2,
        vm_id,
        GuestAccess::Gpa { gpa: mmio_gpa, req: CapRights::WRITE, width: 4, write_val: 0x1234_5678 },
    )
    .err()
    .ok_or("MMIO write did not exit")?;
    let rx_fault = decode_vm_exit(
        stage2,
        vm_id,
        GuestAccess::Gpa { gpa: gpa_post, req: CapRights::WRITE, width: 4, write_val: 1 },
    )
    .err()
    .ok_or("RX write did not fault")?;
    let unmapped_fault = decode_vm_exit(
        stage2,
        vm_id,
        GuestAccess::Gpa { gpa: 0x5000_0000, req: CapRights::READ, width: 8, write_val: 0 },
    )
    .err()
    .ok_or("unmapped GPA did not fault")?;
    let io_in = decode_vm_exit(
        stage2,
        vm_id,
        GuestAccess::IoPort { port: 0x3F8, is_out: false, width: 1, val: 0 },
    )
    .err()
    .ok_or("IoPortIn did not exit")?;
    let io_out = decode_vm_exit(
        stage2,
        vm_id,
        GuestAccess::IoPort { port: 0x3F8, is_out: true, width: 1, val: 0x41 },
    )
    .err()
    .ok_or("IoPortOut did not exit")?;
    let hvc = decode_vm_exit(
        stage2,
        vm_id,
        GuestAccess::Hypercall { nr: 0x8400_0001, arg: seed },
    )
    .err()
    .ok_or("Hypercall did not exit")?;
    let hlt = decode_vm_exit(stage2, vm_id, GuestAccess::Hlt).err().ok_or("Hlt did not exit")?;

    if VmExitReason::from_u32(mmio_r.reason) != VmExitReason::MmioRead
        || mmio_r.gpa != mmio_gpa
        || VmExitReason::from_u32(mmio_w.reason) != VmExitReason::MmioWrite
        || mmio_w.info1 != 0x1234_5678
        || VmExitReason::from_u32(rx_fault.reason) != VmExitReason::Fault
        || VmExitReason::from_u32(unmapped_fault.reason) != VmExitReason::Fault
        || VmExitReason::from_u32(io_in.reason) != VmExitReason::IoPortIn
        || VmExitReason::from_u32(io_out.reason) != VmExitReason::IoPortOut
        || io_out.info1 != 0x41
        || VmExitReason::from_u32(hvc.reason) != VmExitReason::Hypercall
        || hvc.info1 != seed
        || VmExitReason::from_u32(hlt.reason) != VmExitReason::Hlt
    {
        return Err("VM exit decoding mismatch".into());
    }

    // 6. Full teardown on Kernel::sys_cap_revoke(0, vm_cap)
    let revoked = kernel.sys_cap_revoke(0, vm_cap).map_err(|_| "sys_cap_revoke failed")?;
    stage2.revoke_vm(vm_id);
    if revoked != 2
        || kernel.v2.vms.vms[vm_id].allocated
        || kernel.sys_vm_enter(0, vm_cap, &mut exit as *mut _ as u64, 0) != Err(SysError::InvalidCap)
        || kernel.sys_vm_enter(0, vm_ro, &mut exit as *mut _ as u64, 0) != Err(SysError::InvalidCap)
        || stage2.active_region_count(vm_id) != 0
        || stage2.map_region(vm_id, reg_a, hpa_a) != Err(SysError::InvalidCap)
        || stage2.translate_gpa(vm_id, base_gpa, CapRights::READ) != Err(SysError::InvalidCap)
    {
        return Err("VmCap revocation left residual mappings or active VM".into());
    }
    Ok(())
}

/// Runs both TLS isolation and Stage-2 `VmCap` DST scenarios using caller-owned fixtures.
pub fn run_v2_tls_vm_seed_on(
    kernel: &mut Kernel,
    stage2: &mut Stage2Table,
    regions: &[MemRegion],
    seed: u64,
) -> Result<(), String> {
    reset_tls_vm_seed_state(kernel, stage2, regions, seed)?;
    let mut rng = Rng64(seed.wrapping_add(0x715C_A9E0_4B2D_8F31));
    run_guest_tls_isolation_seed(kernel, &mut rng, seed)?;
    run_vm_stage2_revocation_seed(kernel, stage2, &mut rng, seed)?;
    Ok(())
}

/// Standalone runner exercising TLS isolation & Stage-2 `VmCap` DST across `seeds`.
pub fn run_v2_tls_vm_dst(seeds: u64) -> Result<(), String> {
    let mut state = V2TlsVmDstState::new();
    let regions = [MemRegion { base: 0x4100_0000, len: 512 * 1024, kind: 1, _pad: 0 }];
    for seed in 0..seeds {
        run_v2_tls_vm_seed_on(&mut state.kernel, &mut state.stage2, &regions, seed)
            .map_err(|e| format!("seed {seed}: {e}"))?;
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
    fn guest_tls_isolation_prevents_cross_guest_and_supervisor_leakage() {
        let mut state = V2TlsVmDstState::new();
        let regions = test_regions();
        for seed in 0..128 {
            reset_tls_vm_seed_state(&mut state.kernel, &mut state.stage2, &regions, seed)
                .expect("reset");
            let mut rng = Rng64(seed.wrapping_add(0x1357_9BDF));
            run_guest_tls_isolation_seed(&mut state.kernel, &mut rng, seed)
                .expect("guest TLS isolation must pass");
        }
    }

    #[test]
    fn vm_stage2_enforces_wx_alignment_overlap_mmio_and_revocation_teardown() {
        let mut state = V2TlsVmDstState::new();
        let regions = test_regions();
        for seed in 0..128 {
            reset_tls_vm_seed_state(&mut state.kernel, &mut state.stage2, &regions, seed)
                .expect("reset");
            let mut rng = Rng64(seed.wrapping_add(0x2468_ACE0));
            run_vm_stage2_revocation_seed(&mut state.kernel, &mut state.stage2, &mut rng, seed)
                .expect("Stage-2 VmCap revocation must pass");
        }
    }

    #[test]
    fn v2_tls_vm_dst_1000_seeds_passes() {
        run_v2_tls_vm_dst(1_000).expect("1,000-seed V2 TLS & Stage-2 VM DST must pass");
    }
}
