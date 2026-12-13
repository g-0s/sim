use crate::iommu::{DomainId, IommuFaultReason, IommuPerm, MockIommu, PcieBdf};
use crate::mocks::{
    MockDmaPool, MockGop, MockHal, MockNvmeMmio, MockSerialMmio, MockVirtioBlkMmio, MockXhciMmio,
};
use crate::v2_compat_dst::{run_v2_compat_seed_on, V2CompatCompartments};
use crate::v2_driverkit_dst::{run_v2_driverkit_seed_on, MockDriverKitHost};
use crate::v2_tls_vm_dst::{run_v2_tls_vm_seed_on, Stage2Table};
use crate::vm_host::{DmaBufferSpec, MockVmCompartment, VmDeviceKind, VmState};
use drv_gop::GopDriver;
use drv_hid::HidDriver;
use drv_nvme::NvmeDriver;
use drv_serial::SerialDriver;
use drv_virtio_blk::VirtioBlkDriver;
use drv_xhci::{Trb, XhciDriver};
use g_0s_abi::{
    BootInfo, CapId, CapRights, CrashLogHeader, IpcMsg, MemKind, MemRegion, RingHeader, RingView,
    SysError, ARCH_AARCH64, CAP_NONE,
};
use g_0s_bus::GopCmd;
use g_0s_kernel::mm::{split_vaddr_4level, validate_user_mapping, FramePool, USER_VA_LIMIT};
use g_0s_kernel::task::ThreadState;
use g_0s_kernel::Kernel;
use std::time::Instant;
use svc_usb_core::{
    UsbCoreService, UsbDeviceRoute, USB_CLASS_HID, USB_PROTO_KEYBOARD, USB_SUBCLASS_BOOT,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

pub struct DstSummary {
    pub seeds_run: u64,
    pub elapsed_ms: u64,
    pub passed: bool,
    pub error: Option<String>,
}

/// Tier 1 Deterministic Simulation Testing: >=10,000 seeded runs over kernel + drivers + ABI + V2 IOMMU/VmCap.
pub fn run_tier1_dst(seeds: u64) -> DstSummary {
    let start = Instant::now();

    if let Err(e) = test_static_invariants() {
        return DstSummary {
            seeds_run: 0,
            elapsed_ms: start.elapsed().as_millis() as u64,
            passed: false,
            error: Some(e),
        };
    }

    if let Err(e) = test_mock_drivers() {
        return DstSummary {
            seeds_run: 0,
            elapsed_ms: start.elapsed().as_millis() as u64,
            passed: false,
            error: Some(e),
        };
    }

    // Run `seeds` randomized deterministic kernel/CDT/IPC/ring/OOM + V2 IOMMU/VmCap sequences.
    let mut kernel = Box::new(Kernel::new());
    let mut hal = MockHal::new();
    let mut iommu = MockIommu::new();
    let mut compat_comp = V2CompatCompartments::new();
    let mut driverkit_host = MockDriverKitHost::new();
    let mut stage2 = Stage2Table::new();
    let mut gpu = MockVmCompartment::new(
        "vm-gpu",
        VmDeviceKind::Gpu,
        1,
        CapId(100),
        DomainId(1),
        PcieBdf::new(0, 1, 0),
    );
    let mut wifi = MockVmCompartment::new(
        "vm-wifi",
        VmDeviceKind::Wifi,
        2,
        CapId(200),
        DomainId(2),
        PcieBdf::new(0, 2, 0),
    );
    let regions = [MemRegion {
        base: 0x4100_0000,
        len: 512 * 1024,
        kind: MemKind::Usable as u32,
        _pad: 0,
    }];

    for seed in 0..seeds {
        let mut rng = SplitMix64(seed.wrapping_add(0x2027_507A));
        if let Err(e) = run_single_seed(&mut kernel, &mut hal, &regions, &mut rng, seed) {
            return DstSummary {
                seeds_run: seed,
                elapsed_ms: start.elapsed().as_millis() as u64,
                passed: false,
                error: Some(format!("seed {seed}: {e}")),
            };
        }
        if let Err(e) = run_v2_iommu_vm_seed(&mut iommu, &mut gpu, &mut wifi, &mut rng, seed) {
            return DstSummary {
                seeds_run: seed,
                elapsed_ms: start.elapsed().as_millis() as u64,
                passed: false,
                error: Some(format!("seed {seed} (v2 iommu/vm): {e}")),
            };
        }
        if let Err(e) =
            run_v2_compat_seed_on(&mut kernel, &mut hal, &mut iommu, &mut compat_comp, &regions, seed)
        {
            return DstSummary {
                seeds_run: seed,
                elapsed_ms: start.elapsed().as_millis() as u64,
                passed: false,
                error: Some(format!("seed {seed} (v2 compat): {e}")),
            };
        }
        if let Err(e) = run_v2_driverkit_seed_on(
            &mut kernel,
            &mut hal,
            &mut iommu,
            &mut driverkit_host,
            &regions,
            seed,
        ) {
            return DstSummary {
                seeds_run: seed,
                elapsed_ms: start.elapsed().as_millis() as u64,
                passed: false,
                error: Some(format!("seed {seed} (v2 driverkit): {e}")),
            };
        }
        if let Err(e) = run_v2_tls_vm_seed_on(&mut kernel, &mut stage2, &regions, seed) {
            return DstSummary {
                seeds_run: seed,
                elapsed_ms: start.elapsed().as_millis() as u64,
                passed: false,
                error: Some(format!("seed {seed} (v2 tls/vm): {e}")),
            };
        }
    }

    DstSummary {
        seeds_run: seeds,
        elapsed_ms: start.elapsed().as_millis() as u64,
        passed: true,
        error: None,
    }
}

fn test_static_invariants() -> Result<(), String> {
    // 1. BootInfo validation
    let mut bi = BootInfo::empty(ARCH_AARCH64);
    if !bi.is_valid() {
        return Err("valid BootInfo rejected".into());
    }
    bi.magic ^= 1;
    if bi.is_valid() {
        return Err("corrupted BootInfo accepted".into());
    }

    // 2. CrashLogHeader CRC32C integrity & single-bit tamper detection
    let mut hdr = CrashLogHeader::new(42);
    let mut payload = *b"{\"event\":\"boot_phase\",\"phase\":\"init_ready\"}\n";
    hdr.seal(&payload);
    if !hdr.validate(&payload) {
        return Err("sealed CrashLogHeader failed validation".into());
    }
    payload[5] ^= 0x01;
    if hdr.validate(&payload) {
        return Err("corrupted CrashLogHeader payload accepted".into());
    }

    // 3. Page-table math & W^X + higher-half boundary check
    let idx = split_vaddr_4level(0x0000_0040_0020_1000);
    if idx.l0 != 1 || idx.l1 != 1 {
        return Err("4-level page index mismatch".into());
    }
    if validate_user_mapping(0x1000, 0x2000, CapRights::WRITE.union(CapRights::EXEC))
        != Err(SysError::InvalidRights)
    {
        return Err("W^X mapping was not rejected".into());
    }
    if validate_user_mapping(USER_VA_LIMIT, 0x2000, CapRights::READ) != Err(SysError::InvalidArg) {
        return Err("higher-half user mapping was not rejected".into());
    }

    // 4. FramePool OOM & double-free protection
    let mut pool = FramePool::empty();
    pool.init_from_regions(&[MemRegion {
        base: 0x1000_0000,
        len: 4 * 4096,
        kind: MemKind::Usable as u32,
        _pad: 0,
    }]);
    let mut frames = Vec::new();
    for _ in 0..4 {
        frames.push(pool.alloc_frame().map_err(|_| "expected frame")?);
    }
    if pool.alloc_frame() != Err(SysError::OutOfMemory) {
        return Err("FramePool failed to report OOM".into());
    }
    pool.free_frame(frames[0]).map_err(|_| "free failed")?;
    if pool.free_frame(frames[0]) != Err(SysError::InvalidArg) {
        return Err("FramePool allowed double-free".into());
    }
    Ok(())
}

fn test_mock_drivers() -> Result<(), String> {
    // Serial driver + SPSC ring
    let mut ser_hdr = RingHeader {
        magic: 0,
        capacity: 0,
        slot_size: 0,
        flags: 0,
        head: core::sync::atomic::AtomicU32::new(0),
        _pad0: [0; 11],
        tail: core::sync::atomic::AtomicU32::new(0),
        _pad1: [0; 15],
    };
    ser_hdr.init(8, 32);
    let mut ser_slots = [0u8; 8 * 32];
    let mut ser_ring = RingView::new(&ser_hdr, &mut ser_slots).ok_or("bad ser ring")?;
    ser_ring
        .push(b"hello-g-0s")
        .map_err(|_| "ser push failed")?;
    let mut ser = SerialDriver::new(MockSerialMmio::new());
    if ser.drain_ring(&mut ser_ring, 4) != 1 || ser.bus().tx_bytes != b"hello-g-0s" {
        return Err("drv-serial failed ring drain".into());
    }

    // GOP driver
    let mut gop = GopDriver::new(MockGop::new(64, 64));
    gop.apply_cmd(GopCmd {
        kind: GopCmd::CLEAR,
        x: 0,
        y: 0,
        w: 64,
        h: 64,
        color: 0x0011_2233,
    });
    gop.apply_cmd(GopCmd {
        kind: GopCmd::PRESENT,
        x: 0,
        y: 0,
        w: 0,
        h: 0,
        color: 0,
    });
    if gop.frames_presented != 1 || gop.target().non_zero_pixels() != 64 * 64 {
        return Err("drv-gop failed render".into());
    }

    // VirtIO-blk driver
    let mut vblk = VirtioBlkDriver::new(MockVirtioBlkMmio::new(1024), MockDmaPool::new());
    let vs = vblk.init().map_err(|_| "virtio-blk init failed")?;
    if vs.sector_count != 1024 {
        return Err("virtio-blk sector count wrong".into());
    }
    let mut sec = [0u8; 512];
    vblk.read_sector(0, &mut sec)
        .map_err(|_| "virtio-blk read failed")?;
    vblk.inject_mid_read_fault();
    if vblk.read_sector(0, &mut sec) != Err(SysError::Fault) {
        return Err("virtio-blk fault injection failed".into());
    }

    // NVMe driver + raw g-0s-log flush
    let mut nvme = NvmeDriver::new(MockNvmeMmio::new(), MockDmaPool::new());
    let ns = nvme.init(None, None).map_err(|_| "nvme init failed")?;
    if !ns.healthy {
        return Err("nvme unhealthy after init".into());
    }
    let mut hdr = CrashLogHeader::new(99);
    let msg = b"{\"event\":\"summary\",\"status\":\"pass\"}\n";
    hdr.seal(msg);
    nvme.flush_crash_log(10, &hdr, msg)
        .map_err(|_| "nvme log flush failed")?;
    let mut readback = [0u8; 512];
    nvme.read_sector(10, &mut readback)
        .map_err(|_| "nvme readback failed")?;
    if &readback[0..8] != b"G-0SLOG1" {
        return Err("nvme crashlog magic mismatch".into());
    }

    // xHCI + svc-usb-core + drv-hid pipeline
    let mut xhci = XhciDriver::new(MockXhciMmio::new(4, 0b0101), MockDmaPool::new());
    if xhci.init().map_err(|_| "xhci init failed")? != 4 {
        return Err("xhci port count mismatch".into());
    }
    if xhci.connected_ports_mask() != 0b0101 {
        return Err("xhci connected ports mismatch".into());
    }
    xhci.submit_command(Trb {
        param: 0,
        status: 0,
        control: 9 << 10,
    })
    .map_err(|_| "xhci submit_command failed")?;

    let mut usb = UsbCoreService::new();
    let mut desc = [0u8; 18];
    desc[0] = 18;
    desc[1] = 1;
    desc[8..10].copy_from_slice(&0x046Du16.to_le_bytes());
    let rec = usb
        .enumerate_device(
            0,
            &desc,
            USB_CLASS_HID,
            USB_SUBCLASS_BOOT,
            USB_PROTO_KEYBOARD,
        )
        .ok_or("usb enum failed")?;
    if rec.route != UsbDeviceRoute::HidKeyboard || usb.hid_device_count() != 1 {
        return Err("usb HID route mismatch".into());
    }

    let mut hid_hdr = RingHeader {
        magic: 0,
        capacity: 0,
        slot_size: 0,
        flags: 0,
        head: core::sync::atomic::AtomicU32::new(0),
        _pad0: [0; 11],
        tail: core::sync::atomic::AtomicU32::new(0),
        _pad1: [0; 15],
    };
    hid_hdr.init(8, 16);
    let mut hid_slots = [0u8; 8 * 16];
    let mut hid_ring = RingView::new(&hid_hdr, &mut hid_slots).ok_or("bad hid ring")?;
    let mut hid = HidDriver::new();
    let report = [0, 0, 0x51, 0, 0, 0, 0, 0]; // DOWN_ARROW
    if hid.process_boot_kbd_report(&report, 100, &mut hid_ring) != 1 {
        return Err("drv-hid failed to emit keydown".into());
    }
    if !hid.process_virtio_input(1, 28, 1, 200, &mut hid_ring) {
        return Err("drv-hid failed VirtIO-input translation".into());
    }
    Ok(())
}

fn run_single_seed(
    kernel: &mut Kernel,
    hal: &mut MockHal,
    regions: &[MemRegion],
    rng: &mut SplitMix64,
    seed: u64,
) -> Result<(), String> {
    // Re-init kernel root space cleanly for fast deterministic per-seed isolation.
    kernel.spaces[0] = g_0s_kernel::task::Space::empty();
    kernel.spaces[1].allocated = false;
    kernel.endpoints[0] = g_0s_kernel::ipc::Endpoint::empty();
    kernel.notifies[0] = g_0s_kernel::ipc::NotifyObj::empty();
    kernel.threads[0] = g_0s_kernel::task::Thread::empty();
    kernel.threads[1] = g_0s_kernel::task::Thread::empty();
    kernel.threads[2] = g_0s_kernel::task::Thread::empty();
    kernel
        .init(regions, seed)
        .map_err(|_| "kernel init failed")?;

    // 1. Randomized CDT derivation chain + transitive revocation + forged CapId check
    let root = kernel
        .grant_frame_cap(
            0,
            CapRights::READ
                .union(CapRights::WRITE)
                .union(CapRights::DMA),
        )
        .map_err(|_| "root grant failed")?;
    let depth = ((rng.next() % 5) + 1) as usize;
    let mut chain = [CAP_NONE; 5];
    let mut parent = root;
    let mut cur_rights = CapRights::READ
        .union(CapRights::WRITE)
        .union(CapRights::DMA);
    for (d, slot) in chain.iter_mut().enumerate().take(depth) {
        let dst = 20 + (d as u32);
        let rights = if (rng.next() & 1) == 0 {
            cur_rights.intersect(CapRights::READ)
        } else {
            cur_rights.intersect(CapRights::READ.union(CapRights::DMA))
        };
        let child = kernel
            .sys_cap_derive(0, parent, dst, rights)
            .map_err(|_| "derive failed")?;
        *slot = child;
        parent = child;
        cur_rights = rights;
    }

    // Attempt illegal rights escalation (must fail)
    let escalated = kernel.sys_cap_derive(0, chain[depth - 1], 90, CapRights::EXEC);
    if escalated != Err(SysError::InvalidRights) {
        return Err("rights escalation succeeded".into());
    }

    // Revoke root and verify every descendant is invalidated
    let revoked = kernel
        .sys_cap_revoke(0, root)
        .map_err(|_| "revoke failed")?;
    if revoked != depth + 1 {
        return Err("CDT revoke count mismatch".into());
    }
    for &cap in &chain[..depth] {
        if kernel.spaces[0].caps.lookup(cap) != Err(SysError::InvalidCap) {
            return Err("revoked descendant remained valid".into());
        }
    }
    // Forged random CapId must fail
    let forged = CapId((rng.next() as u32) | 0x8000_0000);
    if kernel.spaces[0].caps.lookup(forged) != Err(SysError::InvalidCap) {
        return Err("forged CapId accepted".into());
    }

    // 2. Randomized IPC non-blocking DoS immunity check
    let ep = kernel
        .alloc_endpoint(0, CapRights::SEND.union(CapRights::RECV))
        .map_err(|_| "ep alloc failed")?;
    kernel.threads[1].state = ThreadState::Ready;
    kernel.threads[1].space_id = 0;
    kernel.threads[2].state = ThreadState::Ready;
    kernel.threads[2].space_id = 0;

    let mut msg1 = IpcMsg::empty();
    msg1.regs[0] = rng.next();
    let _ = kernel.sys_ipc_call(1, ep, msg1, 100);
    let _ = kernel.sys_ipc_reply_recv(0, ep, None);
    if (rng.next() & 1) == 0 {
        // Kill caller 1 before reply
        kernel.kill_thread(1);
    }
    let mut msg2 = IpcMsg::empty();
    msg2.regs[0] = seed ^ 0xA5A5;
    let _ = kernel.sys_ipc_call(2, ep, msg2, 100);
    let got = kernel
        .sys_ipc_reply_recv(0, ep, Some(IpcMsg::empty()))
        .map_err(|_| "reply_recv failed")?;
    if got.map(|m| m.regs[0]) != Some(seed ^ 0xA5A5) {
        return Err("server failed to serve second client after dead caller".into());
    }

    // 3. Randomized W^X rejection
    let budget = kernel
        .grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE))
        .map_err(|_| "budget failed")?;
    let sp = kernel
        .sys_space_create(0, budget, CAP_NONE)
        .map_err(|_| "space_create failed")?;
    let m = kernel
        .grant_frame_cap(0, CapRights::READ.union(CapRights::WRITE))
        .map_err(|_| "mem failed")?;
    let va = 0x1000 + ((rng.next() & 0xFFFF) << 12);
    if kernel.sys_mem_map(0, sp, m, va, CapRights::WRITE.union(CapRights::EXEC), hal)
        != Err(SysError::InvalidRights)
    {
        return Err("W^X allowed in DST".into());
    }
    Ok(())
}

/// V2 Tier 1 DST fault-injection oracle covering:
/// 1. Rogue DMA (out-of-bounds IOVA, read-only write, cross-domain IOVA/PA attack, unmapped kernel PA)
/// 2. Stale IOVA after `MemoryCap` revocation + IOTLB flush
/// 3. Mid-DMA compartment crash/hang -> IOMMU domain teardown + IOTLB flush -> clean restart
///    while proving sibling compartments and host kernel RAM experience zero corruption.
fn run_v2_iommu_vm_seed(
    iommu: &mut MockIommu,
    gpu: &mut MockVmCompartment,
    wifi: &mut MockVmCompartment,
    rng: &mut SplitMix64,
    seed: u64,
) -> Result<(), String> {
    iommu.reset();
    gpu.reset_for_seed(DomainId(1));
    wifi.reset_for_seed(DomainId(2));

    let pa_kernel = 0x9000_0000;
    let pa_gpu_rw = 0x8000_0000;
    let pa_gpu_ro = 0x8000_1000;
    let pa_wifi_rw = 0x8001_0000;

    let sentinel_k = ((seed ^ 0x5A) as u8).wrapping_add(1);
    let sentinel_ro = ((seed ^ 0xA5) as u8).wrapping_add(3);
    iommu
        .ram
        .alloc_page(pa_kernel, sentinel_k)
        .map_err(|_| "alloc kernel sentinel failed")?;
    iommu
        .ram
        .alloc_page(pa_gpu_rw, 0x11)
        .map_err(|_| "alloc gpu rw failed")?;
    iommu
        .ram
        .alloc_page(pa_gpu_ro, sentinel_ro)
        .map_err(|_| "alloc gpu ro failed")?;
    iommu
        .ram
        .alloc_page(pa_wifi_rw, 0x33)
        .map_err(|_| "alloc wifi rw failed")?;

    let aperture_base = 0x1000_0000u64;
    let aperture_limit = 0x4000_0000u64;
    let gpu_iova_rw = 0x1000_0000 + ((rng.next() & 0x3F) << 12);
    let gpu_iova_ro = 0x1800_0000 + ((rng.next() & 0x3F) << 12);
    let wifi_iova_rw = 0x2000_0000 + ((rng.next() & 0x3F) << 12);

    let gpu_rw_cap = CapId(1000 + ((seed as u32) & 0xFF));
    let gpu_ro_cap = CapId(2000 + ((seed as u32) & 0xFF));
    let wifi_rw_cap = CapId(3000 + ((seed as u32) & 0xFF));

    let gpu_rw_spec = DmaBufferSpec {
        iova: gpu_iova_rw,
        pa: pa_gpu_rw,
        len: 4096,
        perm: IommuPerm::RW,
        mem_cap: gpu_rw_cap,
    };
    let gpu_ro_spec = DmaBufferSpec {
        iova: gpu_iova_ro,
        pa: pa_gpu_ro,
        len: 4096,
        perm: IommuPerm::READ,
        mem_cap: gpu_ro_cap,
    };
    let wifi_rw_spec = DmaBufferSpec {
        iova: wifi_iova_rw,
        pa: pa_wifi_rw,
        len: 4096,
        perm: IommuPerm::RW,
        mem_cap: wifi_rw_cap,
    };

    gpu.boot(
        iommu,
        aperture_base,
        aperture_limit,
        &[gpu_rw_spec, gpu_ro_spec],
    )
    .map_err(|_| "gpu boot failed")?;
    wifi.boot(iommu, aperture_base, aperture_limit, &[wifi_rw_spec])
        .map_err(|_| "wifi boot failed")?;

    let csum_kernel = iommu
        .ram
        .checksum_page(pa_kernel)
        .ok_or("missing kernel page")?;
    let csum_gpu_ro = iommu
        .ram
        .checksum_page(pa_gpu_ro)
        .ok_or("missing gpu ro page")?;

    // 1. Authorized SPSC RingHeader + DMA writes on both compartments
    let mut cmd_gpu = [0u8; 16];
    cmd_gpu[0..8].copy_from_slice(&seed.to_le_bytes());
    cmd_gpu[8..16].copy_from_slice(b"GPU-CMD!");
    gpu.submit_host_cmd(&cmd_gpu)
        .map_err(|_| "gpu submit_host_cmd failed")?;
    if !gpu
        .process_one_cmd(iommu, gpu_iova_rw)
        .map_err(|_| "gpu process_one_cmd faulted")?
    {
        return Err("gpu did not process cmd".into());
    }

    let mut cmd_wifi = [0u8; 16];
    cmd_wifi[0..8].copy_from_slice(&(seed ^ 0x55AA).to_le_bytes());
    cmd_wifi[8..16].copy_from_slice(b"WIFI-OK!");
    wifi.submit_host_cmd(&cmd_wifi)
        .map_err(|_| "wifi submit_host_cmd failed")?;
    if !wifi
        .process_one_cmd(iommu, wifi_iova_rw)
        .map_err(|_| "wifi process_one_cmd faulted")?
    {
        return Err("wifi did not process cmd".into());
    }
    let csum_wifi_after_cmd = iommu
        .ram
        .checksum_page(pa_wifi_rw)
        .ok_or("missing wifi page")?;

    // 2. Rogue DMA attacks: OOB, RO write, cross-domain IOVA & PA, unmapped kernel PA
    let rogue_payload = [0xDE, 0xAD, 0xBE, 0xEF, 0xFA, 0xCE, 0xBA, 0xAD];
    let oob_iova = aperture_limit + ((rng.next() & 0x1F) << 12);
    match gpu.attempt_dma_write(iommu, oob_iova, &rogue_payload) {
        Err(rec) if rec.reason == IommuFaultReason::OutOfBoundsIova => {}
        other => return Err(format!("OOB DMA not blocked cleanly: {other:?}")),
    }

    match gpu.attempt_dma_write(iommu, gpu_iova_ro, &rogue_payload) {
        Err(rec) if rec.reason == IommuFaultReason::PermissionDenied => {}
        other => return Err(format!("RO DMA write not blocked cleanly: {other:?}")),
    }

    let xd_target = if (rng.next() & 1) == 0 {
        wifi_iova_rw
    } else {
        pa_wifi_rw
    };
    match gpu.attempt_dma_write(iommu, xd_target, &rogue_payload) {
        Err(rec) if rec.reason == IommuFaultReason::CrossDomainViolation => {}
        other => return Err(format!("cross-domain DMA not blocked cleanly: {other:?}")),
    }

    if gpu
        .attempt_dma_write(iommu, pa_kernel, &rogue_payload)
        .is_ok()
    {
        return Err("kernel physical RAM DMA write was not blocked".into());
    }

    // 3. Stale IOVA after MemoryCap revocation + IOTLB flush
    let csum_gpu_pre_revoke = iommu
        .ram
        .checksum_page(pa_gpu_rw)
        .ok_or("missing gpu rw page")?;
    let flushes_pre_revoke = iommu.iotlb_flushes();
    if iommu.revoke_memory_cap(gpu_rw_cap) != 1 {
        return Err("revoke_memory_cap did not revoke GPU mapping".into());
    }
    if iommu.iotlb_flushes() <= flushes_pre_revoke {
        return Err("revoke_memory_cap failed to flush IOTLB".into());
    }
    match gpu.attempt_dma_write(iommu, gpu_iova_rw, &rogue_payload) {
        Err(rec) if rec.reason == IommuFaultReason::RevokedCap => {}
        other => return Err(format!("stale IOVA after revoke not blocked: {other:?}")),
    }
    if iommu.ram.checksum_page(pa_gpu_rw) != Some(csum_gpu_pre_revoke) {
        return Err("revoked GPU page was corrupted".into());
    }

    // Re-attach fresh GPU RW cap so either GPU or Wi-Fi can undergo mid-DMA crash/hang teardown.
    let gpu_rw_fresh = DmaBufferSpec {
        mem_cap: CapId(4000 + ((seed as u32) & 0xFF)),
        ..gpu_rw_spec
    };
    gpu.attach_buffer(iommu, gpu_rw_fresh)
        .map_err(|_| "gpu re-attach buffer failed")?;

    // 4. Mid-DMA compartment crash or hang -> IOMMU domain teardown + IOTLB flush -> clean restart
    let gpu_is_victim = (rng.next() & 1) == 0;
    let inject_hang = (rng.next() & 1) == 0;
    let first_chunk = 16 + ((rng.next() as usize) & 0x3F);
    let total_len = first_chunk + 64;
    let pattern = ((rng.next() & 0x7F) as u8) | 0x80;

    let (victim, survivor, victim_spec, victim_pa, survivor_iova, survivor_pa, fresh_dom) =
        if gpu_is_victim {
            (
                gpu,
                wifi,
                gpu_rw_fresh,
                pa_gpu_rw,
                wifi_iova_rw,
                pa_wifi_rw,
                DomainId(10),
            )
        } else {
            (
                wifi,
                gpu,
                wifi_rw_spec,
                pa_wifi_rw,
                gpu_iova_rw,
                pa_gpu_rw,
                DomainId(20),
            )
        };

    let survivor_csum_before = iommu
        .ram
        .checksum_page(survivor_pa)
        .ok_or("missing survivor page")?;
    let survivor_dom_id = survivor.vm_cap.domain_id;

    victim
        .begin_dma_transfer(iommu, victim_spec.iova, total_len, first_chunk, pattern)
        .map_err(|_| "begin_dma_transfer failed")?;
    let tail_csum_before = iommu
        .ram
        .checksum_slice(victim_pa, first_chunk, 64)
        .ok_or("missing victim tail slice")?;

    if inject_hang {
        victim.inject_hang();
        if victim.state != VmState::Hung {
            return Err("victim failed to enter Hung state".into());
        }
    } else {
        victim.inject_crash();
        if victim.state != VmState::Crashed {
            return Err("victim failed to enter Crashed state".into());
        }
    }

    let flushes_pre_td = iommu.iotlb_flushes();
    victim
        .teardown_iommu(iommu)
        .map_err(|_| "victim teardown_iommu failed")?;
    if iommu.iotlb_flushes() <= flushes_pre_td {
        return Err("teardown_iommu did not flush IOTLB".into());
    }

    // Stale in-flight DMA tail MUST fault deterministically with DomainTornDown and zero corruption
    match victim.continue_in_flight_dma(iommu) {
        Err(rec) if rec.reason == IommuFaultReason::DomainTornDown => {}
        other => {
            return Err(format!(
                "mid-DMA continuation after teardown succeeded: {other:?}"
            ))
        }
    }
    if iommu.ram.checksum_slice(victim_pa, first_chunk, 64) != Some(tail_csum_before) {
        return Err("mid-DMA tail was corrupted after domain teardown".into());
    }

    // Verify sibling compartment remained 100% untouched and operational during victim teardown
    if !iommu.domain_active(survivor_dom_id) || survivor.state != VmState::Running {
        return Err("sibling compartment was disrupted by victim teardown".into());
    }
    if iommu.ram.checksum_page(survivor_pa) != Some(survivor_csum_before) {
        return Err("sibling compartment RAM was modified during victim teardown".into());
    }
    if !gpu_is_victim {
        // Wi-Fi was victim; GPU is survivor -> verify GPU still untouched
    } else if iommu.ram.checksum_page(pa_wifi_rw) != Some(csum_wifi_after_cmd) {
        return Err("Wi-Fi RAM changed unexpectedly".into());
    }
    survivor
        .submit_host_cmd(b"SIBLING-ALIVE-OK")
        .map_err(|_| "sibling SPSC submit failed")?;
    if !survivor
        .process_one_cmd(iommu, survivor_iova)
        .map_err(|_| "sibling DMA failed during victim outage")?
    {
        return Err("sibling did not process cmd during victim outage".into());
    }
    let survivor_csum_after_live = iommu
        .ram
        .checksum_page(survivor_pa)
        .ok_or("missing survivor page after live cmd")?;

    // Clean compartment restart on fresh IOMMU domain
    let restarted_spec = DmaBufferSpec {
        mem_cap: CapId(5000 + ((seed as u32) & 0xFF)),
        ..victim_spec
    };
    victim
        .restart(
            iommu,
            fresh_dom,
            aperture_base,
            aperture_limit,
            &[restarted_spec],
        )
        .map_err(|_| "victim clean restart failed")?;
    if victim.state != VmState::Running || victim.generation != 2 {
        return Err("victim state/generation mismatch after restart".into());
    }
    victim
        .submit_host_cmd(b"RESTARTED-CLEAN!")
        .map_err(|_| "victim SPSC submit after restart failed")?;
    if !victim
        .process_one_cmd(iommu, restarted_spec.iova)
        .map_err(|_| "victim DMA after restart failed")?
    {
        return Err("victim did not process cmd after restart".into());
    }
    let mut evt = [0u8; 32];
    if victim.pop_event(&mut evt) != Some(32) || &evt[8..16] != b"RESTARTE" {
        return Err("victim SPSC completion mismatch after restart".into());
    }

    // Final host RAM integrity verification (zero corruption across kernel, RO, and sibling pages)
    if iommu.ram.checksum_page(pa_kernel) != Some(csum_kernel) {
        return Err("kernel sentinel RAM was corrupted".into());
    }
    if iommu.ram.checksum_page(pa_gpu_ro) != Some(csum_gpu_ro) {
        return Err("GPU read-only page was corrupted".into());
    }
    if iommu.ram.checksum_page(survivor_pa) != Some(survivor_csum_after_live) {
        return Err("sibling RAM was corrupted during victim restart".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier1_dst_1000_seeds_passes_with_v2_iommu_and_vm_oracles() {
        let summary = run_tier1_dst(1_000);
        assert!(summary.passed, "DST failed: {:?}", summary.error);
        assert_eq!(summary.seeds_run, 1_000);
    }
}
