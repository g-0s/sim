use crate::mocks::{
    MockDmaPool, MockGop, MockHal, MockNvmeMmio, MockSerialMmio, MockVirtioBlkMmio, MockXhciMmio,
};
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

/// Tier 1 Deterministic Simulation Testing: >=10,000 seeded runs over kernel + drivers + ABI.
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

    // Run `seeds` randomized deterministic kernel/CDT/IPC/ring/OOM sequences.
    let mut kernel = Box::new(Kernel::new());
    let mut hal = MockHal::new();
    let regions = [MemRegion {
        base: 0x4100_0000,
        len: 4 * 1024 * 1024,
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
    let depth = ((rng.next() % 5) + 1) as u32;
    let mut chain = Vec::with_capacity(depth as usize);
    let mut parent = root;
    let mut cur_rights = CapRights::READ.union(CapRights::WRITE).union(CapRights::DMA);
    for d in 0..depth {
        let dst = 20 + d;
        let rights = if (rng.next() & 1) == 0 {
            cur_rights.intersect(CapRights::READ)
        } else {
            cur_rights.intersect(CapRights::READ.union(CapRights::DMA))
        };
        let child = kernel
            .sys_cap_derive(0, parent, dst, rights)
            .map_err(|_| "derive failed")?;
        chain.push(child);
        parent = child;
        cur_rights = rights;
    }

    // Attempt illegal rights escalation (must fail)
    let escalated = kernel.sys_cap_derive(0, *chain.last().unwrap(), 90, CapRights::EXEC);
    if escalated != Err(SysError::InvalidRights) {
        return Err("rights escalation succeeded".into());
    }

    // Revoke root and verify every descendant is invalidated
    let revoked = kernel
        .sys_cap_revoke(0, root)
        .map_err(|_| "revoke failed")?;
    if revoked != (depth as usize) + 1 {
        return Err("CDT revoke count mismatch".into());
    }
    for cap in chain {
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
