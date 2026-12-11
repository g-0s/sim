use g_0s_abi::{CapRights, SysError, ARCH_AARCH64};
use g_0s_bus::{DmaPool, FramebufferTarget, MmioBus};
use g_0s_kernel::hal::Hal;
use std::collections::BTreeMap;

/// Deterministic mock HAL for Tier 1 DST and Tier 2 host OS execution.
pub struct MockHal {
    pub serial_out: Vec<u8>,
    pub clock_ns: u64,
    pub cycles: u64,
    pub watchdog_timeout_s: u16,
    pub mappings: BTreeMap<(u64, u64), (u64, CapRights)>,
    pub tlb_flushes: u64,
    pub acked_irqs: Vec<u32>,
    pub shutdown_called: Option<bool>,
}

impl MockHal {
    pub fn new() -> Self {
        Self {
            serial_out: Vec::new(),
            clock_ns: 1_000_000,
            cycles: 1000,
            watchdog_timeout_s: 0,
            mappings: BTreeMap::new(),
            tlb_flushes: 0,
            acked_irqs: Vec::new(),
            shutdown_called: None,
        }
    }
}

impl Default for MockHal {
    fn default() -> Self {
        Self::new()
    }
}

impl Hal for MockHal {
    fn arch_id(&self) -> u32 {
        ARCH_AARCH64
    }

    fn put_byte(&mut self, byte: u8) {
        self.serial_out.push(byte);
    }

    fn clock_now_ns(&self) -> u64 {
        self.clock_ns
    }

    fn read_cycles(&self) -> u64 {
        self.cycles
    }

    fn arm_watchdog(&mut self, timeout_s: u16) -> bool {
        self.watchdog_timeout_s = timeout_s;
        timeout_s > 0
    }

    fn kick_watchdog(&mut self) {
        self.clock_ns += 500;
    }

    fn map_page(
        &mut self,
        root_pa: u64,
        va: u64,
        pa: u64,
        rights: CapRights,
    ) -> Result<(), SysError> {
        if rights.violates_wx() {
            return Err(SysError::InvalidRights);
        }
        self.mappings.insert((root_pa, va), (pa, rights));
        self.cycles += 20;
        Ok(())
    }

    fn unmap_page(&mut self, root_pa: u64, va: u64) -> Result<(), SysError> {
        self.mappings.remove(&(root_pa, va));
        Ok(())
    }

    fn flush_tlb(&mut self, _va: u64) {
        self.tlb_flushes += 1;
    }

    fn ack_irq(&mut self, irq: u32) {
        self.acked_irqs.push(irq);
    }

    fn probe_kernel_read_trap(&mut self) -> bool {
        self.cycles += 120;
        true
    }

    fn shutdown(&mut self, reboot: bool) {
        self.shutdown_called = Some(reboot);
    }
}

/// Host DMA memory pool mapping deterministic physical page addresses to host buffers.
pub struct MockDmaPool {
    next_pa: u64,
    pages: BTreeMap<u64, [u8; 4096]>,
    pub fail_alloc: bool,
}

impl MockDmaPool {
    pub fn new() -> Self {
        Self {
            next_pa: 0x1000_0000,
            pages: BTreeMap::new(),
            fail_alloc: false,
        }
    }

    pub fn write_page(&mut self, pa: u64, offset: usize, data: &[u8]) {
        if let Some(p) = self.pages.get_mut(&(pa & !0xFFF)) {
            let end = (offset + data.len()).min(4096);
            p[offset..end].copy_from_slice(&data[..end - offset]);
        }
    }

    pub fn read_page(&self, pa: u64) -> Option<&[u8; 4096]> {
        self.pages.get(&(pa & !0xFFF))
    }
}

impl Default for MockDmaPool {
    fn default() -> Self {
        Self::new()
    }
}

impl DmaPool for MockDmaPool {
    fn alloc_page(&mut self) -> Option<u64> {
        if self.fail_alloc {
            return None;
        }
        let pa = self.next_pa;
        self.next_pa += 4096;
        self.pages.insert(pa, [0u8; 4096]);
        Some(pa)
    }

    fn read_bytes(&self, dma_addr: u64, dst: &mut [u8]) -> bool {
        let base = dma_addr & !0xFFF;
        let off = (dma_addr & 0xFFF) as usize;
        let Some(page) = self.pages.get(&base) else {
            return false;
        };
        if off + dst.len() > 4096 {
            return false;
        }
        dst.copy_from_slice(&page[off..off + dst.len()]);
        true
    }

    fn write_bytes(&mut self, dma_addr: u64, src: &[u8]) -> bool {
        let base = dma_addr & !0xFFF;
        let off = (dma_addr & 0xFFF) as usize;
        let Some(page) = self.pages.get_mut(&base) else {
            return false;
        };
        if off + src.len() > 4096 {
            return false;
        }
        page[off..off + src.len()].copy_from_slice(src);
        true
    }
}

/// Mock UART MMIO register bank.
pub struct MockSerialMmio {
    pub tx_bytes: Vec<u8>,
}

impl MockSerialMmio {
    pub fn new() -> Self {
        Self {
            tx_bytes: Vec::new(),
        }
    }
}

impl Default for MockSerialMmio {
    fn default() -> Self {
        Self::new()
    }
}

impl MmioBus for MockSerialMmio {
    fn read32(&self, _offset: usize) -> u32 {
        0 // TXFF clear
    }

    fn write32(&mut self, offset: usize, val: u32) {
        if offset == 0 {
            self.tx_bytes.push((val & 0xFF) as u8);
        }
    }
}

/// Mock VirtIO-MMIO block controller.
pub struct MockVirtioBlkMmio {
    regs: BTreeMap<usize, u32>,
    pub notifies: u64,
}

impl MockVirtioBlkMmio {
    pub fn new(sectors: u64) -> Self {
        let mut regs = BTreeMap::new();
        regs.insert(0x000, drv_virtio_blk::VIRTIO_MAGIC);
        regs.insert(0x004, 2);
        regs.insert(0x008, drv_virtio_blk::VIRTIO_DEV_BLK);
        regs.insert(0x034, 64);
        regs.insert(0x100, sectors as u32);
        regs.insert(0x104, (sectors >> 32) as u32);
        Self { regs, notifies: 0 }
    }
}

impl MmioBus for MockVirtioBlkMmio {
    fn read32(&self, offset: usize) -> u32 {
        *self.regs.get(&offset).unwrap_or(&0)
    }

    fn write32(&mut self, offset: usize, val: u32) {
        if offset == 0x050 {
            self.notifies += 1;
            self.regs.insert(0x060, 1);
            return;
        }
        if offset == 0x064 {
            self.regs.insert(0x060, 0);
            return;
        }
        self.regs.insert(offset, val);
    }
}

/// Mock NVMe PCIe BAR0 MMIO controller implementing CAP/VS/CC/CSTS ready transitions & doorbells.
pub struct MockNvmeMmio {
    regs: BTreeMap<usize, u32>,
    pub admin_doorbells: u64,
    pub io_doorbells: u64,
}

impl MockNvmeMmio {
    pub fn new() -> Self {
        let mut regs = BTreeMap::new();
        // CAP: MQES=63, DSTRD=0
        regs.insert(0x00, 0x003F);
        regs.insert(0x04, 0x0000);
        // VS: NVMe 1.4
        regs.insert(0x08, 0x0001_0400);
        Self {
            regs,
            admin_doorbells: 0,
            io_doorbells: 0,
        }
    }
}

impl Default for MockNvmeMmio {
    fn default() -> Self {
        Self::new()
    }
}

impl MmioBus for MockNvmeMmio {
    fn read32(&self, offset: usize) -> u32 {
        *self.regs.get(&offset).unwrap_or(&0)
    }

    fn write32(&mut self, offset: usize, val: u32) {
        if offset == 0x14 {
            // CC write updates CSTS.RDY synchronously in mock hardware.
            self.regs.insert(0x14, val);
            let rdy = val & 1;
            self.regs.insert(0x1C, rdy);
            return;
        }
        if offset == 0x1000 {
            self.admin_doorbells += 1;
        } else if offset >= 0x1008 {
            self.io_doorbells += 1;
        }
        self.regs.insert(offset, val);
    }
}

/// Mock xHCI USB3 controller with configurable connected root-hub ports.
pub struct MockXhciMmio {
    regs: BTreeMap<usize, u32>,
    pub doorbells: u64,
}

impl MockXhciMmio {
    pub fn new(max_ports: u8, connected_mask: u32) -> Self {
        let mut regs = BTreeMap::new();
        let cap_len = 0x20usize;
        regs.insert(0x00, (0x0110 << 16) | (cap_len as u32));
        regs.insert(0x04, ((max_ports as u32) << 24) | 32);
        regs.insert(0x14, 0x2000);
        for p in 0..max_ports.min(32) {
            if (connected_mask & (1u32 << p)) != 0 {
                regs.insert(cap_len + 0x400 + (p as usize) * 0x10, 0x01);
            }
        }
        Self { regs, doorbells: 0 }
    }
}

impl MmioBus for MockXhciMmio {
    fn read32(&self, offset: usize) -> u32 {
        *self.regs.get(&offset).unwrap_or(&0)
    }

    fn write32(&mut self, offset: usize, val: u32) {
        if offset == 0x20 {
            // Clear HCRST immediately on reset.
            self.regs.insert(offset, val & !(1 << 1));
            return;
        }
        if offset == 0x2000 {
            self.doorbells += 1;
        }
        self.regs.insert(offset, val);
    }
}

/// Host memory linear framebuffer for verifying `drv-gop` + `ui-sbm` output.
pub struct MockGop {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u32>,
}

impl MockGop {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            pixels: vec![0; (width * height) as usize],
        }
    }

    pub fn non_zero_pixels(&self) -> usize {
        self.pixels.iter().filter(|&&p| p != 0).count()
    }
}

impl FramebufferTarget for MockGop {
    fn width(&self) -> u32 {
        self.width
    }

    fn height(&self) -> u32 {
        self.height
    }

    fn put_pixel(&mut self, x: u32, y: u32, rgbx: u32) {
        if x < self.width && y < self.height {
            self.pixels[(y * self.width + x) as usize] = rgbx;
        }
    }
}
