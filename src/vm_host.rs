use crate::iommu::{DomainId, IommuFaultRecord, IommuPerm, MockIommu, PcieBdf, StreamId};
use core::sync::atomic::AtomicU32;
use g_0s_abi::{CapId, RingError, RingHeader, RingView, SysError};

/// Local V2 mock capability handle binding a foreign driver VM compartment to an IOMMU domain.
/// Defined locally in `sim` so Wave 2 stays independent of concurrent `abi v0.2` changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MockVmCap {
    pub cap_id: CapId,
    pub vm_id: u16,
    pub domain_id: DomainId,
    pub stream_id: StreamId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmDeviceKind {
    Gpu,
    Wifi,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmState {
    Stopped,
    Running,
    Crashed,
    Hung,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaBufferSpec {
    pub iova: u64,
    pub pa: u64,
    pub len: u64,
    pub perm: IommuPerm,
    pub mem_cap: CapId,
}

/// Tracks a multi-chunk DMA burst that can be interrupted mid-flight by a compartment crash/hang.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InFlightDma {
    pub iova: u64,
    pub total_len: usize,
    pub completed: usize,
    pub pattern: u8,
}

/// Lock-free SPSC ring wrapper backed by `g_0s_abi::RingHeader` + `RingView`.
pub struct SpscChannel {
    header: RingHeader,
    slots: Vec<u8>,
    capacity: u32,
    slot_size: u32,
}

impl SpscChannel {
    pub fn new(capacity: u32, slot_size: u32) -> Self {
        let mut header = RingHeader {
            magic: 0,
            capacity: 0,
            slot_size: 0,
            flags: 0,
            head: AtomicU32::new(0),
            _pad0: [0; 11],
            tail: AtomicU32::new(0),
            _pad1: [0; 15],
        };
        assert!(header.init(capacity, slot_size), "invalid SPSC ring config");
        Self {
            header,
            slots: vec![0u8; (capacity as usize) * (slot_size as usize)],
            capacity,
            slot_size,
        }
    }

    pub fn reset(&mut self) {
        self.header.init(self.capacity, self.slot_size);
        self.slots.fill(0);
    }

    pub fn header(&self) -> &RingHeader {
        &self.header
    }

    pub fn len(&self) -> u32 {
        let h = self.header.head.load(core::sync::atomic::Ordering::Acquire);
        let t = self.header.tail.load(core::sync::atomic::Ordering::Acquire);
        h.wrapping_sub(t)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn push(&mut self, data: &[u8]) -> Result<bool, RingError> {
        let mut view = RingView::new(&self.header, &mut self.slots).expect("valid SPSC ring");
        view.push(data)
    }

    pub fn pop(&mut self, out: &mut [u8]) -> Option<usize> {
        let mut view = RingView::new(&self.header, &mut self.slots).expect("valid SPSC ring");
        view.pop(out).map(|(n, _)| n)
    }
}

/// Simulated foreign Linux GPU/Wi-Fi `VmCap` driver compartment bound to a `MockIommu` domain
/// and communicating with native g-0s services over lock-free `RingHeader` SPSC rings.
pub struct MockVmCompartment {
    pub name: &'static str,
    pub kind: VmDeviceKind,
    pub vm_cap: MockVmCap,
    pub bdf: PcieBdf,
    pub state: VmState,
    pub generation: u32,
    pub crash_count: u32,
    pub hang_count: u32,
    pub cmd_ring: SpscChannel,
    pub evt_ring: SpscChannel,
    pub buffers: Vec<DmaBufferSpec>,
    pub in_flight: Option<InFlightDma>,
}

impl MockVmCompartment {
    pub fn new(
        name: &'static str,
        kind: VmDeviceKind,
        vm_id: u16,
        cap_id: CapId,
        domain_id: DomainId,
        bdf: PcieBdf,
    ) -> Self {
        Self {
            name,
            kind,
            vm_cap: MockVmCap {
                cap_id,
                vm_id,
                domain_id,
                stream_id: bdf.stream_id(),
            },
            bdf,
            state: VmState::Stopped,
            generation: 0,
            crash_count: 0,
            hang_count: 0,
            cmd_ring: SpscChannel::new(8, 32),
            evt_ring: SpscChannel::new(8, 32),
            buffers: Vec::with_capacity(4),
            in_flight: None,
        }
    }

    /// Resets compartment state for deterministic reuse across DST seeds without reallocating rings.
    pub fn reset_for_seed(&mut self, domain_id: DomainId) {
        self.vm_cap.domain_id = domain_id;
        self.state = VmState::Stopped;
        self.generation = 0;
        self.crash_count = 0;
        self.hang_count = 0;
        self.cmd_ring.reset();
        self.evt_ring.reset();
        self.buffers.clear();
        self.in_flight = None;
    }

    /// Boots the compartment, creates its IOMMU domain, and maps its granted DMA buffers.
    pub fn boot(
        &mut self,
        iommu: &mut MockIommu,
        aperture_base: u64,
        aperture_limit: u64,
        buffers: &[DmaBufferSpec],
    ) -> Result<(), SysError> {
        iommu.create_domain(
            self.vm_cap.domain_id,
            self.bdf,
            aperture_base,
            aperture_limit,
        )?;
        self.buffers.clear();
        for &b in buffers {
            iommu.map_iova(
                self.vm_cap.domain_id,
                b.iova,
                b.pa,
                b.len,
                b.perm,
                b.mem_cap,
            )?;
            self.buffers.push(b);
        }
        self.cmd_ring.reset();
        self.evt_ring.reset();
        self.in_flight = None;
        self.generation = self.generation.saturating_add(1);
        self.state = VmState::Running;
        Ok(())
    }

    /// Maps an additional DMA buffer into this running compartment's IOMMU domain.
    pub fn attach_buffer(
        &mut self,
        iommu: &mut MockIommu,
        spec: DmaBufferSpec,
    ) -> Result<(), SysError> {
        if self.state != VmState::Running {
            return Err(SysError::Fault);
        }
        iommu.map_iova(
            self.vm_cap.domain_id,
            spec.iova,
            spec.pa,
            spec.len,
            spec.perm,
            spec.mem_cap,
        )?;
        self.buffers.retain(|b| b.iova != spec.iova);
        self.buffers.push(spec);
        Ok(())
    }

    /// Host submits a command frame over the lock-free `RingHeader` SPSC command ring.
    pub fn submit_host_cmd(&mut self, payload: &[u8]) -> Result<(), SysError> {
        if self.state != VmState::Running {
            return Err(SysError::Fault);
        }
        self.cmd_ring
            .push(payload)
            .map(|_| ())
            .map_err(|_| SysError::WouldBlock)
    }

    /// Compartment pops one command from its SPSC ring, DMAs it into `target_iova`,
    /// and posts an ACK event containing `[gen_lo, gen_hi, first_bytes...]` onto `evt_ring`.
    pub fn process_one_cmd(
        &mut self,
        iommu: &mut MockIommu,
        target_iova: u64,
    ) -> Result<bool, IommuFaultRecord> {
        if self.state != VmState::Running {
            return Ok(false);
        }
        let mut cmd = [0u8; 32];
        let Some(len) = self.cmd_ring.pop(&mut cmd) else {
            return Ok(false);
        };
        iommu.dma_write(self.bdf.stream_id(), target_iova, &cmd[..len])?;
        let mut evt = [0u8; 32];
        evt[0..4].copy_from_slice(&self.generation.to_le_bytes());
        evt[4..8].copy_from_slice(&(self.vm_cap.vm_id as u32).to_le_bytes());
        evt[8..16].copy_from_slice(&cmd[0..8]);
        let _ = self.evt_ring.push(&evt[..16]);
        Ok(true)
    }

    pub fn pop_event(&mut self, out: &mut [u8]) -> Option<usize> {
        self.evt_ring.pop(out)
    }

    /// Begins a two-phase DMA write so callers can inject a crash/hang + IOMMU teardown mid-DMA.
    pub fn begin_dma_transfer(
        &mut self,
        iommu: &mut MockIommu,
        iova: u64,
        total_len: usize,
        first_chunk: usize,
        pattern: u8,
    ) -> Result<(), IommuFaultRecord> {
        let first = first_chunk.min(total_len).min(256);
        let buf = [pattern; 256];
        iommu.dma_write(self.bdf.stream_id(), iova, &buf[..first])?;
        self.in_flight = Some(InFlightDma {
            iova,
            total_len,
            completed: first,
            pattern,
        });
        Ok(())
    }

    /// Attempts to issue the remaining in-flight DMA chunk from device hardware.
    /// After IOMMU domain teardown + IOTLB flush, this MUST fault deterministically.
    pub fn continue_in_flight_dma(
        &mut self,
        iommu: &mut MockIommu,
    ) -> Result<bool, IommuFaultRecord> {
        let Some(mut tx) = self.in_flight else {
            return Ok(false);
        };
        if tx.completed >= tx.total_len {
            self.in_flight = None;
            return Ok(false);
        }
        let rem = (tx.total_len - tx.completed).min(256);
        let buf = [tx.pattern; 256];
        let next_iova = tx.iova + (tx.completed as u64);
        iommu.dma_write(self.bdf.stream_id(), next_iova, &buf[..rem])?;
        tx.completed += rem;
        self.in_flight = if tx.completed >= tx.total_len {
            None
        } else {
            Some(tx)
        };
        Ok(true)
    }

    /// Issues an arbitrary DMA write from this compartment's PCIe BDF (for rogue-DMA testing).
    pub fn attempt_dma_write(
        &self,
        iommu: &mut MockIommu,
        iova: u64,
        payload: &[u8],
    ) -> Result<(), IommuFaultRecord> {
        iommu.dma_write(self.bdf.stream_id(), iova, payload)
    }

    /// Issues an arbitrary DMA read from this compartment's PCIe BDF (for rogue-DMA testing).
    pub fn attempt_dma_read(
        &self,
        iommu: &mut MockIommu,
        iova: u64,
        dst: &mut [u8],
    ) -> Result<(), IommuFaultRecord> {
        iommu.dma_read(self.bdf.stream_id(), iova, dst)
    }

    /// Simulates a sudden guest kernel panic / fault inside the foreign driver compartment.
    pub fn inject_crash(&mut self) {
        self.state = VmState::Crashed;
        self.crash_count = self.crash_count.saturating_add(1);
    }

    /// Simulates an unresponsive watchdog hang inside the foreign driver compartment.
    pub fn inject_hang(&mut self) {
        self.state = VmState::Hung;
        self.hang_count = self.hang_count.saturating_add(1);
    }

    /// Tears down this compartment's IOMMU domain, flushes the IOTLB, and clears its SPSC rings.
    /// Any in-flight hardware DMA descriptor remains testable via `continue_in_flight_dma`.
    pub fn teardown_iommu(&mut self, iommu: &mut MockIommu) -> Result<(), SysError> {
        if iommu.domain_active(self.vm_cap.domain_id) {
            iommu.teardown_domain(self.vm_cap.domain_id)?;
        }
        self.cmd_ring.reset();
        self.evt_ring.reset();
        self.buffers.clear();
        self.state = VmState::Stopped;
        Ok(())
    }

    /// Performs a clean compartment restart on a fresh IOMMU domain without touching siblings.
    pub fn restart(
        &mut self,
        iommu: &mut MockIommu,
        fresh_domain_id: DomainId,
        aperture_base: u64,
        aperture_limit: u64,
        fresh_buffers: &[DmaBufferSpec],
    ) -> Result<(), SysError> {
        if iommu.domain_active(self.vm_cap.domain_id) {
            iommu.teardown_domain(self.vm_cap.domain_id)?;
        }
        self.vm_cap.domain_id = fresh_domain_id;
        self.boot(iommu, aperture_base, aperture_limit, fresh_buffers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iommu::IommuFaultReason;

    #[test]
    fn gpu_mid_dma_crash_teardown_and_restart_leaves_wifi_untouched() {
        let mut iommu = MockIommu::new();
        let pa_gpu = 0x8100_0000;
        let pa_wifi = 0x8200_0000;
        iommu.ram.alloc_page(pa_gpu, 0xAA).unwrap();
        iommu.ram.alloc_page(pa_wifi, 0x55).unwrap();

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

        let gpu_buf = DmaBufferSpec {
            iova: 0x1000_0000,
            pa: pa_gpu,
            len: 4096,
            perm: IommuPerm::RW,
            mem_cap: CapId(101),
        };
        let wifi_buf = DmaBufferSpec {
            iova: 0x2000_0000,
            pa: pa_wifi,
            len: 4096,
            perm: IommuPerm::RW,
            mem_cap: CapId(201),
        };

        gpu.boot(&mut iommu, 0x1000_0000, 0x4000_0000, &[gpu_buf])
            .unwrap();
        wifi.boot(&mut iommu, 0x1000_0000, 0x4000_0000, &[wifi_buf])
            .unwrap();

        // Wi-Fi processes a normal command over its RingHeader SPSC ring
        wifi.submit_host_cmd(b"WIFI-RX-FRAME-01").unwrap();
        assert!(wifi.process_one_cmd(&mut iommu, wifi_buf.iova).unwrap());
        let wifi_csum_before = iommu.ram.checksum_page(pa_wifi).unwrap();

        // GPU starts a 128-byte DMA burst (first 64 bytes written), then crashes mid-DMA
        gpu.begin_dma_transfer(&mut iommu, gpu_buf.iova, 128, 64, 0x77)
            .unwrap();
        let gpu_tail_csum = iommu.ram.checksum_slice(pa_gpu, 64, 64).unwrap();
        gpu.inject_crash();
        assert_eq!(gpu.state, VmState::Crashed);

        // Teardown GPU IOMMU domain + verify IOTLB flush
        let flushes_before = iommu.iotlb_flushes();
        gpu.teardown_iommu(&mut iommu).unwrap();
        assert_eq!(iommu.iotlb_flushes(), flushes_before + 1);
        assert!(!iommu.domain_active(DomainId(1)));
        assert!(iommu.domain_active(DomainId(2)));

        // Stale in-flight GPU DMA second half MUST fault with DomainTornDown, zero RAM corruption
        let fault = gpu.continue_in_flight_dma(&mut iommu).unwrap_err();
        assert_eq!(fault.reason, IommuFaultReason::DomainTornDown);
        assert_eq!(
            iommu.ram.checksum_slice(pa_gpu, 64, 64).unwrap(),
            gpu_tail_csum
        );

        // Wi-Fi remains completely untouched and continues serving SPSC + DMA traffic
        assert_eq!(iommu.ram.checksum_page(pa_wifi).unwrap(), wifi_csum_before);
        let mut wifi_evt = [0u8; 32];
        assert_eq!(wifi.pop_event(&mut wifi_evt), Some(32));
        assert_eq!(&wifi_evt[8..16], b"WIFI-RX-");

        // Clean GPU restart on fresh DomainId(3)
        gpu.restart(
            &mut iommu,
            DomainId(3),
            0x1000_0000,
            0x4000_0000,
            &[gpu_buf],
        )
        .unwrap();
        assert_eq!(gpu.state, VmState::Running);
        assert_eq!(gpu.generation, 2);
        gpu.submit_host_cmd(b"GPU-FRAME-REVIVE").unwrap();
        assert!(gpu.process_one_cmd(&mut iommu, gpu_buf.iova).unwrap());
        assert_eq!(iommu.ram.checksum_page(pa_wifi).unwrap(), wifi_csum_before);
    }
}
