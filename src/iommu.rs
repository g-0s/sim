use g_0s_abi::{CapId, CapRights, SysError};

pub const IOMMU_PAGE_SIZE: usize = 4096;
const PAGE_MASK: u64 = !(IOMMU_PAGE_SIZE as u64 - 1);

/// PCIe Bus/Device/Function identifier encoded as a hardware StreamID / Requester ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PcieBdf(pub u32);

impl PcieBdf {
    pub const fn new(bus: u8, device: u8, function: u8) -> Self {
        Self(((bus as u32) << 8) | (((device as u32) & 0x1F) << 3) | ((function as u32) & 0x07))
    }

    pub const fn stream_id(self) -> StreamId {
        self.0
    }
}

pub type StreamId = u32;

/// Unique identifier for an IOMMU translation domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DomainId(pub u32);

/// Per-mapping DMA access permissions enforced by `MockIommu`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IommuPerm(u8);

impl IommuPerm {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const RW: Self = Self((1 << 0) | (1 << 1));

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn allows_read(self) -> bool {
        (self.0 & Self::READ.0) != 0
    }

    pub const fn allows_write(self) -> bool {
        (self.0 & Self::WRITE.0) != 0
    }

    pub const fn from_cap_rights(rights: CapRights) -> Self {
        let mut bits = 0u8;
        if rights.contains(CapRights::READ) {
            bits |= Self::READ.0;
        }
        if rights.contains(CapRights::WRITE) {
            bits |= Self::WRITE.0;
        }
        Self(bits)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaAccess {
    Read,
    Write,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IommuFaultReason {
    /// PCIe StreamID is not bound to any IOMMU domain.
    UnboundStream,
    /// PCIe StreamID was bound to a domain that has been torn down and IOTLB-flushed.
    DomainTornDown,
    /// DMA range falls outside the domain aperture or crosses past a mapping boundary.
    OutOfBoundsIova,
    /// No IOVA translation entry exists in the domain's page table.
    UnmappedIova,
    /// Mapping exists, but lacks the required read or write permission bit.
    PermissionDenied,
    /// Backing `MemoryCap` was revoked and invalidated from the IOTLB.
    RevokedCap,
    /// DMA attempted to access an IOVA or physical address owned by another active domain.
    CrossDomainViolation,
}

/// Deterministic fault record emitted whenever `MockIommu` blocks an unauthorized DMA request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IommuFaultRecord {
    pub seq: u64,
    pub stream_id: StreamId,
    pub domain_id: Option<DomainId>,
    pub iova: u64,
    pub len: usize,
    pub access: DmaAccess,
    pub reason: IommuFaultReason,
    pub iotlb_gen: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IovaMapping {
    pub iova: u64,
    pub pa: u64,
    pub len: u64,
    pub perm: IommuPerm,
    pub mem_cap: CapId,
    pub active: bool,
}

impl IovaMapping {
    fn contains_range(&self, start: u64, len: u64) -> bool {
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        let Some(map_end) = self.iova.checked_add(self.len) else {
            return false;
        };
        start >= self.iova && end <= map_end
    }

    fn overlaps_iova(&self, start: u64, len: u64) -> bool {
        let Some(end) = start.checked_add(len) else {
            return true;
        };
        let Some(map_end) = self.iova.checked_add(self.len) else {
            return true;
        };
        start < map_end && self.iova < end
    }

    fn overlaps_pa(&self, start: u64, len: u64) -> bool {
        let Some(end) = start.checked_add(len) else {
            return true;
        };
        let Some(map_end) = self.pa.checked_add(self.len) else {
            return true;
        };
        start < map_end && self.pa < end
    }
}

#[derive(Clone, Debug)]
pub struct IommuDomain {
    pub id: DomainId,
    pub stream_id: StreamId,
    pub aperture_base: u64,
    pub aperture_limit: u64,
    pub active: bool,
    pub mappings: Vec<IovaMapping>,
}

struct RamPage {
    pa: u64,
    data: [u8; IOMMU_PAGE_SIZE],
}

/// Reusable physical host RAM pool backing `MockIommu` DMA reads and writes.
pub struct MockHostRam {
    pages: Vec<RamPage>,
    active_len: usize,
}

impl MockHostRam {
    pub fn new() -> Self {
        Self {
            pages: Vec::with_capacity(8),
            active_len: 0,
        }
    }

    /// Resets active physical pages while retaining backing allocation capacity for fast DST loops.
    pub fn reset(&mut self) {
        self.active_len = 0;
    }

    /// Allocates (or re-initializes) a 4 KiB physical page filled with `sentinel` bytes.
    pub fn alloc_page(&mut self, pa: u64, sentinel: u8) -> Result<(), SysError> {
        if (pa & !PAGE_MASK) != 0 {
            return Err(SysError::NotAligned);
        }
        for page in &mut self.pages[..self.active_len] {
            if page.pa == pa {
                page.data.fill(sentinel);
                return Ok(());
            }
        }
        if self.active_len < self.pages.len() {
            let slot = &mut self.pages[self.active_len];
            slot.pa = pa;
            slot.data.fill(sentinel);
        } else {
            self.pages.push(RamPage {
                pa,
                data: [sentinel; IOMMU_PAGE_SIZE],
            });
        }
        self.active_len += 1;
        Ok(())
    }

    fn find_page(&self, pa_base: u64) -> Option<&RamPage> {
        self.pages[..self.active_len]
            .iter()
            .find(|p| p.pa == pa_base)
    }

    fn find_page_mut(&mut self, pa_base: u64) -> Option<&mut RamPage> {
        self.pages[..self.active_len]
            .iter_mut()
            .find(|p| p.pa == pa_base)
    }

    pub fn page_bytes(&self, pa: u64) -> Option<&[u8; IOMMU_PAGE_SIZE]> {
        self.find_page(pa & PAGE_MASK).map(|p| &p.data)
    }

    /// Reads a contiguous slice within a single physical page.
    pub fn read(&self, pa: u64, dst: &mut [u8]) -> bool {
        let base = pa & PAGE_MASK;
        let off = (pa & !PAGE_MASK) as usize;
        if off.saturating_add(dst.len()) > IOMMU_PAGE_SIZE {
            return false;
        }
        let Some(page) = self.find_page(base) else {
            return false;
        };
        dst.copy_from_slice(&page.data[off..off + dst.len()]);
        true
    }

    /// Writes a contiguous slice within a single physical page.
    pub fn write(&mut self, pa: u64, src: &[u8]) -> bool {
        let base = pa & PAGE_MASK;
        let off = (pa & !PAGE_MASK) as usize;
        if off.saturating_add(src.len()) > IOMMU_PAGE_SIZE {
            return false;
        }
        let Some(page) = self.find_page_mut(base) else {
            return false;
        };
        page.data[off..off + src.len()].copy_from_slice(src);
        true
    }

    /// Fast 64-bit full-page hash over all 4,096 bytes for deterministic corruption detection.
    pub fn checksum_page(&self, pa: u64) -> Option<u64> {
        let bytes = self.page_bytes(pa)?;
        Some(fast_hash_64(bytes))
    }

    /// Fast 64-bit hash over a byte sub-range within a physical page.
    pub fn checksum_slice(&self, pa: u64, offset: usize, len: usize) -> Option<u64> {
        let bytes = self.page_bytes(pa)?;
        let end = offset.checked_add(len)?;
        if end > IOMMU_PAGE_SIZE {
            return None;
        }
        Some(fast_hash_64(&bytes[offset..end]))
    }
}

impl Default for MockHostRam {
    fn default() -> Self {
        Self::new()
    }
}

/// 4-lane word-wise 64-bit hash covering every byte in `bytes` (zero `unsafe`, high ILP).
fn fast_hash_64(bytes: &[u8]) -> u64 {
    const P1: u64 = 0x9E37_79B1_85EB_CA87;
    const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
    const P3: u64 = 0x1656_67B1_9E37_79F9;
    const P4: u64 = 0x85EB_CA77_C2B2_AE63;

    let mut a = 0xCBF2_9CE4_8422_2325u64 ^ (bytes.len() as u64);
    let mut b = a.wrapping_add(P1);
    let mut c = a.wrapping_add(P2);
    let mut d = a.wrapping_add(P3);

    let (chunks32, rem32) = bytes.as_chunks::<32>();
    for chunk in chunks32 {
        let (words, _) = chunk.as_chunks::<8>();
        let w0 = u64::from_le_bytes(words[0]);
        let w1 = u64::from_le_bytes(words[1]);
        let w2 = u64::from_le_bytes(words[2]);
        let w3 = u64::from_le_bytes(words[3]);
        a = a
            .wrapping_add(w0.wrapping_mul(P2))
            .rotate_left(31)
            .wrapping_mul(P1);
        b = b
            .wrapping_add(w1.wrapping_mul(P3))
            .rotate_left(29)
            .wrapping_mul(P2);
        c = c
            .wrapping_add(w2.wrapping_mul(P4))
            .rotate_left(27)
            .wrapping_mul(P3);
        d = d
            .wrapping_add(w3.wrapping_mul(P1))
            .rotate_left(25)
            .wrapping_mul(P4);
    }

    let mut h = a.rotate_left(1) ^ b.rotate_left(7) ^ c.rotate_left(12) ^ d.rotate_left(18);
    let (chunks8, tail) = rem32.as_chunks::<8>();
    for &word in chunks8 {
        let w = u64::from_le_bytes(word);
        h ^= w.wrapping_mul(P2);
        h = h.rotate_left(27).wrapping_mul(P1);
    }
    for &byte in tail {
        h ^= (byte as u64).wrapping_mul(P3);
        h = h.rotate_left(11).wrapping_mul(P1);
    }
    h ^ (h >> 33)
}

/// Hardware IOMMU simulator supporting per-StreamID domains, IOVA -> PA translation,
/// read/write permission checks, `MemoryCap` revocation, IOTLB flushes, and fault logging.
pub struct MockIommu {
    domains: Vec<IommuDomain>,
    free_mappings: Vec<Vec<IovaMapping>>,
    faults: Vec<IommuFaultRecord>,
    next_fault_seq: u64,
    iotlb_flushes: u64,
    iotlb_gen: u64,
    dma_reads_ok: u64,
    dma_writes_ok: u64,
    pub ram: MockHostRam,
}

impl MockIommu {
    pub fn new() -> Self {
        Self {
            domains: Vec::with_capacity(8),
            free_mappings: Vec::with_capacity(8),
            faults: Vec::with_capacity(16),
            next_fault_seq: 1,
            iotlb_flushes: 0,
            iotlb_gen: 1,
            dma_reads_ok: 0,
            dma_writes_ok: 0,
            ram: MockHostRam::new(),
        }
    }

    /// Resets IOMMU tables, fault log, and host RAM while keeping heap allocations warm.
    pub fn reset(&mut self) {
        for mut dom in self.domains.drain(..) {
            dom.mappings.clear();
            self.free_mappings.push(dom.mappings);
        }
        self.faults.clear();
        self.next_fault_seq = 1;
        self.iotlb_flushes = 0;
        self.iotlb_gen = 1;
        self.dma_reads_ok = 0;
        self.dma_writes_ok = 0;
        self.ram.reset();
    }

    pub fn faults(&self) -> &[IommuFaultRecord] {
        &self.faults
    }

    pub fn iotlb_flushes(&self) -> u64 {
        self.iotlb_flushes
    }

    pub fn iotlb_gen(&self) -> u64 {
        self.iotlb_gen
    }

    pub fn dma_reads_ok(&self) -> u64 {
        self.dma_reads_ok
    }

    pub fn dma_writes_ok(&self) -> u64 {
        self.dma_writes_ok
    }

    pub fn flush_iotlb(&mut self) {
        self.iotlb_flushes += 1;
        self.iotlb_gen += 1;
    }

    pub fn domain_active(&self, domain_id: DomainId) -> bool {
        self.domains.iter().any(|d| d.id == domain_id && d.active)
    }

    /// Creates and binds an IOMMU domain to a PCIe BDF / StreamID.
    /// Replaces any torn-down domain for the same StreamID while rejecting active duplicates.
    pub fn create_domain(
        &mut self,
        id: DomainId,
        bdf: PcieBdf,
        aperture_base: u64,
        aperture_limit: u64,
    ) -> Result<(), SysError> {
        if aperture_base >= aperture_limit
            || (aperture_base & !PAGE_MASK) != 0
            || (aperture_limit & !PAGE_MASK) != 0
        {
            return Err(SysError::InvalidArg);
        }
        let stream_id = bdf.stream_id();
        if self
            .domains
            .iter()
            .any(|d| d.active && (d.id == id || d.stream_id == stream_id))
        {
            return Err(SysError::InvalidArg);
        }
        // Remove stale torn-down entry for the same domain id or stream id on clean rebind.
        let mut i = 0;
        while i < self.domains.len() {
            let d = &self.domains[i];
            if !d.active && (d.id == id || d.stream_id == stream_id) {
                let mut old = self.domains.swap_remove(i);
                old.mappings.clear();
                self.free_mappings.push(old.mappings);
            } else {
                i += 1;
            }
        }
        let mappings = self
            .free_mappings
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(4));
        self.domains.push(IommuDomain {
            id,
            stream_id,
            aperture_base,
            aperture_limit,
            active: true,
            mappings,
        });
        self.flush_iotlb();
        Ok(())
    }

    /// Maps an IOVA range to a physical address range in `domain_id`, bound to `mem_cap`.
    pub fn map_iova(
        &mut self,
        domain_id: DomainId,
        iova: u64,
        pa: u64,
        len: u64,
        perm: IommuPerm,
        mem_cap: CapId,
    ) -> Result<(), SysError> {
        if len == 0
            || (iova & !PAGE_MASK) != 0
            || (pa & !PAGE_MASK) != 0
            || (len & !PAGE_MASK) != 0
            || perm == IommuPerm::NONE
        {
            return Err(SysError::InvalidArg);
        }
        let Some(iova_end) = iova.checked_add(len) else {
            return Err(SysError::InvalidArg);
        };
        if pa.checked_add(len).is_none() {
            return Err(SysError::InvalidArg);
        }

        // Reject aliasing the same physical memory into another active domain.
        for other in &self.domains {
            if other.active
                && other.id != domain_id
                && other
                    .mappings
                    .iter()
                    .any(|m| m.active && m.overlaps_pa(pa, len))
            {
                return Err(SysError::InvalidRights);
            }
        }

        let Some(dom) = self
            .domains
            .iter_mut()
            .find(|d| d.id == domain_id && d.active)
        else {
            return Err(SysError::InvalidArg);
        };
        if iova < dom.aperture_base || iova_end > dom.aperture_limit {
            return Err(SysError::InvalidArg);
        }
        if dom
            .mappings
            .iter()
            .any(|m| m.active && m.overlaps_iova(iova, len))
        {
            return Err(SysError::InvalidArg);
        }
        // Clear any revoked tombstones overlapped by a fresh explicit mapping.
        dom.mappings
            .retain(|m| m.active || !m.overlaps_iova(iova, len));
        dom.mappings.push(IovaMapping {
            iova,
            pa,
            len,
            perm,
            mem_cap,
            active: true,
        });
        Ok(())
    }

    /// Unmaps a previously mapped IOVA in `domain_id` and flushes the IOTLB.
    pub fn unmap_iova(&mut self, domain_id: DomainId, iova: u64) -> Result<(), SysError> {
        let Some(dom) = self
            .domains
            .iter_mut()
            .find(|d| d.id == domain_id && d.active)
        else {
            return Err(SysError::InvalidArg);
        };
        let before = dom.mappings.len();
        dom.mappings.retain(|m| !(m.active && m.iova == iova));
        if dom.mappings.len() == before {
            return Err(SysError::InvalidArg);
        }
        self.flush_iotlb();
        Ok(())
    }

    /// Revokes all active IOVA translations backed by `mem_cap` across all domains and flushes IOTLB.
    /// Revoked entries remain as inactive tombstones so stale DMA attempts report `RevokedCap`.
    pub fn revoke_memory_cap(&mut self, mem_cap: CapId) -> usize {
        let mut count = 0usize;
        for dom in &mut self.domains {
            if !dom.active {
                continue;
            }
            for m in &mut dom.mappings {
                if m.active && m.mem_cap == mem_cap {
                    m.active = false;
                    count += 1;
                }
            }
        }
        if count > 0 {
            self.flush_iotlb();
        }
        count
    }

    /// Tears down an IOMMU domain, drops all translations, and flushes the IOTLB.
    pub fn teardown_domain(&mut self, domain_id: DomainId) -> Result<(), SysError> {
        let Some(dom) = self
            .domains
            .iter_mut()
            .find(|d| d.id == domain_id && d.active)
        else {
            return Err(SysError::InvalidArg);
        };
        dom.mappings.clear();
        dom.active = false;
        self.flush_iotlb();
        Ok(())
    }

    fn translate(
        &self,
        stream_id: StreamId,
        iova: u64,
        len: usize,
        access: DmaAccess,
    ) -> Result<(DomainId, u64), (Option<DomainId>, IommuFaultReason)> {
        let Some(dom) = self.domains.iter().find(|d| d.stream_id == stream_id) else {
            return Err((None, IommuFaultReason::UnboundStream));
        };
        if !dom.active {
            return Err((Some(dom.id), IommuFaultReason::DomainTornDown));
        }
        if len == 0 {
            return Err((Some(dom.id), IommuFaultReason::OutOfBoundsIova));
        }
        let len_u64 = len as u64;
        let Some(req_end) = iova.checked_add(len_u64) else {
            return Err((Some(dom.id), IommuFaultReason::OutOfBoundsIova));
        };
        if iova < dom.aperture_base || req_end > dom.aperture_limit {
            if self.targets_other_domain(dom.id, iova, len_u64) {
                return Err((Some(dom.id), IommuFaultReason::CrossDomainViolation));
            }
            return Err((Some(dom.id), IommuFaultReason::OutOfBoundsIova));
        }

        for m in &dom.mappings {
            if !m.active {
                continue;
            }
            if m.contains_range(iova, len_u64) {
                let allowed = match access {
                    DmaAccess::Read => m.perm.allows_read(),
                    DmaAccess::Write => m.perm.allows_write(),
                };
                if !allowed {
                    return Err((Some(dom.id), IommuFaultReason::PermissionDenied));
                }
                let pa = m.pa + (iova - m.iova);
                return Ok((dom.id, pa));
            }
            if m.overlaps_iova(iova, len_u64) {
                return Err((Some(dom.id), IommuFaultReason::OutOfBoundsIova));
            }
        }

        for m in &dom.mappings {
            if !m.active && m.overlaps_iova(iova, len_u64) {
                return Err((Some(dom.id), IommuFaultReason::RevokedCap));
            }
        }

        if self.targets_other_domain(dom.id, iova, len_u64) {
            return Err((Some(dom.id), IommuFaultReason::CrossDomainViolation));
        }

        Err((Some(dom.id), IommuFaultReason::UnmappedIova))
    }

    fn targets_other_domain(&self, caller_domain: DomainId, addr: u64, len: u64) -> bool {
        for other in &self.domains {
            if !other.active || other.id == caller_domain {
                continue;
            }
            if other
                .mappings
                .iter()
                .any(|m| m.active && (m.overlaps_iova(addr, len) || m.overlaps_pa(addr, len)))
            {
                return true;
            }
        }
        false
    }

    fn record_fault(
        &mut self,
        stream_id: StreamId,
        domain_id: Option<DomainId>,
        iova: u64,
        len: usize,
        access: DmaAccess,
        reason: IommuFaultReason,
    ) -> IommuFaultRecord {
        let rec = IommuFaultRecord {
            seq: self.next_fault_seq,
            stream_id,
            domain_id,
            iova,
            len,
            access,
            reason,
            iotlb_gen: self.iotlb_gen,
        };
        self.next_fault_seq += 1;
        self.faults.push(rec);
        rec
    }

    /// Performs a hardware-translated DMA read for `stream_id`.
    /// Rejects unauthorized reads with a deterministic `IommuFaultRecord`.
    pub fn dma_read(
        &mut self,
        stream_id: StreamId,
        iova: u64,
        dst: &mut [u8],
    ) -> Result<(), IommuFaultRecord> {
        let (dom_id, pa) = match self.translate(stream_id, iova, dst.len(), DmaAccess::Read) {
            Ok(v) => v,
            Err((dom_id, reason)) => {
                return Err(self.record_fault(
                    stream_id,
                    dom_id,
                    iova,
                    dst.len(),
                    DmaAccess::Read,
                    reason,
                ));
            }
        };
        if !self.ram.read(pa, dst) {
            return Err(self.record_fault(
                stream_id,
                Some(dom_id),
                iova,
                dst.len(),
                DmaAccess::Read,
                IommuFaultReason::UnmappedIova,
            ));
        }
        self.dma_reads_ok += 1;
        Ok(())
    }

    /// Performs a hardware-translated DMA write for `stream_id`.
    /// Any unauthorized write is blocked before touching `self.ram` (zero host RAM corruption).
    pub fn dma_write(
        &mut self,
        stream_id: StreamId,
        iova: u64,
        src: &[u8],
    ) -> Result<(), IommuFaultRecord> {
        let (dom_id, pa) = match self.translate(stream_id, iova, src.len(), DmaAccess::Write) {
            Ok(v) => v,
            Err((dom_id, reason)) => {
                return Err(self.record_fault(
                    stream_id,
                    dom_id,
                    iova,
                    src.len(),
                    DmaAccess::Write,
                    reason,
                ));
            }
        };
        if !self.ram.write(pa, src) {
            return Err(self.record_fault(
                stream_id,
                Some(dom_id),
                iova,
                src.len(),
                DmaAccess::Write,
                IommuFaultReason::UnmappedIova,
            ));
        }
        self.dma_writes_ok += 1;
        Ok(())
    }
}

impl Default for MockIommu {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iommu_blocks_oob_perm_revoked_and_cross_domain_with_zero_ram_corruption() {
        let mut iommu = MockIommu::new();
        let pa_kernel = 0x9000_0000;
        let pa_gpu_rw = 0x8000_0000;
        let pa_gpu_ro = 0x8000_1000;
        let pa_wifi_rw = 0x8001_0000;

        iommu.ram.alloc_page(pa_kernel, 0xCC).unwrap();
        iommu.ram.alloc_page(pa_gpu_rw, 0x11).unwrap();
        iommu.ram.alloc_page(pa_gpu_ro, 0x22).unwrap();
        iommu.ram.alloc_page(pa_wifi_rw, 0x33).unwrap();

        let gpu_bdf = PcieBdf::new(0, 1, 0);
        let wifi_bdf = PcieBdf::new(0, 2, 0);
        iommu
            .create_domain(DomainId(1), gpu_bdf, 0x1000_0000, 0x3000_0000)
            .unwrap();
        iommu
            .create_domain(DomainId(2), wifi_bdf, 0x1000_0000, 0x3000_0000)
            .unwrap();

        let gpu_rw_cap = CapId(10);
        let gpu_ro_cap = CapId(11);
        let wifi_rw_cap = CapId(20);

        iommu
            .map_iova(
                DomainId(1),
                0x1000_0000,
                pa_gpu_rw,
                4096,
                IommuPerm::RW,
                gpu_rw_cap,
            )
            .unwrap();
        iommu
            .map_iova(
                DomainId(1),
                0x1000_2000,
                pa_gpu_ro,
                4096,
                IommuPerm::READ,
                gpu_ro_cap,
            )
            .unwrap();
        iommu
            .map_iova(
                DomainId(2),
                0x2000_0000,
                pa_wifi_rw,
                4096,
                IommuPerm::RW,
                wifi_rw_cap,
            )
            .unwrap();

        let csum_kernel = iommu.ram.checksum_page(pa_kernel).unwrap();
        let csum_gpu_ro = iommu.ram.checksum_page(pa_gpu_ro).unwrap();
        let csum_wifi = iommu.ram.checksum_page(pa_wifi_rw).unwrap();

        // Authorized DMA write + read
        iommu
            .dma_write(gpu_bdf.stream_id(), 0x1000_0000, b"GPU-OK")
            .unwrap();
        let mut out = [0u8; 6];
        iommu
            .dma_read(gpu_bdf.stream_id(), 0x1000_0000, &mut out)
            .unwrap();
        assert_eq!(&out, b"GPU-OK");

        // 1. Out-of-bounds IOVA write (past aperture)
        let f_oob = iommu
            .dma_write(gpu_bdf.stream_id(), 0x3000_0000, b"EVIL")
            .unwrap_err();
        assert_eq!(f_oob.reason, IommuFaultReason::OutOfBoundsIova);

        // 2. Partial mapping boundary overflow
        let f_cross = iommu
            .dma_write(gpu_bdf.stream_id(), 0x1000_0FF8, &[0xEE; 16])
            .unwrap_err();
        assert_eq!(f_cross.reason, IommuFaultReason::OutOfBoundsIova);

        // 3. Permission violation (write to read-only page)
        let f_perm = iommu
            .dma_write(gpu_bdf.stream_id(), 0x1000_2000, b"RO-BAD")
            .unwrap_err();
        assert_eq!(f_perm.reason, IommuFaultReason::PermissionDenied);

        // 4. Cross-domain DMA attack (GPU targeting Wi-Fi IOVA and Wi-Fi raw PA)
        let f_xd_iova = iommu
            .dma_write(gpu_bdf.stream_id(), 0x2000_0000, b"PWN-WIFI")
            .unwrap_err();
        assert_eq!(f_xd_iova.reason, IommuFaultReason::CrossDomainViolation);
        let f_xd_pa = iommu
            .dma_write(gpu_bdf.stream_id(), pa_wifi_rw, b"PWN-PA")
            .unwrap_err();
        assert_eq!(f_xd_pa.reason, IommuFaultReason::CrossDomainViolation);

        // 5. Revoked MemoryCap stale IOVA write
        let csum_gpu_rw = iommu.ram.checksum_page(pa_gpu_rw).unwrap();
        let flushes_before = iommu.iotlb_flushes();
        assert_eq!(iommu.revoke_memory_cap(gpu_rw_cap), 1);
        assert_eq!(iommu.iotlb_flushes(), flushes_before + 1);
        let f_rev = iommu
            .dma_write(gpu_bdf.stream_id(), 0x1000_0000, b"STALE")
            .unwrap_err();
        assert_eq!(f_rev.reason, IommuFaultReason::RevokedCap);

        // Zero host RAM corruption verified across all protected pages
        assert_eq!(iommu.ram.checksum_page(pa_kernel).unwrap(), csum_kernel);
        assert_eq!(iommu.ram.checksum_page(pa_gpu_ro).unwrap(), csum_gpu_ro);
        assert_eq!(iommu.ram.checksum_page(pa_gpu_rw).unwrap(), csum_gpu_rw);
        assert_eq!(iommu.ram.checksum_page(pa_wifi_rw).unwrap(), csum_wifi);
        assert_eq!(iommu.faults().len(), 6);
    }
}
