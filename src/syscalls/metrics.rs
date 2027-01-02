use core::{io::Write, sync::atomic::Ordering};

use alloc::{boxed::Box, string::String, vec::Vec};
use bitflags::bitflags;
use noct_io::error::Error;
use noct_logger::qemu_log;

bitflags! {
    /// Common metric flags.
    #[derive(PartialEq)]
    pub struct MetricFlags: u32 {
        const MemoryUsage = 1 << 0;
        const ProcessInfo = 1 << 1;
        const SystemInfo = 1 << 2;
        const MachineInfo = 1 << 3;
    }

    /// Extended metric flags that didn't get into the [`MetricFlags`].
    #[derive(PartialEq)]
    pub struct ExtendedMetricFlags: u32 {
        // ...
    }
}

/// An item that implements that trait can serialize itself into raw data.
/// 
/// TODO: Remove that `core::fmt::Debug` constraint
trait Serializable: core::fmt::Debug {
    fn write(&self, buffer: &mut Vec<u8>);
    fn raw_len(&self) -> u16;
}

#[derive(Debug)]
struct MemoryUsageMetric {
    heap_used: u64,    // in bytes

    system_total: u32, // in machine pages
    system_free: u32,  // in machine pages
}

impl Serializable for MemoryUsageMetric {
    fn write(&self, buffer: &mut Vec<u8>) {
        // NOTE: Values are native-endian intentionally to avoid additional conversion on the userspace.

        buffer.write_all(&self.heap_used.to_ne_bytes()).unwrap();
        buffer.write_all(&self.system_total.to_ne_bytes()).unwrap();
        buffer.write_all(&self.system_free.to_ne_bytes()).unwrap();
    }
    
    fn raw_len(&self) -> u16 {
        16
    }
}

#[derive(Debug)]
struct ProcessInfoMetric {
    pid: u64,

    thread_count: u64,

    name: String,
    cpu_time_ns: u64
}

const METRIC_MAX_PROC_NAME_LEN: u16 = 32768;

impl Serializable for ProcessInfoMetric {
    fn write(&self, buffer: &mut Vec<u8>) {
        let current_length = self.name.len().min(METRIC_MAX_PROC_NAME_LEN as _) as u16;

        buffer.write_all(&self.pid.to_ne_bytes()).unwrap();
        buffer.write_all(&self.thread_count.to_ne_bytes()).unwrap();
        buffer.write_all(&self.cpu_time_ns.to_ne_bytes()).unwrap();
        buffer.write_all(&current_length.to_ne_bytes()).unwrap();
        buffer.write_all(&self.name.as_bytes()[..current_length as usize]).unwrap();
    }

    fn raw_len(&self) -> u16 {
        let current_length = self.name.len().min(METRIC_MAX_PROC_NAME_LEN as _) as u16;

        8 + 8 + 2 + current_length + 8
    }
}

/// Gets process/system metrics.
///
/// Returns number of written metrics.
///
/// If process_id is 0, only global metrics will be gathered.
/// If process_id is -1, the calling process will be used.
/// 
/// If the operation is successful it will write chunks to the buffer.
/// Each chunk has its header and data.
/// 
/// The structure of the header is:
/// ```
/// header_id: u8,
/// data_size: u16,
/// ```
pub fn getmetrics(
    _process_id: usize,
    metrics_mask: usize,
    extended_metrics_mask: usize,
    out_buffer: usize,
    buffer_size: usize,
) -> Result<usize, Error> {
    let mut buffer: Vec<u8> = Vec::with_capacity(core::cmp::min(64, buffer_size));
    let mut count = 0;

    // All metrics flags are in u32, because the minimal machine word size is 32 bit.
    // If I even make more than 32 possible flags there (e.g. 64-bit), I won't be able to use them in x86.
    // This is also a reason that I added the `extended_metrics_mask` field.
    let metrics_mask = MetricFlags::from_bits_truncate(metrics_mask as u32);
    let extended_metrics_mask = ExtendedMetricFlags::from_bits_truncate(extended_metrics_mask as u32);

    for i in metrics_mask {
        let metric: Box<dyn Serializable>;
        let id: u8;

        let proc = noct_sched::this_process();

        if i == MetricFlags::MemoryUsage {
            let heap_lock = proc.heap.lock();
            let system_total = noct_physmem_alloc::total_page_count() as u32;
            let system_free = noct_physmem_alloc::free_page_count() as u32;

            metric = Box::new(MemoryUsageMetric {
                heap_used: heap_lock.as_ref().unwrap().len() as _,
                
                system_total,
                system_free,
            });

            drop(heap_lock);

            id = 0;

            count += 1;
        } else if i == MetricFlags::ProcessInfo {
            // TODO: Get process by its ID.
            metric = Box::new(ProcessInfoMetric {
                pid: proc.id as _,
                thread_count: proc.thread_count.load(Ordering::Relaxed) as _,
                cpu_time_ns: noct_sched::process_cpu_time(&proc),
                name: proc.name.lock().clone()
            });

            id = 1;

            count += 1;
        } else {
            todo!("More metric kinds");
        }

        qemu_log!("Metric: {:#?}", metric);

        buffer.write_all(&id.to_le_bytes()).unwrap();
        buffer.write_all(&metric.raw_len().to_le_bytes()).unwrap();
        metric.write(&mut buffer);
    }

    for _i in extended_metrics_mask {
        // ...
    }

    let out_buf = crate::mem::usermem::verify_ptr_range_mut::<u8>(out_buffer, buffer_size)
        .ok_or(Error::MemoryError)?;

    if buffer_size < buffer.len() {
        return Err(Error::MemoryError);
    }

    let write_len = buffer_size.min(buffer.len());

    unsafe { out_buf.copy_from_nonoverlapping(buffer.as_ptr(), write_len) };

    Ok(count)
}
