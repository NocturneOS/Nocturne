use core::{
    sync::atomic::{
        AtomicU32, AtomicU64, AtomicUsize, Ordering,
    },
};

use alloc::{string::{String, ToString}, sync::Arc};
use noct_elf::ProgramImage;
use noct_sync::pseudosync::PseudoSync;
use spin::Mutex;

use crate::qemu_log;

use noct_mem::{addrspace_manager::{AddressSpace, abi::ProcessAbi}, paging::GlobalPagingArchitecture};

static GLOBAL_PID: AtomicUsize = AtomicUsize::new(0);

#[repr(C)]
pub struct Process {
    pub id: usize,
    pub address_space: PseudoSync<AddressSpace<GlobalPagingArchitecture>>,

    // SAFE ZONE
    
    pub thread_count: AtomicUsize,
    // Process name - usually a full program path
    pub name: Mutex<String>,
    // Current working directory
    pub cwd: Mutex<String>,

    pub program_image: Option<PseudoSync<ProgramImage>>,
    pub handle: Option<Arc<ProcessHandle>>,

    pub resources: Mutex<noct_descriptor::Descriptors>,

    // Heap goes there. Every `Heap`'s method should accept address_space as a parameter, so that it can be used in the context of the process.
    pub heap: Mutex<Option<noct_mem::external_heap::Heap<GlobalPagingArchitecture>>>,

    pub cpu_time_ns: AtomicU64,   // nanoseconds
}

pub struct ProcessHandle {
    pub pid: usize,
    pub exit_code: AtomicU32,
}

impl ProcessHandle {
    pub fn new(pid: usize) -> Self {
        Self {
            pid,
            exit_code: Default::default(),
        }
    }

    pub fn wait(&self) -> Result<u32, crate::WaitError> {
        crate::waitpid(self.pid)
    }
}

/// `parent_pid` value used for orphaned processes.
pub const PROCESS_NO_PARENT: usize = usize::MAX;

/// Used for tracking process states (dead or not).
///
/// Those states are used to implement [`crate::waitpid`].
///
/// The entry outlives the [`Process`] itself, so the exit
/// status survives until somebody waits for it.
pub struct ProcessEntry {
    /// PID of the process that created this one.
    /// 
    /// `0` means the process was spawned by the kernel;
    /// [`NO_PARENT`] means it was orphaned (its parent exited before it).
    parent_pid: usize,
    handle: Arc<ProcessHandle>,
    state: ProcessState,
}

#[derive(Copy, Clone, PartialEq)]
pub enum ProcessState {
    Alive,
    Zombie,
}

impl ProcessEntry {
    pub fn alive(parent_pid: usize, hdl: Arc<ProcessHandle>) -> Self {
        Self {
            parent_pid,
            handle: hdl,
            state: ProcessState::Alive,
        }
    }

    pub fn parent_pid(&self) -> usize {
        self.parent_pid
    }

    /// Reparent a process when its parent exits (see [`NO_PARENT`]).
    pub fn set_parent_pid(&mut self, parent_pid: usize) {
        self.parent_pid = parent_pid;
    }

    pub fn handle(&self) -> &Arc<ProcessHandle> {
        &self.handle
    }

    pub fn state(&self) -> ProcessState {
        self.state
    }

    pub fn set_state(&mut self, state: ProcessState) {
        self.state = state;
    }
}

#[cfg(target_arch = "x86")]
const _: &[()] = &[
    assert!(core::mem::offset_of!(Process, id) == 0),
    assert!(core::mem::offset_of!(Process, address_space) == 4),
];

fn next_pid() -> usize {
    GLOBAL_PID.fetch_add(1, Ordering::Release)
}

impl Process {
    pub fn new(name: &str, cwd: &str, abi: ProcessAbi) -> Self {
        // let name_ptr = CString::new(name).unwrap().into_raw();

        let address_space = AddressSpace::<GlobalPagingArchitecture>::new(abi);

        let pid = next_pid();

        let descriptors = noct_descriptor::Descriptors::new();

        Self {
            id: pid,
            address_space: address_space.into(),
            name: name.to_string().into(),
            cwd: Mutex::new(cwd.into()),
            program_image: Some(ProgramImage::new().into()),
            handle: Some(ProcessHandle::new(pid).into()),
            resources: descriptors.into(),
            
            thread_count: Default::default(),
            heap: Default::default(), // heap will be initialized after the program image is loaded and the heap region is determined
            cpu_time_ns: Default::default(),
        }
    }

    /// This method is used only for kernel process initialization.
    pub fn with_predefined_page_roots(pageaddr_phys: usize, name: &str, cwd: &str) -> Self {
        // let name_ptr = CString::new(name).unwrap().into_raw();

        let descriptors = noct_descriptor::Descriptors::new();

        Self {
            id: next_pid(),
            address_space: AddressSpace::predefined(pageaddr_phys).into(),
            name: name.to_string().into(),
            cwd: Mutex::new(cwd.into()),
            resources: descriptors.into(),
            
            thread_count: Default::default(),
            program_image: Default::default(),
            handle: Default::default(),
            heap: Default::default(), // this way is only used on kernel initialization, heap is managed externally.
            cpu_time_ns: Default::default(),
        }
    }

    pub fn into_handle_ref(&self) -> Arc<ProcessHandle> {
        Arc::clone(self.handle.as_ref().expect("Cannot call `Process::into_handle` on kernel process image!"))
    }

    pub fn into_handle(this: Arc<Self>) -> Arc<ProcessHandle> {
        Arc::clone(
            this.handle
                .as_ref()
                .expect("Cannot call `Process::into_handle` on kernel process image!"),
        )
    }

    pub fn recalculate_heap(&self) -> Option<()> {
        if let Some(program_image) = &self.program_image {
            let program_image = program_image.get();

            for i in program_image.loaded_segments.iter() {
                qemu_log!("{i:x?}");
            }

            let heap_base = program_image
                .loaded_segments
                .iter()
                .map(|seg| seg.virtual_addr + seg.page_count * noct_mem::get_page_size())
                .max()
                .expect("Failed to determine heap bounds! (No program sections?)");

            let heap_max = heap_base.checked_add(128 << 20)?; // 128 MiB heap limit for now, can be adjusted later.
            let heap_max = heap_max.min(self.address_space.get().user_space_top_addr());

            qemu_log!(
                "Process #{}: Heap recalculated: base = {heap_base:#x}, max = {heap_max:#x}",
                self.id
            );

            *self.heap.lock() = Some(noct_mem::external_heap::Heap::new(heap_base, heap_max));

            Some(())
        } else {
            None
        }
    }

    pub fn cwd(&self) -> String {
        self.cwd.lock().clone()
    }

    pub fn chdir(&self, new_path: &str) {
        *self.cwd.lock() = new_path.into();
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        qemu_log!("PROCESS #{} DEALLOCATED!", self.id);
    }
}
