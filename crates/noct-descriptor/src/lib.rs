#![no_std]

use alloc::{sync::Arc, vec::Vec};
use spin::{Mutex, RwLock};

extern crate alloc;

pub mod video;

#[derive(Debug)]
pub enum ResourceDescriptor {
    Null,
    // TODO: Use real I/O between terminal and program

    // Emulates stdin
    TerminalInput,

    // Emulates stdout / stderr
    TerminalOutput,

    FileStream(noct_fsman::handles::file::FileHandle),
    DirectoryHandle(noct_fsman::handles::directory::DirectoryHandle),

    EventQueue(noct_input::EventQueue, bool),

    VideoLock(video::VideoHandle),
}

impl ResourceDescriptor {
    pub fn as_filestream(&self) -> Option<&noct_fsman::handles::file::FileHandle> {
        if let Self::FileStream(fh) = self {
            Some(fh)
        } else {
            None
        }
    }

    pub fn as_directory_handle(&self) -> Option<&noct_fsman::handles::directory::DirectoryHandle> {
        if let Self::DirectoryHandle(dh) = self {
            Some(dh)
        } else {
            None
        }
    }

    pub fn as_directory_handle_mut(
        &mut self,
    ) -> Option<&mut noct_fsman::handles::directory::DirectoryHandle> {
        if let Self::DirectoryHandle(dh) = self {
            Some(dh)
        } else {
            None
        }
    }

    pub fn as_event_queue(&self) -> Option<&noct_input::EventQueue> {
        if let Self::EventQueue(eq, _) = self {
            Some(eq)
        } else {
            None
        }
    }

    pub fn as_event_queue_mut(&mut self) -> Option<&mut noct_input::EventQueue> {
        if let Self::EventQueue(eq, _) = self {
            Some(eq)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DescriptorTag {
    Default,
    Video,
}

pub type SharedResourceDescriptor = Arc<RwLock<ResourceDescriptor>>;

pub struct Descriptor {
    id: usize,
    tag: DescriptorTag,
    pub res: SharedResourceDescriptor,
}

impl Descriptor {
    pub fn id(&self) -> usize {
        self.id
    }

    pub fn tag(&self) -> DescriptorTag {
        self.tag
    }
}

#[derive(Default)]
struct DescriptorFactory {
    current_id: usize,
}

impl DescriptorFactory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn make(&mut self, res: ResourceDescriptor, tag: DescriptorTag) -> Descriptor {
        let next_id = self.current_id;

        self.current_id += 1;

        Descriptor {
            id: next_id,
            tag,
            res: Arc::new(RwLock::new(res)),
        }
    }
}

#[derive(Default)]
pub struct Descriptors {
    factory: DescriptorFactory,
    descriptors: Vec<Descriptor>,
}

impl Descriptors {
    pub fn new() -> Self {
        let mut descriptors = Self::default();

        // Create basic descriptors

        // Stdin
        descriptors.make(ResourceDescriptor::TerminalInput, DescriptorTag::Default);
        // Stdout
        descriptors.make(ResourceDescriptor::TerminalOutput, DescriptorTag::Default);
        // Stderr
        descriptors.make(ResourceDescriptor::TerminalOutput, DescriptorTag::Default);

        descriptors
    }

    pub fn iter(&self) -> core::slice::Iter<'_, Descriptor> {
        self.descriptors.iter()
    }

    pub fn iter_mut(&mut self) -> core::slice::IterMut<'_, Descriptor> {
        self.descriptors.iter_mut()
    }

    pub fn make(&mut self, res: ResourceDescriptor, tag: DescriptorTag) -> &mut Descriptor {
        let descriptor = self.factory.make(res, tag);

        self.descriptors.push_mut(descriptor)
    }

    pub fn find(&self, id: usize) -> Option<&Descriptor> {
        self.descriptors.iter().find(|x| x.id == id)
    }

    pub fn find_mut(&mut self, id: usize) -> Option<&mut Descriptor> {
        self.descriptors.iter_mut().find(|x| x.id == id)
    }

    pub fn close(&mut self, id: usize) {
        self.descriptors.retain(|hdl| hdl.id != id);
    }
}
