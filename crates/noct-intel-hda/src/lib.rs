#![no_std]

extern crate alloc;

pub mod codec;
pub mod device;
pub mod error;
pub mod regs;
pub mod ring;
pub mod stream;
pub mod verb;

use alloc::{vec, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};

use noct_cpu::CPURegisters;
use noct_interrupts::handler::register_interrupt_handler;
use noct_logger::qemu_log;
use noct_mmio::MmioRegion;
use noct_pci::device::PCIDevice;
use noct_time::systemclock::get_uptime_millis as uptime_millis;

use crate::{
    codec::{
        AudioWidgetCapabilities, ChildNodeList, ConfigurationDefault, ConverterStreamChannel,
        FunctionGroupType, MAX_CODECS, StreamFormat, WidgetType, pin_control,
    },
    error::{Error, HdaResult},
    regs::{
        ControllerReg, OUTPUT_STREAM_BASE_INDEX, StreamReg, corbctl, gcap, gctl, int, rirbctl,
        rirbsts, rirbwp, sd_sts, statests,
    },
    ring::{Corb, Rirb},
    stream::{OutputStream, StreamCompletion},
    verb::{Parameter, Verb4, Verb12, get_parameter, verb_12, verb_4},
};

const CLASS: u8 = 4;
const SUBCLASS: u8 = 3;

const RESET_TIMEOUT_MS: u128 = 100;
const VERB_TIMEOUT_MS: u128 = 1_000;

const PLAYBACK_STREAM_ID: u8 = 1;
const DEFAULT_SAMPLE_RATE: u32 = 48_000;

// 48 kHz, 16-bit, stereo PCM.
const DEFAULT_STREAM_FORMAT: StreamFormat = StreamFormat((2 - 1) | (1 << 4));

static HDA_CARD: spin::Once<HdaCard> = spin::Once::new();

#[derive(Clone, Debug)]
pub struct OutputPath {
    pub codec: u8,
    pub pin: u8,
    pub dac: u8,
    pub stream_id: u8,
    /// Widget node IDs from the DAC to the pin, inclusive.
    pub nodes: Vec<u8>,
}

struct WidgetInfo {
    node_id: u8,
    caps: AudioWidgetCapabilities,
}

pub struct HdaCard {
    device: PCIDevice,

    mmio: MmioRegion,

    corb: spin::Mutex<Corb>,
    rirb: spin::Mutex<Rirb>,

    irq: u8,

    response_ready: AtomicBool,
    response: AtomicU32,
    command_lock: spin::Mutex<()>,

    output_paths: spin::Mutex<Vec<OutputPath>>,

    stream: spin::Mutex<OutputStream>,
    stream_completion: StreamCompletion,
    playback_busy: AtomicBool,

    volume: AtomicU16,
    sample_rate: AtomicU32,
}

impl HdaCard {
    pub fn probe() -> HdaResult<Self> {
        let dev =
            noct_pci::find_device_by_class_and_subclass(CLASS, SUBCLASS).ok_or(Error::NotFound)?;

        let hda_addr = dev.read_bar(0).ok_or(Error::NotFound)?.address;

        let irq = dev.read32(0x3C) & 0xff;

        dev.enable_bus_mastering();

        qemu_log!("Found HDA: {hda_addr:#x?}; IRQ: {irq:?}");

        let mmio = MmioRegion::map(hda_addr, 0x1000).inspect_err(|e| {
            qemu_log!("HDA probe error: {e:?}");
        })?;

        Self::reset(&mmio)?;

        qemu_log!("HDA RESET OKAY!");

        let (in_st, out_st) = {
            let data = mmio.read16(ControllerReg::GCAP.raw());

            (
                (data & gcap::INPUT_STREAMS_MASK) >> gcap::INPUT_STREAMS_SHIFT,
                (data & gcap::OUTPUT_STREAMS_MASK) >> gcap::OUTPUT_STREAMS_SHIFT,
            )
        };

        qemu_log!("Input streams count: {in_st}; Output streams count: {out_st}");

        mmio.write32(ControllerReg::INTCTL.raw(), 0);

        // Turn off DMA position transfer
        mmio.write32(ControllerReg::DPLBASE.raw(), 0);
        mmio.write32(ControllerReg::DPUBASE.raw(), 0);

        // Disable synchronization
        mmio.write32(ControllerReg::SSYNC.raw(), 0);

        // Stop CORB and RIRB
        mmio.write8(ControllerReg::CORBCTL.raw(), 0);
        mmio.write8(ControllerReg::RIRBCTL.raw(), 0);

        // Init CORB and RIRB.

        let corb = ring::Corb::new(&mmio)?;
        let rirb = ring::Rirb::new(&mmio)?;

        qemu_log!(
            "HDA: CORB: {} entries, WP: {}",
            corb.entry_count(),
            corb.write_pointer()
        );
        qemu_log!(
            "HDA: RIRB: {} entries, WP: {}, RP: {}",
            rirb.entry_count(),
            rirb.write_pointer(),
            rirb.read_pointer()
        );

        let rintcnt = mmio.read16(ControllerReg::RINTCNT.raw());
        mmio.write16(ControllerReg::RINTCNT.raw(), rintcnt | 1);

        mmio.write8(ControllerReg::CORBCTL.raw(), corbctl::RUN | corbctl::CMEIE);
        mmio.write8(
            ControllerReg::RIRBCTL.raw(),
            rirbctl::DMA_ENABLE | rirbctl::IRQ_ENABLE,
        );

        register_interrupt_handler(0x20u8.wrapping_add(irq as u8), irq_handler);

        mmio.write32(
            ControllerReg::INTCTL.raw(),
            int::GLOBAL_ENABLE
                | int::CONTROLLER_ENABLE
                | (1u32 << OUTPUT_STREAM_BASE_INDEX),
        );

        let stream = OutputStream::new(
            &mmio,
            OUTPUT_STREAM_BASE_INDEX,
            PLAYBACK_STREAM_ID,
            DEFAULT_STREAM_FORMAT,
            DEFAULT_SAMPLE_RATE,
        )?;

        let this = Self {
            device: dev,
            mmio,

            corb: spin::Mutex::new(corb),
            rirb: spin::Mutex::new(rirb),

            irq: irq as u8,

            response_ready: AtomicBool::new(false),
            response: AtomicU32::new(0),
            command_lock: spin::Mutex::new(()),

            output_paths: spin::Mutex::new(Vec::new()),

            stream: spin::Mutex::new(stream),
            stream_completion: StreamCompletion::new(),
            playback_busy: AtomicBool::new(false),

            volume: AtomicU16::new((100 << 8) | 100),
            sample_rate: AtomicU32::new(DEFAULT_SAMPLE_RATE),
        };

        Ok(this)
    }

    fn reset(mmio: &MmioRegion) -> HdaResult<()> {
        let gctl = ControllerReg::GCTL.raw();
        let start = uptime_millis();

        mmio.write32(gctl, mmio.read32(gctl) & !gctl::RESET);

        while (mmio.read32(gctl) & gctl::RESET) != 0 {
            if timed_out(start, RESET_TIMEOUT_MS) {
                return Err(Error::Timeout);
            }

            noct_sched::yield_now();
        }

        let start = uptime_millis();

        mmio.write32(gctl, mmio.read32(gctl) | gctl::RESET);

        while (mmio.read32(gctl) & gctl::RESET) == 0 {
            if timed_out(start, RESET_TIMEOUT_MS) {
                return Err(Error::Timeout);
            }

            noct_sched::yield_now();
        }

        Ok(())
    }

    pub fn send_verb(&self, verb: u32) -> HdaResult<u32> {
        let _command_guard = self.command_lock.lock();

        self.response_ready.store(false, Ordering::Release);

        let write_pointer = {
            let mut corb = self.corb.lock();
            corb.write_verb(verb)
        };

        self.mmio
            .write16(ControllerReg::CORBWP.raw(), write_pointer as u16);

        let start = uptime_millis();

        while !self.response_ready.load(Ordering::Acquire) {
            if timed_out(start, VERB_TIMEOUT_MS) {
                qemu_log!("HDA: verb {verb:#x} timed out");
                return Err(Error::Timeout);
            }

            noct_sched::yield_now();
        }

        let response = self.response.load(Ordering::Acquire);
        qemu_log!("VERB {verb:#x} got response {response:#x}");

        Ok(response)
    }

    fn find_afg(&self, codec_nr: u8) -> HdaResult<()> {
        // Get start NID and node count (NID = 0x00 is root).
        let result = self.send_verb(get_parameter(codec_nr, 0x00, Parameter::NodeCount))?;
        let children = ChildNodeList::from_response(result);

        qemu_log!(
            "Start NID: {}; Node count: {};",
            children.first_node,
            children.node_count
        );

        for node_id in children.nodes() {
            let fgt = self.send_verb(get_parameter(
                codec_nr,
                node_id,
                Parameter::FunctionType,
            ))?;

            if FunctionGroupType::from_raw(fgt).is_some_and(FunctionGroupType::is_audio) {
                self.init_afg(codec_nr, node_id)?;
            }
        }

        Ok(())
    }

    fn init_afg(&self, codec_nr: u8, node_id: u8) -> HdaResult<()> {
        self.send_verb(verb_12(codec_nr, node_id, Verb12::SetCodecReset, 0))?;
        self.send_verb(verb_12(codec_nr, node_id, Verb12::SetPowerState, 0))?;
        self.send_verb(verb_12(
            codec_nr,
            node_id,
            Verb12::SetUnsolicitedResponse,
            0,
        ))?;

        let sample_caps =
            self.send_verb(get_parameter(codec_nr, node_id, Parameter::PcmCapabilities))?;
        let stream_format_caps = self.send_verb(get_parameter(
            codec_nr,
            node_id,
            Parameter::StreamFormatCapabilities,
        ))?;
        let input_amp_caps = self.send_verb(get_parameter(
            codec_nr,
            node_id,
            Parameter::InputAmplifierCapabilities,
        ))?;
        let output_amp_caps = self.send_verb(get_parameter(
            codec_nr,
            node_id,
            Parameter::OutputAmplifierCapabilities,
        ))?;

        qemu_log!("hda_afg_node_sample_capabilities: {sample_caps:#x}");
        qemu_log!("hda_afg_node_stream_format_capabilities: {stream_format_caps:#x}");
        qemu_log!("hda_afg_node_input_amp_capabilities: {input_amp_caps:#x}");
        qemu_log!("hda_afg_node_output_amp_capabilities: {output_amp_caps:#x}");

        let nodes = self.send_verb(get_parameter(codec_nr, node_id, Parameter::NodeCount))?;
        let children = ChildNodeList::from_response(nodes);

        let mut widgets = Vec::with_capacity(children.node_count as usize);

        for sub_node_id in children.nodes() {
            let caps = AudioWidgetCapabilities(self.send_verb(get_parameter(
                codec_nr,
                sub_node_id,
                Parameter::AudioWidgetCapabilities,
            ))?);

            // If we can control power, enable the node.
            if (caps.raw() & AudioWidgetCapabilities::POWER_CONTROL) != 0 {
                self.send_verb(verb_12(
                    codec_nr,
                    sub_node_id,
                    Verb12::SetPowerState,
                    0,
                ))?;
            }

            if let Some(widget_type) = caps.widget_type_enum() {
                match widget_type {
                    WidgetType::AudioOutput => {
                        qemu_log!("Audio output: Codec {codec_nr}; Node ID: {sub_node_id};");
                    }
                    WidgetType::AudioInput => {
                        qemu_log!("Audio input: Codec {codec_nr}; Node ID: {sub_node_id};");
                    }
                    WidgetType::AudioMixer => {
                        qemu_log!("Audio mixer: Codec {codec_nr}; Node ID: {sub_node_id};");
                    }
                    WidgetType::AudioSelector => {
                        qemu_log!("Audio selector: Codec {codec_nr}; Node ID: {sub_node_id};");
                    }
                    WidgetType::PinComplex => {
                        qemu_log!("Pin Complex: Codec {codec_nr}; Node ID: {sub_node_id};");
                    }
                    _ => {}
                }
            }

            widgets.push(WidgetInfo {
                node_id: sub_node_id,
                caps,
            });
        }

        for widget in &widgets {
            if widget.caps.widget_type_enum() != Some(WidgetType::PinComplex) {
                continue;
            }

            let config = ConfigurationDefault(self.send_verb(verb_12(
                codec_nr,
                widget.node_id,
                Verb12::GetConfigurationDefault0,
                0,
            ))?);

            let device = config.device();
            if device != 0 && device != 1 {
                continue;
            }

            let mut visited = Vec::new();
            let Some(path) = self.trace_output_path(
                codec_nr,
                widget.node_id,
                &widgets,
                &mut visited,
            )?
            else {
                qemu_log!(
                    "HDA: Pin {} has no path to an audio output node",
                    widget.node_id
                );
                continue;
            };

            self.setup_output_path(codec_nr, &path)?;

            let dac = path[0];
            let pin = *path.last().unwrap();

            qemu_log!(
                "HDA: Output path: Codec {codec_nr}; Pin {pin} <- DAC {dac}; nodes: {path:?};"
            );

            self.output_paths.lock().push(OutputPath {
                codec: codec_nr,
                pin,
                dac,
                stream_id: PLAYBACK_STREAM_ID,
                nodes: path,
            });
        }

        Ok(())
    }

    fn connection_list(&self, codec_nr: u8, node_id: u8) -> HdaResult<Vec<u8>> {
        let response = self.send_verb(get_parameter(
            codec_nr,
            node_id,
            Parameter::ConnectionListLength,
        ))?;

        let length = (response & 0x7f) as usize;
        let long_form = (response & 0x80) != 0;

        if length == 0 {
            return Ok(Vec::new());
        }

        let entries_per_response = if long_form { 2 } else { 4 };
        let entry_mask = if long_form { 0xffff } else { 0xff };
        let mut connections = Vec::with_capacity(length);
        let mut offset = 0usize;

        while offset < length {
            let response = self.send_verb(verb_12(
                codec_nr,
                node_id,
                Verb12::GetConnectionListEntry,
                offset as u8,
            ))?;

            let count = (length - offset).min(entries_per_response);

            for i in 0..count {
                let shift = if long_form { i * 16 } else { i * 8 };
                let nid = ((response >> shift) & entry_mask) as u8;
                connections.push(nid);
            }

            offset += count;
        }

        Ok(connections)
    }

    fn trace_output_path(
        &self,
        codec_nr: u8,
        node_id: u8,
        widgets: &[WidgetInfo],
        visited: &mut Vec<u8>,
    ) -> HdaResult<Option<Vec<u8>>> {
        if visited.contains(&node_id) {
            return Ok(None);
        }

        let Some(widget) = widgets.iter().find(|widget| widget.node_id == node_id) else {
            return Ok(None);
        };

        let widget_type = widget.caps.widget_type_enum();

        if widget_type == Some(WidgetType::AudioOutput) {
            return Ok(Some(vec![node_id]));
        }

        visited.push(node_id);

        let connections = self.connection_list(codec_nr, node_id)?;

        for (index, &connection) in connections.iter().enumerate() {
            if visited.contains(&connection) {
                continue;
            }

            if let Some(mut path) =
                self.trace_output_path(codec_nr, connection, widgets, visited)?
            {
                if widget_type == Some(WidgetType::AudioSelector) {
                    self.send_verb(verb_12(
                        codec_nr,
                        node_id,
                        Verb12::SetConnectionSelect,
                        index as u8,
                    ))?;
                }

                path.push(node_id);
                visited.pop();

                return Ok(Some(path));
            }
        }

        visited.pop();
        Ok(None)
    }

    fn setup_output_path(&self, codec_nr: u8, path: &[u8]) -> HdaResult<()> {
        let (Some(&dac), Some(&pin)) = (path.first(), path.last()) else {
            return Ok(());
        };

        self.send_verb(verb_12(
            codec_nr,
            pin,
            Verb12::SetPinWidgetControl,
            pin_control::OUTPUT_ENABLE,
        ))?;

        self.send_verb(verb_4(
            codec_nr,
            dac,
            Verb4::SetConverterFormat,
            DEFAULT_STREAM_FORMAT.raw(),
        ))?;

        self.send_verb(verb_12(
            codec_nr,
            dac,
            Verb12::SetConverterStream,
            ConverterStreamChannel::new(PLAYBACK_STREAM_ID, 0).0,
        ))?;

        Ok(())
    }

    fn handle_interrupt(&self) {
        let interrupt_status = self.mmio.read32(ControllerReg::INTSTS.raw());

        if (interrupt_status & int::GLOBAL_ENABLE) == 0 {
            return;
        }

        if (interrupt_status & int::CONTROLLER_ENABLE) != 0 {
            let rirb_status = self.mmio.read8(ControllerReg::RIRBSTS.raw());

            self.mmio
                .write8(ControllerReg::RIRBSTS.raw(), rirb_status & rirbsts::MASK);

            if (rirb_status & rirbsts::IRQ) != 0 {
                let rirb_wp =
                    (self.mmio.read16(ControllerReg::RIRBWP.raw()) & rirbwp::POINTER_MASK) as usize;

                let mut rirb = self.rirb.lock();

                while let Some(response) = rirb.read_response(rirb_wp) {
                    self.response.store(response, Ordering::Relaxed);
                    self.response_ready.store(true, Ordering::Release);
                }
            }
        }

        if (interrupt_status & (1u32 << OUTPUT_STREAM_BASE_INDEX)) != 0 {
            let status_offset = StreamReg::STS.offset(OUTPUT_STREAM_BASE_INDEX);
            let status = self.mmio.read8(status_offset);

            self.mmio.write8(status_offset, status & sd_sts::INT_MASK);
            self.stream_completion.complete(status);
        }
    }
}

extern "C" fn irq_handler(_regs: &mut CPURegisters) {
    if let Some(card) = HDA_CARD.get() {
        card.handle_interrupt();
    }
}

pub fn init() -> Result<(), Error> {
    let card = HdaCard::probe()?;
    let card = HDA_CARD.call_once(|| card);

    let codec_bitmap = card.mmio.read16(ControllerReg::STATESTS.raw()) & statests::CODEC_MASK;

    for codec_nr in 0..MAX_CODECS {
        if (codec_bitmap & (1 << codec_nr)) == 0 {
            continue;
        }

        qemu_log!("Codec: #{codec_nr} available!");

        card.find_afg(codec_nr as u8)?;
    }

    let output_count = card.output_paths.lock().len();
    qemu_log!("Found {output_count} suitable output paths.");

    if output_count == 0 {
        qemu_log!("Intel HDA: no output paths; not registering audio device");
        return Ok(());
    }

    let id = device::register(card);
    qemu_log!("Intel HDA initialized successfully (audio device #{id})");

    Ok(())
}

#[inline]
fn timed_out(start: u128, timeout_ms: u128) -> bool {
    uptime_millis().saturating_sub(start) > timeout_ms
}
