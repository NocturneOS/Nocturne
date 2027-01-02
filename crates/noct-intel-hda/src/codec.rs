pub const MAX_CODECS: usize = 16;

// Nodes per one codec.
pub const MAX_NODES: usize = 256;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FunctionGroupType {
    Audio = 0x01,
    Modem = 0x02,
}

impl FunctionGroupType {
    pub const MASK: u8 = 0x7F;

    pub fn from_raw(raw: u32) -> Option<Self> {
        match (raw as u8) & Self::MASK {
            0x01 => Some(Self::Audio),
            0x02 => Some(Self::Modem),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn is_audio(self) -> bool {
        self as u8 == Self::Audio as u8
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WidgetType {
    AudioOutput = 0x0,
    AudioInput = 0x1,
    AudioMixer = 0x2,
    AudioSelector = 0x3,
    PinComplex = 0x4,
    Power = 0x5,
    VolumeKnob = 0x6,
    Beep = 0x7,
    Vendor = 0xF,
}

impl WidgetType {
    pub const MASK: u8 = 0x0F;

    pub fn from_raw(value: u8) -> Option<Self> {
        match value & Self::MASK {
            0x0 => Some(Self::AudioOutput),
            0x1 => Some(Self::AudioInput),
            0x2 => Some(Self::AudioMixer),
            0x3 => Some(Self::AudioSelector),
            0x4 => Some(Self::PinComplex),
            0x5 => Some(Self::Power),
            0x6 => Some(Self::VolumeKnob),
            0x7 => Some(Self::Beep),
            0xF => Some(Self::Vendor),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::AudioOutput => "Output",
            Self::AudioInput => "Input",
            Self::AudioMixer => "Mixer",
            Self::AudioSelector => "Selector",
            Self::PinComplex => "Complex",
            Self::Power => "Power",
            Self::VolumeKnob => "Volume Knob",
            Self::Beep => "Beep",
            Self::Vendor => "Vendor",
        }
    }
}

/// Codec vendor/device information returned by the root node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodecInfo {
    pub address: u8,
    pub vendor_id: u16,
    pub device_id: u16,
}

impl CodecInfo {
    pub fn from_response(address: u8, response: u32) -> Self {
        Self {
            address,
            vendor_id: ((response >> 16) & 0xFFFF) as u16,
            device_id: (response & 0xFFFF) as u16,
        }
    }
}

/// Child node list returned by parameter 0x04.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChildNodeList {
    pub first_node: u8,
    pub node_count: u8,
}

impl ChildNodeList {
    pub fn from_response(response: u32) -> Self {
        Self {
            first_node: ((response >> 16) & 0xFF) as u8,
            node_count: (response & 0xFF) as u8,
        }
    }

    pub const fn end(self) -> u8 {
        self.first_node.saturating_add(self.node_count)
    }

    pub const fn nodes(self) -> core::ops::Range<u8> {
        self.first_node..self.end()
    }
}

/// Pin configuration default values (verb 0xF1C).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigurationDefault(pub u32);

impl ConfigurationDefault {
    pub const SEQUENCE_MASK: u32 = 0x00F;
    pub const ASSOCIATION_SHIFT: u32 = 4;
    pub const ASSOCIATION_MASK: u32 = 0x0F;
    pub const MISC_SHIFT: u32 = 8;
    pub const MISC_MASK: u32 = 0x0F;
    pub const COLOR_SHIFT: u32 = 12;
    pub const COLOR_MASK: u32 = 0x0F;
    pub const CONNECTION_TYPE_SHIFT: u32 = 16;
    pub const CONNECTION_TYPE_MASK: u32 = 0x0F;
    pub const DEVICE_SHIFT: u32 = 20;
    pub const DEVICE_MASK: u32 = 0x0F;
    pub const LOCATION_SHIFT: u32 = 24;
    pub const LOCATION_MASK: u32 = 0x3F;
    pub const PORT_CONNECTIVITY_SHIFT: u32 = 30;
    pub const PORT_CONNECTIVITY_MASK: u32 = 0x03;

    pub const fn raw(self) -> u32 {
        self.0
    }

    pub const fn device(self) -> u8 {
        ((self.0 >> Self::DEVICE_SHIFT) & Self::DEVICE_MASK) as u8
    }

    pub fn jack_device(self) -> Option<JackDevice> {
        JackDevice::from_raw(self.device())
    }
}

/// Pin device types encoded in the configuration default `device` field.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JackDevice {
    LineOut = 0x0,
    Speaker = 0x1,
    HeadphoneOut = 0x2,
    Cd = 0x3,
    SpdifOut = 0x4,
    DigitalOtherOut = 0x5,
    ModemLineSide = 0x6,
    ModemHandsetSide = 0x7,
    LineIn = 0x8,
    Aux = 0x9,
    MicIn = 0xA,
    Telephony = 0xB,
    SpdifIn = 0xC,
    DigitalOtherIn = 0xD,
    Other = 0xF,
}

impl JackDevice {
    pub fn from_raw(value: u8) -> Option<Self> {
        match value & 0x0F {
            0x0 => Some(Self::LineOut),
            0x1 => Some(Self::Speaker),
            0x2 => Some(Self::HeadphoneOut),
            0x3 => Some(Self::Cd),
            0x4 => Some(Self::SpdifOut),
            0x5 => Some(Self::DigitalOtherOut),
            0x6 => Some(Self::ModemLineSide),
            0x7 => Some(Self::ModemHandsetSide),
            0x8 => Some(Self::LineIn),
            0x9 => Some(Self::Aux),
            0xA => Some(Self::MicIn),
            0xB => Some(Self::Telephony),
            0xC => Some(Self::SpdifIn),
            0xD => Some(Self::DigitalOtherIn),
            0xF => Some(Self::Other),
            _ => None,
        }
    }
}

/// Audio Function Group capabilities (parameter 0x08).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioFunctionGroupCapabilities(pub u32);

impl AudioFunctionGroupCapabilities {
    pub const OUTPUT_DELAY_MASK: u32 = 0xF;
    pub const INPUT_DELAY_SHIFT: u32 = 8;
    pub const INPUT_DELAY_MASK: u32 = 0xF;
    pub const BEEP_GENERATOR: u32 = 1 << 16;

    pub const fn output_delay(self) -> u8 {
        (self.0 & Self::OUTPUT_DELAY_MASK) as u8
    }

    pub const fn input_delay(self) -> u8 {
        ((self.0 >> Self::INPUT_DELAY_SHIFT) & Self::INPUT_DELAY_MASK) as u8
    }

    pub const fn has_beep_generator(self) -> bool {
        (self.0 & Self::BEEP_GENERATOR) != 0
    }
}

/// Audio widget capabilities (parameter 0x09).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioWidgetCapabilities(pub u32);

impl AudioWidgetCapabilities {
    pub const STEREO: u32 = 1 << 0;
    pub const INPUT_AMP: u32 = 1 << 1;
    pub const OUTPUT_AMP: u32 = 1 << 2;
    pub const AMP_OVERRIDE: u32 = 1 << 3;
    pub const FORMAT_OVERRIDE: u32 = 1 << 4;
    pub const STRIPE: u32 = 1 << 5;
    pub const PROC_WIDGET: u32 = 1 << 6;
    pub const UNSOLICITED_CAPABLE: u32 = 1 << 7;
    pub const CONNECTION_LIST: u32 = 1 << 8;
    pub const DIGITAL: u32 = 1 << 9;
    pub const POWER_CONTROL: u32 = 1 << 10;
    pub const LR_SWAP: u32 = 1 << 11;
    pub const CONTENT_PROTECTION: u32 = 1 << 12;
    pub const CHANNEL_COUNT_EXT_SHIFT: u32 = 13;
    pub const CHANNEL_COUNT_EXT_MASK: u32 = 0x7;
    pub const DELAY_SHIFT: u32 = 16;
    pub const DELAY_MASK: u32 = 0xF;
    pub const TYPE_SHIFT: u32 = 20;
    pub const TYPE_MASK: u32 = 0xF;

    pub const fn raw(self) -> u32 {
        self.0
    }

    pub const fn widget_type(self) -> u8 {
        ((self.0 >> Self::TYPE_SHIFT) & Self::TYPE_MASK) as u8
    }

    pub fn widget_type_enum(self) -> Option<WidgetType> {
        WidgetType::from_raw(self.widget_type())
    }

    pub const fn is_stereo(self) -> bool {
        (self.0 & Self::STEREO) != 0
    }

    pub const fn has_input_amp(self) -> bool {
        (self.0 & Self::INPUT_AMP) != 0
    }

    pub const fn has_output_amp(self) -> bool {
        (self.0 & Self::OUTPUT_AMP) != 0
    }

    pub const fn has_connection_list(self) -> bool {
        (self.0 & Self::CONNECTION_LIST) != 0
    }

    pub const fn is_digital(self) -> bool {
        (self.0 & Self::DIGITAL) != 0
    }

    pub const fn delay(self) -> u8 {
        ((self.0 >> Self::DELAY_SHIFT) & Self::DELAY_MASK) as u8
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamFormatCapabilities(pub u32);

impl StreamFormatCapabilities {
    pub const PCM: u32 = 1 << 0;
    pub const FLOAT32: u32 = 1 << 1;
    pub const AC3: u32 = 1 << 2;

    pub const fn supports_pcm(self) -> bool {
        (self.0 & Self::PCM) != 0
    }

    pub const fn supports_float32(self) -> bool {
        (self.0 & Self::FLOAT32) != 0
    }

    pub const fn supports_ac3(self) -> bool {
        (self.0 & Self::AC3) != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmpCapabilities(pub u32);

impl AmpCapabilities {
    pub const OFFSET_MASK: u32 = 0x7F;
    pub const NUM_STEPS_SHIFT: u32 = 8;
    pub const NUM_STEPS_MASK: u32 = 0x7F;
    pub const STEP_SIZE_SHIFT: u32 = 16;
    pub const STEP_SIZE_MASK: u32 = 0x7F;
    pub const MUTE: u32 = 1 << 31;

    pub const fn offset(self) -> u8 {
        (self.0 & Self::OFFSET_MASK) as u8
    }

    pub const fn num_steps(self) -> u8 {
        ((self.0 >> Self::NUM_STEPS_SHIFT) & Self::NUM_STEPS_MASK) as u8
    }

    pub const fn step_size(self) -> u8 {
        ((self.0 >> Self::STEP_SIZE_SHIFT) & Self::STEP_SIZE_MASK) as u8
    }

    pub const fn has_mute(self) -> bool {
        (self.0 & Self::MUTE) != 0
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinCapabilities(pub u32);

impl PinCapabilities {
    pub const IMPEDANCE_SENSE: u32 = 1 << 0;
    pub const TRIGGER_REQUIRED: u32 = 1 << 1;
    pub const PRESENCE_DETECT: u32 = 1 << 2;
    pub const HEADPHONE_DRIVE: u32 = 1 << 3;
    pub const OUTPUT: u32 = 1 << 4;
    pub const INPUT: u32 = 1 << 5;
    pub const BALANCED: u32 = 1 << 6;
    pub const HDMI: u32 = 1 << 7;
    pub const EAPD: u32 = 1 << 16;
    pub const DISPLAYPORT: u32 = 1 << 24;
    pub const HBR: u32 = 1 << 27;

    pub const fn is_output(self) -> bool {
        (self.0 & Self::OUTPUT) != 0
    }

    pub const fn is_input(self) -> bool {
        (self.0 & Self::INPUT) != 0
    }

    pub const fn has_presence_detect(self) -> bool {
        (self.0 & Self::PRESENCE_DETECT) != 0
    }

    pub const fn is_hdmi(self) -> bool {
        (self.0 & Self::HDMI) != 0
    }

    pub const fn is_displayport(self) -> bool {
        (self.0 & Self::DISPLAYPORT) != 0
    }
}

/// Pin widget control payload bits.
pub mod pin_control {
    pub const VREF_MASK: u8 = 0x07;
    pub const VREF_HIZ: u8 = 0;
    pub const VREF_50: u8 = 1;
    pub const VREF_GROUND: u8 = 2;
    pub const VREF_80: u8 = 4;
    pub const VREF_100: u8 = 5;

    pub const INPUT_ENABLE: u8 = 1 << 5;
    pub const OUTPUT_ENABLE: u8 = 1 << 6;
    pub const HEADPHONE_ENABLE: u8 = 1 << 7;

    pub const EPT_MASK: u8 = 0x03;
    pub const EPT_NATIVE: u8 = 0;
    pub const EPT_HBR: u8 = 3;
}

pub mod amp {
    pub const MUTE: u16 = 1 << 7;
    pub const GAIN_MASK: u16 = 0x7F;

    pub const GET_INDEX_MASK: u16 = 0x0F;
    pub const GET_LEFT: u16 = 1 << 13;
    pub const GET_RIGHT: u16 = 0;
    pub const GET_OUTPUT: u16 = 1 << 15;
    pub const GET_INPUT: u16 = 0;

    pub const SET_INDEX_SHIFT: u16 = 8;
    pub const SET_INDEX_MASK: u16 = 0x0F << SET_INDEX_SHIFT;
    pub const SET_RIGHT: u16 = 1 << 12;
    pub const SET_LEFT: u16 = 1 << 13;
    pub const SET_INPUT: u16 = 1 << 14;
    pub const SET_OUTPUT: u16 = 1 << 15;
}

#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SampleBits {
    Bits8 = 0,
    Bits16 = 1,
    Bits20 = 2,
    Bits24 = 3,
    Bits32 = 4,
}

impl SampleBits {
    pub fn from_field(value: u16) -> Option<Self> {
        match value & 0x07 {
            0 => Some(Self::Bits8),
            1 => Some(Self::Bits16),
            2 => Some(Self::Bits20),
            3 => Some(Self::Bits24),
            4 => Some(Self::Bits32),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct StreamFormat(pub u16);

impl StreamFormat {
    pub const CHANNELS_MASK: u16 = 0x0F;
    pub const BITS_SHIFT: u16 = 4;
    pub const BITS_MASK: u16 = 0x07 << Self::BITS_SHIFT;
    pub const DIV_SHIFT: u16 = 8;
    pub const DIV_MASK: u16 = 0x07 << Self::DIV_SHIFT;
    pub const MULT_SHIFT: u16 = 11;
    pub const MULT_MASK: u16 = 0x07 << Self::MULT_SHIFT;
    pub const BASE_44K: u16 = 1 << 14;
    pub const NON_PCM: u16 = 1 << 15;

    pub const fn raw(self) -> u16 {
        self.0
    }

    /// Number of channels, 1..=16.
    pub const fn channels(self) -> u8 {
        ((self.0 & Self::CHANNELS_MASK) + 1) as u8
    }

    /// Encode channel count (1..=16), saturating to the 4-bit field.
    pub const fn set_channels(self, channels: u8) -> Self {
        let encoded = if channels == 0 {
            0
        } else if channels > 16 {
            15
        } else {
            (channels - 1) as u16
        };

        Self((self.0 & !Self::CHANNELS_MASK) | encoded)
    }

    pub const fn bits_field(self) -> u16 {
        (self.0 & Self::BITS_MASK) >> Self::BITS_SHIFT
    }

    pub fn sample_bits(self) -> Option<SampleBits> {
        SampleBits::from_field(self.bits_field())
    }

    pub const fn div_field(self) -> u16 {
        (self.0 & Self::DIV_MASK) >> Self::DIV_SHIFT
    }

    pub const fn mult_field(self) -> u16 {
        (self.0 & Self::MULT_MASK) >> Self::MULT_SHIFT
    }

    pub const fn uses_44k_base(self) -> bool {
        (self.0 & Self::BASE_44K) != 0
    }

    pub const fn is_non_pcm(self) -> bool {
        (self.0 & Self::NON_PCM) != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct ConverterStreamChannel(pub u8);

impl ConverterStreamChannel {
    pub const STREAM_SHIFT: u8 = 4;
    pub const STREAM_MASK: u8 = 0x0F;
    pub const CHANNEL_MASK: u8 = 0x0F;

    pub const fn new(stream_id: u8, channel: u8) -> Self {
        Self(((stream_id & Self::STREAM_MASK) << Self::STREAM_SHIFT) | (channel & Self::CHANNEL_MASK))
    }

    pub const fn stream_id(self) -> u8 {
        (self.0 >> Self::STREAM_SHIFT) & Self::STREAM_MASK
    }

    pub const fn channel(self) -> u8 {
        self.0 & Self::CHANNEL_MASK
    }
}
