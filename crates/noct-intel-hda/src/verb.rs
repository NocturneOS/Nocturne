#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verb4 {
    GetAmplifierGainMute = 0x0B,
    SetAmplifierGainMute = 0x03,

    GetConverterFormat = 0x0A,
    SetConverterFormat = 0x02,
}

#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verb12 {
    // GET verbs.
    GetStreamFormat = 0x0A00,
    GetAmplifierGainMute = 0x0B00,
    GetProcessingCoefficient = 0x0C00,
    GetCoefficientIndex = 0x0D00,
    GetParameter = 0x0F00,
    GetConnectionSelect = 0x0F01,
    GetConnectionListEntry = 0x0F02,
    GetProcessingState = 0x0F03,
    GetSdiSelect = 0x0F04,
    GetPowerState = 0x0F05,
    GetConverterStream = 0x0F06,
    GetPinWidgetControl = 0x0F07,
    GetUnsolicitedResponse = 0x0F08,
    GetPinSense = 0x0F09,
    GetBeepControl = 0x0F0A,
    GetEapdBtlEnable = 0x0F0C,
    GetConfigurationDefault0 = 0x0F1C,
    GetConfigurationDefault1 = 0x0F1D,
    GetConfigurationDefault2 = 0x0F1E,
    GetConfigurationDefault3 = 0x0F1F,
    GetSubsystemId = 0x0F20,

    // SET verbs.
    SetStreamFormat = 0x0200,
    SetAmplifierGainMute = 0x0300,
    SetProcessingCoefficient = 0x0400,
    SetCoefficientIndex = 0x0500,
    SetConnectionSelect = 0x0701,
    SetProcessingState = 0x0703,
    SetSdiSelect = 0x0704,
    SetPowerState = 0x0705,
    SetConverterStream = 0x0706,
    SetPinWidgetControl = 0x0707,
    SetUnsolicitedResponse = 0x0708,
    SetPinSense = 0x0709,
    SetBeepControl = 0x070A,
    SetEapdBtlEnable = 0x070C,
    SetVolumeKnobControl = 0x070F,
    SetConfigurationDefault0 = 0x071C,
    SetConfigurationDefault1 = 0x071D,
    SetConfigurationDefault2 = 0x071E,
    SetConfigurationDefault3 = 0x071F,
    SetEapd = 0x0788,
    SetCodecReset = 0x07FF,
}

/// Parameters accepted by `GetParameter` (verb 0xF00).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parameter {
    VendorId = 0x00,
    SubsystemId = 0x01,
    RevisionId = 0x02,
    NodeCount = 0x04,
    FunctionType = 0x05,
    AudioFunctionGroupCapabilities = 0x08,
    AudioWidgetCapabilities = 0x09,
    PcmCapabilities = 0x0A,
    StreamFormatCapabilities = 0x0B,
    PinCapabilities = 0x0C,
    InputAmplifierCapabilities = 0x0D,
    ConnectionListLength = 0x0E,
    PowerState = 0x0F,
    ProcessingCapabilities = 0x10,
    GpioCapabilities = 0x11,
    OutputAmplifierCapabilities = 0x12,
    VolumeKnobCapabilities = 0x13,
    DeviceListLength = 0x15,
    HdmiLpcmCapabilities = 0x20,
}

/// Encode a 4-bit-verb command with a 16-bit payload.
pub fn verb_4(codec: u8, node: u8, verb: Verb4, payload: u16) -> u32 {
    let codec = codec as u32;
    let node = node as u32;
    let verb = verb as u32;
    let payload = payload as u32;

    ((codec & 0x0F) << 28)
        | ((node & 0xFF) << 20)
        | ((verb & 0x0F) << 16)
        | (payload & 0xFFFF)
}

/// Encode a 12-bit-verb command with an 8-bit payload.
pub fn verb_12(codec: u8, node: u8, verb: Verb12, payload: u8) -> u32 {
    let codec = codec as u32;
    let node = node as u32;
    let verb = verb as u32;
    let payload = payload as u32;

    ((codec & 0x0F) << 28)
        | ((node & 0xFF) << 20)
        | ((verb & 0x0FFF) << 8)
        | (payload & 0x00FF)
}

/// Encode a `GetParameter` (0xF00) command for the given parameter ID.
pub fn get_parameter(codec: u8, node: u8, parameter: Parameter) -> u32 {
    verb_12(codec, node, Verb12::GetParameter, parameter as u8)
}
