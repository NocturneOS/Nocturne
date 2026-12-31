#[repr(u8)]
pub enum Verb4 {
    GetAmplifierGainMute = 0xB,
    SetAmplifierGainMute = 0x3,

    GetConverterFormat = 0xA,
    SetConverterFormat = 0x2,
}

#[repr(u16)]
pub enum Verb12 {
    SetConnectionSelect = 0x701,
    SetConverterStream = 0x706,
    SetPinWidgetControl = 0x707,
    SetUnsolicitedResponse = 0x708,

    SetConfigurationDefault0 = 0x71C,
    SetConfigurationDefault1 = 0x71D,
    SetConfigurationDefault2 = 0x71E,
    SetConfigurationDefault3 = 0x71F,

    GetParameter = 0xF00,
    GetConnectionSelect = 0xF01,
    GetConnectionListEntry = 0xF02,
    GetConverterStream = 0xF06,
    GetPinWidgetControl = 0xF07,
    GetUnsolicitedResponse = 0xF08,
    GetPinSense = 0xF09,

    GetConfigurationDefault0 = 0xF1C,
    GetConfigurationDefault1 = 0xF1D,
    GetConfigurationDefault2 = 0xF1E,
    GetConfigurationDefault3 = 0xF1F,
}

pub fn verb_4(codec: u8, node: u8, verb: Verb4, payload: u8) -> u32 {
    let codec = codec as u32;
    let node = node as u32;
    let verb = verb as u32;
    let payload = payload as u32;

    ((codec & 0x0F) << 28) | ((node & 0xFF) << 20) | ((verb & 0xFF) << 16) | payload
}

pub fn verb_12(codec: u8, node: u8, verb: Verb12, payload: u8) -> u32 {
    let codec = codec as u32;
    let node = node as u32;
    let verb = verb as u32;
    let payload = payload as u32;

    ((codec & 0x0F) << 28) | ((node & 0xFF) << 20) | ((verb & 0xFF) << 8) | payload

}
