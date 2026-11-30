#![no_std]

pub trait NetworkCard {
    fn name(&self) -> &str;
    fn ipv4_addr(&self) -> Option<[u8; 4]>;
    fn ipv6_addr(&self) -> Option<[u16; 8]>;
    fn mac_addr(&self) -> [u8; 6];

    fn send_packet(&self, raw_data: &[u8]) -> Result<(), ()>;
}
