pub enum FisType {
	RegHostToDevice	= 0x27,	// Register FIS - host to device
	RegDeviceToHost	= 0x34,	// Register FIS - device to host
	DmaActivate		= 0x39,	// DMA activate FIS - device to host
	DmaSetup		= 0x41,	// DMA setup FIS - bidirectional
	Data			= 0x46,	// Data FIS - bidirectional
	Bist			= 0x58,	// BIST activate FIS - bidirectional
	PioSetup		= 0x5F,	// PIO setup FIS - device to host
	DevBits			= 0xA1,	// Set device bits FIS - device to host
}