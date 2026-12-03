//! The UEFI 2.10 tables and protocols the loader uses, declared by hand. Table slots the loader
//! never calls are `usize` placeholders so the layouts still match.
#![allow(dead_code, missing_debug_implementations, clippy::struct_field_names)]

use core::ffi::c_void;

pub type Handle = *mut c_void;
pub type Event = *mut c_void;
pub type Status = usize;

pub const SUCCESS: Status = 0;
const ERR: usize = 1 << (usize::BITS - 1);
pub const LOAD_ERROR: Status = ERR | 0x01;
pub const INVALID_PARAMETER: Status = ERR | 0x02;
pub const NOT_STARTED: Status = ERR | 0x13;
pub const UNSUPPORTED: Status = ERR | 0x03;
pub const BUFFER_TOO_SMALL: Status = ERR | 0x05;
pub const NOT_READY: Status = ERR | 0x06;
pub const DEVICE_ERROR: Status = ERR | 0x07;
pub const OUT_OF_RESOURCES: Status = ERR | 0x09;
pub const NOT_FOUND: Status = ERR | 0x0e;
pub const ACCESS_DENIED: Status = ERR | 0x0f;
pub const NO_MAPPING: Status = ERR | 0x11;
pub const TIMEOUT: Status = ERR | 0x12;
pub const ABORTED: Status = ERR | 0x15;
pub const SECURITY_VIOLATION: Status = ERR | 0x1a;
pub const HTTP_ERROR: Status = ERR | 0x23;
pub const NO_MEDIA: Status = ERR | 0x0c;
pub const ICMP_ERROR: Status = ERR | 0x16;
// Section 28.1.8 names the four unreachable statuses without values; these are EDK II's.
pub const NETWORK_UNREACHABLE: Status = ERR | 0x64;
pub const HOST_UNREACHABLE: Status = ERR | 0x65;
pub const PROTOCOL_UNREACHABLE: Status = ERR | 0x66;
pub const PORT_UNREACHABLE: Status = ERR | 0x67;
// Section 28.1.10, `EFIERR(104)` to `EFIERR(106)`.
pub const CONNECTION_FIN: Status = ERR | 0x68;
pub const CONNECTION_RESET: Status = ERR | 0x69;
pub const CONNECTION_REFUSED: Status = ERR | 0x6a;

pub fn is_error(s: Status) -> bool {
    s & ERR != 0
}

/// A status as its UEFI name where the loader knows it, else its number.
pub fn status_name(s: Status) -> &'static str {
    match s {
        SUCCESS => "success",
        LOAD_ERROR => "load-error",
        INVALID_PARAMETER => "invalid-parameter",
        UNSUPPORTED => "unsupported",
        BUFFER_TOO_SMALL => "buffer-too-small",
        NOT_READY => "not-ready",
        DEVICE_ERROR => "device-error",
        OUT_OF_RESOURCES => "out-of-resources",
        NOT_FOUND => "not-found",
        ACCESS_DENIED => "access-denied",
        NO_MAPPING => "no-mapping",
        TIMEOUT => "timeout",
        ABORTED => "aborted",
        SECURITY_VIOLATION => "security-violation",
        HTTP_ERROR => "http-error",
        NO_MEDIA => "no-media",
        ICMP_ERROR => "icmp-error",
        NETWORK_UNREACHABLE => "network-unreachable",
        HOST_UNREACHABLE => "host-unreachable",
        PROTOCOL_UNREACHABLE => "protocol-unreachable",
        PORT_UNREACHABLE => "port-unreachable",
        CONNECTION_FIN => "connection-fin",
        CONNECTION_RESET => "connection-reset",
        CONNECTION_REFUSED => "connection-refused",
        _ => "other",
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Guid(pub u32, pub u16, pub u16, pub [u8; 8]);

pub const LOADED_IMAGE: Guid = Guid(
    0x5b1b_31a1,
    0x9562,
    0x11d2,
    [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
pub const DEVICE_PATH: Guid = Guid(
    0x0957_6e91,
    0x6d3f,
    0x11d2,
    [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
pub const SIMPLE_NETWORK: Guid = Guid(
    0xa198_32b9,
    0xac25,
    0x11d3,
    [0x9a, 0x2d, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);
pub const PXE_BASE_CODE: Guid = Guid(
    0x03c4_e603,
    0xac28,
    0x11d3,
    [0x9a, 0x2d, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);
pub const HTTP_SERVICE_BINDING: Guid = Guid(
    0xbdc8_e6af,
    0xd9bc,
    0x4379,
    [0xa7, 0x2a, 0xe0, 0xc4, 0xe7, 0x5d, 0xae, 0x1c],
);
pub const HTTP: Guid = Guid(
    0x7a59_b29b,
    0x910b,
    0x4171,
    [0x82, 0x42, 0xa8, 0x5a, 0x0d, 0xf2, 0x5b, 0x5b],
);
pub const TCP4_SERVICE_BINDING: Guid = Guid(
    0x0072_0665,
    0x67eb,
    0x4a99,
    [0xba, 0xf7, 0xd3, 0xc3, 0x3a, 0x1c, 0x7c, 0xc9],
);
pub const TCP4: Guid = Guid(
    0x6553_0bc7,
    0xa359,
    0x410f,
    [0xb0, 0x10, 0x5a, 0xad, 0xc7, 0xec, 0x2b, 0x62],
);
pub const GRAPHICS_OUTPUT: Guid = Guid(
    0x9042_a9de,
    0x23dc,
    0x4a38,
    [0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a],
);
pub const HII_FONT: Guid = Guid(
    0xe9ca_4775,
    0x8657,
    0x47fc,
    [0x97, 0xe7, 0x7e, 0xd6, 0x5a, 0x08, 0x43, 0x24],
);
pub const SIMPLE_FILE_SYSTEM: Guid = Guid(
    0x964e_5b22,
    0x6459,
    0x11d2,
    [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
pub const GLOBAL_VARIABLE: Guid = Guid(
    0x8be4_df61,
    0x93ca,
    0x11d2,
    [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c],
);
pub const SMBIOS_TABLE: Guid = Guid(
    0xeb9d_2d31,
    0x2d88,
    0x11d3,
    [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);
pub const SMBIOS3_TABLE: Guid = Guid(
    0xf2fd_1544,
    0x9794,
    0x4a2c,
    [0x99, 0x2e, 0xe5, 0xbb, 0xcf, 0x20, 0xe3, 0x94],
);
pub const TCG2: Guid = Guid(
    0x607f_766c,
    0x7455,
    0x42be,
    [0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f],
);

#[repr(C)]
pub struct TableHeader {
    pub signature: u64,
    pub revision: u32,
    pub header_size: u32,
    pub crc32: u32,
    pub reserved: u32,
}

#[repr(C)]
pub struct ConfigurationTable {
    pub guid: Guid,
    pub table: *const c_void,
}

#[repr(C)]
pub struct SystemTable {
    pub hdr: TableHeader,
    pub firmware_vendor: *const u16,
    pub firmware_revision: u32,
    pub console_in_handle: Handle,
    pub con_in: *mut TextInput,
    pub console_out_handle: Handle,
    pub con_out: *mut TextOutput,
    pub standard_error_handle: Handle,
    pub std_err: *mut TextOutput,
    pub runtime_services: *mut RuntimeServices,
    pub boot_services: *mut BootServices,
    pub number_of_table_entries: usize,
    pub configuration_table: *const ConfigurationTable,
}

pub type NotifyFn = unsafe extern "efiapi" fn(Event, *mut c_void);

pub const EVT_TIMER: u32 = 0x8000_0000;
pub const EVT_NOTIFY_SIGNAL: u32 = 0x200;
pub const TPL_CALLBACK: usize = 8;
pub const TIMER_CANCEL: u32 = 0;
pub const TIMER_PERIODIC: u32 = 1;
pub const TIMER_RELATIVE: u32 = 2;
pub const LOADER_DATA: u32 = 2;
pub const BY_PROTOCOL: u32 = 2;
pub const OPEN_BY_DRIVER: u32 = 0x10;

#[repr(C)]
pub struct BootServices {
    pub hdr: TableHeader,
    raise_tpl: usize,
    restore_tpl: usize,
    allocate_pages: usize,
    free_pages: usize,
    get_memory_map: usize,
    pub allocate_pool: unsafe extern "efiapi" fn(u32, usize, *mut *mut c_void) -> Status,
    pub free_pool: unsafe extern "efiapi" fn(*mut c_void) -> Status,
    pub create_event:
        unsafe extern "efiapi" fn(u32, usize, Option<NotifyFn>, *mut c_void, *mut Event) -> Status,
    pub set_timer: unsafe extern "efiapi" fn(Event, u32, u64) -> Status,
    pub wait_for_event: unsafe extern "efiapi" fn(usize, *const Event, *mut usize) -> Status,
    pub signal_event: unsafe extern "efiapi" fn(Event) -> Status,
    pub close_event: unsafe extern "efiapi" fn(Event) -> Status,
    pub check_event: unsafe extern "efiapi" fn(Event) -> Status,
    install_protocol_interface: usize,
    reinstall_protocol_interface: usize,
    uninstall_protocol_interface: usize,
    pub handle_protocol: unsafe extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> Status,
    reserved: usize,
    register_protocol_notify: usize,
    locate_handle: usize,
    pub locate_device_path:
        unsafe extern "efiapi" fn(*const Guid, *mut *const u8, *mut Handle) -> Status,
    install_configuration_table: usize,
    pub load_image: unsafe extern "efiapi" fn(
        bool,
        Handle,
        *const u8,
        *const c_void,
        usize,
        *mut Handle,
    ) -> Status,
    pub start_image: unsafe extern "efiapi" fn(Handle, *mut usize, *mut *mut u16) -> Status,
    pub exit: unsafe extern "efiapi" fn(Handle, Status, usize, *const u16) -> Status,
    pub unload_image: unsafe extern "efiapi" fn(Handle) -> Status,
    exit_boot_services: usize,
    get_next_monotonic_count: usize,
    pub stall: unsafe extern "efiapi" fn(usize) -> Status,
    pub set_watchdog_timer: unsafe extern "efiapi" fn(usize, u64, usize, *const u16) -> Status,
    connect_controller: usize,
    pub disconnect_controller: unsafe extern "efiapi" fn(Handle, Handle, Handle) -> Status,
    open_protocol: usize,
    close_protocol: usize,
    pub open_protocol_information: unsafe extern "efiapi" fn(
        Handle,
        *const Guid,
        *mut *mut OpenInfoEntry,
        *mut usize,
    ) -> Status,
    protocols_per_handle: usize,
    pub locate_handle_buffer: unsafe extern "efiapi" fn(
        u32,
        *const Guid,
        *const c_void,
        *mut usize,
        *mut *mut Handle,
    ) -> Status,
    pub locate_protocol:
        unsafe extern "efiapi" fn(*const Guid, *const c_void, *mut *mut c_void) -> Status,
}

#[repr(C)]
pub struct OpenInfoEntry {
    pub agent_handle: Handle,
    pub controller_handle: Handle,
    pub attributes: u32,
    pub open_count: u32,
}

pub const RESET_WARM: u32 = 1;
pub const RESET_SHUTDOWN: u32 = 2;

/// `EFI_TIME`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Time {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pad1: u8,
    pub nanosecond: u32,
    pub time_zone: i16,
    pub daylight: u8,
    pad2: u8,
}

#[repr(C)]
pub struct RuntimeServices {
    pub hdr: TableHeader,
    pub get_time: unsafe extern "efiapi" fn(*mut Time, *mut c_void) -> Status,
    set_time: usize,
    get_wakeup_time: usize,
    set_wakeup_time: usize,
    set_virtual_address_map: usize,
    convert_pointer: usize,
    pub get_variable: unsafe extern "efiapi" fn(
        *const u16,
        *const Guid,
        *mut u32,
        *mut usize,
        *mut c_void,
    ) -> Status,
    get_next_variable_name: usize,
    set_variable: usize,
    get_next_high_monotonic_count: usize,
    pub reset_system: unsafe extern "efiapi" fn(u32, Status, usize, *const c_void),
}

#[repr(C)]
pub struct TextOutput {
    pub reset: unsafe extern "efiapi" fn(*mut TextOutput, bool) -> Status,
    pub output_string: unsafe extern "efiapi" fn(*mut TextOutput, *const u16) -> Status,
    test_string: usize,
    pub query_mode:
        unsafe extern "efiapi" fn(*mut TextOutput, usize, *mut usize, *mut usize) -> Status,
    set_mode: usize,
    pub set_attribute: unsafe extern "efiapi" fn(*mut TextOutput, usize) -> Status,
    pub clear_screen: unsafe extern "efiapi" fn(*mut TextOutput) -> Status,
    pub set_cursor_position: unsafe extern "efiapi" fn(*mut TextOutput, usize, usize) -> Status,
    pub enable_cursor: unsafe extern "efiapi" fn(*mut TextOutput, bool) -> Status,
    pub mode: *const TextMode,
}

#[repr(C)]
pub struct TextMode {
    pub max_mode: i32,
    pub mode: i32,
    pub attribute: i32,
    pub cursor_column: i32,
    pub cursor_row: i32,
    pub cursor_visible: u8,
}

#[repr(C)]
pub struct TextInput {
    pub reset: unsafe extern "efiapi" fn(*mut TextInput, bool) -> Status,
    pub read_key_stroke: unsafe extern "efiapi" fn(*mut TextInput, *mut InputKey) -> Status,
    pub wait_for_key: Event,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct InputKey {
    pub scan_code: u16,
    pub unicode_char: u16,
}

pub const SCAN_UP: u16 = 1;
pub const SCAN_DOWN: u16 = 2;
pub const SCAN_ESC: u16 = 0x17;

/// `EFI_MEMORY_TYPE` values a driver image's code has (`ImageCodeType`).
pub const BOOT_SERVICES_CODE: u32 = 3;
pub const RUNTIME_SERVICES_CODE: u32 = 5;

#[repr(C)]
pub struct LoadedImage {
    pub revision: u32,
    pub parent_handle: Handle,
    pub system_table: *mut SystemTable,
    pub device_handle: Handle,
    pub file_path: *const u8,
    reserved: *mut c_void,
    pub load_options_size: u32,
    pub load_options: *mut c_void,
    pub image_base: *mut c_void,
    pub image_size: u64,
    pub image_code_type: u32,
    pub image_data_type: u32,
    unload: usize,
}

#[repr(C)]
pub struct SimpleNetwork {
    pub revision: u64,
    fns: [usize; 13],
    pub wait_for_packet: Event,
    pub mode: *const SimpleNetworkMode,
}

#[repr(C)]
pub struct SimpleNetworkMode {
    pub state: u32,
    pub hw_address_size: u32,
    pub media_header_size: u32,
    pub max_packet_size: u32,
    pub nv_ram_size: u32,
    pub nv_ram_access_size: u32,
    pub receive_filter_mask: u32,
    pub receive_filter_setting: u32,
    pub max_mcast_filter_count: u32,
    pub mcast_filter_count: u32,
    pub mcast_filter: [[u8; 32]; 16],
    pub current_address: [u8; 32],
}

pub const PXE_PACKET: usize = 1472;
pub const TFTP_GET_FILE_SIZE: u32 = 1;
pub const TFTP_READ_FILE: u32 = 2;

#[repr(C)]
pub struct PxeBaseCode {
    pub revision: u64,
    start: usize,
    stop: usize,
    dhcp: usize,
    discover: usize,
    pub mtftp: unsafe extern "efiapi" fn(
        *mut PxeBaseCode,
        u32,
        *mut c_void,
        bool,
        *mut u64,
        *const usize,
        *const [u8; 16],
        *const u8,
        *const c_void,
        bool,
    ) -> Status,
    udp_write: usize,
    udp_read: usize,
    set_ip_filter: usize,
    arp: usize,
    set_parameters: usize,
    set_station_ip: usize,
    set_packets: usize,
    pub mode: *const PxeMode,
}

/// The head of `EFI_PXE_BASE_CODE_MODE`, through the packets the loader reads.
#[repr(C)]
pub struct PxeMode {
    pub flags: [u8; 17],
    pub ttl: u8,
    pub tos: u8,
    pad: u8,
    pub station_ip: [u8; 16],
    pub subnet_mask: [u8; 16],
    pub dhcp_discover: [u8; PXE_PACKET],
    pub dhcp_ack: [u8; PXE_PACKET],
    pub proxy_offer: [u8; PXE_PACKET],
}

pub const PXE_DHCP_ACK_RECEIVED: usize = 9;
pub const PXE_PROXY_OFFER_RECEIVED: usize = 10;

#[repr(C)]
pub struct ServiceBinding {
    pub create_child: unsafe extern "efiapi" fn(*mut ServiceBinding, *mut Handle) -> Status,
    pub destroy_child: unsafe extern "efiapi" fn(*mut ServiceBinding, Handle) -> Status,
}

pub const HTTP_VERSION_11: u32 = 1;
pub const HTTP_GET: u32 = 0;
pub const HTTP_POST: u32 = 1;
/// `HTTP_STATUS_200_OK` in `EFI_HTTP_STATUS_CODE`; 201 to 206 follow it.
pub const HTTP_STATUS_200: u32 = 3;
pub const HTTP_STATUS_206: u32 = 9;

#[repr(C)]
pub struct HttpAccessPoint {
    pub use_default_address: bool,
    pub local_address: [u8; 4],
    pub local_subnet: [u8; 4],
    pub local_port: u16,
}

#[repr(C)]
pub struct HttpConfig {
    pub http_version: u32,
    pub timeout_millisec: u32,
    pub local_address_is_ipv6: bool,
    pub access_point: *const HttpAccessPoint,
}

#[repr(C)]
pub struct HttpRequestData {
    pub method: u32,
    pub url: *const u16,
}

#[repr(C)]
pub struct HttpResponseData {
    pub status_code: u32,
}

#[repr(C)]
pub struct HttpHeader {
    pub field_name: *const u8,
    pub field_value: *const u8,
}

#[repr(C)]
pub struct HttpMessage {
    pub data: *mut c_void,
    pub header_count: usize,
    pub headers: *mut HttpHeader,
    pub body_length: usize,
    pub body: *mut c_void,
}

#[repr(C)]
pub struct HttpToken {
    pub event: Event,
    pub status: Status,
    pub message: *mut HttpMessage,
}

#[repr(C)]
pub struct Http {
    get_mode_data: usize,
    pub configure: unsafe extern "efiapi" fn(*mut Http, *const HttpConfig) -> Status,
    pub request: unsafe extern "efiapi" fn(*mut Http, *mut HttpToken) -> Status,
    pub cancel: unsafe extern "efiapi" fn(*mut Http, *mut HttpToken) -> Status,
    pub response: unsafe extern "efiapi" fn(*mut Http, *mut HttpToken) -> Status,
    pub poll: unsafe extern "efiapi" fn(*mut Http) -> Status,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BltPixel {
    pub blue: u8,
    pub green: u8,
    pub red: u8,
    pub reserved: u8,
}

pub const BLT_VIDEO_FILL: u32 = 0;
pub const BLT_VIDEO_TO_BLT_BUFFER: u32 = 1;

#[repr(C)]
pub struct GraphicsOutput {
    pub query_mode: unsafe extern "efiapi" fn(
        *mut GraphicsOutput,
        u32,
        *mut usize,
        *mut *mut ModeInfo,
    ) -> Status,
    pub set_mode: unsafe extern "efiapi" fn(*mut GraphicsOutput, u32) -> Status,
    pub blt: unsafe extern "efiapi" fn(
        *mut GraphicsOutput,
        *mut BltPixel,
        u32,
        usize,
        usize,
        usize,
        usize,
        usize,
        usize,
        usize,
    ) -> Status,
    pub mode: *const GraphicsMode,
}

#[repr(C)]
pub struct GraphicsMode {
    pub max_mode: u32,
    pub mode: u32,
    pub info: *const ModeInfo,
    pub size_of_info: usize,
    pub frame_buffer_base: u64,
    pub frame_buffer_size: usize,
}

#[repr(C)]
pub struct ModeInfo {
    pub version: u32,
    pub horizontal_resolution: u32,
    pub vertical_resolution: u32,
    pub pixel_format: u32,
    pub pixel_information: [u32; 4],
    pub pixels_per_scan_line: u32,
}

pub const HII_OUT_FLAG_CLIP: u32 = 0x1;
pub const HII_DIRECT_TO_SCREEN: u32 = 0x80;
pub const FONT_INFO_SYS_FONT: u32 = 0x1;
pub const FONT_INFO_SYS_SIZE: u32 = 0x2;
pub const FONT_INFO_SYS_STYLE: u32 = 0x4;
pub const GLYPH_WIDTH: usize = 8;
pub const GLYPH_HEIGHT: usize = 19;

#[repr(C)]
pub struct FontDisplayInfo {
    pub foreground: BltPixel,
    pub background: BltPixel,
    pub font_info_mask: u32,
    pub font_style: u32,
    pub font_size: u16,
    pub font_name: [u16; 1],
}

#[repr(C)]
pub struct ImageOutput {
    pub width: u16,
    pub height: u16,
    pub screen: *mut GraphicsOutput,
}

#[repr(C)]
pub struct HiiFont {
    pub string_to_image: unsafe extern "efiapi" fn(
        *const HiiFont,
        u32,
        *const u16,
        *const FontDisplayInfo,
        *mut *mut ImageOutput,
        usize,
        usize,
        *mut *mut c_void,
        *mut usize,
        *mut usize,
    ) -> Status,
}

#[repr(C)]
pub struct Tcp4AccessPoint {
    pub use_default_address: bool,
    pub station_address: [u8; 4],
    pub subnet_mask: [u8; 4],
    pub station_port: u16,
    pub remote_address: [u8; 4],
    pub remote_port: u16,
    pub active_flag: bool,
}

#[repr(C)]
pub struct Tcp4Config {
    pub type_of_service: u8,
    pub time_to_live: u8,
    pub access_point: Tcp4AccessPoint,
    pub control_option: *const c_void,
}

#[repr(C)]
pub struct Tcp4CompletionToken {
    pub event: Event,
    pub status: Status,
}

#[repr(C)]
pub struct Tcp4FragmentData {
    pub fragment_length: u32,
    pub fragment_buffer: *mut c_void,
}

/// `EFI_TCP4_RECEIVE_DATA` (one flag) and `EFI_TCP4_TRANSMIT_DATA` (two) share this layout: the
/// flags padded to four bytes, then the length and one fragment.
#[repr(C)]
pub struct Tcp4Data {
    pub flag_a: bool,
    pub flag_b: bool,
    pub data_length: u32,
    pub fragment_count: u32,
    pub fragment: Tcp4FragmentData,
}

#[repr(C)]
pub struct Tcp4IoToken {
    pub completion: Tcp4CompletionToken,
    pub packet: *mut Tcp4Data,
}

#[repr(C)]
pub struct Tcp4 {
    get_mode_data: usize,
    pub configure: unsafe extern "efiapi" fn(*mut Tcp4, *const Tcp4Config) -> Status,
    routes: usize,
    pub connect: unsafe extern "efiapi" fn(*mut Tcp4, *mut Tcp4CompletionToken) -> Status,
    accept: usize,
    pub transmit: unsafe extern "efiapi" fn(*mut Tcp4, *mut Tcp4IoToken) -> Status,
    pub receive: unsafe extern "efiapi" fn(*mut Tcp4, *mut Tcp4IoToken) -> Status,
    close: usize,
    pub cancel: unsafe extern "efiapi" fn(*mut Tcp4, *mut Tcp4CompletionToken) -> Status,
    pub poll: unsafe extern "efiapi" fn(*mut Tcp4) -> Status,
}
