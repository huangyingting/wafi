//! Pure-Rust, zero-dependency, bounded iterative gRPC & Protobuf wire and
//! `FileDescriptorSet` (`.pb`) inspector (Issue #151).
//!
//! Supports two complementary modes under strict depth, field, and byte budgets
//! (safe on a 2 MiB thread stack — zero call-stack recursion):
//! - **Schema-aware mode**: compiles a standard `protoc --descriptor_set_out`
//!   `google.protobuf.FileDescriptorSet` (`.pb`), resolves `/<pkg>.<Service>/<Method>`
//!   to its exact input `DescriptorProto`, rejects unknown methods/fields and
//!   wire-type mismatches, enforces string & repeated-field limits, and projects
//!   UTF-8 text fields under their real schema names (`GRPC_FIELD:req.filter`).
//! - **Zero-config schema-less mode**: safely walks Protobuf wire format
//!   (Wire Types 0, 1, 2, 5), sniffs nested sub-messages up to `max_depth`
//!   (default 16), and extracts valid printable UTF-8 text fields (`GRPC_FIELD:1.3`)
//!   for `wafi-semantic` and WAF inspection.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use wafi_common::json::Value;

/// Configuration for gRPC / Protobuf payload inspection (Issue #151).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GrpcConfig {
    /// Maximum gRPC request bytes buffered for inspection (default 256 KiB).
    #[serde(default = "default_max_inspect_bytes")]
    pub max_inspect_bytes: usize,
    /// Maximum single Protobuf message bytes (default 256 KiB).
    #[serde(default = "default_max_message_bytes")]
    pub max_message_bytes: usize,
    /// Maximum gRPC frames inspected from one request prefix (default 8).
    #[serde(default = "default_max_frames")]
    pub max_frames: usize,
    /// Maximum Protobuf message nesting depth (default 16).
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    /// Maximum decoded fields per message (default 512).
    #[serde(default = "default_max_fields")]
    pub max_fields: usize,
    /// Maximum bytes for a single string/bytes field (default 64 KiB).
    #[serde(default = "default_max_string_bytes")]
    pub max_string_bytes: usize,
    /// Maximum repeated elements per field in schema-aware mode (default 256).
    #[serde(default = "default_max_repeated_items")]
    pub max_repeated_items: usize,
    /// Reject fields not declared in the loaded `FileDescriptorSet` (default `true`).
    #[serde(default = "default_true")]
    pub reject_unknown_fields: bool,
    /// Permit gRPC message-level compression flag (`flag == 1`, default `true`).
    #[serde(default = "default_true")]
    pub allow_compressed: bool,
    /// Optional method allowlist (`"pkg.Service/Method"` or `"pkg.Service/*"`).
    /// When non-empty, any method not matched is rejected (`UNIMPLEMENTED`).
    #[serde(default)]
    pub allow_methods: Vec<String>,
    /// Optional method denylist (`"pkg.Service/Method"` or `"pkg.Service/*"`).
    #[serde(default)]
    pub deny_methods: Vec<String>,
    /// Without a schema, a text value that also parses as a message is read
    /// both ways. Set, that second reading is a guess that never fails the
    /// message: its fields do not count toward `max_fields`, and what it
    /// cannot hold stays judged as text. For reading a message in order to
    /// judge it, not for the limits of a policy.
    #[serde(skip)]
    pub lenient_guesses: bool,
}

impl Default for GrpcConfig {
    fn default() -> Self {
        Self {
            max_inspect_bytes: default_max_inspect_bytes(),
            max_message_bytes: default_max_message_bytes(),
            max_frames: default_max_frames(),
            max_depth: default_max_depth(),
            max_fields: default_max_fields(),
            max_string_bytes: default_max_string_bytes(),
            max_repeated_items: default_max_repeated_items(),
            reject_unknown_fields: true,
            allow_compressed: true,
            allow_methods: Vec::new(),
            deny_methods: Vec::new(),
            lenient_guesses: false,
        }
    }
}

fn default_max_inspect_bytes() -> usize {
    256 * 1024
}
fn default_max_message_bytes() -> usize {
    256 * 1024
}
fn default_max_frames() -> usize {
    8
}
fn default_max_depth() -> usize {
    16
}
fn default_max_fields() -> usize {
    512
}
fn default_max_string_bytes() -> usize {
    64 * 1024
}
fn default_max_repeated_items() -> usize {
    256
}
fn default_true() -> bool {
    true
}

/// gRPC / Protobuf violation categories with mapped native gRPC status codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GrpcViolationKind {
    InvalidPath,
    MethodDenied,
    UnknownMethod,
    MalformedFrame,
    FrameLimitExceeded,
    CompressedDisallowed,
    MessageTooLarge,
    MalformedProtobuf,
    MalformedJson,
    DepthExceeded,
    FieldBudgetExceeded,
    StringTooLarge,
    RepeatedLimitExceeded,
    UnknownField,
    WireTypeMismatch,
}

impl GrpcViolationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidPath => "grpc.invalid_path",
            Self::MethodDenied => "grpc.method_denied",
            Self::UnknownMethod => "grpc.unknown_method",
            Self::MalformedFrame => "grpc.malformed_frame",
            Self::FrameLimitExceeded => "grpc.frame_limit_exceeded",
            Self::CompressedDisallowed => "grpc.compressed_disallowed",
            Self::MessageTooLarge => "grpc.message_too_large",
            Self::MalformedProtobuf => "grpc.malformed_protobuf",
            Self::MalformedJson => "grpc.malformed_json",
            Self::DepthExceeded => "grpc.depth_exceeded",
            Self::FieldBudgetExceeded => "grpc.field_budget_exceeded",
            Self::StringTooLarge => "grpc.string_too_large",
            Self::RepeatedLimitExceeded => "grpc.repeated_limit_exceeded",
            Self::UnknownField => "grpc.unknown_field",
            Self::WireTypeMismatch => "grpc.wire_type_mismatch",
        }
    }

    /// Standard gRPC status code (`grpc-status` trailer/header).
    pub fn grpc_status(self) -> u32 {
        match self {
            Self::MethodDenied => 7,                               // PERMISSION_DENIED
            Self::UnknownMethod => 12,                             // UNIMPLEMENTED
            Self::MessageTooLarge | Self::FrameLimitExceeded => 8, // RESOURCE_EXHAUSTED
            Self::CompressedDisallowed => 12,                      // UNIMPLEMENTED
            _ => 3,                                                // INVALID_ARGUMENT
        }
    }
}

/// Structured gRPC / Protobuf inspection violation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GrpcViolation {
    pub kind: GrpcViolationKind,
    pub message: String,
    pub service: Option<String>,
    pub method: Option<String>,
}

/// Extracted text field from a Protobuf message, projected for `wafi-semantic` / `Ir`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtoFieldValue {
    /// Named projection: `GRPC_FIELD:<field_path>` (schema field name or tag path).
    pub name: String,
    pub value: String,
}

/// Result of inspecting one gRPC HTTP/2 request path + message bytes.
#[derive(Clone, Debug)]
pub struct GrpcReport {
    pub service: String,
    pub method: String,
    pub frames_inspected: usize,
    pub fields_decoded: usize,
    pub max_depth: usize,
    pub values: Vec<ProtoFieldValue>,
}

/// Parse a gRPC HTTP/2 `:path` (`/<package>.<Service>/<Method>`) into
/// `(service, method)`.
pub fn parse_grpc_path(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix('/')?;
    let (service, method) = rest.split_once('/')?;
    if service.is_empty()
        || method.is_empty()
        || method.contains('/')
        || !service
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        || !method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return None;
    }
    Some((service, method))
}

fn matches_method_pattern(pattern: &str, service: &str, method: &str) -> bool {
    let p = pattern.trim().trim_start_matches('/');
    if p == "*" || p == "*/*" {
        return true;
    }
    if let Some((ps, pm)) = p.split_once('/') {
        let s_ok = ps == "*" || ps == service;
        let m_ok = pm == "*" || pm == method;
        s_ok && m_ok
    } else {
        p == service
    }
}

// ---- Protobuf `FileDescriptorSet` (`.pb`) Compiler ----

/// Protobuf field type codes from `google.protobuf.FieldDescriptorProto.Type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldType {
    Double = 1,
    Float = 2,
    Int64 = 3,
    Uint64 = 4,
    Int32 = 5,
    Fixed64 = 6,
    Fixed32 = 7,
    Bool = 8,
    String = 9,
    Group = 10,
    Message = 11,
    Bytes = 12,
    Uint32 = 13,
    Enum = 14,
    Sfixed32 = 15,
    Sfixed64 = 16,
    Sint32 = 17,
    Sint64 = 18,
}

impl FieldType {
    fn from_u64(v: u64) -> Option<Self> {
        Some(match v {
            1 => Self::Double,
            2 => Self::Float,
            3 => Self::Int64,
            4 => Self::Uint64,
            5 => Self::Int32,
            6 => Self::Fixed64,
            7 => Self::Fixed32,
            8 => Self::Bool,
            9 => Self::String,
            10 => Self::Group,
            11 => Self::Message,
            12 => Self::Bytes,
            13 => Self::Uint32,
            14 => Self::Enum,
            15 => Self::Sfixed32,
            16 => Self::Sfixed64,
            17 => Self::Sint32,
            18 => Self::Sint64,
            _ => return None,
        })
    }

    fn is_packable(self) -> bool {
        !matches!(
            self,
            Self::String | Self::Bytes | Self::Message | Self::Group
        )
    }

    fn allows_wire_type(self, wt: u8, repeated: bool) -> bool {
        // Packed repeated scalar fields use wire type 2 (proto3 default).
        if repeated && wt == 2 && self.is_packable() {
            return true;
        }
        match self {
            Self::Int32
            | Self::Int64
            | Self::Uint32
            | Self::Uint64
            | Self::Sint32
            | Self::Sint64
            | Self::Bool
            | Self::Enum => wt == 0,
            Self::Fixed64 | Self::Sfixed64 | Self::Double => wt == 1,
            Self::String | Self::Bytes | Self::Message => wt == 2,
            Self::Fixed32 | Self::Sfixed32 | Self::Float => wt == 5,
            Self::Group => wt == 3 || wt == 4,
        }
    }
}

#[derive(Clone, Debug)]
struct FieldDesc {
    name: String,
    number: u32,
    repeated: bool,
    field_type: FieldType,
    type_name: Option<String>, // fully-qualified without leading `.`
}

#[derive(Clone, Debug, Default)]
struct MessageDesc {
    fields: BTreeMap<u32, FieldDesc>,
}

/// Compiled Protobuf `FileDescriptorSet` (`.pb`) for schema-aware gRPC
/// inspection.
#[derive(Clone, Debug, Default)]
pub struct DescriptorSet {
    messages: BTreeMap<String, MessageDesc>,
    /// `("pkg.Service", "Method") -> input_message_full_name`
    methods: BTreeMap<(String, String), String>,
}

impl DescriptorSet {
    /// Decode a binary `google.protobuf.FileDescriptorSet` (`.pb` file produced
    /// by `protoc --descriptor_set_out=...`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > 8 * 1024 * 1024 {
            return Err("FileDescriptorSet exceeds 8 MiB limit".into());
        }
        let mut ds = DescriptorSet::default();
        let mut pos = 0usize;
        while pos < bytes.len() {
            let (field_num, wt) = read_tag(bytes, &mut pos)?;
            if field_num == 1 && wt == 2 {
                let file_bytes = read_len_delimited(bytes, &mut pos)?;
                ds.parse_file_descriptor(file_bytes)?;
            } else {
                skip_wire_field(bytes, &mut pos, wt)?;
            }
        }
        Ok(ds)
    }

    /// Number of RPC methods indexed from this descriptor set.
    pub fn method_count(&self) -> usize {
        self.methods.len()
    }

    /// Number of message types indexed from this descriptor set.
    pub fn message_count(&self) -> usize {
        self.messages.len()
    }

    fn parse_file_descriptor(&mut self, bytes: &[u8]) -> Result<(), String> {
        let mut pos = 0usize;
        let mut package = String::new();
        let mut raw_messages: Vec<&[u8]> = Vec::new();
        let mut raw_services: Vec<&[u8]> = Vec::new();
        while pos < bytes.len() {
            let (fnum, wt) = read_tag(bytes, &mut pos)?;
            match (fnum, wt) {
                (2, 2) => {
                    let s = read_len_delimited(bytes, &mut pos)?;
                    package = std::str::from_utf8(s)
                        .map_err(|_| "non-UTF-8 package in FileDescriptorProto")?
                        .to_string();
                }
                (4, 2) => raw_messages.push(read_len_delimited(bytes, &mut pos)?),
                (6, 2) => raw_services.push(read_len_delimited(bytes, &mut pos)?),
                _ => skip_wire_field(bytes, &mut pos, wt)?,
            }
        }
        for m in raw_messages {
            self.parse_message_descriptor(&package, m, 0)?;
        }
        for s in raw_services {
            self.parse_service_descriptor(&package, s)?;
        }
        Ok(())
    }

    fn parse_message_descriptor(
        &mut self,
        scope: &str,
        bytes: &[u8],
        depth: usize,
    ) -> Result<(), String> {
        if depth >= 16 {
            return Err("nested DescriptorProto depth exceeded".into());
        }
        let mut pos = 0usize;
        let mut name = String::new();
        let mut raw_fields: Vec<&[u8]> = Vec::new();
        let mut nested: Vec<&[u8]> = Vec::new();
        while pos < bytes.len() {
            let (fnum, wt) = read_tag(bytes, &mut pos)?;
            match (fnum, wt) {
                (1, 2) => {
                    let s = read_len_delimited(bytes, &mut pos)?;
                    name = std::str::from_utf8(s)
                        .map_err(|_| "non-UTF-8 message name")?
                        .to_string();
                }
                (2, 2) => raw_fields.push(read_len_delimited(bytes, &mut pos)?),
                (3, 2) => nested.push(read_len_delimited(bytes, &mut pos)?),
                _ => skip_wire_field(bytes, &mut pos, wt)?,
            }
        }
        let full_name = if scope.is_empty() {
            name
        } else {
            format!("{scope}.{name}")
        };
        let mut mdesc = MessageDesc::default();
        for fb in raw_fields {
            if let Some(f) = parse_field_descriptor(fb)? {
                mdesc.fields.insert(f.number, f);
            }
        }
        for nb in nested {
            self.parse_message_descriptor(&full_name, nb, depth + 1)?;
        }
        self.messages.insert(full_name, mdesc);
        Ok(())
    }

    fn parse_service_descriptor(&mut self, package: &str, bytes: &[u8]) -> Result<(), String> {
        let mut pos = 0usize;
        let mut name = String::new();
        let mut raw_methods: Vec<&[u8]> = Vec::new();
        while pos < bytes.len() {
            let (fnum, wt) = read_tag(bytes, &mut pos)?;
            match (fnum, wt) {
                (1, 2) => {
                    let s = read_len_delimited(bytes, &mut pos)?;
                    name = std::str::from_utf8(s)
                        .map_err(|_| "non-UTF-8 service name")?
                        .to_string();
                }
                (2, 2) => raw_methods.push(read_len_delimited(bytes, &mut pos)?),
                _ => skip_wire_field(bytes, &mut pos, wt)?,
            }
        }
        let full_svc = if package.is_empty() {
            name
        } else {
            format!("{package}.{name}")
        };
        for mb in raw_methods {
            let (mname, input_type) = parse_method_descriptor(mb)?;
            if !mname.is_empty() && !input_type.is_empty() {
                self.methods.insert(
                    (full_svc.clone(), mname),
                    input_type.trim_start_matches('.').to_string(),
                );
            }
        }
        Ok(())
    }
}

fn parse_field_descriptor(bytes: &[u8]) -> Result<Option<FieldDesc>, String> {
    let mut pos = 0usize;
    let mut name = String::new();
    let mut number = 0u32;
    let mut repeated = false;
    let mut field_type: Option<FieldType> = None;
    let mut type_name: Option<String> = None;
    while pos < bytes.len() {
        let (fnum, wt) = read_tag(bytes, &mut pos)?;
        match (fnum, wt) {
            (1, 2) => {
                let s = read_len_delimited(bytes, &mut pos)?;
                name = std::str::from_utf8(s)
                    .map_err(|_| "non-UTF-8 field name")?
                    .to_string();
            }
            (3, 0) => number = read_varint(bytes, &mut pos)? as u32,
            (4, 0) => {
                // LABEL_REPEATED == 3
                repeated = read_varint(bytes, &mut pos)? == 3;
            }
            (5, 0) => field_type = FieldType::from_u64(read_varint(bytes, &mut pos)?),
            (6, 2) => {
                let s = read_len_delimited(bytes, &mut pos)?;
                let tn = std::str::from_utf8(s)
                    .map_err(|_| "non-UTF-8 field type_name")?
                    .trim_start_matches('.')
                    .to_string();
                if !tn.is_empty() {
                    type_name = Some(tn);
                }
            }
            _ => skip_wire_field(bytes, &mut pos, wt)?,
        }
    }
    let Some(ft) = field_type else {
        return Ok(None);
    };
    if number == 0 || name.is_empty() {
        return Ok(None);
    }
    Ok(Some(FieldDesc {
        name,
        number,
        repeated,
        field_type: ft,
        type_name,
    }))
}

fn parse_method_descriptor(bytes: &[u8]) -> Result<(String, String), String> {
    let mut pos = 0usize;
    let mut name = String::new();
    let mut input_type = String::new();
    while pos < bytes.len() {
        let (fnum, wt) = read_tag(bytes, &mut pos)?;
        match (fnum, wt) {
            (1, 2) => {
                let s = read_len_delimited(bytes, &mut pos)?;
                name = std::str::from_utf8(s)
                    .map_err(|_| "non-UTF-8 method name")?
                    .to_string();
            }
            (2, 2) => {
                let s = read_len_delimited(bytes, &mut pos)?;
                input_type = std::str::from_utf8(s)
                    .map_err(|_| "non-UTF-8 method input_type")?
                    .to_string();
            }
            _ => skip_wire_field(bytes, &mut pos, wt)?,
        }
    }
    Ok((name, input_type))
}

// ---- Wire-Format Primitives ----

const MAX_PROTO_FIELD_NUMBER: u32 = 536_870_911; // (1 << 29) - 1

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for i in 0..10 {
        let &b = buf.get(*pos).ok_or("truncated Protobuf varint")?;
        *pos += 1;
        if i == 9 && b > 0x01 {
            return Err("overflowing 10th byte in Protobuf varint".into());
        }
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
    Err("overlong Protobuf varint (> 10 bytes)".into())
}

fn read_tag(buf: &[u8], pos: &mut usize) -> Result<(u32, u8), String> {
    let raw = read_varint(buf, pos)?;
    if raw > u64::from(u32::MAX) {
        return Err("Protobuf tag exceeds 32-bit range".into());
    }
    let wt = (raw & 0x07) as u8;
    let fnum = (raw >> 3) as u32;
    if fnum == 0 || fnum > MAX_PROTO_FIELD_NUMBER || (19_000..=19_999).contains(&fnum) {
        return Err(format!("invalid Protobuf field number {fnum}"));
    }
    Ok((fnum, wt))
}

fn read_len_delimited<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], String> {
    let len = usize::try_from(read_varint(buf, pos)?).map_err(|_| "Protobuf length overflow")?;
    let end = pos
        .checked_add(len)
        .filter(|&e| e <= buf.len())
        .ok_or("truncated Protobuf length-delimited field")?;
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn skip_wire_field(buf: &[u8], pos: &mut usize, wt: u8) -> Result<(), String> {
    match wt {
        0 => {
            let _ = read_varint(buf, pos)?;
            Ok(())
        }
        1 => {
            if pos.checked_add(8).is_none_or(|e| e > buf.len()) {
                return Err("truncated 64-bit Protobuf field".into());
            }
            *pos += 8;
            Ok(())
        }
        2 => {
            let _ = read_len_delimited(buf, pos)?;
            Ok(())
        }
        5 => {
            if pos.checked_add(4).is_none_or(|e| e > buf.len()) {
                return Err("truncated 32-bit Protobuf field".into());
            }
            *pos += 4;
            Ok(())
        }
        _ => Err(format!("unsupported Protobuf wire type {wt}")),
    }
}

/// Extract any non-empty valid UTF-8 byte sequence (including strings with
/// control bytes such as `\x0b`, `\x0c`, or `\x00`) so control characters
/// cannot hide SQLi/XSS payloads in schema-less or `bytes` fields.
fn looks_like_utf8_text(bytes: &[u8]) -> Option<&str> {
    if bytes.is_empty() {
        return None;
    }
    std::str::from_utf8(bytes).ok()
}

/// Permissive wire-level tag reader used ONLY by schema-less sub-message
/// sniffing ([`is_valid_submessage`]). Accepts wire-legal constructs that
/// standard proto2/proto3/Editions decoders skip as unknown fields — reserved
/// schema field numbers (`19_000..=19_999`), `StartGroup`/`EndGroup` tags
/// (`wt == 3 | 4`), and 64-bit tags truncated to 32 bits by C++/Java/C#/JS
/// decoders — so an attacker cannot prepend them to conceal a nested message
/// from recursion (once recursed, [`inspect_protobuf_message`] enforces strict
/// [`read_tag`] / wire-type validation and fails closed with `MalformedProtobuf`).
fn read_tag_wire(buf: &[u8], pos: &mut usize) -> Result<(u32, u8), String> {
    let raw = read_varint(buf, pos)?;
    let raw32 = raw as u32;
    let wt = (raw32 & 0x07) as u8;
    let fnum = raw32 >> 3;
    if fnum == 0 || fnum > MAX_PROTO_FIELD_NUMBER {
        return Err(format!("invalid Protobuf wire field number {fnum}"));
    }
    Ok((fnum, wt))
}

/// Quick validation check for schema-less mode: does `bytes` decode cleanly
/// from byte 0 to EOF as a valid Protobuf message with at least 1 field
/// (including reserved `19_000..=19_999`, balanced `StartGroup`/`EndGroup`
/// wire types `3`/`4`, and 32-bit-truncated varint tags so unknown wire
/// constructs trigger recursion and fail closed instead of being skipped)?
fn is_valid_submessage(bytes: &[u8]) -> bool {
    if bytes.len() < 2 {
        return false;
    }
    let mut pos = 0usize;
    let mut fields = 0usize;
    let mut group_stack: Vec<u32> = Vec::new();
    while pos < bytes.len() {
        let Ok((fnum, wt)) = read_tag_wire(bytes, &mut pos) else {
            return false;
        };
        match wt {
            0 | 1 | 2 | 5 => {
                if skip_wire_field(bytes, &mut pos, wt).is_err() {
                    return false;
                }
            }
            3 => {
                if group_stack.len() >= 64 {
                    return true;
                }
                group_stack.push(fnum);
            }
            4 => {
                if group_stack.pop() != Some(fnum) {
                    return false;
                }
            }
            _ => return false,
        }
        fields += 1;
        if fields > 512 {
            return true;
        }
    }
    group_stack.is_empty() && fields >= 1 && pos == bytes.len()
}

// ---- Main Public Inspector ----

/// Inspect a gRPC request's `:path` and length-prefixed framing bytes
/// (uncompressed frames; for `grpc-encoding: gzip` use
/// [`inspect_grpc_request_with_encoding`]).
pub fn inspect_grpc_request(
    path: &str,
    body: &[u8],
    descriptors: Option<&DescriptorSet>,
    cfg: &GrpcConfig,
) -> Result<GrpcReport, GrpcViolation> {
    inspect_grpc_request_with_encoding(path, None, body, descriptors, cfg)
}

fn decompress_grpc_gzip(
    payload: &[u8],
    grpc_encoding: Option<&str>,
    cfg: &GrpcConfig,
    service: &str,
    method: &str,
) -> Result<Vec<u8>, GrpcViolation> {
    let is_gzip = grpc_encoding
        .map(|e| e.trim().eq_ignore_ascii_case("gzip"))
        .unwrap_or(false);
    if !is_gzip {
        return Err(GrpcViolation {
            kind: GrpcViolationKind::CompressedDisallowed,
            message: format!(
                "compressed gRPC message has unsupported or missing grpc-encoding {:?}",
                grpc_encoding.unwrap_or("")
            ),
            service: Some(service.to_string()),
            method: Some(method.to_string()),
        });
    }
    use std::io::Read;
    let limit = cfg.max_message_bytes as u64;
    let mut dec = flate2::bufread::MultiGzDecoder::new(payload);
    let mut buf = Vec::new();
    dec.by_ref()
        .take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| GrpcViolation {
            kind: GrpcViolationKind::MalformedFrame,
            message: format!("invalid gzip gRPC message: {e}"),
            service: Some(service.to_string()),
            method: Some(method.to_string()),
        })?;
    if buf.len() > cfg.max_message_bytes {
        return Err(GrpcViolation {
            kind: GrpcViolationKind::MessageTooLarge,
            message: format!(
                "decompressed gRPC message exceeds limit {} bytes",
                cfg.max_message_bytes
            ),
            service: Some(service.to_string()),
            method: Some(method.to_string()),
        });
    }
    if !dec.into_inner().is_empty() {
        return Err(GrpcViolation {
            kind: GrpcViolationKind::MalformedFrame,
            message: "trailing unconsumed bytes after gzip gRPC message".into(),
            service: Some(service.to_string()),
            method: Some(method.to_string()),
        });
    }
    Ok(buf)
}

/// The flag and length of one frame against the limits.
fn check_frame(
    compressed: u8,
    payload: &[u8],
    cfg: &GrpcConfig,
    (service, method): (&str, &str),
) -> Result<(), GrpcViolation> {
    let violation = |kind, message| GrpcViolation {
        kind,
        message,
        service: Some(service.to_string()),
        method: Some(method.to_string()),
    };
    if compressed > 1 {
        return Err(violation(
            GrpcViolationKind::MalformedFrame,
            format!("invalid gRPC compression flag {compressed}"),
        ));
    }
    if compressed == 1 && !cfg.allow_compressed {
        return Err(violation(
            GrpcViolationKind::CompressedDisallowed,
            "compressed gRPC messages are disallowed by policy".into(),
        ));
    }
    if payload.len() > cfg.max_message_bytes {
        return Err(violation(
            GrpcViolationKind::MessageTooLarge,
            format!(
                "gRPC message length {} exceeds limit {}",
                payload.len(),
                cfg.max_message_bytes
            ),
        ));
    }
    Ok(())
}

fn decompressed<'a>(
    compressed: u8,
    payload: &'a [u8],
    grpc_encoding: Option<&str>,
    cfg: &GrpcConfig,
    (service, method): (&str, &str),
) -> Result<Cow<'a, [u8]>, GrpcViolation> {
    Ok(if compressed == 1 {
        Cow::Owned(decompress_grpc_gzip(
            payload,
            grpc_encoding,
            cfg,
            service,
            method,
        )?)
    } else {
        Cow::Borrowed(payload)
    })
}

/// The message of one frame (`compressed` flag + `payload`), whatever its
/// codec: within `max_message_bytes`, decompressed if `grpc-encoding` says
/// how.
pub fn grpc_message<'a>(
    grpc_encoding: Option<&str>,
    compressed: u8,
    payload: &'a [u8],
    cfg: &GrpcConfig,
) -> Result<Cow<'a, [u8]>, GrpcViolation> {
    check_frame(compressed, payload, cfg, ("", ""))?;
    decompressed(compressed, payload, grpc_encoding, cfg, ("", ""))
}

/// Inspect a single complete gRPC frame (`compressed` flag + `payload`) while
/// updating cumulative stream counters in `report` (`frames_inspected`,
/// `fields_decoded`, `max_depth`, `values`).
#[allow(clippy::too_many_arguments)]
pub fn inspect_grpc_single_frame(
    path: &str,
    grpc_encoding: Option<&str>,
    compressed: u8,
    payload: &[u8],
    descriptors: Option<&DescriptorSet>,
    cfg: &GrpcConfig,
    frames_inspected: &mut usize,
    fields_decoded: &mut usize,
) -> Result<GrpcReport, GrpcViolation> {
    let (service, method, root_msg_name) = resolve_grpc_method(path, descriptors, cfg)?;
    let mut report = open_report((service, method), cfg, frames_inspected, fields_decoded)?;
    check_frame(compressed, payload, cfg, (service, method))?;
    *frames_inspected += 1;
    report.frames_inspected = *frames_inspected;
    let wire_payload = decompressed(compressed, payload, grpc_encoding, cfg, (service, method))?;
    inspect_protobuf_message(
        &wire_payload,
        descriptors,
        root_msg_name,
        cfg,
        service,
        method,
        &mut report,
    )?;
    *fields_decoded = report.fields_decoded;
    Ok(report)
}

/// [`inspect_grpc_single_frame`] for a message of gRPC's JSON codec
/// (`application/grpc+json`): its strings, held to the same limits. A schema
/// names the methods it may call, not its fields.
#[allow(clippy::too_many_arguments)]
pub fn inspect_grpc_json_frame(
    path: &str,
    grpc_encoding: Option<&str>,
    compressed: u8,
    payload: &[u8],
    descriptors: Option<&DescriptorSet>,
    cfg: &GrpcConfig,
    frames_inspected: &mut usize,
    fields_decoded: &mut usize,
) -> Result<GrpcReport, GrpcViolation> {
    let (service, method, _) = resolve_grpc_method(path, descriptors, cfg)?;
    let mut report = open_report((service, method), cfg, frames_inspected, fields_decoded)?;
    check_frame(compressed, payload, cfg, (service, method))?;
    *frames_inspected += 1;
    report.frames_inspected = *frames_inspected;
    let message = decompressed(compressed, payload, grpc_encoding, cfg, (service, method))?;
    inspect_json_message(&message, cfg, &mut report)?;
    *fields_decoded = report.fields_decoded;
    Ok(report)
}

/// The report of the stream's next frame, if it may have one.
fn open_report(
    (service, method): (&str, &str),
    cfg: &GrpcConfig,
    frames_inspected: &usize,
    fields_decoded: &usize,
) -> Result<GrpcReport, GrpcViolation> {
    if *frames_inspected >= cfg.max_frames {
        return Err(GrpcViolation {
            kind: GrpcViolationKind::FrameLimitExceeded,
            message: format!("gRPC frame count exceeds limit {}", cfg.max_frames),
            service: Some(service.to_string()),
            method: Some(method.to_string()),
        });
    }
    Ok(GrpcReport {
        service: service.to_string(),
        method: method.to_string(),
        frames_inspected: *frames_inspected,
        fields_decoded: *fields_decoded,
        max_depth: 0,
        values: Vec::new(),
    })
}

/// A longer name is not built further: it only names the value to the rules,
/// and many values under one long key would multiply it.
const MAX_JSON_NAME_BYTES: usize = 256;

/// The strings of a JSON message, within `max_depth`, `max_fields`,
/// `max_string_bytes` and `max_repeated_items`. A key repeated in an object
/// is refused: readers disagree on which one counts.
fn inspect_json_message(
    payload: &[u8],
    cfg: &GrpcConfig,
    report: &mut GrpcReport,
) -> Result<(), GrpcViolation> {
    // No bytes: the message with nothing set.
    if payload.is_empty() {
        return Ok(());
    }
    let (service, method) = (report.service.clone(), report.method.clone());
    let violation = |kind, message| GrpcViolation {
        kind,
        message,
        service: Some(service.clone()),
        method: Some(method.clone()),
    };
    let root = wafi_common::json::from_slice_unique(payload).map_err(|e| {
        violation(
            GrpcViolationKind::MalformedJson,
            format!("message is not JSON: {e}"),
        )
    })?;
    let mut seen_values: BTreeSet<(String, String)> = BTreeSet::new();
    let mut stack = vec![("GRPC_FIELD".to_string(), 1usize, &root)];
    while let Some((name, depth, value)) = stack.pop() {
        report.max_depth = report.max_depth.max(depth);
        if depth > cfg.max_depth {
            return Err(violation(
                GrpcViolationKind::DepthExceeded,
                format!("JSON nesting depth exceeds limit {}", cfg.max_depth),
            ));
        }
        let mut field = || {
            report.fields_decoded += 1;
            if report.fields_decoded > cfg.max_fields {
                return Err(violation(
                    GrpcViolationKind::FieldBudgetExceeded,
                    format!("JSON field count exceeds limit {}", cfg.max_fields),
                ));
            }
            Ok(())
        };
        match value {
            Value::Object(members) => {
                for (key, value) in members {
                    field()?;
                    let mut child = name.clone();
                    if child.len() < MAX_JSON_NAME_BYTES {
                        child.push(':');
                        let end = key.floor_char_boundary(MAX_JSON_NAME_BYTES);
                        child.push_str(&key[..end]);
                    }
                    stack.push((child, depth + 1, value));
                }
            }
            Value::Array(items) => {
                if items.len() > cfg.max_repeated_items {
                    return Err(violation(
                        GrpcViolationKind::RepeatedLimitExceeded,
                        format!("JSON array exceeds limit {}", cfg.max_repeated_items),
                    ));
                }
                for value in items {
                    field()?;
                    stack.push((name.clone(), depth + 1, value));
                }
            }
            Value::String(text) => {
                if text.len() > cfg.max_string_bytes {
                    return Err(violation(
                        GrpcViolationKind::StringTooLarge,
                        format!(
                            "JSON string of {} bytes exceeds limit {}",
                            text.len(),
                            cfg.max_string_bytes
                        ),
                    ));
                }
                if !text.is_empty() && seen_values.insert((name.clone(), text.clone())) {
                    report.values.push(ProtoFieldValue {
                        name,
                        value: text.clone(),
                    });
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn resolve_grpc_method<'a>(
    path: &'a str,
    descriptors: Option<&'a DescriptorSet>,
    cfg: &GrpcConfig,
) -> Result<(&'a str, &'a str, Option<&'a str>), GrpcViolation> {
    let Some((service, method)) = parse_grpc_path(path) else {
        return Err(GrpcViolation {
            kind: GrpcViolationKind::InvalidPath,
            message: format!("malformed gRPC path {path:?}"),
            service: None,
            method: None,
        });
    };

    if cfg
        .deny_methods
        .iter()
        .any(|p| matches_method_pattern(p, service, method))
    {
        return Err(GrpcViolation {
            kind: GrpcViolationKind::MethodDenied,
            message: format!("gRPC method {service}/{method} is denied by policy"),
            service: Some(service.to_string()),
            method: Some(method.to_string()),
        });
    }
    if !cfg.allow_methods.is_empty()
        && !cfg
            .allow_methods
            .iter()
            .any(|p| matches_method_pattern(p, service, method))
    {
        return Err(GrpcViolation {
            kind: GrpcViolationKind::MethodDenied,
            message: format!("gRPC method {service}/{method} is not in allowlist"),
            service: Some(service.to_string()),
            method: Some(method.to_string()),
        });
    }

    let root_msg_name: Option<&str> = if let Some(ds) = descriptors {
        match ds.methods.get(&(service.to_string(), method.to_string())) {
            Some(msg) => Some(msg.as_str()),
            None => {
                return Err(GrpcViolation {
                    kind: GrpcViolationKind::UnknownMethod,
                    message: format!(
                        "gRPC method {service}/{method} not declared in FileDescriptorSet"
                    ),
                    service: Some(service.to_string()),
                    method: Some(method.to_string()),
                });
            }
        }
    } else {
        None
    };

    Ok((service, method, root_msg_name))
}

/// Inspect a gRPC request's `:path`, optional `grpc-encoding` header, and
/// complete length-prefixed framing bytes, safely decompressing `gzip` frames
/// (including multi-member gzip streams) within `cfg.max_message_bytes`.
pub fn inspect_grpc_request_with_encoding(
    path: &str,
    grpc_encoding: Option<&str>,
    body: &[u8],
    descriptors: Option<&DescriptorSet>,
    cfg: &GrpcConfig,
) -> Result<GrpcReport, GrpcViolation> {
    let (service, method, root_msg_name) = resolve_grpc_method(path, descriptors, cfg)?;

    let mut report = GrpcReport {
        service: service.to_string(),
        method: method.to_string(),
        frames_inspected: 0,
        fields_decoded: 0,
        max_depth: 0,
        values: Vec::new(),
    };

    let mut off = 0usize;
    while off < body.len() {
        if report.frames_inspected >= cfg.max_frames {
            return Err(GrpcViolation {
                kind: GrpcViolationKind::FrameLimitExceeded,
                message: format!("gRPC frame count exceeds limit {}", cfg.max_frames),
                service: Some(service.to_string()),
                method: Some(method.to_string()),
            });
        }
        if off + 5 > body.len() {
            return Err(GrpcViolation {
                kind: GrpcViolationKind::MalformedFrame,
                message: "truncated gRPC 5-byte frame header".into(),
                service: Some(service.to_string()),
                method: Some(method.to_string()),
            });
        }
        let compressed = body[off];
        if compressed > 1 {
            return Err(GrpcViolation {
                kind: GrpcViolationKind::MalformedFrame,
                message: format!("invalid gRPC compression flag {compressed}"),
                service: Some(service.to_string()),
                method: Some(method.to_string()),
            });
        }
        if compressed == 1 && !cfg.allow_compressed {
            return Err(GrpcViolation {
                kind: GrpcViolationKind::CompressedDisallowed,
                message: "compressed gRPC messages are disallowed by policy".into(),
                service: Some(service.to_string()),
                method: Some(method.to_string()),
            });
        }
        let msg_len =
            u32::from_be_bytes([body[off + 1], body[off + 2], body[off + 3], body[off + 4]])
                as usize;
        if msg_len > cfg.max_message_bytes {
            return Err(GrpcViolation {
                kind: GrpcViolationKind::MessageTooLarge,
                message: format!(
                    "gRPC message length {msg_len} exceeds limit {}",
                    cfg.max_message_bytes
                ),
                service: Some(service.to_string()),
                method: Some(method.to_string()),
            });
        }
        let payload_start = off + 5;
        let Some(payload_end) = payload_start.checked_add(msg_len) else {
            return Err(GrpcViolation {
                kind: GrpcViolationKind::MalformedFrame,
                message: "gRPC frame length overflow".into(),
                service: Some(service.to_string()),
                method: Some(method.to_string()),
            });
        };
        if payload_end > body.len() {
            return Err(GrpcViolation {
                kind: GrpcViolationKind::MalformedFrame,
                message: format!(
                    "truncated gRPC frame payload (declared {msg_len} bytes, have {})",
                    body.len() - payload_start
                ),
                service: Some(service.to_string()),
                method: Some(method.to_string()),
            });
        }
        let payload = &body[payload_start..payload_end];
        off = payload_end;
        report.frames_inspected += 1;

        let decompressed_owned: Vec<u8>;
        let wire_payload: &[u8] = if compressed == 1 {
            decompressed_owned =
                decompress_grpc_gzip(payload, grpc_encoding, cfg, service, method)?;
            &decompressed_owned
        } else {
            payload
        };

        inspect_protobuf_message(
            wire_payload,
            descriptors,
            root_msg_name,
            cfg,
            service,
            method,
            &mut report,
        )?;
    }

    Ok(report)
}

/// A dropped guess leaves a long text judged again in pieces this long, each
/// overlapping the one before, so that no inspector's window leaves its
/// middle out.
const PIECE_BYTES: usize = 8 * 1024;
const PIECE_OVERLAP: usize = 1024;

fn pieces(text: &str) -> impl Iterator<Item = &str> {
    let mut start = 0;
    std::iter::from_fn(move || {
        if start >= text.len() {
            return None;
        }
        let end = text.floor_char_boundary(start + PIECE_BYTES);
        let piece = &text[start..end];
        start = if end == text.len() {
            end
        } else {
            text.floor_char_boundary(end - PIECE_OVERLAP)
        };
        Some(piece)
    })
}

/// The second, guessed readings of a message's text values
/// ([`GrpcConfig::lenient_guesses`]).
#[derive(Default)]
struct Guesses<'a> {
    /// Values the guesses have added: at most `max_fields`, apart from the
    /// message's own.
    values: usize,
    /// The text whose guess is being read, with its name.
    root: Option<(String, &'a str)>,
    /// The texts a guess did not read whole.
    dropped: Vec<(String, &'a str)>,
}

impl Guesses<'_> {
    fn drop_part(&mut self) {
        // Once for each text.
        self.dropped.extend(self.root.take());
    }
}

/// Inspect a single raw Protobuf binary message iteratively (zero recursion).
pub fn inspect_protobuf_message(
    payload: &[u8],
    descriptors: Option<&DescriptorSet>,
    root_message_type: Option<&str>,
    cfg: &GrpcConfig,
    service: &str,
    method: &str,
    report: &mut GrpcReport,
) -> Result<(), GrpcViolation> {
    struct Frame<'a> {
        bytes: &'a [u8],
        pos: usize,
        depth: usize,
        prefix: String,
        msg_type: Option<String>,
        repeated_counts: BTreeMap<u32, usize>,
        /// A guessed reading, or inside one: nothing in it fails the message.
        guessed: bool,
    }

    let make_err = |kind: GrpcViolationKind, msg: String| GrpcViolation {
        kind,
        message: msg,
        service: Some(service.to_string()),
        method: Some(method.to_string()),
    };

    let mut stack: Vec<Frame<'_>> = vec![Frame {
        bytes: payload,
        pos: 0,
        depth: 1,
        prefix: "GRPC_FIELD".to_string(),
        msg_type: root_message_type.map(str::to_string),
        repeated_counts: BTreeMap::new(),
        guessed: false,
    }];
    let mut seen_values: BTreeSet<(String, String)> = BTreeSet::new();
    let mut guesses = Guesses::default();

    while let Some(mut frame) = stack.pop() {
        report.max_depth = report.max_depth.max(frame.depth);
        if frame.depth > cfg.max_depth {
            if frame.guessed {
                guesses.drop_part();
                continue;
            }
            return Err(make_err(
                GrpcViolationKind::DepthExceeded,
                format!("Protobuf nesting depth exceeds limit {}", cfg.max_depth),
            ));
        }

        while frame.pos < frame.bytes.len() {
            let (fnum, wt) = if frame.guessed {
                // Read as the sniffing did: unknown constructs and all.
                match read_tag_wire(frame.bytes, &mut frame.pos) {
                    // A group's fields are read as the message's.
                    Ok((_, 3 | 4)) => continue,
                    Ok(tag) => tag,
                    Err(_) => {
                        guesses.drop_part();
                        break;
                    }
                }
            } else {
                read_tag(frame.bytes, &mut frame.pos)
                    .map_err(|e| make_err(GrpcViolationKind::MalformedProtobuf, e))?
            };
            if !frame.guessed {
                report.fields_decoded += 1;
                if report.fields_decoded > cfg.max_fields {
                    return Err(make_err(
                        GrpcViolationKind::FieldBudgetExceeded,
                        format!("Protobuf field count exceeds limit {}", cfg.max_fields),
                    ));
                }
            }

            let desc_field = descriptors
                .zip(frame.msg_type.as_deref())
                .and_then(|(ds, mname)| ds.messages.get(mname))
                .and_then(|m| m.fields.get(&fnum));

            if descriptors.is_some() && frame.msg_type.is_some() && desc_field.is_none() {
                if cfg.reject_unknown_fields {
                    return Err(make_err(
                        GrpcViolationKind::UnknownField,
                        format!(
                            "unknown Protobuf field #{fnum} in message {:?}",
                            frame.msg_type.as_deref().unwrap_or("")
                        ),
                    ));
                }
                skip_wire_field(frame.bytes, &mut frame.pos, wt)
                    .map_err(|e| make_err(GrpcViolationKind::MalformedProtobuf, e))?;
                continue;
            }

            if let Some(fd) = desc_field {
                if !fd.field_type.allows_wire_type(wt, fd.repeated) {
                    return Err(make_err(
                        GrpcViolationKind::WireTypeMismatch,
                        format!(
                            "Protobuf field {:?} (#{fnum}) got incompatible wire type {wt}",
                            fd.name
                        ),
                    ));
                }
                if fd.repeated && !(wt == 2 && fd.field_type.is_packable()) {
                    let cnt = frame.repeated_counts.entry(fnum).or_insert(0);
                    *cnt += 1;
                    if *cnt > cfg.max_repeated_items {
                        return Err(make_err(
                            GrpcViolationKind::RepeatedLimitExceeded,
                            format!(
                                "Protobuf repeated field {:?} exceeds limit {}",
                                fd.name, cfg.max_repeated_items
                            ),
                        ));
                    }
                }
            }

            if wt != 2 {
                match skip_wire_field(frame.bytes, &mut frame.pos, wt) {
                    Ok(()) => continue,
                    Err(_) if frame.guessed => {
                        guesses.drop_part();
                        break;
                    }
                    Err(e) => return Err(make_err(GrpcViolationKind::MalformedProtobuf, e)),
                }
            }

            let slice = match read_len_delimited(frame.bytes, &mut frame.pos) {
                Ok(slice) => slice,
                Err(_) if frame.guessed => {
                    guesses.drop_part();
                    break;
                }
                Err(e) => return Err(make_err(GrpcViolationKind::MalformedProtobuf, e)),
            };
            if slice.len() > cfg.max_string_bytes {
                return Err(make_err(
                    GrpcViolationKind::StringTooLarge,
                    format!(
                        "Protobuf length-delimited field #{fnum} ({} B) exceeds limit {}",
                        slice.len(),
                        cfg.max_string_bytes
                    ),
                ));
            }

            match desc_field {
                Some(fd) if fd.field_type == FieldType::Message => {
                    let child_prefix = format!("{}:{}", frame.prefix, fd.name);
                    let child_type = fd.type_name.clone();
                    let next_depth = frame.depth + 1;
                    // Push current frame back to resume remaining fields after child.
                    stack.push(frame);
                    stack.push(Frame {
                        bytes: slice,
                        pos: 0,
                        depth: next_depth,
                        prefix: child_prefix,
                        msg_type: child_type,
                        repeated_counts: BTreeMap::new(),
                        guessed: false,
                    });
                    break;
                }
                Some(fd) if fd.field_type == FieldType::String => {
                    let s = std::str::from_utf8(slice).map_err(|_| {
                        make_err(
                            GrpcViolationKind::MalformedProtobuf,
                            format!("Protobuf string field {:?} is not valid UTF-8", fd.name),
                        )
                    })?;
                    if !s.is_empty() {
                        let name = format!("{}:{}", frame.prefix, fd.name);
                        let val = s.to_string();
                        if seen_values.insert((name.clone(), val.clone())) {
                            report.values.push(ProtoFieldValue { name, value: val });
                        }
                    }
                }
                Some(fd) if fd.field_type == FieldType::Bytes => {
                    if let Some(s) = looks_like_utf8_text(slice) {
                        let name = format!("{}:{}", frame.prefix, fd.name);
                        let val = s.to_string();
                        if seen_values.insert((name.clone(), val.clone())) {
                            report.values.push(ProtoFieldValue { name, value: val });
                        }
                    }
                }
                Some(fd) if fd.repeated && fd.field_type.is_packable() => {
                    let cnt = frame.repeated_counts.entry(fnum).or_insert(0);
                    let added = match fd.field_type {
                        FieldType::Fixed32 | FieldType::Sfixed32 | FieldType::Float => {
                            if slice.len() % 4 != 0 {
                                return Err(make_err(
                                    GrpcViolationKind::MalformedProtobuf,
                                    format!(
                                        "packed 32-bit Protobuf field {:?} length {} is not a multiple of 4",
                                        fd.name,
                                        slice.len()
                                    ),
                                ));
                            }
                            slice.len() / 4
                        }
                        FieldType::Fixed64 | FieldType::Sfixed64 | FieldType::Double => {
                            if slice.len() % 8 != 0 {
                                return Err(make_err(
                                    GrpcViolationKind::MalformedProtobuf,
                                    format!(
                                        "packed 64-bit Protobuf field {:?} length {} is not a multiple of 8",
                                        fd.name,
                                        slice.len()
                                    ),
                                ));
                            }
                            slice.len() / 8
                        }
                        _ => {
                            let mut p = 0usize;
                            let mut items = 0usize;
                            while p < slice.len() {
                                let _ = read_varint(slice, &mut p).map_err(|e| {
                                    make_err(GrpcViolationKind::MalformedProtobuf, e)
                                })?;
                                items += 1;
                                if cnt.saturating_add(items) > cfg.max_repeated_items {
                                    return Err(make_err(
                                        GrpcViolationKind::RepeatedLimitExceeded,
                                        format!(
                                            "packed Protobuf repeated field {:?} exceeds limit {}",
                                            fd.name, cfg.max_repeated_items
                                        ),
                                    ));
                                }
                            }
                            items
                        }
                    };
                    *cnt = cnt.saturating_add(added);
                    if *cnt > cfg.max_repeated_items {
                        return Err(make_err(
                            GrpcViolationKind::RepeatedLimitExceeded,
                            format!(
                                "packed Protobuf repeated field {:?} exceeds limit {}",
                                fd.name, cfg.max_repeated_items
                            ),
                        ));
                    }
                }
                Some(_) => {}
                None => {
                    // Zero-config schema-less mode: extract valid UTF-8 text AND
                    // sniff nested sub-messages; do NOT suppress recursion at
                    // `max_depth` so over-deep messages fail closed with
                    // `DepthExceeded` (a guess excepted: its text is judged).
                    let field_label = format!("{}:{fnum}", frame.prefix);
                    let text = looks_like_utf8_text(slice);
                    let guessed = frame.guessed || cfg.lenient_guesses && text.is_some();
                    let full = guessed && guesses.values >= cfg.max_fields;
                    let mut new = true;
                    if let Some(s) = text {
                        // A guess adds no more values than it is allowed; the
                        // message's own are always added.
                        if full && frame.guessed {
                            guesses.drop_part();
                            break;
                        }
                        let val = s.to_string();
                        new = seen_values.insert((field_label.clone(), val.clone()));
                        if new {
                            guesses.values += usize::from(frame.guessed);
                            report.values.push(ProtoFieldValue {
                                name: field_label.clone(),
                                value: val,
                            });
                        }
                    }
                    // A guess of a text read before would add nothing.
                    if (new || !guessed) && is_valid_submessage(slice) {
                        if guessed && !frame.guessed {
                            guesses.root = text.map(|text| (field_label.clone(), text));
                        }
                        if full {
                            guesses.drop_part();
                            continue;
                        }
                        let next_depth = frame.depth + 1;
                        stack.push(frame);
                        stack.push(Frame {
                            bytes: slice,
                            pos: 0,
                            depth: next_depth,
                            prefix: field_label,
                            msg_type: None,
                            repeated_counts: BTreeMap::new(),
                            guessed,
                        });
                        break;
                    }
                }
            }
        }
    }
    for (name, text) in guesses.dropped {
        if text.len() > PIECE_BYTES {
            report
                .values
                .extend(pieces(text).map(|piece| ProtoFieldValue {
                    name: name.clone(),
                    value: piece.to_string(),
                }));
        }
    }

    Ok(())
}
