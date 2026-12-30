//! Body policy and bounded acquisition. Matches libmodsecurity's
//! `Transaction::appendRequestBody` and `appendResponseBody` in
//! `src/transaction.cc`: the boundary is strictly greater than the limit,
//! zero means unbounded, and Reject discards the overflowing chunk.

pub use crate::parser::{BodyLimitAction, XmlArgsMode};

/// v3's request body limit when SecRequestBodyLimit is not set
/// (`kRequestBodyDefaultLimit`).
pub const DEFAULT_REQUEST_LIMIT: usize = 128 << 20;

/// v3's response body limit when SecResponseBodyLimit is not set
/// (`kResponseBodyDefaultLimit`).
pub const DEFAULT_RESPONSE_LIMIT: usize = 512 << 10;

/// The configured request and response inspection policy.
#[derive(Debug, Clone)]
pub struct BodyConfig {
    /// Whether request bodies are inspected (unless overridden by ctl).
    pub request_access: bool,
    /// Maximum request body bytes, zero for none; v3's 128 MiB when
    /// SecRequestBodyLimit is not set.
    pub request_limit: usize,
    /// Action on overflow. When unspecified, discard the overflowing chunk
    /// without a limit-generated intervention, as libmodsecurity does.
    pub request_limit_action: Option<BodyLimitAction>,
    /// Whether response bodies are inspected (SecResponseBodyAccess On; off
    /// when not set, as in v3).
    pub response_access: bool,
    /// Maximum response body bytes, zero for none; v3's 512 KiB when
    /// SecResponseBodyLimit is not set.
    pub response_limit: usize,
    /// Response action on overflow; None has the same meaning as for requests.
    pub response_limit_action: Option<BodyLimitAction>,
    /// Media types to inspect, once SecResponseBodyMimeType or
    /// SecResponseBodyMimeTypesClear has set the list (cleared, none).
    pub response_mime_types: Option<Vec<String>>,
    /// `SecParseXmlIntoArgs`, unless overridden by ctl.
    pub xml_args: XmlArgsMode,
    /// `SecRequestBodyVariable`: true for `Always`, false for `Processor`.
    pub request_body_variable_always: bool,
    /// `SecRequestBodyUnknownArgs`: a body no processor takes is parsed
    /// into `ARGS`, as JSON if it is one JSON document, else as a form
    /// (`On`, the default; `RequestData::parse_unknown_body`).
    pub unknown_body_args: bool,
    /// `SecJsonArgNames V2`: ModSecurity v2's JSON argument names.
    pub json_v2_names: bool,
    /// `SecArgumentsLimit` and `SecRequestBodyNoFilesLimit`.
    pub limits: crate::variables::BodyLimits,
    /// The upload directives (`SecUploadDir`, `SecUploadKeepFiles`, ...).
    pub uploads: std::sync::Arc<crate::variables::uploads::UploadConfig>,
}

impl Default for BodyConfig {
    fn default() -> Self {
        Self {
            request_access: true,
            request_limit: DEFAULT_REQUEST_LIMIT,
            request_limit_action: None,
            response_access: false,
            response_limit: DEFAULT_RESPONSE_LIMIT,
            response_limit_action: None,
            response_mime_types: None,
            xml_args: XmlArgsMode::Off,
            request_body_variable_always: true,
            unknown_body_args: true,
            json_v2_names: false,
            limits: crate::variables::BodyLimits::default(),
            uploads: Default::default(),
        }
    }
}
