//! Pure-Rust bounded gRPC / Protobuf wire & `FileDescriptorSet` inspector (`wafi_inspect::protobuf`, #151).
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_inspect::protobuf::{
    DescriptorSet, GrpcConfig, inspect_grpc_request_with_encoding,
};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 32 * 1024 {
        return;
    }
    let cfg = GrpcConfig::default();
    let _ = DescriptorSet::from_bytes(data);
    let enc = if data[0] & 1 == 0 { None } else { Some("gzip") };
    let _ = inspect_grpc_request_with_encoding("/acme.v1.Svc/Call", enc, data, None, &cfg);
});
