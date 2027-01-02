//! Pure-Rust bounded gRPC / Protobuf wire & `FileDescriptorSet` inspector (`wafi_inspect::protobuf`, #151).
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_inspect::protobuf::{
    DescriptorSet, GrpcConfig, inspect_grpc_json_frame, inspect_grpc_request_with_encoding,
    inspect_grpc_single_frame,
};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 32 * 1024 {
        return;
    }
    let cfg = GrpcConfig::default();
    let _ = DescriptorSet::from_bytes(data);
    let enc = if data[0] & 1 == 0 { None } else { Some("gzip") };
    let _ = inspect_grpc_request_with_encoding("/acme.v1.Svc/Call", enc, data, None, &cfg);
    // One message: the WAF's lenient reading, and the JSON codec's.
    let lenient = GrpcConfig {
        lenient_guesses: true,
        ..cfg.clone()
    };
    let (flag, message) = (data[0] >> 1 & 1, &data[1..]);
    let path = "/acme.v1.Svc/Call";
    let _ = inspect_grpc_single_frame(path, enc, flag, message, None, &lenient, &mut 0, &mut 0);
    let _ = inspect_grpc_json_frame(path, enc, flag, message, None, &cfg, &mut 0, &mut 0);
});
