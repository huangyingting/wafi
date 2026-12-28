//! The types `BodyExt`'s methods return.

mod box_body;
mod collect;
mod frame;
mod fuse;
mod inspect_err;
mod inspect_frame;
mod map_err;
mod map_frame;
mod with_trailers;

pub use self::box_body::{BoxBody, UnsyncBoxBody};
pub use self::collect::Collect;
pub use self::frame::Frame;
pub use self::fuse::Fuse;
pub use self::inspect_err::InspectErr;
pub use self::inspect_frame::InspectFrame;
pub use self::map_err::MapErr;
pub use self::map_frame::MapFrame;
pub use self::with_trailers::WithTrailers;
