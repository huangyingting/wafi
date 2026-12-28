//! One frame of a body: a chunk of data or the trailers.

use crate::HeaderMap;

/// A frame of a body: data, or the trailing header fields.
#[derive(Debug)]
pub struct Frame<T> {
    kind: Kind<T>,
}

#[derive(Debug)]
enum Kind<T> {
    Data(T),
    Trailers(HeaderMap),
}

impl<T> Frame<T> {
    /// A data frame.
    pub fn data(buf: T) -> Self {
        Frame {
            kind: Kind::Data(buf),
        }
    }

    /// A trailers frame.
    pub fn trailers(map: HeaderMap) -> Self {
        Frame {
            kind: Kind::Trailers(map),
        }
    }

    /// The frame with its data mapped by `f` (trailers pass unchanged).
    pub fn map_data<F, D>(self, f: F) -> Frame<D>
    where
        F: FnOnce(T) -> D,
    {
        match self.kind {
            Kind::Data(data) => Frame::data(f(data)),
            Kind::Trailers(map) => Frame::trailers(map),
        }
    }

    /// Whether this is a data frame.
    pub fn is_data(&self) -> bool {
        matches!(self.kind, Kind::Data(_))
    }

    /// The data, or the frame back if it holds trailers.
    pub fn into_data(self) -> Result<T, Self> {
        match self.kind {
            Kind::Data(data) => Ok(data),
            kind => Err(Frame { kind }),
        }
    }

    /// The data, if this is a data frame.
    pub fn data_ref(&self) -> Option<&T> {
        match &self.kind {
            Kind::Data(data) => Some(data),
            Kind::Trailers(_) => None,
        }
    }

    /// The data, mutably, if this is a data frame.
    pub fn data_mut(&mut self) -> Option<&mut T> {
        match &mut self.kind {
            Kind::Data(data) => Some(data),
            Kind::Trailers(_) => None,
        }
    }

    /// Whether this is a trailers frame.
    pub fn is_trailers(&self) -> bool {
        matches!(self.kind, Kind::Trailers(_))
    }

    /// The trailers, or the frame back if it holds data.
    pub fn into_trailers(self) -> Result<HeaderMap, Self> {
        match self.kind {
            Kind::Trailers(map) => Ok(map),
            kind => Err(Frame { kind }),
        }
    }

    /// The trailers, if this is a trailers frame.
    pub fn trailers_ref(&self) -> Option<&HeaderMap> {
        match &self.kind {
            Kind::Trailers(map) => Some(map),
            Kind::Data(_) => None,
        }
    }

    /// The trailers, mutably, if this is a trailers frame.
    pub fn trailers_mut(&mut self) -> Option<&mut HeaderMap> {
        match &mut self.kind {
            Kind::Trailers(map) => Some(map),
            Kind::Data(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Frame;
    use crate::HeaderMap;

    #[test]
    fn data_frames() {
        let mut f = Frame::data(3u8);
        assert!(f.is_data() && !f.is_trailers());
        assert_eq!(f.data_ref(), Some(&3));
        *f.data_mut().unwrap() = 4;
        assert!(f.trailers_ref().is_none());
        let f = f.map_data(|d| d as u32 * 10);
        assert_eq!(f.data_ref(), Some(&40));
        let f = f.into_trailers().unwrap_err();
        assert_eq!(f.into_data().ok(), Some(40));
    }

    #[test]
    fn trailers_frames() {
        let mut f: Frame<u8> = Frame::trailers(HeaderMap::new());
        assert!(f.is_trailers() && !f.is_data());
        assert!(f.data_ref().is_none() && f.data_mut().is_none());
        assert!(f.trailers_mut().unwrap().is_empty());
        let f = f.map_data(|d| d as u32);
        let f = f.into_data().unwrap_err();
        assert!(f.into_trailers().unwrap().is_empty());
    }
}
