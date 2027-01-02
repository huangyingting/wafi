//! Layers made of functions: `from_fn`, `from_fn_with_state`, `map_response`.

pub use super::Next;
use super::*;

/// Handler trait for middleware functions passed to [`from_fn`] / [`from_fn_with_state`].
pub trait MiddlewareFn<T, S>: Clone + Send + Sync + 'static {
    fn call(self, req: Request, next: Next, state: S) -> BoxFuture<'static, Response>;
}

impl<F, Fut, Res, S> MiddlewareFn<(), S> for F
where
    F: FnOnce(Request, Next) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
    Res: IntoResponse,
    S: Send + Sync + 'static,
{
    fn call(self, req: Request, next: Next, _state: S) -> BoxFuture<'static, Response> {
        Box::pin(async move { self(req, next).await.into_response() })
    }
}

macro_rules! impl_middleware_fn {
    ($($ty:ident),+) => {
        #[allow(non_snake_case)]
        impl<F, Fut, Res, S, $($ty),+> MiddlewareFn<($($ty,)+), S> for F
        where
            F: FnOnce($($ty,)+ Request, Next) -> Fut + Clone + Send + Sync + 'static,
            Fut: Future<Output = Res> + Send + 'static,
            Res: IntoResponse,
            S: Send + Sync + 'static,
            $($ty: FromRequestParts<S> + Send,)+
        {
            fn call(self, req: Request, next: Next, state: S) -> BoxFuture<'static, Response> {
                Box::pin(async move {
                    let (mut parts, body) = req.into_parts();
                    $(
                        let $ty = match $ty::from_request_parts(&mut parts, &state) {
                            Ok(v) => v,
                            Err(resp) => return resp,
                        };
                    )+
                    let req = wafi_http_types::Request::from_parts(parts, body);
                    self($($ty,)+ req, next).await.into_response()
                })
            }
        }
    };
}

impl_middleware_fn!(T1);
impl_middleware_fn!(T1, T2);
impl_middleware_fn!(T1, T2, T3);
impl_middleware_fn!(T1, T2, T3, T4);

pub struct FromFnLayer<F, T, S> {
    f: F,
    state: S,
    _marker: std::marker::PhantomData<fn() -> T>,
}

impl<F: Clone, T, S: Clone> Clone for FromFnLayer<F, T, S> {
    fn clone(&self) -> Self {
        Self {
            f: self.f.clone(),
            state: self.state.clone(),
            _marker: std::marker::PhantomData,
        }
    }
}

impl<F, T, S> Layer for FromFnLayer<F, T, S>
where
    F: MiddlewareFn<T, S>,
    T: 'static,
    S: Clone + Send + Sync + 'static,
{
    fn wrap(&self, next: Endpoint) -> Endpoint {
        let f = self.f.clone();
        let state = self.state.clone();
        Arc::new(move |req| {
            f.clone().call(
                req,
                Next {
                    inner: next.clone(),
                },
                state.clone(),
            )
        })
    }
}

/// Create a stateless middleware layer from an async function.
pub fn from_fn<F, T>(f: F) -> FromFnLayer<F, T, ()>
where
    F: MiddlewareFn<T, ()>,
{
    FromFnLayer {
        f,
        state: (),
        _marker: std::marker::PhantomData,
    }
}

/// Create a stateful middleware layer from an async function.
pub fn from_fn_with_state<F, T, S>(state: S, f: F) -> FromFnLayer<F, T, S>
where
    F: MiddlewareFn<T, S>,
    S: Clone + Send + Sync + 'static,
{
    FromFnLayer {
        f,
        state,
        _marker: std::marker::PhantomData,
    }
}

pub struct MapResponseLayer<F> {
    f: F,
}

impl<F: Clone> Clone for MapResponseLayer<F> {
    fn clone(&self) -> Self {
        Self { f: self.f.clone() }
    }
}

impl<F, Fut, Res> Layer for MapResponseLayer<F>
where
    F: Fn(Response) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
    Res: IntoResponse,
{
    fn wrap(&self, next: Endpoint) -> Endpoint {
        let f = self.f.clone();
        Arc::new(move |req| {
            let next = next.clone();
            let f = f.clone();
            Box::pin(async move {
                let resp = next(req).await;
                f(resp).await.into_response()
            })
        })
    }
}

/// Transform every response emitted by wrapped routes.
pub fn map_response<F, Fut, Res>(f: F) -> MapResponseLayer<F>
where
    F: Fn(Response) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
    Res: IntoResponse,
{
    MapResponseLayer { f }
}
