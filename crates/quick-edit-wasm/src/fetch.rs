//! Browser `fetch()` implementation of [`quick_edit_core::bucket::HttpTransport`].
//! Works in both `Window` and `WorkerGlobalScope`.

#![cfg(target_arch = "wasm32")]

use js_sys::{Promise, Uint8Array};
use quick_edit_core::bucket::{HttpMethod, HttpRequest, HttpResponse, HttpTransport, TransportError};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    AbortController, Headers, Request, RequestCache, RequestCredentials, RequestInit, RequestMode,
    RequestRedirect, Response, ResponseType,
};

#[derive(Clone, Default)]
pub struct FetchTransport {
    timeout_ms: Option<i32>,
}

impl FetchTransport {
    pub fn new(timeout_ms: Option<i32>) -> Self {
        Self { timeout_ms }
    }
}

impl HttpTransport for FetchTransport {
    fn supports_conditional_get(&self) -> bool {
        // Cloudflare R2 omits `Access-Control-Allow-Origin` on `304 Not Modified` responses,
        // causing Safari/Chrome to reject conditional `GET head` polls as CORS errors.
        // Skipping `If-None-Match` also makes `GET` a CORS simple request (1 RTT, no OPTIONS).
        false
    }

    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let init = RequestInit::new();
        init.set_method(match request.method {
            HttpMethod::Get => "GET",
            HttpMethod::Put => "PUT",
            HttpMethod::Delete => "DELETE",
        });
        init.set_mode(RequestMode::Cors);
        init.set_credentials(RequestCredentials::Omit);
        init.set_redirect(RequestRedirect::Manual);
        init.set_cache(RequestCache::NoStore);

        if !request.headers.is_empty() {
            let headers = Headers::new()
                .map_err(|err| TransportError::Fatal(format!("creating Headers: {err:?}")))?;
            for (name, value) in &request.headers {
                headers
                    .set(name, value)
                    .map_err(|err| TransportError::Fatal(format!("setting header {name}: {err:?}")))?;
            }
            init.set_headers(&headers);
        }

        if let Some(body) = &request.body {
            let arr = Uint8Array::from(body.as_slice());
            init.set_body(arr.as_ref());
        }

        let controller = AbortController::new().ok();
        let mut timeout_id: Option<i32> = None;
        if let (Some(ctrl), Some(ms)) = (&controller, self.timeout_ms) {
            let signal = ctrl.signal();
            init.set_signal(Some(&signal));
            timeout_id = schedule_abort(ctrl, ms);
        }

        let req = Request::new_with_str_and_init(&request.url, &init)
            .map_err(|err| TransportError::Fatal(format!("building Request: {err:?}")))?;

        let result = fetch_promise(&req);
        let resp_val = match result {
            Ok(promise) => JsFuture::from(promise).await,
            Err(err) => {
                clear_abort_timeout(timeout_id);
                return Err(err);
            }
        };

        let resp_val = match resp_val {
            Ok(val) => val,
            Err(err) => {
                clear_abort_timeout(timeout_id);
                return Err(TransportError::Transient(format!("fetch failed: {err:?}")));
            }
        };

        let response: Response = resp_val
            .dyn_into()
            .map_err(|_| TransportError::Fatal("fetch did not return a Response".into()))?;

        // Reject redirects explicitly (`redirect: "manual"` returns an opaqueredirect with status 0).
        if response.type_() == ResponseType::Opaqueredirect {
            clear_abort_timeout(timeout_id);
            return Err(TransportError::Fatal("unexpected HTTP redirect".into()));
        }

        let status = response.status();
        let mut etags = Vec::new();
        if let Ok(Some(raw_etag)) = response.headers().get("etag") {
            // Browser Fetch API joins duplicate headers with ", ". Split carefully only if
            // multiple quoted ETags were joined, preserving single quoted ETags intact.
            etags.push(raw_etag);
        }

        let body = if (status == 200 && request.method == HttpMethod::Get) || status == 404 {
            let buf_promise = response
                .array_buffer()
                .map_err(|err| TransportError::Transient(format!("reading response body: {err:?}")))?;
            let buf_val = JsFuture::from(buf_promise)
                .await
                .map_err(|err| TransportError::Transient(format!("awaiting response body: {err:?}")))?;
            let mut bytes = Uint8Array::new(&buf_val).to_vec();
            if status == 404 && bytes.len() > 4096 {
                bytes.truncate(4096);
            }
            bytes
        } else {
            Vec::new()
        };

        clear_abort_timeout(timeout_id);
        Ok(HttpResponse {
            status,
            etags,
            body,
        })
    }
}

fn fetch_promise(req: &Request) -> Result<Promise, TransportError> {
    let global = js_sys::global();
    if let Ok(win) = global.clone().dyn_into::<web_sys::Window>() {
        return Ok(win.fetch_with_request(req));
    }
    if let Ok(worker) = global.dyn_into::<web_sys::WorkerGlobalScope>() {
        return Ok(worker.fetch_with_request(req));
    }
    Err(TransportError::Fatal(
        "fetch unavailable in this JS global".into(),
    ))
}

fn schedule_abort(ctrl: &AbortController, ms: i32) -> Option<i32> {
    let abort_fn = js_sys::Reflect::get(ctrl.as_ref(), &"abort".into()).ok()?;
    let bound = abort_fn
        .dyn_ref::<js_sys::Function>()?
        .bind0(ctrl.as_ref());
    let global = js_sys::global();
    if let Ok(win) = global.clone().dyn_into::<web_sys::Window>() {
        return win
            .set_timeout_with_callback_and_timeout_and_arguments_0(&bound, ms)
            .ok();
    }
    if let Ok(worker) = global.dyn_into::<web_sys::WorkerGlobalScope>() {
        return worker
            .set_timeout_with_callback_and_timeout_and_arguments_0(&bound, ms)
            .ok();
    }
    None
}

fn clear_abort_timeout(id: Option<i32>) {
    let Some(id) = id else {
        return;
    };
    let global = js_sys::global();
    if let Ok(win) = global.clone().dyn_into::<web_sys::Window>() {
        win.clear_timeout_with_handle(id);
    } else if let Ok(worker) = global.dyn_into::<web_sys::WorkerGlobalScope>() {
        worker.clear_timeout_with_handle(id);
    }
}
