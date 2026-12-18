use std::cell::RefCell;
use std::ffi::c_void;
use std::io::Cursor;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;

use crate::{Error, Gateway, MAX_MESSAGE_LENGTH};

const MAX_CONTENT: usize = MAX_MESSAGE_LENGTH - 4096;

thread_local! {
    static RESPONSE_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[repr(C)]
pub struct Buffer {
    data: *mut u8,
    len: usize,
    capacity: usize,
}

impl Buffer {
    fn empty() -> Self {
        Self {
            data: std::ptr::null_mut(),
            len: 0,
            capacity: 0,
        }
    }
    fn from_vec(mut bytes: Vec<u8>) -> Self {
        let result = Self {
            data: bytes.as_mut_ptr(),
            len: bytes.len(),
            capacity: bytes.capacity(),
        };
        std::mem::forget(bytes);
        result
    }
}

type Callback = unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut u8, usize) -> usize;

#[unsafe(no_mangle)]
pub extern "C" fn heartstrings_pq_abi_version() -> u32 {
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn heartstrings_pq_new() -> *mut Gateway {
    catch_unwind(|| Gateway::new().map(|g| Box::into_raw(Box::new(g))))
        .ok()
        .and_then(Result::ok)
        .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn heartstrings_pq_free(gateway: *mut Gateway) {
    if !gateway.is_null() {
        drop(unsafe { Box::from_raw(gateway) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn heartstrings_pq_buffer_free(buffer: Buffer) {
    if !buffer.data.is_null() {
        drop(unsafe { Vec::from_raw_parts(buffer.data, buffer.len, buffer.capacity) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn heartstrings_pq_configuration(
    gateway: *const Gateway,
    out: *mut Buffer,
) -> i32 {
    if gateway.is_null() || out.is_null() {
        return 0;
    }
    unsafe { *out = Buffer::empty() };
    match catch_unwind(AssertUnwindSafe(|| unsafe {
        (&*gateway).configuration().to_vec()
    })) {
        Ok(bytes) => {
            unsafe { *out = Buffer::from_vec(bytes) };
            1
        }
        Err(_) => 0,
    }
}

fn inner_response(status: u16, body: &[u8]) -> Vec<u8> {
    let mut message = bhttp::Message::response(bhttp::StatusCode::try_from(status).unwrap());
    message.write_content(body);
    let mut encoded = Vec::new();
    message
        .write_bhttp(bhttp::Mode::KnownLength, &mut encoded)
        .unwrap();
    encoded
}

// Bound BHTTP fields before asking the general-purpose parser to allocate.
// This endpoint deliberately accepts only known-length messages with no fields.
fn bounded_inner(message: &[u8]) -> bool {
    fn integer(input: &[u8], cursor: &mut usize) -> Option<usize> {
        let first = *input.get(*cursor)?;
        let size = 1usize << (first >> 6);
        let bytes = input.get(*cursor..cursor.checked_add(size)?)?;
        let mut value = usize::from(first & 0x3f);
        for byte in &bytes[1..] {
            value = value.checked_mul(256)?.checked_add(usize::from(*byte))?;
        }
        *cursor += size;
        Some(value)
    }
    fn skip(input: &[u8], cursor: &mut usize, limit: usize) -> Option<()> {
        let size = integer(input, cursor)?;
        if size > limit {
            return None;
        }
        *cursor = cursor.checked_add(size)?;
        input.get(..*cursor)?;
        Some(())
    }
    let mut cursor = 0;
    if integer(message, &mut cursor) != Some(0) {
        return false;
    }
    for _ in 0..4 {
        if skip(message, &mut cursor, 4096).is_none() {
            return false;
        }
    }
    if integer(message, &mut cursor) != Some(0)
        || skip(message, &mut cursor, MAX_CONTENT).is_none()
        || integer(message, &mut cursor) != Some(0)
    {
        return false;
    }
    message[cursor..].iter().all(|byte| *byte == 0)
}

fn process_inner(
    message: &[u8],
    route: &[u8],
    callback: Callback,
    context: *mut c_void,
) -> Vec<u8> {
    if !bounded_inner(message) {
        return inner_response(400, b"Bad Request");
    }
    let mut cursor = Cursor::new(message);
    let request = match bhttp::Message::read_bhttp(&mut cursor) {
        Ok(value) => value,
        Err(_) => return inner_response(400, b"Bad Request"),
    };
    let consumed = cursor.position() as usize;
    if consumed > message.len()
        || message[consumed..].iter().any(|byte| *byte != 0)
        || request.control().method() != Some(b"POST".as_slice())
        || request.control().path() != Some(route)
        || !matches!(request.control().scheme(), Some(b"http" | b"https"))
        || !request.header().is_empty()
        || !request.trailer().is_empty()
        || request.content().len() > MAX_CONTENT
    {
        return inner_response(400, b"Bad Request");
    }
    let run_with_buffer = |output: &mut Vec<u8>| -> Vec<u8> {
        if output.len() < MAX_CONTENT {
            output.resize(MAX_CONTENT, 0);
        }
        let length = unsafe {
            callback(
                context,
                request.content().as_ptr(),
                request.content().len(),
                output.as_mut_ptr(),
                MAX_CONTENT,
            )
        };
        if length > MAX_CONTENT {
            return inner_response(500, b"Internal Server Error");
        }
        inner_response(200, &output[..length])
    };
    RESPONSE_SCRATCH.with(|cell| match cell.try_borrow_mut() {
        Ok(mut scratch) => run_with_buffer(&mut scratch),
        Err(_) => {
            let mut fallback = Vec::new();
            run_with_buffer(&mut fallback)
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn heartstrings_pq_handle(
    gateway: *const Gateway,
    input: *const u8,
    input_len: usize,
    route: *const u8,
    route_len: usize,
    callback: Option<Callback>,
    context: *mut c_void,
    out: *mut Buffer,
) -> i32 {
    if gateway.is_null()
        || input.is_null()
        || route.is_null()
        || out.is_null()
        || input_len > MAX_MESSAGE_LENGTH + 2048
        || route_len > 4096
        || callback.is_none()
    {
        return 0;
    }
    unsafe { *out = Buffer::empty() };
    let result = catch_unwind(AssertUnwindSafe(|| {
        let request = unsafe { slice::from_raw_parts(input, input_len) };
        let route = unsafe { slice::from_raw_parts(route, route_len) };
        unsafe { &*gateway }.handle(request, |plain| {
            process_inner(plain, route, callback.unwrap(), context)
        })
    }));
    match result {
        Ok(Ok(bytes)) => {
            unsafe { *out = Buffer::from_vec(bytes) };
            1
        }
        Ok(Err(Error::ReplayCapacityReached)) => -2,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decrypt_response, encrypt_request};
    use std::sync::atomic::{AtomicUsize, Ordering};

    unsafe extern "C" fn echo(
        ctx: *mut c_void,
        input: *const u8,
        len: usize,
        output: *mut u8,
        cap: usize,
    ) -> usize {
        let counter = unsafe { &*(ctx as *const AtomicUsize) };
        counter.fetch_add(1, Ordering::SeqCst);
        if len > cap {
            return usize::MAX;
        }
        unsafe { std::ptr::copy_nonoverlapping(input, output, len) };
        len
    }

    fn request(method: &[u8], path: &[u8], with_header: bool) -> Vec<u8> {
        let mut msg = bhttp::Message::request(
            method.to_vec(),
            b"https".to_vec(),
            b"localhost".to_vec(),
            path.to_vec(),
        );
        if with_header {
            msg.put_header("x-extra", "not supported");
        }
        msg.write_content(b"private");
        let mut result = Vec::new();
        msg.write_bhttp(bhttp::Mode::KnownLength, &mut result)
            .unwrap();
        result
    }

    #[test]
    fn ffi_round_trip_and_inner_validation() {
        let gateway = heartstrings_pq_new();
        assert!(!gateway.is_null());
        let mut config = Buffer::empty();
        assert_eq!(
            unsafe { heartstrings_pq_configuration(gateway, &mut config) },
            1
        );
        let config_data = unsafe { slice::from_raw_parts(config.data, config.len) }.to_vec();
        unsafe { heartstrings_pq_buffer_free(config) };
        let count = AtomicUsize::new(0);
        for (message, status) in [
            (request(b"POST", b"/secure", false), 200),
            (request(b"GET", b"/secure", false), 400),
            (request(b"POST", b"/other", false), 400),
            (request(b"POST", b"/secure", true), 400),
            (vec![0xff], 400),
        ] {
            let (encrypted, context) = encrypt_request(&config_data, &message).unwrap();
            let mut output = Buffer::empty();
            let result = unsafe {
                heartstrings_pq_handle(
                    gateway,
                    encrypted.as_ptr(),
                    encrypted.len(),
                    b"/secure".as_ptr(),
                    b"/secure".len(),
                    Some(echo),
                    (&count as *const AtomicUsize).cast_mut().cast(),
                    &mut output,
                )
            };
            assert_eq!(result, 1);
            let bytes = unsafe { slice::from_raw_parts(output.data, output.len) }.to_vec();
            unsafe { heartstrings_pq_buffer_free(output) };
            let plain = decrypt_response(context, &bytes).unwrap();
            let response = bhttp::Message::read_bhttp(&mut Cursor::new(plain)).unwrap();
            assert_eq!(response.control().status().unwrap().code(), status);
            if status == 200 {
                assert_eq!(response.content(), b"private");
            }
            let mut replay = Buffer::empty();
            assert_eq!(
                unsafe {
                    heartstrings_pq_handle(
                        gateway,
                        encrypted.as_ptr(),
                        encrypted.len(),
                        b"/secure".as_ptr(),
                        b"/secure".len(),
                        Some(echo),
                        (&count as *const AtomicUsize).cast_mut().cast(),
                        &mut replay,
                    )
                },
                0
            );
        }
        assert_eq!(count.load(Ordering::SeqCst), 1);
        unsafe { heartstrings_pq_free(gateway) };
    }
}
