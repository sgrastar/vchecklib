//! Just enough HTTP/1.1 for the relay: one request per connection, a body
//! with a `Content-Length`, and a response that closes the connection.
//! Put a TLS-terminating tunnel or reverse proxy in front of it; wallets
//! only talk HTTPS.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

const MAX_HEAD_BYTES: usize = 16 * 1024;
/// A whole request must arrive within this time.
const REQUEST_DEADLINE: Duration = Duration::from_secs(30);

pub struct Request {
    pub method: String,
    /// The path without the query string.
    pub path: String,
    pub content_type: String,
    pub user_agent: String,
    pub body: Vec<u8>,
}

pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub location: Option<String>,
}

impl Response {
    pub fn new(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self { status, content_type, body: body.into(), location: None }
    }

    pub fn text(status: u16, message: &str) -> Self {
        Self::new(status, "text/plain; charset=utf-8", format!("{message}\n"))
    }

    pub fn html(body: String) -> Self {
        Self::new(200, "text/html; charset=utf-8", body)
    }

    pub fn see_other(location: String) -> Self {
        Self { location: Some(location), ..Self::text(303, "see other") }
    }
}

/// Read one request. The error is the status code to answer with.
pub fn read_request<S: Read + Write>(stream: &mut S, max_body: usize) -> Result<Request, u16> {
    let started = Instant::now();
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        // The same answer however the request was split into reads.
        match buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            Some(at) if at > MAX_HEAD_BYTES => return Err(431),
            Some(at) => break at,
            None if buffer.len() > MAX_HEAD_BYTES + 3 => return Err(431),
            None => {}
        }
        read_some(stream, &mut chunk, &mut buffer, started)?;
    };
    let head = std::str::from_utf8(&buffer[..head_end]).map_err(|_| 400u16)?;
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next().unwrap_or("").split(' ');
    let (Some(method), Some(target), Some(version)) = (request_line.next(), request_line.next(), request_line.next())
    else {
        return Err(400);
    };
    if !version.starts_with("HTTP/1.") || !target.starts_with('/') {
        return Err(400);
    }
    let mut request = Request {
        method: method.to_string(),
        path: target.split('?').next().unwrap_or("/").to_string(),
        content_type: String::new(),
        user_agent: String::new(),
        body: Vec::new(),
    };
    let mut length: Option<usize> = None;
    let mut expects_continue = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else { return Err(400) };
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            // One length, in digits: two that differ would let a proxy and
            // this server disagree about where the body ends.
            "content-length" => {
                if length.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(400);
                }
                length = Some(value.parse().map_err(|_| 400u16)?);
            }
            // Chunked bodies are not read.
            "transfer-encoding" => return Err(411),
            "content-type" => request.content_type = value.to_ascii_lowercase(),
            "user-agent" => request.user_agent = value.to_string(),
            "expect" => expects_continue = value.eq_ignore_ascii_case("100-continue"),
            _ => {}
        }
    }
    let length = length.unwrap_or(0);
    if length > max_body {
        return Err(413);
    }
    let mut body = buffer.split_off(head_end + 4);
    if expects_continue && body.len() < length {
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").map_err(|_| 400u16)?;
    }
    while body.len() < length {
        read_some(stream, &mut chunk, &mut body, started)?;
    }
    body.truncate(length);
    request.body = body;
    Ok(request)
}

fn read_some<S: Read>(stream: &mut S, chunk: &mut [u8], into: &mut Vec<u8>, started: Instant) -> Result<(), u16> {
    if started.elapsed() > REQUEST_DEADLINE {
        return Err(408);
    }
    match stream.read(chunk) {
        Ok(0) => Err(400),
        Ok(n) => {
            into.extend_from_slice(&chunk[..n]);
            Ok(())
        }
        Err(_) => Err(408),
    }
}

pub fn write_response<S: Write>(stream: &mut S, response: &Response) -> std::io::Result<()> {
    let reason = match response.status {
        200 => "OK",
        303 => "See Other",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nConnection: close\r\n",
        response.status,
        response.content_type,
        response.body.len()
    );
    if let Some(location) = &response.location {
        head.push_str(&format!("Location: {location}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()
}
