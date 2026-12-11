/**
 * `Content-Length` framing, client side.
 *
 * The engine escapes non-ASCII text (`ensure_ascii=True` in
 * `engine/src/sentinel_engine/protocol.py`), so every *reply* body is ASCII and
 * the declared length is both its byte count and its character count.  That
 * invariant is what lets this decoder slice an accumulated string by character
 * index without drifting; it is stated in `docs/02-architecture.md` section 3.
 *
 * Requests are not escaped: a `scan.file` path may contain non-ASCII characters
 * (a directory called `proyectos`, say), so `encodeFrame` must send the UTF-8
 * **byte** length.  Sending `body.length` would understate the frame for any
 * non-ASCII path and desynchronise the engine's reader.
 */

const HEADER_END = "\r\n\r\n";
const MAX_FRAME_BYTES = 8 * 1024 * 1024;

export function encodeFrame(payload: unknown): string {
  const body = JSON.stringify(payload);
  // `Content-Length` counts bytes, and `JSON.stringify` leaves non-ASCII
  // characters unescaped, so the UTF-8 length is required here.
  return "Content-Length: " + Buffer.byteLength(body, "utf8") + HEADER_END + body;
}

export function parseContentLength(header: string): number {
  for (const line of header.split("\r\n")) {
    const separator = line.indexOf(":");
    if (separator < 0) {
      continue;
    }
    const name = line.slice(0, separator).trim().toLowerCase();
    if (name !== "content-length") {
      continue;
    }
    const value = Number.parseInt(line.slice(separator + 1).trim(), 10);
    if (!Number.isInteger(value) || value < 0) {
      throw new Error("invalid Content-Length");
    }
    return value;
  }
  throw new Error("missing Content-Length header");
}

export class FrameDecoder {
  private buffer = "";

  push(chunk: string): unknown[] {
    this.buffer += chunk;
    const frames: unknown[] = [];

    for (;;) {
      const headerEnd = this.buffer.indexOf(HEADER_END);
      if (headerEnd < 0) {
        return frames;
      }

      const length = parseContentLength(this.buffer.slice(0, headerEnd));
      if (length > MAX_FRAME_BYTES) {
        throw new Error("frame exceeds the 8 MiB ceiling");
      }

      const bodyStart = headerEnd + HEADER_END.length;
      if (this.buffer.length < bodyStart + length) {
        return frames;
      }

      const body = this.buffer.slice(bodyStart, bodyStart + length);
      this.buffer = this.buffer.slice(bodyStart + length);
      frames.push(JSON.parse(body));
    }
  }
}
