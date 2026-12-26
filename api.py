"""Private, Render-ready downloader API for authorized media testing."""  # Explain this service's purpose.

import collections  # Track download attempts for rate limiting.
import hmac  # Compare credentials safely.
import ipaddress  # Reject initially non-public network destinations.
import json  # Read and return JSON API data.
import mimetypes  # Determine the downloaded file's content type.
import os  # Read server-only environment settings.
import signal  # Stop timed-out downloader processes.
import socket  # Resolve the approved source hostname.
import subprocess  # Launch the yt-dlp Python package with fixed options.
import sys  # Use the same Python interpreter as the server.
import tempfile  # Isolate and clean up temporary media files.
import threading  # Restrict concurrent requests.
import time  # Track rate limits and download timeouts.
from pathlib import Path  # Handle files without trusting user-supplied paths.
from urllib.parse import quote, urlsplit  # Validate source URLs and encode response filenames.

TOKEN = os.getenv("DOWNLOAD_API_TOKEN", "")  # Read the optional administrator token from Render's environment.
try:  # Parse optional individually issued friend credentials.
    token_map = json.loads(os.getenv("DOWNLOAD_API_TOKENS", "{}"))  # Read a server-side JSON mapping of client names to tokens.
except ValueError:  # Handle malformed administrator configuration.
    token_map = {}  # Fail closed for incorrectly configured friend credentials.
TOKENS = [value for value in ([TOKEN] + (list(token_map.values()) if isinstance(token_map, dict) else [])) if isinstance(value, str) and len(value) >= 32]  # Accept only configured strong tokens.
MEDIA_HOSTS = {host.strip().lower() for host in os.getenv("ALLOWED_MEDIA_HOSTS", "").split(",") if host.strip()}  # List exact authorized public source hostnames.
ORIGINS = {origin.strip().rstrip("/") for origin in os.getenv("FRONTEND_ORIGIN", "").split(",") if origin.strip()}  # Allow only configured browser origins.
if os.getenv("RENDER_EXTERNAL_URL"):  # Check whether Render supplied the service's own public URL.
    ORIGINS.add(os.environ["RENDER_EXTERNAL_URL"].rstrip("/"))  # Allow requests from the service origin when explicitly used there.
MAX_BYTES = 25 * 1024 * 1024  # Restrict each file to 25 MiB for low-traffic testing.
MAX_SECONDS = 90  # Limit downloading to 90 seconds per request.
REQUESTS_PER_HOUR = 10  # Limit authenticated download attempts per hour in this process.
LOCK = threading.Lock()  # Keep rate-limit operations thread-safe.
DOWNLOAD_SLOT = threading.BoundedSemaphore(1)  # Permit one active download at a time.
ATTEMPTS = collections.deque()  # Store recent authenticated download attempts.


def validate_url(value):  # Validate the initial source URL against the authorized host list.
    if not isinstance(value, str) or not 0 < len(value) <= 4096:  # Check the input type and size.
        raise ValueError("Enter a valid media URL.")  # Reject malformed input.
    try:  # Parse the supplied URL and port.
        parsed = urlsplit(value.strip())  # Separate URL components.
        port = parsed.port  # Validate the port format.
    except ValueError:  # Catch invalid URL syntax.
        raise ValueError("Enter a valid media URL.") from None  # Return a readable error.
    host = (parsed.hostname or "").lower()  # Normalize hostname for an exact allowlist comparison.
    if parsed.scheme != "https" or not host or parsed.username or parsed.password or port not in (None, 443):  # Require ordinary HTTPS without embedded credentials.
        raise ValueError("Use an authorized public HTTPS media link.")  # Reject unexpected URL schemes and ports.
    if not MEDIA_HOSTS or host not in MEDIA_HOSTS:  # Restrict access to explicitly approved source hosts.
        raise ValueError("This source hostname is not enabled by the project administrator.")  # Explain why the link is not allowed.
    try:  # Resolve the submitted source host before launching the downloader.
        addresses = socket.getaddrinfo(host, 443)  # Look up all DNS answers for the initial connection.
        if not addresses or any(not ipaddress.ip_address(item[4][0]).is_global for item in addresses):  # Reject non-global initial addresses.
            raise ValueError("Private network destinations are not allowed.")  # Reject internal network destinations.
    except OSError:  # Handle DNS failures.
        raise ValueError("Could not resolve this source hostname.") from None  # Report a usable error.
    return parsed.geturl()  # Return the validated initial source URL.


def auth_ok(header):  # Check the private test token sent by the browser.
    prefix = "Bearer "  # Identify the supported authorization method.
    if not TOKENS or not header.startswith(prefix):  # Refuse requests until a strong token is configured.
        return False  # Authentication failed.
    return any(hmac.compare_digest(header[len(prefix):].encode("utf-8"), token.encode("utf-8")) for token in TOKENS)  # Validate an individually issued credential.


def consume_request():  # Apply a global rate limit to authenticated attempts.
    now = time.monotonic()  # Use a clock unaffected by system-date changes.
    with LOCK:  # Prevent concurrent changes to the attempt list.
        while ATTEMPTS and now - ATTEMPTS[0] >= 3600:  # Remove attempts older than one hour.
            ATTEMPTS.popleft()  # Discard the expired entry.
        if len(ATTEMPTS) >= REQUESTS_PER_HOUR:  # Check the configured hourly cap.
            return False  # Block additional requests.
        ATTEMPTS.append(now)  # Record this authenticated attempt.
        return True  # Allow the current request.


def stop_process(process):  # Stop yt-dlp and any child processes on timeout.
    try:  # The process may already have finished.
        os.killpg(process.pid, signal.SIGKILL)  # Terminate the isolated process group on Render's Linux runtime.
    except ProcessLookupError:  # Ignore a process that has already exited.
        pass  # No additional cleanup is necessary.
    process.wait()  # Reap the child process.


def download_media(url):  # Download a single authorized file with strict testing limits.
    with tempfile.TemporaryDirectory(prefix="linkdrop-") as temporary:  # Create an isolated working directory.
        directory = Path(temporary)  # Convert the working directory to a pathlib object.
        command = [  # Build an argument list without accepting user-provided command flags.
            sys.executable, "-m", "yt_dlp",  # Execute the installed yt-dlp Python package.
            "--ignore-config", "--no-cache-dir",  # Avoid local configuration or persistent downloader cache.
            "--no-playlist", "--playlist-end", "1",  # Restrict processing to one media item.
            "--format", "b[ext=mp4]/b",  # Prefer a single pre-merged MP4; allow another single-file format as fallback.
            "--max-filesize", str(MAX_BYTES),  # Limit downloads with a known media size.
            "--socket-timeout", "15", "--retries", "1", "--fragment-retries", "1",  # Reduce waiting and repeat requests.
            "--restrict-filenames", "--quiet", "--no-warnings",  # Sanitize filenames and keep logs compact.
            "--output", str(directory / "%(title).100B [%(id).30B].%(ext)s"),  # Store files only under the temporary output path.
            "--", url,  # Treat the supplied URL as data, not command-line options.
        ]  # Finish constructing yt-dlp arguments.
        process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)  # Start the isolated media process.
        deadline = time.monotonic() + MAX_SECONDS  # Set the deadline for completing the operation.
        try:  # Watch for completion, timeouts, and oversized temporary files.
            while process.poll() is None:  # Continue until the child process exits.
                if time.monotonic() >= deadline:  # Stop excessively long requests.
                    raise RuntimeError("The download exceeded the 90-second test limit.")  # Return a clear timeout error.
                size = sum(item.stat().st_size for item in directory.iterdir() if item.is_file())  # Estimate current temporary file size.
                if size > MAX_BYTES:  # Stop large outputs, including partial files.
                    raise RuntimeError("The file exceeds the 25 MiB test limit.")  # Reject oversized output.
                time.sleep(0.25)  # Avoid a busy CPU loop while monitoring.
            if process.returncode != 0:  # Verify successful yt-dlp execution.
                raise RuntimeError("The source could not be downloaded. It may be unsupported or restricted.")  # Do not reveal internal process output.
            files = [item for item in directory.iterdir() if item.is_file() and not item.name.endswith((".part", ".ytdl", ".temp"))]  # Identify completed files.
            if len(files) != 1:  # Require exactly one completed media file.
                raise RuntimeError("No single media file was produced.")  # Explain the missing or ambiguous output.
            item = files[0]  # Select the resulting media file.
            if not 0 < item.stat().st_size <= MAX_BYTES:  # Validate the final file size.
                raise RuntimeError("The resulting file is empty or exceeds the 25 MiB limit.")  # Reject invalid final output.
            return item.name, item.read_bytes()  # Return the filename and bounded bytes before cleanup.
        finally:  # Ensure any unfinished downloader process is stopped.
            if process.poll() is None:  # Check whether the process is still running.
                stop_process(process)  # Stop it before deleting temporary files.


def app(environ, start_response):  # Main WSGI application served by Gunicorn.
    method = environ.get("REQUEST_METHOD", "GET")  # Read the HTTP request method.
    path = environ.get("PATH_INFO", "/")  # Read the requested endpoint.
    origin = environ.get("HTTP_ORIGIN", "")  # Read the requesting browser's origin.
    allowed = origin in ORIGINS  # Check the exact browser origin.
    common = [("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), ("Vary", "Origin")]  # Include common security and cache headers.
    if allowed:  # Add CORS headers only for explicitly approved origins.
        common.extend([("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Methods", "POST, GET, OPTIONS"), ("Access-Control-Allow-Headers", "Authorization, Content-Type"), ("Access-Control-Expose-Headers", "Content-Disposition")])  # Allow the browser to call the API and read the filename.

    def respond(status, body, content_type, extra=()):  # Return raw response bytes through WSGI.
        start_response(status, common + [("Content-Type", content_type), ("Content-Length", str(len(body)))] + list(extra))  # Set the HTTP response headers.
        return [body]  # Return the body as WSGI bytes.

    def json_response(status, data):  # Return a JSON response for health and error messages.
        return respond(status, json.dumps(data).encode("utf-8"), "application/json; charset=utf-8")  # Serialize data safely.

    if path in ("/", "/health") and method == "GET":  # Provide the Render health check endpoint.
        return json_response("200 OK", {"status": "ok", "service": "LinkDrop API"})  # Confirm the server is reachable.
    if path != "/api/download":  # Reject unknown API endpoints.
        return json_response("404 Not Found", {"error": "Endpoint not found."})  # Return a clear 404.
    if origin and not allowed:  # Refuse requests from unapproved browser origins.
        return json_response("403 Forbidden", {"error": "This website origin is not configured."})  # Protect the private API from other frontend origins.
    if method == "OPTIONS":  # Handle browser CORS preflight requests.
        return respond("204 No Content", b"", "text/plain")  # Approve only a previously validated origin.
    if method != "POST":  # Accept only POST when requesting media.
        return json_response("405 Method Not Allowed", {"error": "Use POST /api/download."})  # Explain the expected method.
    if not TOKENS:  # Detect missing or overly short server-only credentials.
        return json_response("503 Service Unavailable", {"error": "The administrator must configure the API token."})  # Fail closed instead of exposing an unauthenticated downloader.
    if not auth_ok(environ.get("HTTP_AUTHORIZATION", "")):  # Require a valid private token.
        return json_response("401 Unauthorized", {"error": "Invalid API token."})  # Reject unauthorized access.
    if environ.get("CONTENT_TYPE", "").split(";")[0].strip().lower() != "application/json":  # Require JSON.
        return json_response("415 Unsupported Media Type", {"error": "Send a JSON request."})  # Refuse other content types.
    try:  # Parse and validate the submitted body.
        length = int(environ.get("CONTENT_LENGTH") or "0")  # Read the declared request length.
        if not 0 < length <= 8192:  # Prevent oversized requests.
            raise ValueError("Invalid request size.")  # Reject excessive request bodies.
        payload = json.loads(environ["wsgi.input"].read(length))  # Decode the submitted JSON.
        if not isinstance(payload, dict):  # Require a JSON object.
            raise ValueError("Invalid request body.")  # Reject malformed request structures.
        url = validate_url(payload.get("url"))  # Validate the permitted source link.
    except (ValueError, UnicodeError) as error:  # Report invalid input before running the downloader.
        return json_response("400 Bad Request", {"error": str(error)})  # Return a usable validation response.
    if not DOWNLOAD_SLOT.acquire(blocking=False):  # Check whether another download is currently active.
        return json_response("429 Too Many Requests", {"error": "Another download is active. Try again shortly."})  # Prevent concurrent media processing.
    try:  # Keep the slot held during the complete operation.
        if not consume_request():  # Apply the hourly test limit.
            return json_response("429 Too Many Requests", {"error": "Hourly test download limit reached."})  # Avoid unexpected bandwidth usage.
        filename, content = download_media(url)  # Process the authorized media URL.
        content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"  # Identify the response MIME type.
        disposition = "attachment; filename*=UTF-8''" + quote(filename, safe="")  # Encode the sanitized download filename.
        return respond("200 OK", content, content_type, [("Content-Disposition", disposition)])  # Return the completed file as a browser download.
    except RuntimeError as error:  # Handle expected timeout, size, and media-provider errors.
        return json_response("422 Unprocessable Entity", {"error": str(error)})  # Explain why the download failed.
    except Exception:  # Handle unexpected processing problems safely.
        return json_response("500 Internal Server Error", {"error": "The server could not prepare this download."})  # Do not reveal internal details.
    finally:  # Always release the single active-download slot.
        DOWNLOAD_SLOT.release()  # Allow another request after this one finishes.
