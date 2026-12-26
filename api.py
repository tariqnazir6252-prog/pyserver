"""Private, Render-ready downloader API for authorized media testing."""  # Explain this service's purpose.

import base64  # Encode a temporary proxy authentication credential.
import collections  # Track download attempts for rate limiting.
import hmac  # Compare credentials safely.
import ipaddress  # Reject initially non-public network destinations.
import json  # Read and return JSON API data.
import mimetypes  # Determine the downloaded file's content type.
import os  # Read server-only environment settings.
import re  # Remove URLs and control characters from diagnostic output.
import select  # Relay traffic through guarded HTTPS tunnels.
import secrets  # Generate per-download proxy credentials.
import signal  # Stop timed-out downloader processes.
import socket  # Resolve the approved source hostname.
import subprocess  # Launch the yt-dlp Python package with fixed options.
import sys  # Use the same Python interpreter as the server.
import tempfile  # Isolate and clean up temporary media files.
import threading  # Restrict concurrent requests.
import time  # Track rate limits and download timeouts.
from importlib.metadata import PackageNotFoundError, version as package_version  # Report the installed yt-dlp package version.
from contextlib import contextmanager  # Cleanly start and stop the temporary proxy.
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # Provide the guarded local proxy.
from pathlib import Path  # Handle files without trusting user-supplied paths.
from urllib.parse import quote, urlsplit  # Validate source URLs and encode response filenames.

TOKEN = os.getenv("DOWNLOAD_API_TOKEN", "")  # Read the optional administrator token from Render's environment.
try:  # Parse optional individually issued friend credentials.
    token_map = json.loads(os.getenv("DOWNLOAD_API_TOKENS", "{}"))  # Read a server-side JSON mapping of client names to tokens.
except ValueError:  # Handle malformed administrator configuration.
    token_map = {}  # Fail closed for incorrectly configured friend credentials.
TOKENS = [value for value in ([TOKEN] + (list(token_map.values()) if isinstance(token_map, dict) else [])) if isinstance(value, str) and len(value) >= 32]  # Accept only configured strong tokens.
MEDIA_HOSTS = {host.strip().lower() for host in os.getenv("ALLOWED_MEDIA_HOSTS", "").split(",") if host.strip()}  # Set ALL to allow public HTTPS source hosts or list exact hostnames.
ALL_PUBLIC_SOURCES = "all" in MEDIA_HOSTS or "*" in MEDIA_HOSTS  # Enable broad public-source mode only when explicitly configured.
ORIGINS = {origin.strip().rstrip("/") for origin in os.getenv("FRONTEND_ORIGIN", "ALL").split(",") if origin.strip()}  # ALL permits any website, while a list optionally restricts origins.
ALLOW_ANY_ORIGIN = any(origin.upper() in ("ALL", "*") for origin in ORIGINS)  # Enable universal CORS explicitly without enabling unauthenticated downloads.
if os.getenv("RENDER_EXTERNAL_URL"):  # Check whether Render supplied the service's own public URL.
    ORIGINS.add(os.environ["RENDER_EXTERNAL_URL"].rstrip("/"))  # Allow requests from the service origin when explicitly used there.
MAX_BYTES = 25 * 1024 * 1024  # Restrict each file to 25 MiB for low-traffic testing.
MAX_SECONDS = 90  # Limit downloading to 90 seconds per request.
REQUESTS_PER_HOUR = 10  # Limit authenticated download attempts per hour in this process.
LOCK = threading.Lock()  # Keep rate-limit operations thread-safe.
DOWNLOAD_SLOT = threading.BoundedSemaphore(1)  # Permit one active download at a time.
ATTEMPTS = collections.deque()  # Store recent authenticated download attempts.


# A request-scoped HTTPS proxy for normal yt-dlp network requests.

MAX_PROXY_BYTES = 64 * 1024 * 1024  # Cap aggregate tunnel traffic per test job.


def public_ipv4_addresses(host):  # Resolve a source hostname using IPv4 and reject special network destinations.
    if not host or any(ord(ch) <= 32 for ch in host):  # Refuse malformed hostnames.
        raise ValueError("Invalid hostname.")  # Stop unsafe input.
    try:  # Resolve the hostname without initiating a connection to the media server.
        answers = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)  # Restrict authorized egress to IPv4.
    except OSError:  # Catch failed DNS resolution.
        raise ValueError("Could not resolve a public IPv4 destination.") from None  # Return a clear error.
    if not answers:  # Require at least one usable result.
        raise ValueError("No public IPv4 destination found.")  # Reject unsupported hosts.
    endpoints = []  # Prepare the list of checked IP address tuples.
    for family, kind, proto, _, address in answers:  # Check all resolved IPv4 addresses.
        ip = ipaddress.IPv4Address(address[0])  # Interpret the resolved IP address exactly.
        if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified:  # Deny private, loopback, link-local, shared and special destinations.
            raise ValueError("Private or non-public network destinations are blocked.")  # Fail closed for mixed DNS answers.
        endpoints.append((family, kind, proto, address))  # Keep the resolved address for DNS-pinned connections.
    return endpoints  # Supply checked numeric endpoints only.


def connect_public(host):  # Open a connection only to a validated, pinned public IPv4 address.
    endpoints = public_ipv4_addresses(host)  # Revalidate DNS on every CONNECT request, including redirect destinations.
    for family, kind, proto, address in endpoints:  # Try the checked IPv4 addresses for this hostname.
        outgoing = socket.socket(family, kind, proto)  # Open a new TCP socket.
        outgoing.settimeout(10)  # Limit individual connection attempts.
        try:  # Connect to a numeric address rather than resolving the hostname again.
            outgoing.connect(address)  # Connect only to the previously validated public IP.
            return outgoing  # Return the pinned connection.
        except OSError:  # Catch a failed network connection.
            outgoing.close()  # Release the failed socket immediately.
    raise OSError("Public source connection failed.")  # Refuse unreachable media sources.


class GuardedProxyHandler(BaseHTTPRequestHandler):  # Handle authenticated HTTPS CONNECT requests.
    protocol_version = "HTTP/1.1"  # Provide the protocol version expected by standard proxy clients.

    def log_message(self, *_):  # Disable routine proxy logs containing media hostnames.
        pass  # Keep requested source details out of the service logs.

    def do_CONNECT(self):  # Open a guarded TLS tunnel to an approved public destination.
        self.close_connection = True  # Do not reuse a tunnel after its transfer ends.
        supplied = self.headers.get("Proxy-Authorization", "")  # Read the temporary proxy credential.
        if not hmac.compare_digest(supplied.encode("utf-8"), self.server.proxy_auth.encode("utf-8")):  # Reject callers that do not possess this job's private proxy credential.
            self.send_response(407, "Proxy Authentication Required")  # Request standard HTTP proxy authentication.
            self.send_header("Proxy-Authenticate", 'Basic realm="LinkDrop"')  # Advertise the expected credential format.
            self.send_header("Content-Length", "0")  # Send an empty authentication response.
            self.end_headers()  # Finish the response.
            return  # Do not create an outbound connection.
        try:  # Validate the CONNECT authority and resolve its destination again.
            parsed = urlsplit("//" + self.path)  # Parse the requested host and port.
            if not parsed.hostname or parsed.port != 443 or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:  # Accept only HTTPS tunnels on port 443.
                raise ValueError("Only public HTTPS connections are allowed.")  # Reject arbitrary ports and malformed authority values.
            outgoing = connect_public(parsed.hostname)  # Connect to the newly validated and pinned IP address.
        except (ValueError, OSError):  # Handle blocked destinations or unreachable hosts.
            self.send_error(403, "Destination unavailable or blocked")  # Refuse the tunnel without exposing internal details.
            return  # Never connect to an unsafe fallback address.
        try:  # Relay encrypted bytes without intercepting TLS or disabling certificate verification.
            self.send_response(200, "Connection Established")  # Inform yt-dlp that the HTTPS tunnel is ready.
            self.end_headers()  # Finish the CONNECT handshake.
            client = self.connection  # Reference the connecting local downloader socket.
            client.settimeout(10)  # Prevent inactive clients from blocking forever.
            while not self.server.stopping.is_set() and time.monotonic() < self.server.deadline:  # Stop when the download job ends.
                readable, _, _ = select.select([client, outgoing], [], [], 1)  # Wait briefly for tunnel data in either direction.
                for source in readable:  # Process every socket ready to send data.
                    data = source.recv(65536)  # Read a bounded chunk.
                    if not data:  # Stop when either peer closes the tunnel.
                        return  # End the completed connection.
                    with self.server.traffic_lock:  # Protect the shared job traffic counter.
                        self.server.traffic += len(data)  # Account for traffic across every tunnel.
                        if self.server.traffic > MAX_PROXY_BYTES:  # Enforce a hard aggregate traffic ceiling.
                            self.server.stopping.set()  # Stop all network tunnels for this job.
                            return  # Prevent further transfer.
                    target = outgoing if source is client else client  # Find the opposite socket.
                    target.sendall(data)  # Relay the encrypted bytes.
        except (OSError, ValueError):  # Handle network disconnects and malformed socket states.
            pass  # Let the media process report a failed transfer if applicable.
        finally:  # Always close the remote socket.
            outgoing.close()  # Release the pinned network connection.


class GuardedProxyServer(ThreadingHTTPServer):  # Run an ephemeral proxy for one authenticated download job.
    daemon_threads = True  # Avoid leaving the server process waiting for stale tunnel threads.

    def __init__(self):  # Configure a new loopback-only proxy.
        super().__init__(("127.0.0.1", 0), GuardedProxyHandler)  # Bind to an automatically assigned local port.
        password = secrets.token_urlsafe(24)  # Create a cryptographically random per-job proxy password.
        self.proxy_auth = "Basic " + base64.b64encode(("linkdrop:" + password).encode("utf-8")).decode("ascii")  # Configure standard HTTP proxy authentication.
        self.proxy_url = "http://linkdrop:" + password + "@127.0.0.1:" + str(self.server_port)  # Provide the authenticated proxy URL to yt-dlp.
        self.stopping = threading.Event()  # Track whether the job has finished or exceeded traffic limits.
        self.deadline = time.monotonic() + MAX_SECONDS  # Set the lifetime of this job's network tunnels.
        self.traffic = 0  # Track all transferred tunnel bytes.
        self.traffic_lock = threading.Lock()  # Protect aggregate bandwidth accounting.
        self.tunnel_slots = threading.BoundedSemaphore(12)  # Limit concurrent CONNECT requests for this job.

    def get_request(self):  # Receive a connection to the loopback proxy.
        connection, address = super().get_request()  # Accept the local socket.
        connection.settimeout(10)  # Restrict idle handshake duration.
        return connection, address  # Supply the request socket to the server.

    def process_request(self, request, address):  # Limit the number of active proxy handlers.
        if not self.tunnel_slots.acquire(blocking=False):  # Check the per-job connection budget.
            self.shutdown_request(request)  # Close excess connections immediately.
            return  # Avoid creating another handler thread.
        try:  # Start the normal threaded handler.
            super().process_request(request, address)  # Delegate handling to the HTTP server.
        except Exception:  # Handle a failure before a request thread starts.
            self.tunnel_slots.release()  # Return the admission slot.
            raise  # Let the server record the unexpected internal exception.

    def process_request_thread(self, request, address):  # Release the slot after a handler is done.
        try:  # Run normal request handling.
            super().process_request_thread(request, address)  # Service the authenticated tunnel.
        finally:  # Always release the connection budget.
            self.tunnel_slots.release()  # Permit another request.


@contextmanager  # Supply a job-scoped network guard with automatic shutdown.
def guarded_proxy():  # Start and stop a temporary proxy around one yt-dlp invocation.
    with GuardedProxyServer() as proxy:  # Allocate the local-only listener.
        worker = threading.Thread(target=proxy.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)  # Prepare the proxy server thread.
        worker.start()  # Start accepting guarded CONNECT requests.
        try:  # Keep the proxy alive during processing.
            yield proxy  # Supply the authenticated proxy configuration.
        finally:  # Shut down every network tunnel after completion.
            proxy.stopping.set()  # Signal active proxy handlers to exit.
            proxy.shutdown()  # Stop accepting connections.
            worker.join(timeout=2)  # Wait briefly for server-loop termination.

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
    if not ALL_PUBLIC_SOURCES and host not in MEDIA_HOSTS:  # Apply the exact allowlist unless ALL mode was explicitly selected.
        raise ValueError("This source hostname is not enabled by the project administrator.")  # Explain why the link is not allowed.
    public_ipv4_addresses(host)  # Refuse private initial destinations; the proxy repeats the check for normal subsequent network requests.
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


MAX_DIAGNOSTIC_BYTES = 256 * 1024  # Limit temporary diagnostic output per job.


def classify_downloader_error(stderr):  # Translate downloader output into a safe actionable error.
    message = stderr.lower()  # Compare messages without relying on letter case.
    if any(text in message for text in ("proxy authentication required", "407 proxy", "tunnel connection failed", "proxyerror", "destination unavailable or blocked")):  # Detect failure inside the guarded connection path.
        return "Network guard: the downloader could not establish an allowed HTTPS connection to the source."  # Preserve network protection while explaining the failure.
    if any(text in message for text in ("no module named yt_dlp", "no such option", "unrecognized arguments", "unknown option")):  # Detect installation or command-line problems.
        return "Configuration: the installed yt-dlp package is missing or incompatible with this API configuration."  # Point the administrator toward the dependency setup.
    if any(text in message for text in ("sign in to confirm", "not a bot", "login required", "log in", "requires authentication", "members-only", "private video", "age-restricted", "not available in your country", "drm protected", "drm-protected")):  # Recognize explicit source access restrictions.
        return "Source restriction: the media provider requires sign-in, verification, or additional authorized access. The API does not bypass these restrictions."  # Avoid bypassing source restrictions.
    if any(text in message for text in ("http error 429", "429 too many requests", "too many requests")):  # Recognize provider-side rate limiting.
        return "Source rate limit: the media provider is refusing additional requests. Wait and try an authorized source later."  # Explain temporary rate limiting.
    if any(text in message for text in ("javascript runtime", "js runtime", "yt-dlp-ejs", "javascript challenge", "challenge solving failed")):  # Recognize runtime or extraction warnings.
        return "Extraction dependency: yt-dlp reports a missing or incompatible JavaScript runtime or extraction component."  # Identify an actual runtime-related diagnostic.
    if any(text in message for text in ("requested format is not available", "no video formats found", "only images are available", "no suitable formats", "no formats available")):  # Recognize unavailable formats.
        return "Format unavailable: the source did not offer a single supported media file to this test API."  # Explain the API's pre-merged format restriction.
    if any(text in message for text in ("http error 403", "403 forbidden", "access denied", "http error 401")):  # Recognize source-side access rejection.
        return "Source access denied: the media provider refused the request from the hosting server."  # Do not guess why access was denied.
    if "unsupported url" in message or "unsupported site" in message:  # Identify an unsupported extractor.
        return "Unsupported source: this URL is not supported by the installed yt-dlp version."  # Explain compatibility failure.
    if any(text in message for text in ("video unavailable", "http error 404", "not found", "this video is unavailable", "removed by")):  # Recognize unavailable source content.
        return "Source unavailable: the linked media is unavailable to the downloader."  # Avoid speculating about deletion or privacy.
    if any(text in message for text in ("timed out", "connection refused", "network is unreachable", "name resolution", "certificate verify failed", "unable to download webpage")):  # Recognize ordinary connection problems.
        return "Source connection failure: the hosting server could not complete the media provider connection."  # Explain transport failure without bypass advice.
    return "Downloader error: an unclassified yt-dlp failure occurred. Check the sanitized diagnostic in Render Logs."  # Avoid hiding unknown errors behind a misleading diagnosis.


def diagnostic_log(stderr, temporary, proxy_url):  # Log a bounded, sanitized diagnostic for the server administrator.
    clean = stderr[-8192:]  # Retain only the last portion of the downloader's output.
    for secret in [proxy_url, temporary] + TOKENS:  # Remove local paths and known API/proxy credentials.
        if secret:  # Ignore empty values.
            clean = clean.replace(secret, "[redacted]")  # Prevent known secrets from appearing in logs.
    clean = re.sub(r"https?://\S+", "[redacted URL]", clean)  # Remove URLs and their potentially sensitive query strings.
    clean = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", clean)  # Strip non-printable control characters.
    lines = [line[:350] for line in clean.splitlines() if line.strip()]  # Bound each line for server log readability.
    print("LinkDrop downloader diagnostic:", " | ".join(lines[-8:]) or "(No diagnostic output)", file=sys.stderr, flush=True)  # Print sanitized output only to Render logs.

def download_media(url):  # Download a single authorized file with strict testing limits.
    with guarded_proxy() as proxy, tempfile.TemporaryDirectory(prefix="linkdrop-") as temporary, tempfile.TemporaryFile(mode="w+b") as diagnostics:  # Keep media and private temporary diagnostics isolated.
        directory = Path(temporary)  # Convert the working directory to a pathlib object.
        command = [  # Build an argument list without accepting user-provided command flags.
            sys.executable, "-m", "yt_dlp",  # Execute the installed yt-dlp Python package.
            "--ignore-config", "--no-cache-dir", "--no-plugin-dirs",  # Avoid local configuration, persistent cache, and extra plugins.
            "--proxy", proxy.proxy_url,  # Route normal yt-dlp network traffic through the guarded request-scoped proxy.
            "--no-playlist", "--playlist-end", "1",  # Restrict processing to one media item.
            "--format", "b[ext=mp4]/b",  # Prefer a single pre-merged MP4; allow another single-file format as fallback.
            "--max-filesize", str(MAX_BYTES),  # Limit downloads with a known media size.
            "--socket-timeout", "15", "--retries", "1", "--fragment-retries", "1",  # Reduce waiting and repeat requests.
            "--restrict-filenames", "--quiet",  # Sanitize filenames while retaining diagnostic warnings on stderr.
            "--output", str(directory / "%(title).100B [%(id).30B].%(ext)s"),  # Store files only under the temporary output path.
            "--", url,  # Treat the supplied URL as data, not command-line options.
        ]  # Finish constructing yt-dlp arguments.
        child_env = {"PATH": os.defpath, "HOME": str(directory), "TMPDIR": str(directory), "LANG": "C.UTF-8", "PYTHONNOUSERSITE": "1", "HTTP_PROXY": proxy.proxy_url, "HTTPS_PROXY": proxy.proxy_url, "ALL_PROXY": proxy.proxy_url, "NO_PROXY": ""}  # Do not forward server credentials to the child and configure its standard proxy environment.
        process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=diagnostics, start_new_session=True, cwd=directory, env=child_env)  # Start yt-dlp with a restricted environment and working directory.
        deadline = time.monotonic() + MAX_SECONDS  # Set the deadline for completing the operation.
        try:  # Watch for completion, timeouts, and oversized temporary files.
            while process.poll() is None:  # Continue until the child process exits.
                if proxy.stopping.is_set():  # Check whether the job exceeded the aggregate proxy traffic limit.
                    raise RuntimeError("The download exceeded the network traffic limit.")  # Stop excessive traffic.
                if time.monotonic() >= deadline:  # Stop excessively long requests.
                    raise RuntimeError("The download exceeded the 90-second test limit.")  # Return a clear timeout error.
                if os.fstat(diagnostics.fileno()).st_size > MAX_DIAGNOSTIC_BYTES:  # Keep error logging bounded.
                    raise RuntimeError("The downloader exceeded the diagnostic output limit.")  # Stop excessive process output.
                size = sum(item.stat().st_size for item in directory.iterdir() if item.is_file())  # Estimate current temporary file size.
                if size > MAX_BYTES:  # Stop large outputs, including partial files.
                    raise RuntimeError("The file exceeds the 25 MiB test limit.")  # Reject oversized output.
                time.sleep(0.25)  # Avoid a busy CPU loop while monitoring.
            if proxy.stopping.is_set():  # Check for an interrupted tunnel even if the subprocess has exited.
                raise RuntimeError("The download exceeded the network traffic limit.")  # Reject incomplete output.
            if process.returncode != 0:  # Verify successful yt-dlp execution.
                length = os.fstat(diagnostics.fileno()).st_size  # Determine the captured diagnostic size.
                diagnostics.seek(max(0, length - MAX_DIAGNOSTIC_BYTES))  # Read only a bounded diagnostic tail.
                stderr = diagnostics.read(MAX_DIAGNOSTIC_BYTES).decode("utf-8", errors="replace")  # Decode error and warning messages safely.
                diagnostic_log(stderr, temporary, proxy.proxy_url)  # Preserve bounded sanitized output in the administrator's Render logs.
                raise RuntimeError(classify_downloader_error(stderr))  # Return the actual recognized error category to the browser.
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
    allowed = ALLOW_ANY_ORIGIN or origin in ORIGINS  # Accept every browser origin in ALL mode, otherwise match an exact configured origin.
    common = [("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), ("Vary", "Origin")]  # Include common security and cache headers.
    if ALLOW_ANY_ORIGIN or (origin and allowed):  # Send CORS permission in universal mode or for a configured exact origin.
        cors_origin = "*" if ALLOW_ANY_ORIGIN else origin  # Permit all locations without relying on cookies or ambient credentials.
        common.extend([("Access-Control-Allow-Origin", cors_origin), ("Access-Control-Allow-Methods", "POST, GET, OPTIONS"), ("Access-Control-Allow-Headers", "Authorization, Content-Type"), ("Access-Control-Expose-Headers", "Content-Disposition")])  # Allow the frontend to preflight token requests and read the filename.

    def respond(status, body, content_type, extra=()):  # Return raw response bytes through WSGI.
        start_response(status, common + [("Content-Type", content_type), ("Content-Length", str(len(body)))] + list(extra))  # Set the HTTP response headers.
        return [body]  # Return the body as WSGI bytes.

    def json_response(status, data):  # Return a JSON response for health and error messages.
        return respond(status, json.dumps(data).encode("utf-8"), "application/json; charset=utf-8")  # Serialize data safely.

    if path in ("/", "/health") and method == "GET":  # Provide the Render health check endpoint.
        try:  # Check the installed downloader package version without contacting any external source.
            downloader_version = package_version("yt-dlp")  # Read local package metadata.
        except PackageNotFoundError:  # Handle a missing dependency.
            downloader_version = "not-installed"  # Report a missing package.
        return json_response("200 OK", {"status": "ok", "service": "LinkDrop API", "version": "4", "yt_dlp": downloader_version, "source_mode": "all-public-https" if ALL_PUBLIC_SOURCES else "allowlist", "cors_mode": "all-origins" if ALLOW_ANY_ORIGIN else "allowlist"})  # Confirm the server is reachable.
    if path != "/api/download":  # Reject unknown API endpoints.
        return json_response("404 Not Found", {"error": "Endpoint not found."})  # Return a clear 404.
    if origin and not allowed:  # Refuse other origins only when in explicit origin-allowlist mode.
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
