#!/usr/bin/env python3
"""F5 iHealth MCP Server - Provides tools for interacting with the F5 iHealth qkview-analyzer REST API."""

import os
import re
import sys
import gzip
import zlib
import shutil
import json
import math
import html
import base64
import fnmatch
import logging
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path
from urllib.parse import urlencode
from xml.etree import ElementTree
import httpx
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP, Image
from mcp.types import ToolAnnotations

# Read credentials from the .env file next to this script. Variables that are already set win.
load_dotenv(Path(__file__).resolve().with_name(".env"))

# Configure logging to stderr
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    stream=sys.stderr
)
logger = logging.getLogger("f5-ihealth-mcp")

# Initialize MCP server
mcp = FastMCP("F5 iHealth MCP Server")

# What a tool may do, as a hint for the MCP client. Without it a client has to assume that a tool can destroy data
READS = ToolAnnotations(readOnlyHint=True)
SAVES_FILES = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True)  # new local files only
UPLOADS = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False)
OVERWRITES = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True)
DELETES = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True)

# API Configuration
TOKEN_URL = "https://identity.account.f5.com/oauth2/ausp95ykc80HOU7SQ357/v1/token"
API_BASE_URL = "https://ihealth2-api.f5.com/qkview-analyzer/api"
USER_AGENT = "F5iHealthMCPServer/1.0"
ACCEPT_HEADER = "application/vnd.f5.ihealth.api"

# The only folder that files are uploaded from and saved to
QKVIEW_DIR = Path(os.environ.get("F5_IHEALTH_QKVIEW_DIR") or "~/Downloads").expanduser().resolve()

# Token cache
_token_cache = {"token": None, "expires_at": 0}

# File reading limits
LIST_TTL = 1800               # seconds a QKView file or command list stays in memory
MAX_REPLY_BYTES = 1_500_000   # some MCP clients refuse replies over 4 MiB, and the SDK sends the text twice
MAX_LINE_CHARS = 2000         # longer lines are shortened in search results
SEARCH_SECONDS = 40           # a log search returns what it has after this long
SEARCH_WORKERS = 8
MAX_CONTEXT = 50              # lines of context around a match
DOWNLOAD_WORKERS = 4

# File and command lists: (qkview_id, "files" or "commands") -> (fetched_at, [(name, id), ...])
_list_cache = {}

# File sizes from the same reply as the file list: qkview_id -> {file_id: bytes}
_file_sizes = {}


def get_credentials():
    """Retrieve F5 iHealth API credentials from environment variables."""
    client_id = os.environ.get("F5_IHEALTH_CLIENT_ID", "")
    client_secret = os.environ.get("F5_IHEALTH_CLIENT_SECRET", "")
    if not client_id or not client_secret:
        raise ValueError("F5_IHEALTH_CLIENT_ID and F5_IHEALTH_CLIENT_SECRET must be set in .env or in the environment")
    return client_id, client_secret


def get_auth_token():
    """Get a valid Bearer token, refreshing if necessary."""
    global _token_cache
    current_time = time.time()
    if _token_cache["token"] and current_time < _token_cache["expires_at"] - 60:
        return _token_cache["token"]
    client_id, client_secret = get_credentials()
    credentials = f"{client_id}:{client_secret}"
    encoded_credentials = base64.b64encode(credentials.encode()).decode()
    headers = {
        "Accept": "application/json",
        "Authorization": f"Basic {encoded_credentials}",
        "Content-Type": "application/x-www-form-urlencoded",
        "Cache-Control": "no-cache"
    }
    data = "grant_type=client_credentials&scope=ihealth"
    try:
        with httpx.Client(timeout=30.0) as client:
            response = client.post(TOKEN_URL, headers=headers, content=data)
            response.raise_for_status()
            token_data = response.json()
            _token_cache["token"] = token_data["access_token"]
            _token_cache["expires_at"] = current_time + token_data.get("expires_in", 1800)
            logger.info("Successfully obtained new auth token")
            return _token_cache["token"]
    except httpx.HTTPStatusError as e:
        logger.error(f"Failed to obtain auth token: {e.response.status_code} - {e.response.text}")
        raise ValueError(f"Authentication failed: {e.response.status_code}")
    except Exception as e:
        logger.error(f"Failed to obtain auth token: {str(e)}")
        raise ValueError(f"Authentication failed: {str(e)}")


def make_api_request(method: str, endpoint: str, accept_type: str = "", data: dict = None, files: dict = None):
    """Make an authenticated request to the F5 iHealth API."""
    token = get_auth_token()
    accept = accept_type if accept_type else ACCEPT_HEADER
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": accept,
        "User-Agent": USER_AGENT
    }
    url = f"{API_BASE_URL}{endpoint}"
    try:
        with httpx.Client(timeout=120.0, follow_redirects=True) as client:
            if method.upper() == "GET":
                response = client.get(url, headers=headers)
            elif method.upper() == "POST":
                if files:
                    response = client.post(url, headers=headers, data=data, files=files)
                else:
                    response = client.post(url, headers=headers, data=data)
            elif method.upper() == "PUT":
                response = client.put(url, headers=headers, data=data)
            elif method.upper() == "DELETE":
                response = client.delete(url, headers=headers)
            else:
                raise ValueError(f"Unsupported HTTP method: {method}")
            if response.status_code == 202:
                return {"status": "processing", "message": "Request accepted, processing in progress. Retry in 10 seconds."}
            response.raise_for_status()
            content_type = response.headers.get("content-type", "")
            if "application/json" in content_type or "application/vnd.f5.ihealth.api+json" in content_type:
                return response.json()
            elif "application/xml" in content_type or "text/xml" in content_type:
                return {"xml_content": response.text}
            elif "application/octet-stream" in content_type:
                return {"binary_size": len(response.content), "message": "Binary content retrieved successfully"}
            else:
                return {"content": response.text}
    except httpx.HTTPStatusError as e:
        logger.error(f"API request failed: {e.response.status_code} - {e.response.text}")
        return {"error": f"API request failed: {e.response.status_code}", "details": e.response.text}
    except Exception as e:
        logger.error(f"API request failed: {str(e)}")
        return {"error": f"API request failed: {str(e)}"}


def format_response(data: dict) -> str:
    """Format API response data as a readable string."""
    if isinstance(data, dict):
        if "error" in data:
            return f"Error: {data['error']}\nDetails: {data.get('details', 'No additional details')}"
        return json.dumps(data, indent=2, default=str)
    return str(data)


# ============================================================================
# QKView File and Command Helpers
# ============================================================================

class QKViewError(Exception):
    """A file, a command output or a list could not be read from a QKView."""

    def __init__(self, message: str, status_code: int = 0):
        super().__init__(message)
        self.status_code = status_code


class BinaryFileError(QKViewError):
    """The file is not text."""


class FileTooLargeError(QKViewError):
    """The file is larger than the caller allows."""


def normalize_path(path: str) -> str:
    """Reduce '/var/log/ltm', './var/log/ltm' and 'qkview/var/log/ltm' to 'var/log/ltm'."""
    path = path.strip()
    while path.startswith(("./", "/")):
        path = path.removeprefix(".").removeprefix("/")
    return path.removeprefix("qkview/")


def natural_key(path: str) -> list:
    """Sort key that puts ltm.2 before ltm.10."""
    return [int(part) if index % 2 else part for index, part in enumerate(re.split(r"(\d+)", path))]


def file_id_from_path(path: str) -> str:
    """Build the iHealth file id: the URL-safe base64 of the path, without padding."""
    return base64.urlsafe_b64encode(normalize_path(path).encode()).decode().rstrip("=")


def parse_id_list(xml_text: str, tag: str) -> list:
    """Return [(name, id), ...] from XML such as <files><file id="...">name</file></files>."""
    try:
        elements = [
            (element.get("id"), "".join(element.itertext()))
            for element in ElementTree.fromstring(xml_text).iter()
            if element.tag.rsplit("}", 1)[-1] == tag
        ]
    except ElementTree.ParseError:
        # One odd name must not hide the whole list
        elements = [
            (item_id, html.unescape(name))
            for item_id, name in re.findall(rf'<{tag}\b[^>]*?\bid="([^"]+)"[^>]*>([^<]*)</{tag}>', xml_text)
        ]
    return [(name.strip(), item_id) for item_id, name in elements if item_id and name.strip()]


def parse_file_sizes(xml_text: str) -> dict:
    """Return {file_id: bytes} from the attributes of the file list."""
    sizes = {}
    for attributes in re.findall(r"<file\b([^>]*)>", xml_text):
        values = dict(re.findall(r'(\w+)="([^"]*)"', attributes))
        if values.get("size", "").isdigit():
            sizes[values.get("id")] = int(values["size"])
    return sizes


def read_xml(endpoint: str) -> str:
    """Request an endpoint that answers in XML and return the XML."""
    result = make_api_request("GET", endpoint)
    if "error" in result:
        raise QKViewError(f"{result['error']} {result.get('details', '')}".strip())
    if result.get("status") == "processing":
        raise QKViewError(result["message"])
    return result.get("xml_content") or result.get("content") or ""


def get_id_list(qkview_id: str, kind: str) -> list:
    """Return [(name, id), ...] of the "files" or "commands" of a QKView, from memory when it is recent."""
    cached = _list_cache.get((qkview_id, kind))
    if cached and time.time() - cached[0] < LIST_TTL:
        return cached[1]
    text = read_xml(f"/qkviews/{qkview_id}/{kind}")
    entries = parse_id_list(text, kind.removesuffix("s"))
    if not entries:
        raise QKViewError(f"iHealth sent no list of {kind}. The reply starts with: {text[:200]!r}")
    if kind == "files":
        _file_sizes[qkview_id] = parse_file_sizes(text)
    _list_cache[(qkview_id, kind)] = (time.time(), entries)
    return entries


def get_file_list(qkview_id: str) -> list:
    """Return the files of a QKView as [(path, file_id), ...] in natural order."""
    entries = [(normalize_path(path), file_id) for path, file_id in get_id_list(qkview_id, "files")]
    return sorted(entries, key=lambda entry: natural_key(entry[0]))


def command_key(name: str) -> str:
    """Make 'tmsh list ltm rule' and 'list /ltm rule' compare as equal."""
    return " ".join(name.lower().split()).removeprefix("tmsh ").replace(" /", " ")


def find_command(qkview_id: str, name: str) -> tuple:
    """Return (name, hash) of the command that was meant by its name, a unique part of the name, or its hash."""
    entries = get_id_list(qkview_id, "commands")
    wanted = command_key(name)
    for matches in (
        [entry for entry in entries if name.strip() in entry],
        [entry for entry in entries if command_key(entry[0]) == wanted],
        [entry for entry in entries if wanted in command_key(entry[0])],
    ):
        if len(matches) == 1:
            return matches[0]
        if matches:
            break
    words = wanted.split()
    similar = matches or [entry for entry in entries if words and words[-1] in command_key(entry[0])]
    hint = "Did you mean:\n" + "\n".join(entry[0] for entry in similar[:20]) if similar else (
        "Use list_available_commands to see the names.")
    raise QKViewError(f"No single command in QKView {qkview_id} matches '{name}'. {hint}")


def decode_command_output(encoded: str) -> str:
    """iHealth sends command output as base64 without padding, with XML entities inside the text."""
    data = "".join(encoded.split()).translate(str.maketrans("-_", "+/"))
    return html.unescape(base64.b64decode(data + "=" * (-len(data) % 4)).decode("utf-8", "replace"))


def split_names(text: str) -> list:
    """Return the parts of a comma-separated text, without spaces around them and without empty parts."""
    return [part.strip() for part in text.split(",") if part.strip()]


def select_files(entries: list, path_filter: str) -> list:
    """Keep files whose path contains one of the comma-separated filters, or matches it as a glob if it has *, ? or [."""
    wanted = [normalize_path(part).lower() for part in split_names(path_filter)]
    if not wanted:
        return entries

    def fits(path):
        return any(
            fnmatch.fnmatchcase(path, part) if any(char in part for char in "*?[") else part in path for part in wanted
        )

    return [entry for entry in entries if fits(entry[0].lower())]


def build_matcher(term: str, regex: bool, case_sensitive: bool = False):
    """Return a function that tells whether a line contains the term."""
    pattern = term if regex else re.escape(term)
    return re.compile(pattern, 0 if case_sensitive else re.IGNORECASE).search


def with_context(lines, matcher, context: int, counts: dict):
    """Yield (number, line, matched) for each matching line and for the context lines around it, each line once.

    counts["total"] and counts["matched"] are kept up to date."""
    before, after = deque(maxlen=context), 0
    for number, line in enumerate(lines, 1):
        counts["total"] = number
        if matcher(line):
            counts["matched"] += 1
            for earlier in before:
                yield (*earlier, False)
            before.clear()
            yield number, line, True
            after = context
        elif after:
            after -= 1
            yield number, line, False
        else:
            before.append((number, line))


def keep_matches(found: list, max_matches: int, context: int) -> list:
    """Cut the lines of one file after max_matches matches, but keep the context after the last of them."""
    numbers = [number for number, _, matched in found if matched]
    if len(numbers) <= max_matches:
        return found
    if max_matches < 1:
        return []
    last = numbers[max_matches - 1] + context
    return [item for item in found if item[0] <= last]


def share_lines(results: list, max_matches: int, context: int = 0) -> list:
    """Pick up to max_matches matches, so that one noisy file does not push out the others.

    Returns (path, number, text, matched), with the context lines of the matches that were picked."""
    kept = {item["path"]: sum(matched for _, _, matched in item["lines"]) for item in results if item["lines"]}
    quota = {}
    for position, (path, count) in enumerate(sorted(kept.items(), key=lambda entry: entry[1])):
        quota[path] = min(count, max_matches // (len(kept) - position))
        max_matches -= quota[path]
    return [
        (item["path"], *line)
        for item in results if item["lines"]
        for line in keep_matches(item["lines"], quota[item["path"]], context)
    ]


def iter_file_lines(client: httpx.Client, token: str, qkview_id: str, file_id: str, stats: dict, max_bytes: int = 0):
    """Stream one QKView file and yield its lines as text. stats["bytes"] holds the number of bytes read.

    iHealth sends every file as application/octet-stream, so a binary file is recognised by its content.
    """
    url = f"{API_BASE_URL}/qkviews/{qkview_id}/files/{file_id}"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/octet-stream", "User-Agent": USER_AGENT}
    for attempt in range(3):
        with client.stream("GET", url, headers=headers) as response:
            status = response.status_code
            if status in (429, 502, 503, 504) and attempt < 2:
                time.sleep(attempt + 1)
                continue
            if status == 202:
                raise QKViewError("QKView is still being processed. Retry in 10 seconds.", status)
            if status != 200:
                raise QKViewError(f"API request failed: {status}", status)
            if "text/html" in response.headers.get("content-type", ""):
                raise QKViewError("iHealth sent an HTML page instead of the file")
            size = int(response.headers.get("content-length") or 0)
            if max_bytes and size > max_bytes:
                raise FileTooLargeError(f"{size / 1_048_576:.0f} MB")
            pending = b""
            for chunk in response.iter_bytes():
                if not stats["bytes"] and b"\0" in chunk[:8192]:
                    raise BinaryFileError(f"{size} bytes" if size else "size unknown")
                stats["bytes"] += len(chunk)
                if max_bytes and stats["bytes"] > max_bytes:
                    raise FileTooLargeError(f"over {max_bytes // 1_048_576} MB")
                *lines, pending = (pending + chunk).split(b"\n")
                for line in lines:
                    yield line.decode("utf-8", "replace").rstrip("\r")
            if pending:
                yield pending.decode("utf-8", "replace").rstrip("\r")
            return


def save_to_disk(endpoint: str, accept_type: str, file_name: str, unpack: bool = False) -> str:
    """Stream an API reply into a new file in QKVIEW_DIR. An existing file is never overwritten.

    file_name may hold subfolders, which are created. unpack=True decompresses the reply if it is gzip."""
    target = QKVIEW_DIR / file_name
    if not target.resolve().is_relative_to(QKVIEW_DIR):
        return f"Error: {file_name} is outside {QKVIEW_DIR}"
    if target.exists():
        return f"Error: File already exists: {target}"
    partial = target.with_name(f".{target.name}.{os.getpid()}.part")
    unpacked = partial.with_suffix(".unpacked")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        headers = {"Authorization": f"Bearer {get_auth_token()}", "Accept": accept_type, "User-Agent": USER_AGENT}
        with httpx.Client(timeout=120.0, follow_redirects=True) as client:
            with client.stream("GET", f"{API_BASE_URL}{endpoint}", headers=headers) as response:
                if response.status_code == 202:
                    return "iHealth is still preparing the file. Retry in 10 seconds."
                if response.status_code != 200:
                    return f"Error: API request failed: {response.status_code}"
                if "text/html" in response.headers.get("content-type", ""):
                    return "Error: iHealth sent an HTML page instead of the file"
                with open(partial, "xb") as f:
                    for chunk in response.iter_bytes():
                        f.write(chunk)
        ready = partial
        if unpack and is_gzip(partial):
            with gzip.open(partial, "rb") as source, open(unpacked, "xb") as f:
                shutil.copyfileobj(source, f, 1_048_576)
            ready = unpacked
        size = ready.stat().st_size
        ready.rename(target)
        return f"Saved {size} bytes to {target}"
    except (ValueError, OSError, EOFError, zlib.error, httpx.HTTPError) as e:
        return f"Error saving {file_name}: {str(e) or type(e).__name__}"
    finally:
        partial.unlink(missing_ok=True)
        unpacked.unlink(missing_ok=True)


def is_gzip(path: Path) -> bool:
    """Tell whether a file starts with the gzip signature."""
    with open(path, "rb") as f:
        return f.read(2) == b"\x1f\x8b"


def find_file(entries: list, name: str) -> tuple:
    """Return (path, file_id) of a file, or None. 'audit.4' also finds 'audit.4_transformed' if only one file fits.

    iHealth adds such a suffix to logs that it unpacked or cut."""
    known = dict(entries)
    if name in known:
        return name, known[name]
    variants = [name + suffix for suffix in ("_transformed", "_truncated") if name + suffix in known]
    return (variants[0], known[variants[0]]) if len(variants) == 1 else None


def missing_file_message(entries: list, name: str, qkview_id: str) -> str:
    """Say that a path is not in a QKView and suggest similar ones."""
    similar = [path for path, _ in select_files(entries, name)][:10]
    hint = "Similar paths:\n" + "\n".join(similar) if similar else "Use list_qkview_files to find the path."
    return f"Error: {name} is not in QKView {qkview_id}. {hint}"


def collect_page(lines, matcher, start_line: int, max_lines: int, context: int = 0) -> dict:
    """Go through all lines and keep one page of them, or of those that match with the context lines around them."""
    page = {"total": 0, "matched": 0, "shown": 0, "lines": [], "next_line": 0}
    room = MAX_REPLY_BYTES
    previous = 0
    for number, line, matched in with_context(lines, matcher or (lambda line: True), context if matcher else 0, page):
        if number < start_line or page["next_line"]:
            continue
        text = f"{number}{':' if matched else '-'}{line}" if matcher else line
        room -= len(text.encode()) + 4
        if page["shown"] >= max_lines or room < 0:
            page["next_line"] = number
            continue
        if context and matcher and previous and number > previous + 1:
            page["lines"].append("--")
        page["lines"].append(text)
        page["shown"] += 1
        previous = number
    return page


def format_page(title: str, page: dict, search: str) -> str:
    """Put a summary line in front of a page of lines."""
    head = f"{title}{page['total']} lines"
    if search:
        head += f", {page['matched']} match '{search}'"
    head += f", {page['shown']} shown."
    if page["next_line"]:
        head += f" Next page: start_line={page['next_line']}."
    return "\n".join([head] + page["lines"])


def read_file_page(name: str, qkview_id: str, file_id: str, search: str, regex: bool, start_line: int, max_lines: int, context: int = 0) -> str:
    """Read a file to its end and return one page of its lines, or of the lines that match."""
    matcher = build_matcher(search, regex) if search else None
    stats = {"bytes": 0}
    token = get_auth_token()
    with httpx.Client(timeout=120.0, follow_redirects=True) as client:
        lines = iter_file_lines(client, token, qkview_id, file_id, stats)
        page = collect_page(lines, matcher, start_line, max_lines, context)
    return format_page(f"{name}: {stats['bytes']} bytes, ", page, search)


# ============================================================================
# QKView Collection Management Tools
# ============================================================================

@mcp.tool(annotations=READS)
def list_qkviews(search: str = "", hostname: str = "", serial_number: str = "", platform: str = "", version: str = "", f5_support_case: str = "", description: str = "", file_name: str = "", max_age_days: float = 0, include_hidden: bool = False, limit: int = 0, offset: int = 0) -> str:
    """List the QKView IDs in your iHealth account, newest first. Without parameters, all of them.

    Filters can be combined, and a QKView must match all of them.
    Any part of the text: search (hostname, description, version, platform ID, case, serial number and other fields at
    once), description.
    Start of the text: hostname. To find a name by its middle or end, use search.
    Exact value only: serial_number (chassis or appliance), platform (platform ID such as Z100, not a name), version
    (such as 17.5.1.6), f5_support_case, file_name.
    max_age_days counts from the upload, not from the day the QKView was generated. include_hidden adds QKViews that are
    hidden in the iHealth website.
    limit and offset page through the result. Use get_qkview_overview to see what a QKView contains."""
    if max_age_days < 0 or limit < 0 or offset < 0:
        return "Error: max_age_days, limit and offset must not be negative"
    filters = {
        "search": search.strip(),
        "hostname": hostname.strip(),
        "serial_number": serial_number.strip(),
        "platform": platform.strip(),
        "appliance_version": version.strip(),
        "case": f5_support_case.strip(),
        "description": description.strip(),
        "original_file_name": file_name.strip(),
        "max_age_in_seconds": math.ceil(max_age_days * 86400),
        "include_hidden": "true" if include_hidden else "",
        "limit": limit,
        "offset": offset,
    }
    query = urlencode({name: value for name, value in filters.items() if value})
    logger.info(f"Listing QKViews, filters: {query or 'none'}")
    try:
        ids = read_json("/qkviews" + (f"?{query}" if query else "")).get("id") or []
    except (QKViewError, ValueError) as e:
        return f"Error: {str(e)}"
    return format_response({"count": len(ids), "qkview_ids": ids})


@mcp.tool(annotations=UPLOADS)
def upload_qkview(file_path: str = "", description: str = "", visible_in_gui: str = "true", f5_support_case: str = "", share_with_case_owner: str = "false") -> str:
    """Upload a QKView file to iHealth for analysis. The file must be in ~/Downloads or in F5_IHEALTH_QKVIEW_DIR."""
    if not file_path:
        return "Error: file_path parameter is required"
    path = (QKVIEW_DIR / Path(file_path).expanduser()).resolve()
    if not path.is_relative_to(QKVIEW_DIR):
        return f"Error: Files can be uploaded only from {QKVIEW_DIR}"
    if not path.is_file():
        return f"Error: File not found: {path}"
    file_path = str(path)
    logger.info(f"Uploading QKView from: {file_path}")
    try:
        with open(file_path, "rb") as f:
            files = {"qkview": (os.path.basename(file_path), f, "application/octet-stream")}
            data = {}
            if description:
                data["description"] = description
            if visible_in_gui:
                data["visible_in_gui"] = visible_in_gui
            if f5_support_case:
                data["f5_support_case"] = f5_support_case
            if share_with_case_owner:
                data["share_with_case_owner"] = share_with_case_owner
            result = make_api_request("POST", "/qkviews", data=data, files=files)
        return format_response(result)
    except Exception as e:
        logger.error(f"Upload failed: {str(e)}")
        return f"Error uploading QKView: {str(e)}"


@mcp.tool(annotations=DELETES)
def delete_qkview(qkview_id: str) -> str:
    """Delete a specific QKView from your iHealth account by its ID."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    logger.info(f"Deleting QKView: {qkview_id}")
    result = make_api_request("DELETE", f"/qkviews/{qkview_id}")
    return format_response(result)


@mcp.tool(annotations=DELETES)
def delete_all_qkviews(confirm_count: int = -1) -> str:
    """Delete ALL QKViews from your iHealth account. This cannot be undone.

    Call it without confirm_count first: nothing is deleted and the number of QKViews is returned.
    Tell the user that number, and pass it as confirm_count only after the user has agreed."""
    try:
        count = len(re.findall(r"<id>", read_xml("/qkviews")))
    except (QKViewError, ValueError, httpx.HTTPError) as e:
        return f"Error: Nothing was deleted, the QKViews could not be counted: {str(e)}"
    if confirm_count != count:
        return f"Nothing was deleted. The account has {count} QKViews. Ask the user, then call again with confirm_count={count}."
    logger.warning(f"Deleting ALL {count} QKViews from account")
    result = make_api_request("DELETE", "/qkviews")
    return format_response(result)


# ============================================================================
# QKView Metadata Tools
# ============================================================================

@mcp.tool(annotations=READS)
def get_qkview_metadata(qkview_id: str) -> str:
    """Get metadata for a specific QKView including serial number, timestamps, and case info."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    logger.info(f"Getting metadata for QKView: {qkview_id}")
    result = make_api_request("GET", f"/qkviews/{qkview_id}")
    return format_response(result)


@mcp.tool(annotations=OVERWRITES)
def update_qkview_metadata(qkview_id: str, description: str = "", visible_in_gui: str = "", f5_support_case: str = "", non_f5_case: str = "") -> str:
    """Update metadata for a specific QKView such as description, visibility, and case numbers."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    data = {}
    if description:
        data["description"] = description
    if visible_in_gui:
        data["visible_in_gui"] = visible_in_gui
    if f5_support_case:
        data["f5_support_case"] = f5_support_case
    if non_f5_case:
        data["non_f5_case"] = non_f5_case
    if not data:
        return "Error: At least one metadata field must be provided to update"
    logger.info(f"Updating metadata for QKView: {qkview_id}")
    result = make_api_request("PUT", f"/qkviews/{qkview_id}", data=data)
    return format_response(result)


# ============================================================================
# QKView Diagnostics Tools
# ============================================================================

IMPORTANCE_LEVELS = ("critical", "high", "medium", "low", "info")

# The API has no field for this. iHealth only says it in the evidence text, and only for some diagnostics
CONFIG_ABSENT = re.compile(r"\bvulnerable configuration\b.*\bis not currently present on this system\b", re.DOTALL)


def as_list(value, key: str) -> list:
    """Return the items of an iHealth list, which comes as [...], {key: [...]}, {key: {...}} or null."""
    if isinstance(value, dict):
        value = value.get(key)
    if isinstance(value, dict):
        return [value]
    return value or []


def config_state(output) -> str:
    """Return 'absent' if iHealth says that the vulnerable configuration is not on the system, or '' if it says nothing."""
    return "absent" if any(CONFIG_ABSENT.search(str(text)) for text in output or []) else ""


def full_diagnostic(record: dict) -> dict:
    """Return everything known about a diagnostic. The article URLs already hold the article numbers."""
    return without_empty({key: value for key, value in record.items() if key != "articles"})


def read_diagnostics(qkview_id: str, diagnostic_set: str) -> list:
    """Return the diagnostics of a QKView as flat records, the most important first."""
    reply = read_json(f"/qkviews/{qkview_id}/diagnostics?set={diagnostic_set}")
    records = []
    for item in as_list(reply.get("diagnostics"), "diagnostic"):
        results = item.get("results") or {}
        fixed_in = [
            ".".join(str(release.get(part, 0)) for part in ("major", "minor", "maintenance", "point"))
            + (f" {release['fix']}" if release.get("fix") else "")
            for release in as_list(item.get("fixedInVersions"), "version")
        ]
        records.append({
            "name": item.get("name") or results.get("h_name") or "",
            "importance": str((item.get("run_data") or {}).get("h_importance") or "").lower(),
            "vulnerable_config": config_state(item.get("output")),
            "header": results.get("h_header") or "",
            "summary": results.get("h_summary") or "",
            "action": results.get("h_action") or "",
            "articles": [entry.get("id") for entry in as_list(results.get("solution"), "solution") if entry.get("id")],
            "article_urls": [entry.get("value") for entry in as_list(results.get("solution"), "solution") if entry.get("value")],
            "cves": as_list(results.get("h_cve_ids"), "h_cve_id"),
            "fixed_in": fixed_in,
            "output": item.get("output"),
        })
    rank = {level: position for position, level in enumerate(IMPORTANCE_LEVELS)}
    return sorted(records, key=lambda record: rank.get(record["importance"], len(rank)))


@mcp.tool(annotations=READS)
def get_qkview_diagnostics(qkview_id: str, diagnostic_set: str = "hit", importance: str = "", search: str = "", name: str = "", details: bool = False, limit: int = 50, offset: int = 0) -> str:
    """List the diagnostics of a QKView, the most important first, or show some of them in full.

    diagnostic_set is 'hit' for issues that were found or 'miss' for checks that passed.
    importance keeps some levels: critical, high, medium, low or info, separated by commas, such as 'critical,high'.
    search keeps diagnostics with this text in the name, header, summary, F5 article or CVE. Case is ignored.
    The list has the name, importance, header, F5 articles and CVEs. details=true adds the summary, recommended action,
    fixed versions and evidence from the QKView to every diagnostic that is listed. Use it with importance to read many
    at once, instead of one call for each.
    name shows certain diagnostics in full, separated by commas, such as 'D000161728,H709036'; then the filters are
    ignored, and names that were not found are in not_found.
    vulnerable_config is 'absent' if iHealth says that the vulnerable configuration is not on this system. The installed
    version is still affected. Without this field iHealth did not say, so do not take it as present.
    by_importance counts all matches, and next_offset is there if limit cut the list."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    if not qkview_id.isdigit():
        return "Error: qkview_id must be a number"
    if diagnostic_set not in ("hit", "miss"):
        return "Error: diagnostic_set must be 'hit' or 'miss'"
    levels = [level.lower() for level in split_names(importance)]
    if any(level not in IMPORTANCE_LEVELS for level in levels):
        return f"Error: importance must be one or more of {', '.join(IMPORTANCE_LEVELS)}, separated by commas"
    if limit < 1 or offset < 0:
        return "Error: limit must be at least 1 and offset must not be negative"
    logger.info(f"Getting diagnostics for QKView: {qkview_id}, set: {diagnostic_set}")
    try:
        records = read_diagnostics(qkview_id, diagnostic_set)
    except (QKViewError, ValueError) as e:
        return f"Error: {str(e)}"

    names = split_names(name)
    if names:
        wanted_names = {item.lower() for item in names}
        found = [record for record in records if record["name"].lower() in wanted_names]
        known = {record["name"].lower() for record in found}
        missing = [item for item in names if item.lower() not in known]
        other = "miss" if diagnostic_set == "hit" else "hit"
        hint = f"Try diagnostic_set='{other}', or search for a part of the name."
        if not found:
            return f"Error: No diagnostic '{', '.join(missing)}' in the '{diagnostic_set}' set. {hint}"
        reply = {"diagnostic_set": diagnostic_set, "diagnostics": [full_diagnostic(record) for record in found]}
        if missing:
            reply.update({"not_found": missing, "hint": hint})
        return format_response(reply)

    if levels:
        records = [record for record in records if record["importance"] in levels]
    if search.strip():
        wanted = search.strip().lower()
        records = [
            record for record in records
            if wanted in " ".join([record["name"], record["header"], record["summary"],
                                   *record["articles"], *record["cves"]]).lower()
        ]
    page = records[offset:offset + limit]
    counts = {level: sum(record["importance"] == level for record in records) for level in IMPORTANCE_LEVELS}
    reply = {
        "diagnostic_set": diagnostic_set,
        "total": len(records),
        "by_importance": {level: count for level, count in counts.items() if count},
        "diagnostics": [
            full_diagnostic(record) if details else without_empty({
                "name": record["name"],
                "importance": record["importance"],
                "vulnerable_config": record["vulnerable_config"],
                "header": record["header"],
                "articles": ", ".join(record["articles"]),
                "cves": ", ".join(record["cves"]),
            })
            for record in page
        ],
    }
    if offset + len(page) < len(records):
        reply["next_offset"] = offset + len(page)
    return format_response(reply)


@mcp.tool(annotations=SAVES_FILES)
def download_diagnostics_report(qkview_id: str, report_format: str = "pdf", diagnostic_set: str = "hit") -> str:
    """Save the full diagnostics report of a QKView as a PDF or CSV file for the user.

    report_format is 'pdf' or 'csv'. diagnostic_set is 'hit' for issues that were found or 'miss' for passed checks.
    The file goes to ~/Downloads or to F5_IHEALTH_QKVIEW_DIR. To read diagnostics use get_qkview_diagnostics."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    if not qkview_id.isdigit():
        return "Error: qkview_id must be a number"
    if diagnostic_set not in ("hit", "miss"):
        return "Error: diagnostic_set must be 'hit' or 'miss'"
    accept_types = {"pdf": "application/pdf", "csv": "text/csv"}
    extension = report_format.strip().lower()
    if extension not in accept_types:
        return "Error: report_format must be 'pdf' or 'csv'"
    logger.info(f"Downloading {extension} diagnostics of QKView: {qkview_id}, set: {diagnostic_set}")
    return save_to_disk(f"/qkviews/{qkview_id}/diagnostics?set={diagnostic_set}", accept_types[extension],
                        f"{qkview_id}-diagnostics-{diagnostic_set}.{extension}")


# ============================================================================
# QKView Files Tools
# ============================================================================

@mcp.tool(annotations=READS)
def list_qkview_files(qkview_id: str, path_filter: str = "", limit: int = 500, include_hashes: bool = False) -> str:
    """List the files in a QKView, one path per line. Pass a path to get_qkview_file as file_path.

    path_filter keeps paths that contain it, such as 'var/log/audit', or match it as a glob, such as '*.conf'.
    Separate several filters with commas.
    A QKView holds tens of thousands of files, so set path_filter or raise limit to see more than the first ones.
    include_hashes=true adds the file hash after each path."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    logger.info(f"Listing files for QKView: {qkview_id}, filter: {path_filter}")
    try:
        entries = get_file_list(qkview_id)
    except (QKViewError, ValueError) as e:
        return f"Error: {str(e)}"
    selected = select_files(entries, path_filter)
    shown = selected[:max(limit, 0)]
    head = f"{len(entries)} files in QKView {qkview_id}, {len(selected)} match '{path_filter}', {len(shown)} shown."
    if len(shown) < len(selected):
        head += " Narrow path_filter or raise limit to see the rest."
    return "\n".join([head] + [f"{path}\t{file_id}" if include_hashes else path for path, file_id in shown])


@mcp.tool(annotations=READS)
def get_qkview_file(qkview_id: str, file_hash: str = "", file_path: str = "", search: str = "", regex: bool = False, start_line: int = 1, max_lines: int = 500, context: int = 0) -> str:
    """Read a text file from a QKView by file_path, such as 'var/log/audit.1', or by file_hash.

    Returns a summary line, then up to max_lines lines starting at start_line. With search, returns only the lines
    that contain it, each with its line number; regex=true treats search as a regular expression. Case is ignored.
    context adds that many lines before and after each match, as '12-text' where a match is '12:text'. They count as
    lines, and '--' stands between separate places.
    For a binary file only the size is returned. iHealth stores most rotated logs as 'audit.4_transformed'; 'audit.4'
    opens that file too, and the reply has the real name. To search several files use search_qkview_logs."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    if not file_hash and not file_path:
        return "Error: file_path or file_hash parameter is required"
    if not 0 <= context <= MAX_CONTEXT:
        return f"Error: context must be from 0 to {MAX_CONTEXT}"
    name = normalize_path(file_path) or file_hash
    logger.info(f"Getting file {name} from QKView: {qkview_id}")
    try:
        try:
            return read_file_page(name, qkview_id, file_hash or file_id_from_path(name), search, regex, start_line, max_lines, context)
        except QKViewError as e:
            if e.status_code != 404 or file_hash:
                raise
            # The id built from the path is unknown: look the path up in the file list
            entries = get_file_list(qkview_id)
            found = find_file(entries, name)
            if not found:
                return missing_file_message(entries, name, qkview_id)
            name, file_id = found
            return read_file_page(name, qkview_id, file_id, search, regex, start_line, max_lines, context)
    except BinaryFileError as e:
        return f"{name}: binary file, {str(e)}. The content is not shown."
    except re.error as e:
        return f"Error: search is not a valid regular expression: {str(e)}"
    except (QKViewError, ValueError, httpx.HTTPError) as e:
        logger.error(f"Failed to read {name}: {str(e)}")
        return f"Error: {name}: {str(e)}"


@mcp.tool(annotations=SAVES_FILES)
def download_qkview_file(qkview_id: str, file_path: str = "", max_files: int = 50) -> str:
    """Save files from a QKView to disk, uncompressed, for analysis with local tools such as grep.

    file_path is one path, such as 'var/log/apm.1', or a glob, such as 'var/log/apm*'. Nothing is saved if a glob
    matches more than max_files files. 'var/log/audit.4' also finds 'var/log/audit.4_transformed'. Files go to <qkview_id>/<file_path> in ~/Downloads or in
    F5_IHEALTH_QKVIEW_DIR; a .gz file is unpacked and loses that suffix. Existing files are not overwritten.
    Returns the full path and size of each file."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    if not qkview_id.isdigit():
        return "Error: qkview_id must be a number"
    name = normalize_path(file_path)
    if not name:
        return "Error: file_path parameter is required"
    logger.info(f"Downloading {name} from QKView: {qkview_id}")
    try:
        entries = get_file_list(qkview_id)
        found = find_file(entries, name)
        selected = [found] if found else []
        if not selected and any(char in name for char in "*?["):
            selected = select_files(entries, name)
        if not selected:
            return missing_file_message(entries, name, qkview_id)
        if len(selected) > max_files:
            return f"Error: {len(selected)} files match '{name}', limit is max_files={max_files}. Nothing was saved."
        get_auth_token()  # fill the token cache once, before the threads need it
    except (QKViewError, ValueError) as e:
        return f"Error: {str(e)}"

    known = {path for path, _ in entries}

    def save(entry):
        path, file_id = entry
        plain = path.removesuffix(".gz")
        # Keep x.gz packed when the QKView also has x, or both would be saved under one name
        unpack = plain != path and plain not in known
        return save_to_disk(f"/qkviews/{qkview_id}/files/{file_id}", "application/octet-stream",
                            f"{qkview_id}/{plain if unpack else path}", unpack)

    with ThreadPoolExecutor(DOWNLOAD_WORKERS) as pool:
        results = list(pool.map(save, selected))
    if len(results) == 1:
        return results[0]
    saved = sum(result.startswith("Saved") for result in results)
    return "\n".join([f"Saved {saved} of {len(results)} files."] + results)


@mcp.tool(annotations=SAVES_FILES)
def download_original_qkview(qkview_id: str) -> str:
    """Save the original QKView file to ~/Downloads or to F5_IHEALTH_QKVIEW_DIR."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    if not qkview_id.isdigit():
        return "Error: qkview_id must be a number"
    logger.info(f"Downloading original QKView file: {qkview_id}")
    return save_to_disk(f"/qkviews/{qkview_id}/files/qkview", "application/octet-stream", f"{qkview_id}.qkview")


# ============================================================================
# QKView Command Output Tools
# ============================================================================

@mcp.tool(annotations=READS)
def list_available_commands(qkview_id: str) -> str:
    """List available tmsh commands that can be retrieved from a QKView."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    logger.info(f"Listing available commands for QKView: {qkview_id}")
    result = make_api_request("GET", f"/qkviews/{qkview_id}/commands")
    return format_response(result)


@mcp.tool(annotations=READS)
def get_command_output(qkview_id: str, command_name: str = "", search: str = "", regex: bool = False, start_line: int = 1, max_lines: int = 500) -> str:
    """Read the output of a command captured in a QKView, such as 'ps aux' or 'list ltm rule', as text.

    command_name is a name from list_available_commands, a part of it that fits one command only, or a command hash.
    Returns a summary line, then up to max_lines lines starting at start_line. With search, returns only the lines
    that contain it, each with its line number; regex=true treats search as a regular expression. Case is ignored."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    if not command_name:
        return "Error: command_name parameter is required"
    logger.info(f"Getting command output for {command_name} from QKView: {qkview_id}")
    try:
        matcher = build_matcher(search, regex) if search else None
        name, command_id = find_command(qkview_id, command_name)
        root = ElementTree.fromstring(read_xml(f"/qkviews/{qkview_id}/commands/{command_id}"))
        output = "\n".join(decode_command_output(element.text or "") for element in root.iter("output"))
    except re.error as e:
        return f"Error: search is not a valid regular expression: {str(e)}"
    except ElementTree.ParseError:
        return f"Error: {command_name}: iHealth sent something other than a command output"
    except (QKViewError, ValueError) as e:
        return f"Error: {str(e)}"
    if not output.strip():
        return f"{name}: no output in this QKView."
    return format_page(f"{name}: ", collect_page(output.rstrip("\n").split("\n"), matcher, start_line, max_lines), search)


# ============================================================================
# QKView Overview Tool
# ============================================================================

# Commands that hold what the overview endpoint leaves out
OVERVIEW_COMMANDS = {
    "hardware": "show /sys hardware",
    "version": "show /sys version detail",
    "license": "show /sys license detail",
    "sync": "show /cm sync-status",
    "failover": "show /cm failover-status",
    "db": "list /sys db all-properties",
}

# Extra memory of the Linux host in MB (provision.extramb), named as in the Configuration utility. See F5 article K26427018
MANAGEMENT_LEVELS = {0: "Small", 200: "Medium", 500: "Large"}


def without_empty(value):
    """Drop nulls, empty values and iHealth's "[No data available]" from nested data. Zero and False stay."""
    if isinstance(value, dict):
        cleaned = {key: without_empty(item) for key, item in value.items()}
        return {key: item for key, item in cleaned.items() if item not in (None, "", [], {})}
    if isinstance(value, list):
        return [item for item in map(without_empty, value) if item not in (None, "", [], {})]
    if isinstance(value, str):
        value = value.strip()
        return None if value == "[No data available]" else value
    return value


def read_json(endpoint: str) -> dict:
    """Request an endpoint and return its JSON object."""
    result = make_api_request("GET", endpoint, accept_type=f"{ACCEPT_HEADER}+json")
    if "error" in result:
        raise QKViewError(f"{result['error']} {result.get('details', '')}".strip())
    if result.get("status") == "processing":
        raise QKViewError(result["message"])
    return result


def read_commands(qkview_id: str, commands: dict) -> dict:
    """Read several commands in one request. commands is {key: name}, the reply {key: output}."""
    ids = dict(get_id_list(qkview_id, "commands"))
    wanted = {ids[name]: key for key, name in commands.items() if name in ids}
    if not wanted:
        return {}
    text = read_xml(f"/qkviews/{qkview_id}/commands?resources={','.join(wanted)}")
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        raise QKViewError("iHealth sent something other than command outputs")
    return {
        wanted[element.get("id")]: "\n".join(decode_command_output(output.text or "") for output in element.iter("output"))
        for element in root.iter("command") if element.get("id") in wanted
    }


def find_field(text: str, label: str) -> str:
    """Return the value of the first 'label   value' line of a tmsh output."""
    match = re.search(rf"^[ \t]*{re.escape(label)}[ \t]{{2,}}(\S.*?)[ \t]*$", text, re.MULTILINE)
    return match.group(1) if match else ""


def management_level(db_text: str) -> str:
    """Return the Management provisioning: Small, Medium, Large or Manual(<MB>), or '' if the QKView does not have it."""
    match = re.search(r'^sys db provision\.extramb \{[^}]*?^[ \t]+value "?(\d+)"?[ \t]*$', db_text, re.MULTILINE)
    if not match:
        return ""
    extra_mb = int(match.group(1))
    return MANAGEMENT_LEVELS.get(extra_mb, f"Manual({extra_mb})")


def parse_cm_status(text: str) -> dict:
    """Read the status, summary and details of 'show /cm sync-status' or 'show /cm failover-status'."""
    details = re.search(r"^Details[ \t]*\n((?:[ \t]+\S.*\n?)+)", text, re.MULTILINE)
    return {
        "status": find_field(text, "Status"),
        "mode": find_field(text, "Mode"),
        "summary": find_field(text, "Summary"),
        "details": [line.strip() for line in details.group(1).splitlines()] if details else [],
    }


def timestamp_to_utc(milliseconds) -> str:
    """Turn an iHealth timestamp into text such as '2026-12-20 21:32:43 UTC'."""
    if not isinstance(milliseconds, (int, float)):
        return ""
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(milliseconds / 1000))


def summarize_diagnostics(data: dict) -> dict:
    """Turn '8 Critical' into 8 and keep the rest of a diagnostic overview."""
    counts = {level: data.get(level) for level in ("critical", "high", "medium", "low", "info")}
    return {
        **{level: int(text.split()[0]) if text and text.split()[0].isdigit() else text for level, text in counts.items()},
        "status": data.get("status"),
        "recommendation": data.get("recommendation"),
        "running": data.get("running"),
        "all_passed": data.get("allPassed"),
    }


def summarize_release(software: dict, prefix: str, version_key: str = "") -> dict:
    """Collect the fields of one release, such as installedHf*, from the software part of the overview."""
    version = software.get(version_key or f"{prefix}Version")
    return {
        "version": version,
        "build": software.get(f"{prefix}Build"),
        "release_date": software.get(f"{prefix}ReleaseDate"),
        "end_of_software_development": software.get(f"{prefix}Eosd"),
        "release_notes": software.get(f"{prefix}ReleaseNotesUrl"),
    } if version else {}


def build_overview(qkview_id: str, overview: dict, metadata: dict, commands: dict) -> dict:
    """Combine the iHealth replies into the content of the Status page of the iHealth website."""
    system = overview.get("systemInfo") or {}
    software = overview.get("softwareInfo") or {}
    totals = overview.get("configTotals") or {}
    diagnostics = overview.get("diagnosticOverview") or {}
    upload = metadata.get("upload") or {}
    hardware, version, license_text = (commands.get(key, "") for key in ("hardware", "version", "license"))
    management = management_level(commands.get("db", ""))
    system_section = hardware.partition("System Information")[2]
    return without_empty({
        "qkview": {
            "id": qkview_id,
            "file_name": metadata.get("file_name"),
            "file_size_mb": round((metadata.get("file_size") or 0) / 1024 ** 2) or None,
            "description": metadata.get("description"),
            "f5_support_case": metadata.get("f5_support_case"),
            "generated": timestamp_to_utc(metadata.get("generation_date")),
            "uploaded": timestamp_to_utc(upload.get("date")),
            "uploaded_by": (upload.get("performed_by") or {}).get("email"),
            "expires": timestamp_to_utc(metadata.get("expiration_date")),
            "processing_status": metadata.get("processing_status"),
            "processing_messages": metadata.get("processing_messages"),
            "url": metadata.get("gui_uri"),
        },
        "system": {
            "hostname": system.get("hostname") or metadata.get("hostname"),
            "platform": system.get("marketingName"),
            "platform_id": find_field(system_section, "Type"),
            "host_platform_id": find_field(hardware, "Host platform name"),
            "chassis_serial": system.get("chassisSn") or metadata.get("chassis_serial"),
            "blade_serial": system.get("bladeSn"),
            "status": system.get("status"),
            "uptime": system.get("uptime"),
            "load_average": system.get("loadAverage"),
            "physical_memory": system.get("physicalMemory"),
            "cpu": system.get("bladesCpusCores") or system.get("cpusCores"),
            "cpu_model": find_field(hardware.partition("cpus")[2], "Model"),
            "time_zone": system.get("timeZone"),
            "time_offset": system.get("offsetFromPreferred"),
            "maintenance_mode": overview.get("maintenanceMode"),
        },
        "software": {
            "product": software.get("product"),
            "version": software.get("version"),
            "build": software.get("build"),
            "edition": software.get("edition"),
            "build_date": software.get("date"),
            "hotfixes": re.findall(r"^Hotfix[ \t]+(\S+)", version, re.MULTILINE),
            "hotfix_changes": software.get("hotfixCRs"),
            "engineering_hotfix_changes": software.get("engHotfixCRs"),
            "host_software_version": software.get("hostVersion"),
            "sslo_version": software.get("ssloVersion"),
            "sslo_release": software.get("ssloRelease"),
            "installed_base": summarize_release(software, "installed"),
            "installed_hotfix": summarize_release(software, "installedHf"),
            "latest_hotfix_for_installed": summarize_release(software, "installedLatestHf"),
            "latest_base": summarize_release(software, "latest"),
            "latest_hotfix": summarize_release(software, "latestHf"),
            "upgrade_options": {
                "hotfix": diagnostics.get("upgOptHotfix"),
                "same_line": diagnostics.get("upgOptLine"),
                "latest_release": diagnostics.get("upgOptLatest"),
            },
        },
        "end_of_life": {
            group: [f"{item.get('msg')}: {item.get('date')}" if isinstance(item, dict) else item for item in items]
            if isinstance(items, list) else items
            for group, items in (overview.get("eolInfo") or {}).items()
        },
        "diagnostics": summarize_diagnostics(diagnostics),
        "security_diagnostics": summarize_diagnostics(overview.get("securityDiagnosticOverview") or {}),
        "high_availability": {
            "autosync_device_groups": overview.get("deviceGroups"),
            "sync": parse_cm_status(commands.get("sync", "")),
            "failover": parse_cm_status(commands.get("failover", "")),
        },
        "config_totals": {
            "virtuals": totals.get("virtuals"),
            "nodes": totals.get("nodes"),
            "pools": totals.get("pools"),
            "irules": totals.get("irules"),
            "snats": totals.get("snats"),
            "nats": totals.get("nats"),
            "access_profiles": totals.get("accessProfiles"),
            "monitor_instances": totals.get("monitors"),
            "monitor_instances_by_type": {
                name: count for item in totals.get("monitorCounts") or [] for name, count in item.items()
            },
        },
        "license": {
            "licensed_on": find_field(license_text, "Licensed on"),
            "service_check_date": find_field(license_text, "Service Check Date"),
            "license_end_date": find_field(license_text, "License End Date"),
            "modules": ([{"name": "Management (MGMT)", "provisioned": management}] if management else []) + [
                {
                    "name": module.get("fullName") or module.get("name"),
                    "licensed": module.get("licensed"),
                    "provisioned": module.get("provisionLevel"),
                }
                for module in overview.get("productInfo") or [] if module.get("licensed") or module.get("provisioned")
            ],
        },
        # Filled only for chassis, F5OS and NGINX packages
        "viprion_cluster": overview.get("viprionCluster"),
        "f5os_config_totals": overview.get("f5OSConfigTotals"),
        "f5os_system_status": overview.get("f5OSSystemStatus"),
        "nginx_entitlement": overview.get("nginxEntitlement"),
        "integrity_check": overview.get("integrityCheck"),
    })


@mcp.tool(annotations=READS)
def get_qkview_overview(qkview_id: str) -> str:
    """Get the main facts about the system in a QKView, like the Status page of the iHealth website. Start here.

    Covers hostname, platform, serial numbers, uptime, software version, hotfixes and upgrade options, end of life dates,
    number of diagnostic hits by severity, HA sync and failover status, configuration totals, licensed and provisioned
    modules, and the QKView file itself. The first module is Management (MGMT), which needs no license: Small, Medium
    and Large are 0, 200 and 500 MB of extra host memory (provision.extramb), Manual(2048) is any other value in MB. Fields without data are left out, and so are modules that are neither licensed
    nor provisioned. For full hardware or license details use get_command_output with 'show /sys hardware' or
    'show /sys license detail'."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    if not qkview_id.isdigit():
        return "Error: qkview_id must be a number"
    logger.info(f"Getting overview for QKView: {qkview_id}")
    replies, problems = {}, {}
    try:
        get_auth_token()  # once, so that the parallel requests share it
    except ValueError as e:
        return f"Error: {str(e)}"
    with ThreadPoolExecutor(3) as pool:
        jobs = {
            "overview": pool.submit(read_json, f"/qkviews/{qkview_id}/overview"),
            "metadata": pool.submit(read_json, f"/qkviews/{qkview_id}"),
            "commands": pool.submit(read_commands, qkview_id, OVERVIEW_COMMANDS),
        }
        for name, job in jobs.items():
            try:
                replies[name] = job.result()
            except (QKViewError, ValueError) as e:
                replies[name] = {}
                problems[name] = str(e)
    if len(problems) == len(jobs):
        return f"Error: {problems['overview']}"
    result = build_overview(qkview_id, replies["overview"], replies["metadata"], replies["commands"])
    if problems:
        result["incomplete"] = {f"{name} not available": message for name, message in problems.items()}
    return format_response(result)


# ============================================================================
# QKView Graph Tools
# ============================================================================

GRAPH_TIMESPANS = ("3_hours", "1_day", "7_days", "30_days")
MAIN_GRAPHS = "CPU,memorybreakdown,throughput,activecons,newcons,SSLTPSGraph,httprequests"
MAX_SHOWN_GRAPHS = 12   # graphs over this number are only saved to disk


def select_graphs(available: list, wanted: str) -> tuple:
    """Split 'CPU,GSLB*' into (names of graphs that exist, parts that match none). Case is ignored."""
    selected, unknown = [], []
    for part in filter(None, (part.strip() for part in wanted.split(","))):
        pattern = "*" if part.lower() == "all" else part.lower()
        matches = [name for name in available if fnmatch.fnmatchcase(name.lower(), pattern)]
        selected += [name for name in matches if name not in selected]
        if not matches:
            unknown.append(part)
    return selected, unknown


def fetch_graph(qkview_id: str, name: str, timespan: str) -> tuple:
    """Return (path, "") of a graph on disk, saving it first if it is not there, or (None, error)."""
    file_name = f"{qkview_id}/graphs/{name}_{timespan}.png"
    path = QKVIEW_DIR / file_name
    if not path.is_file():
        result = save_to_disk(f"/qkviews/{qkview_id}/graphs/{name}?timespan={timespan}", "image/png", file_name)
        if not path.is_file():
            return None, result
    with open(path, "rb") as f:
        if f.read(8) != b"\x89PNG\r\n\x1a\n":
            return None, f"{path} is not a PNG image"
    return path, ""


@mcp.tool(annotations=SAVES_FILES, structured_output=False)
def get_qkview_graphs(qkview_id: str, graphs: str = MAIN_GRAPHS, timespan: str = "30_days"):
    """Show performance graphs of a QKView as images, and save them as PNG files for the user to open.

    graphs is a comma-separated list of names or globs, such as 'CPU,throughput' or 'GSLB*'; 'all' means every graph.
    By default the main ones: CPU, memory, throughput, connections, SSL TPS and HTTP requests. An unknown name returns
    the list of available graphs.
    timespan is 3_hours, 1_day, 7_days or 30_days. It ends when the QKView was generated. A shorter one shows more detail.
    Files go to <qkview_id>/graphs in ~/Downloads or in F5_IHEALTH_QKVIEW_DIR, and saved ones are used again. At most 12
    images are shown in one reply, the others are only saved. Tell the user the folder."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    if not qkview_id.isdigit():
        return "Error: qkview_id must be a number"
    if timespan not in GRAPH_TIMESPANS:
        # iHealth answers an unknown timespan with the 30-day graph and no warning
        return f"Error: timespan must be one of {', '.join(GRAPH_TIMESPANS)}"
    logger.info(f"Getting graphs {graphs} for {timespan} from QKView: {qkview_id}")
    try:
        root = ElementTree.fromstring(read_xml(f"/qkviews/{qkview_id}/graphs"))
    except ElementTree.ParseError:
        return "Error: iHealth sent something other than a list of graphs"
    except (QKViewError, ValueError) as e:
        return f"Error: {str(e)}"
    available = sorted({name for element in root.iter() if (name := element.get("category"))}, key=str.lower)
    selected, unknown = select_graphs(available, graphs)
    if not selected:
        return f"Error: No graph matches '{graphs}'. Available graphs: {', '.join(available) or 'none'}"
    with ThreadPoolExecutor(DOWNLOAD_WORKERS) as pool:
        results = list(pool.map(lambda name: fetch_graph(qkview_id, name, timespan), selected))
    ready = [path for path, _ in results if path]
    lines = [f"{len(ready)} graphs of QKView {qkview_id} for {timespan}, saved in {QKVIEW_DIR / qkview_id / 'graphs'}:"]
    lines += [path.name for path in ready]
    lines += [f"{name}: {error}" for name, (path, error) in zip(selected, results) if not path]
    if len(ready) > MAX_SHOWN_GRAPHS:
        lines.append(f"Only the first {MAX_SHOWN_GRAPHS} are shown here.")
    if unknown:
        lines.append(f"Not found: {', '.join(unknown)}. Available graphs: {', '.join(available)}")
    return ["\n".join(lines)] + [Image(path=path) for path in ready[:MAX_SHOWN_GRAPHS]]


# ============================================================================
# Utility Tools
# ============================================================================

@mcp.tool(annotations=READS)
def get_api_info() -> str:
    """Check the F5 iHealth API: address, reply type with the API version, token lifetime and number of QKViews.

    iHealth has no version or status endpoint, so this is read from a request for the list of QKViews."""
    logger.info("Getting API info")
    try:
        token = get_auth_token()
        headers = {"Authorization": f"Bearer {token}", "Accept": ACCEPT_HEADER, "User-Agent": USER_AGENT}
        started = time.monotonic()
        with httpx.Client(timeout=30.0, follow_redirects=True) as client:
            response = client.get(f"{API_BASE_URL}/qkviews", headers=headers)
        elapsed = time.monotonic() - started
    except (ValueError, httpx.HTTPError) as e:
        return f"Error: {str(e)}"
    if response.status_code != 200:
        return f"Error: API request failed: {response.status_code}"
    return format_response({
        "api_base_url": API_BASE_URL,
        "requested_type": ACCEPT_HEADER,
        "reply_type": response.headers.get("content-type", ""),
        "response_seconds": round(elapsed, 2),
        "token_valid_minutes": int((_token_cache["expires_at"] - time.time()) / 60),
        "qkviews_in_account": len(re.findall(r"<id>", response.text)),
    })


@mcp.tool(annotations=READS)
def search_qkview_logs(qkview_id: str, search_term: str = "", path_filter: str = "var/log/", regex: bool = False, case_sensitive: bool = False, max_matches: int = 500, max_file_mb: int = 100, context: int = 0) -> str:
    """Search the log files of a QKView and return matching lines as path:line_number:text, with counts per file.

    path_filter picks the files: a part of the path, such as 'var/log/audit', or a glob, such as 'var/log/tmm*'.
    Separate several with commas, such as 'var/log/audit,var/log/ltm'. To look for several texts at once, use one regex.
    regex=true treats search_term as a regular expression, such as 'Dec 14 17:4[89].*icrd_child'.
    context adds that many lines before and after each match, as path-line_number-text, with '--' between separate places.
    Counts cover every match even when only max_matches of them are shown. Small files are searched first. The reply
    names the files that are over max_file_mb or were not finished in time. The large logs under var/log/ do not all
    fit into the time limit, so search the named files again with a narrower path_filter."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    if not search_term:
        return "Error: search_term parameter is required"
    if not 0 <= context <= MAX_CONTEXT:
        return f"Error: context must be from 0 to {MAX_CONTEXT}"
    logger.info(f"Searching files '{path_filter}' in QKView {qkview_id} for: {search_term}")
    try:
        matcher = build_matcher(search_term, regex, case_sensitive)
        # The API has no working log search, so the files are downloaded and searched here
        entries = select_files(get_file_list(qkview_id), path_filter)
        token = get_auth_token()
    except re.error as e:
        return f"Error: search_term is not a valid regular expression: {str(e)}"
    except (QKViewError, ValueError) as e:
        return f"Error: {str(e)}"
    if not entries:
        return f"Error: no file in QKView {qkview_id} matches path_filter '{path_filter}'"

    stop = threading.Event()

    def scan(client, path, file_id):
        found = {"path": path, "bytes": 0, "total": 0, "matched": 0, "lines": [], "problem": ""}

        def until_stopped(lines):
            for line in lines:
                if stop.is_set():
                    found["problem"] = "stopped by the time limit"
                    return
                yield line

        try:
            lines = iter_file_lines(client, token, qkview_id, file_id, found, max_file_mb * 1_048_576)
            last = 0
            for number, line, matched in with_context(until_stopped(lines), matcher, context, found):
                if found["matched"] <= max_matches:
                    last = number if matched else last
                elif number > last + context:
                    continue
                extra = len(line) - MAX_LINE_CHARS
                text = f"{line[:MAX_LINE_CHARS]}...[+{extra} characters]" if extra > 0 else line
                found["lines"].append((number, text, matched))
        except BinaryFileError:
            found["problem"] = "binary"
        except FileTooLargeError as e:
            found["problem"] = f"{str(e)}, limit is max_file_mb={max_file_mb}"
        except (QKViewError, httpx.HTTPError) as e:
            found["problem"] = str(e) or type(e).__name__
        return found

    with httpx.Client(timeout=20.0, follow_redirects=True) as client, ThreadPoolExecutor(SEARCH_WORKERS) as pool:
        # Small files first, so that the time limit leaves out as few files as possible
        sizes = _file_sizes.get(qkview_id, {})
        order = sorted(entries, key=lambda entry: sizes.get(entry[1], 0))
        started = {path: pool.submit(scan, client, path, file_id) for path, file_id in order}
        wait(started.values(), timeout=SEARCH_SECONDS)
        stop.set()
        for future in started.values():
            future.cancel()

    futures = [(path, started[path]) for path, _ in entries]
    results = [future.result() for _, future in futures if not future.cancelled()]
    problems = [f"{item['path']}: {item['problem']}" for item in results if item["problem"] not in ("", "binary")]
    problems += [f"{path}: not reached in time" for path, future in futures if future.cancelled()]
    total = sum(item["matched"] for item in results)

    shown, matches_shown, room, previous = [], 0, MAX_REPLY_BYTES, None
    for path, number, text, matched in share_lines(results, max_matches, context):
        mark = ":" if matched else "-"
        line = f"{path}{mark}{number}{mark}{text}"
        room -= len(line.encode()) + 4
        if room < 0:
            break
        if context and previous and previous != (path, number - 1):
            shown.append("--")
        shown.append(line)
        matches_shown += matched
        previous = (path, number)

    searched = sum(1 for item in results if not item["problem"])
    binary = sum(1 for item in results if item["problem"] == "binary")
    size = sum(item["bytes"] for item in results) / 1_048_576
    report = [f"{total} lines match '{search_term}', {matches_shown} shown. "
              f"Searched {searched} of {len(entries)} files matching '{path_filter}' ({size:.1f} MB), "
              f"skipped {binary} binary."]
    if matches_shown < total:
        report.append("Narrow the search or raise max_matches to see the rest.")
    report += [f"  {item['matched']} in {item['path']}" for item in results if item["matched"]]
    if problems:
        report.append(f"Not fully searched ({len(problems)}):")
        report += [f"  {problem}" for problem in problems[:60]]
        if len(problems) > 60:
            report.append(f"  and {len(problems) - 60} more")
    return "\n".join(report + [""] + shown)


@mcp.tool(annotations=READS)
def validate_credentials() -> str:
    """Validate that the F5 iHealth API credentials are configured and working."""
    try:
        token = get_auth_token()
        if token:
            return "Success: F5 iHealth API credentials are valid and authentication successful."
        return "Error: Failed to obtain auth token"
    except ValueError as e:
        return f"Error: {str(e)}"
    except Exception as e:
        return f"Error validating credentials: {str(e)}"


if __name__ == "__main__":
    logger.info("Starting F5 iHealth MCP Server")
    mcp.run(transport="stdio")
