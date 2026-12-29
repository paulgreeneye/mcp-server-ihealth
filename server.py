#!/usr/bin/env python3
"""F5 iHealth MCP Server - Provides tools for interacting with the F5 iHealth qkview-analyzer REST API."""

import os
import re
import sys
import gzip
import zlib
import shutil
import json
import html
import base64
import fnmatch
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path
from xml.etree import ElementTree
import httpx
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP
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
DOWNLOAD_WORKERS = 4

# File and command lists: (qkview_id, "files" or "commands") -> (fetched_at, [(name, id), ...])
_list_cache = {}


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


def select_files(entries: list, path_filter: str) -> list:
    """Keep files whose path contains path_filter, or matches it as a glob if it has *, ? or [."""
    wanted = normalize_path(path_filter).lower()
    if any(char in wanted for char in "*?["):
        return [entry for entry in entries if fnmatch.fnmatchcase(entry[0].lower(), wanted)]
    return [entry for entry in entries if wanted in entry[0].lower()]


def build_matcher(term: str, regex: bool, case_sensitive: bool = False):
    """Return a function that tells whether a line contains the term."""
    pattern = term if regex else re.escape(term)
    return re.compile(pattern, 0 if case_sensitive else re.IGNORECASE).search


def share_lines(results: list, max_lines: int) -> list:
    """Pick up to max_lines found lines, so that one noisy file does not push out the others."""
    waiting = sorted((item for item in results if item["lines"]), key=lambda item: len(item["lines"]))
    quota = {}
    for position, item in enumerate(waiting):
        quota[item["path"]] = min(len(item["lines"]), max_lines // (len(waiting) - position))
        max_lines -= quota[item["path"]]
    return [line for item in results for line in item["lines"][:quota.get(item["path"], 0)]]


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


def missing_file_message(entries: list, name: str, qkview_id: str) -> str:
    """Say that a path is not in a QKView and suggest similar ones."""
    similar = [path for path, _ in select_files(entries, name)][:10]
    hint = "Similar paths:\n" + "\n".join(similar) if similar else "Use list_qkview_files to find the path."
    return f"Error: {name} is not in QKView {qkview_id}. {hint}"


def collect_page(lines, matcher, start_line: int, max_lines: int) -> dict:
    """Go through all lines and keep one page of them, or of those that match."""
    page = {"total": 0, "matched": 0, "lines": [], "next_line": 0}
    room = MAX_REPLY_BYTES
    for number, line in enumerate(lines, 1):
        page["total"] = number
        if matcher and not matcher(line):
            continue
        page["matched"] += 1
        if number < start_line or page["next_line"]:
            continue
        text = f"{number}:{line}" if matcher else line
        room -= len(text.encode()) + 1
        if len(page["lines"]) >= max_lines or room < 0:
            page["next_line"] = number
            continue
        page["lines"].append(text)
    return page


def format_page(title: str, page: dict, search: str) -> str:
    """Put a summary line in front of a page of lines."""
    head = f"{title}{page['total']} lines"
    if search:
        head += f", {page['matched']} match '{search}'"
    head += f", {len(page['lines'])} shown."
    if page["next_line"]:
        head += f" Next page: start_line={page['next_line']}."
    return "\n".join([head] + page["lines"])


def read_file_page(name: str, qkview_id: str, file_id: str, search: str, regex: bool, start_line: int, max_lines: int) -> str:
    """Read a file to its end and return one page of its lines, or of the lines that match."""
    matcher = build_matcher(search, regex) if search else None
    stats = {"bytes": 0}
    token = get_auth_token()
    with httpx.Client(timeout=120.0, follow_redirects=True) as client:
        page = collect_page(iter_file_lines(client, token, qkview_id, file_id, stats), matcher, start_line, max_lines)
    return format_page(f"{name}: {stats['bytes']} bytes, ", page, search)


# ============================================================================
# QKView Collection Management Tools
# ============================================================================

@mcp.tool()
def list_qkviews() -> str:
    """List all QKView IDs in your iHealth account collection."""
    logger.info("Listing all QKViews")
    result = make_api_request("GET", "/qkviews")
    return format_response(result)


@mcp.tool()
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


@mcp.tool(annotations=ToolAnnotations(destructiveHint=True))
def delete_qkview(qkview_id: str = "") -> str:
    """Delete a specific QKView from your iHealth account by its ID."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    logger.info(f"Deleting QKView: {qkview_id}")
    result = make_api_request("DELETE", f"/qkviews/{qkview_id}")
    return format_response(result)


@mcp.tool(annotations=ToolAnnotations(destructiveHint=True))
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

@mcp.tool()
def get_qkview_metadata(qkview_id: str = "") -> str:
    """Get metadata for a specific QKView including serial number, timestamps, and case info."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    logger.info(f"Getting metadata for QKView: {qkview_id}")
    result = make_api_request("GET", f"/qkviews/{qkview_id}")
    return format_response(result)


@mcp.tool()
def update_qkview_metadata(qkview_id: str = "", description: str = "", visible_in_gui: str = "", f5_support_case: str = "", non_f5_case: str = "") -> str:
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

@mcp.tool()
def get_qkview_diagnostics(qkview_id: str = "", diagnostic_set: str = "", output_format: str = "json") -> str:
    """Get diagnostics for a QKView. Set diagnostic_set to 'hit' for issues found or 'miss' for passed checks. A PDF is saved to disk."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    endpoint = f"/qkviews/{qkview_id}/diagnostics"
    if diagnostic_set in ["hit", "miss"]:
        endpoint += f"?set={diagnostic_set}"
    format_map = {
        "json": "application/vnd.f5.ihealth.api+json",
        "xml": "application/vnd.f5.ihealth.api+xml",
        "pdf": "application/pdf",
        "csv": "text/csv"
    }
    accept_type = format_map.get(output_format.lower(), "application/vnd.f5.ihealth.api+json")
    logger.info(f"Getting diagnostics for QKView: {qkview_id}, set: {diagnostic_set}, format: {output_format}")
    if output_format.lower() == "pdf":
        if not qkview_id.isdigit():
            return "Error: qkview_id must be a number"
        suffix = f"-{diagnostic_set}" if diagnostic_set in ["hit", "miss"] else ""
        return save_to_disk(endpoint, accept_type, f"{qkview_id}-diagnostics{suffix}.pdf")
    result = make_api_request("GET", endpoint, accept_type=accept_type)
    return format_response(result)


@mcp.tool()
def get_diagnostics_hits(qkview_id: str = "") -> str:
    """Get only the diagnostic hits (issues found) for a QKView."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    logger.info(f"Getting diagnostic hits for QKView: {qkview_id}")
    result = make_api_request("GET", f"/qkviews/{qkview_id}/diagnostics?set=hit")
    return format_response(result)


@mcp.tool()
def get_diagnostics_misses(qkview_id: str = "") -> str:
    """Get only the diagnostic misses (passed checks) for a QKView."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    logger.info(f"Getting diagnostic misses for QKView: {qkview_id}")
    result = make_api_request("GET", f"/qkviews/{qkview_id}/diagnostics?set=miss")
    return format_response(result)


# ============================================================================
# QKView Files Tools
# ============================================================================

@mcp.tool()
def list_qkview_files(qkview_id: str = "", path_filter: str = "", limit: int = 500, include_hashes: bool = False) -> str:
    """List the files in a QKView, one path per line. Pass a path to get_qkview_file as file_path.

    path_filter keeps paths that contain it, such as 'var/log/audit', or match it as a glob, such as '*.conf'.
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


@mcp.tool()
def get_qkview_file(qkview_id: str = "", file_hash: str = "", file_path: str = "", search: str = "", regex: bool = False, start_line: int = 1, max_lines: int = 500) -> str:
    """Read a text file from a QKView by file_path, such as 'var/log/audit.1', or by file_hash.

    Returns a summary line, then up to max_lines lines starting at start_line. With search, returns only the lines
    that contain it, each with its line number; regex=true treats search as a regular expression. Case is ignored.
    For a binary file only the size is returned."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    if not file_hash and not file_path:
        return "Error: file_path or file_hash parameter is required"
    name = normalize_path(file_path) or file_hash
    logger.info(f"Getting file {name} from QKView: {qkview_id}")
    try:
        try:
            return read_file_page(name, qkview_id, file_hash or file_id_from_path(name), search, regex, start_line, max_lines)
        except QKViewError as e:
            if e.status_code != 404 or file_hash:
                raise
            # The id built from the path is unknown: look the path up in the file list
            entries = get_file_list(qkview_id)
            file_id = dict(entries).get(name)
            if not file_id:
                return missing_file_message(entries, name, qkview_id)
            return read_file_page(name, qkview_id, file_id, search, regex, start_line, max_lines)
    except BinaryFileError as e:
        return f"{name}: binary file, {str(e)}. The content is not shown."
    except re.error as e:
        return f"Error: search is not a valid regular expression: {str(e)}"
    except (QKViewError, ValueError, httpx.HTTPError) as e:
        logger.error(f"Failed to read {name}: {str(e)}")
        return f"Error: {name}: {str(e)}"


@mcp.tool()
def download_qkview_file(qkview_id: str = "", file_path: str = "", max_files: int = 50) -> str:
    """Save files from a QKView to disk, uncompressed, for analysis with local tools such as grep.

    file_path is one path, such as 'var/log/apm.1', or a glob, such as 'var/log/apm*'. Nothing is saved if a glob
    matches more than max_files files. Files go to <qkview_id>/<file_path> in ~/Downloads or in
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
        selected = [entry for entry in entries if entry[0] == name]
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


@mcp.tool()
def download_original_qkview(qkview_id: str = "") -> str:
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

@mcp.tool()
def list_available_commands(qkview_id: str = "") -> str:
    """List available tmsh commands that can be retrieved from a QKView."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    logger.info(f"Listing available commands for QKView: {qkview_id}")
    result = make_api_request("GET", f"/qkviews/{qkview_id}/commands")
    return format_response(result)


@mcp.tool()
def get_command_output(qkview_id: str = "", command_name: str = "", search: str = "", regex: bool = False, start_line: int = 1, max_lines: int = 500) -> str:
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
# QKView BIG-IP Data Tools
# ============================================================================

@mcp.tool()
def get_bigip_info(qkview_id: str = "") -> str:
    """Get BIG-IP system information from a QKView including hardware, software, and licensing details."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    logger.info(f"Getting BIG-IP info for QKView: {qkview_id}")
    result = make_api_request("GET", f"/qkviews/{qkview_id}/bigip")
    return format_response(result)


@mcp.tool()
def get_bigip_slot_info(qkview_id: str = "", slot_number: str = "0") -> str:
    """Get BIG-IP information for a specific slot. Use slot 0 for appliances or specify blade slot for chassis."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    logger.info(f"Getting BIG-IP slot {slot_number} info for QKView: {qkview_id}")
    result = make_api_request("GET", f"/qkviews/{qkview_id}/bigip/{slot_number}")
    return format_response(result)


@mcp.tool()
def get_hardware_info(qkview_id: str = "", slot_number: str = "0") -> str:
    """Get hardware information from a QKView for a specific slot."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    logger.info(f"Getting hardware info for QKView: {qkview_id}, slot: {slot_number}")
    result = make_api_request("GET", f"/qkviews/{qkview_id}/bigip/{slot_number}/hardware")
    return format_response(result)


@mcp.tool()
def get_software_info(qkview_id: str = "", slot_number: str = "0") -> str:
    """Get software version information from a QKView for a specific slot."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    logger.info(f"Getting software info for QKView: {qkview_id}, slot: {slot_number}")
    result = make_api_request("GET", f"/qkviews/{qkview_id}/bigip/{slot_number}/software")
    return format_response(result)


@mcp.tool()
def get_license_info(qkview_id: str = "", slot_number: str = "0") -> str:
    """Get licensing information from a QKView for a specific slot."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    logger.info(f"Getting license info for QKView: {qkview_id}, slot: {slot_number}")
    result = make_api_request("GET", f"/qkviews/{qkview_id}/bigip/{slot_number}/license")
    return format_response(result)


# ============================================================================
# Utility Tools
# ============================================================================

@mcp.tool()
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


@mcp.tool()
def search_qkview_logs(qkview_id: str = "", search_term: str = "", path_filter: str = "var/log/", regex: bool = False, case_sensitive: bool = False, max_matches: int = 500, max_file_mb: int = 20) -> str:
    """Search the log files of a QKView and return matching lines as path:line_number:text, with counts per file.

    path_filter picks the files: a part of the path, such as 'var/log/audit', or a glob, such as 'var/log/tmm*'.
    regex=true treats search_term as a regular expression, such as 'Dec 14 17:4[89].*icrd_child'.
    Counts cover every match even when only max_matches lines are shown. Files over max_file_mb are skipped and
    named in the reply; so are files that were not reached in time, so narrow path_filter if any are."""
    if not qkview_id:
        return "Error: qkview_id parameter is required"
    if not search_term:
        return "Error: search_term parameter is required"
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
        found = {"path": path, "bytes": 0, "count": 0, "lines": [], "problem": ""}
        try:
            lines = iter_file_lines(client, token, qkview_id, file_id, found, max_file_mb * 1_048_576)
            for number, line in enumerate(lines, 1):
                if stop.is_set():
                    found["problem"] = "stopped by the time limit"
                    break
                if matcher(line):
                    found["count"] += 1
                    if len(found["lines"]) < max_matches:
                        extra = len(line) - MAX_LINE_CHARS
                        text = f"{line[:MAX_LINE_CHARS]}...[+{extra} characters]" if extra > 0 else line
                        found["lines"].append(f"{path}:{number}:{text}")
        except BinaryFileError:
            found["problem"] = "binary"
        except FileTooLargeError as e:
            found["problem"] = f"{str(e)}, limit is max_file_mb={max_file_mb}"
        except (QKViewError, httpx.HTTPError) as e:
            found["problem"] = str(e) or type(e).__name__
        return found

    with httpx.Client(timeout=20.0, follow_redirects=True) as client, ThreadPoolExecutor(SEARCH_WORKERS) as pool:
        # iHealth cuts logs at 100 MB and marks them _truncated: leave those for last
        order = sorted(entries, key=lambda entry: entry[0].endswith("_truncated"))
        started = {path: pool.submit(scan, client, path, file_id) for path, file_id in order}
        wait(started.values(), timeout=SEARCH_SECONDS)
        stop.set()
        for future in started.values():
            future.cancel()

    futures = [(path, started[path]) for path, _ in entries]
    results = [future.result() for _, future in futures if not future.cancelled()]
    problems = [f"{item['path']}: {item['problem']}" for item in results if item["problem"] not in ("", "binary")]
    problems += [f"{path}: not reached in time" for path, future in futures if future.cancelled()]
    total = sum(item["count"] for item in results)

    shown, room = [], MAX_REPLY_BYTES
    for line in share_lines(results, max_matches):
        room -= len(line.encode()) + 1
        if room < 0:
            break
        shown.append(line)

    searched = sum(1 for item in results if not item["problem"])
    binary = sum(1 for item in results if item["problem"] == "binary")
    size = sum(item["bytes"] for item in results) / 1_048_576
    report = [f"{total} lines match '{search_term}', {len(shown)} shown. "
              f"Searched {searched} of {len(entries)} files matching '{path_filter}' ({size:.1f} MB), "
              f"skipped {binary} binary."]
    if len(shown) < total:
        report.append("Narrow the search or raise max_matches to see the rest.")
    report += [f"  {item['count']} in {item['path']}" for item in results if item["count"]]
    if problems:
        report.append(f"Not fully searched ({len(problems)}):")
        report += [f"  {problem}" for problem in problems[:60]]
        if len(problems) > 60:
            report.append(f"  and {len(problems) - 60} more")
    return "\n".join(report + [""] + shown)


@mcp.tool()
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
