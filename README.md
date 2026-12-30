# F5 iHealth MCP Server

A production-ready Model Context Protocol (MCP) server that provides tools for interacting with the F5 iHealth qkview-analyzer REST API. This server enables AI assistants like Claude to manage and analyze QKView diagnostic files from F5 BIG-IP systems.

> This is a fork of [michelangelodorado/mcp-server-ihealth](https://github.com/michelangelodorado/mcp-server-ihealth) by Michelangelo Dorado, who wrote the original server.
>
> Changes in this fork:
> - Runs natively on macOS from a virtual environment instead of Docker
> - `get_qkview_file`, `search_qkview_logs`, `list_qkview_files`, `get_command_output` and `get_api_info` are fixed and extended with filters and paging
> - Original QKViews and diagnostics reports are saved to disk, and uploads are limited to one folder
> - `download_qkview_file` saves single files from a QKView to disk
> - `delete_all_qkviews` needs a confirmation
> - `list_qkviews` has filters and paging
> - `get_qkview_diagnostics` returns a short list with filters and paging, and replaces `get_diagnostics_hits` and `get_diagnostics_misses`
> - `get_qkview_graphs` shows the iHealth graphs and saves them as PNG
> - `get_qkview_overview` replaces the five `/bigip` tools (`get_bigip_info`, `get_bigip_slot_info`, `get_hardware_info`, `get_software_info`, `get_license_info`), because iHealth answers 404 to all `/bigip` requests
>
> The original repository has no license, so this fork does not add one. Rights to the original code remain with its author.

## Features

### QKView Collection Management
- **list_qkviews** - List QKView IDs in your account, all or filtered by hostname, serial number, platform, version, support case, description, file name, age or free text
- **upload_qkview** - Upload a new QKView file for analysis
- **delete_qkview** - Delete a specific QKView by ID
- **delete_all_qkviews** - Delete all QKViews (needs the current number of QKViews as confirmation)

### QKView Metadata
- **get_qkview_metadata** - Get metadata including serial number, timestamps, case info
- **update_qkview_metadata** - Update description, visibility, and case numbers

### QKView Diagnostics
- **get_qkview_diagnostics** - List issues found or passed checks, filtered by importance or text, as a short list or with full details, and mark those whose vulnerable configuration is absent
- **download_diagnostics_report** - Save the diagnostics report to disk as PDF or CSV

### QKView Files
- **list_qkview_files** - List all files in a QKView
- **get_qkview_file** - Read a text file by path or hash, with search and paging
- **download_qkview_file** - Save one file, or all files that match a glob, to disk uncompressed
- **download_original_qkview** - Save the original QKView file to disk

### QKView Command Output
- **list_available_commands** - List available tmsh commands
- **get_command_output** - Get output of a specific command

### System Overview
- **get_qkview_overview** - Get the main facts about the system in one call, like the Status page of the iHealth website: platform, software version and upgrade options, diagnostic counts, HA status, configuration totals, licensed and provisioned modules with the Management (MGMT) provisioning

### Graphs
- **get_qkview_graphs** - Show performance graphs (CPU, memory, throughput, connections and others) for 3 hours, 1, 7 or 30 days, and save them as PNG

### Utilities
- **get_api_info** - Get API version and parameters
- **search_qkview_logs** - Search several log files at once for a text or a regular expression, with context lines
- **validate_credentials** - Verify API credentials are working

## Prerequisites

1. **F5 iHealth Account** - Create a free account at [account.f5.com](https://account.f5.com/ihealth2)
2. **API Credentials** - Generate Client ID and Client Secret from [iHealth Settings](https://ihealth2.f5.com/qkview-analyzer/settings)
3. **Python 3.10 or newer** - On macOS: `brew install python@3.13`. The system Python 3.9 is too old

## Installation

### Step 1: Create the Virtual Environment

```bash
cd ~/MCPs/mcp-server-ihealth
/opt/homebrew/bin/python3.13 -m venv .venv
.venv/bin/pip install -r requirements.lock
```

`requirements.lock` holds the exact tested versions, `requirements.txt` the allowed ranges.

### Step 2: Configure Credentials

```bash
cp .env.example .env
chmod 600 .env
nano .env
```

The server reads `.env` from its own folder. Variables that are already set in the environment win.

### Step 3: Add the Server to Claude Desktop

Open `~/Library/Application Support/Claude/claude_desktop_config.json` and add the server with absolute paths:

```json
{
  "mcpServers": {
    "f5-ihealth": {
      "command": "/Users/you/MCPs/mcp-server-ihealth/.venv/bin/python",
      "args": ["/Users/you/MCPs/mcp-server-ihealth/server.py"]
    }
  }
}
```

Quit Claude Desktop completely and open it again. Do the same after each change to `server.py`.

### Files on Disk

Files are uploaded only from `~/Downloads`, and downloads are saved there. Set `F5_IHEALTH_QKVIEW_DIR` in `.env` to use another folder. Existing files are never overwritten.

`download_qkview_file` keeps the folder structure of the QKView, for example `~/Downloads/12345678/var/log/apm.1`. Graphs are saved as `~/Downloads/12345678/graphs/CPU_30_days.png`.

## Usage Examples

Once configured, you can ask Claude to interact with F5 iHealth:

### List QKViews
> "Show me all my QKViews in iHealth"

> "Which QKViews belong to support case 01234567?"

### Upload a QKView
> "Upload the QKView file at /path/to/qkview.tar.gz to iHealth"

### Get Diagnostics
> "Show the critical and high diagnostics of QKView 12345678"

> "Explain all critical diagnostics of QKView 12345678 with the evidence"

> "Save the diagnostics of QKView 12345678 as PDF"

### Check System Info
> "What's the BIG-IP software version in QKView 12345678?"

### Search Logs
> "Search for 'error' in the logs of QKView 12345678"

> "Find 'TCL error' in the audit and ltm logs of QKView 12345678, with 3 lines around each match"

### Show Graphs
> "Show the CPU and throughput graphs of QKView 12345678 for the last 7 days"

### Save Logs to Disk
> "Download all var/log/apm* files from QKView 12345678"

## API Reference

### Authentication

The server uses OAuth2 client credentials flow:
1. Token is requested from F5's identity server
2. Bearer token is cached for 30 minutes
3. Token is automatically refreshed when expired

### Base URL
```
https://ihealth2-api.f5.com/qkview-analyzer/api
```

### Required Headers
- `Authorization: Bearer {token}`
- `Accept: application/vnd.f5.ihealth.api`
- `User-Agent: F5iHealthMCPServer/1.0`

## Troubleshooting

### Common Issues

**"Authentication failed" error:**
- Verify your Client ID and Client Secret are correct
- Regenerate credentials in iHealth Settings if needed
- Ensure credentials are not expired

**"API request failed: 403":**
- Your token may have expired - the server should auto-refresh
- Check that your F5 account has access to the QKView

**"API request failed: 404":**
- The QKView ID doesn't exist or isn't accessible
- Verify the QKView ID is correct

**The server does not start:**
- Check that both paths in the Claude Desktop config are absolute and exist
- If Homebrew removed the Python version that `.venv` was made with, delete `.venv` and create it again

### Debug Mode

To see detailed logs, run the server in a terminal (stop it with Ctrl+C):

```bash
.venv/bin/python server.py 2> debug.log
```

### Tests

The tests need no network, no credentials and no extra packages:

```bash
.venv/bin/python -m unittest discover -s tests
```

## Security Notes

1. **Never commit credentials** - Keep `.env` in `.gitignore`
2. **Use environment variables** - Don't hardcode credentials
3. **Rotate credentials** - Periodically regenerate credentials
4. **File access** - The server runs with your user's rights, but uploads and saves files only in one folder

## Support

- **F5 iHealth API Documentation:** https://clouddocs.f5.com/api/ihealth/
