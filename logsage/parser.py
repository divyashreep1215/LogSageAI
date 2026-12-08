"""Deterministic log parsing with cautious category-specific guidance."""
import re

HTTP5 = re.compile(r"(?:HTTP(?:/\d(?:\.\d)?)?\s+5\d\d|\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+5\d\d\b|\b5\d\d\s+Internal Server Error)", re.I)
HTTP4 = re.compile(r"(?:HTTP(?:/\d(?:\.\d)?)?\s+4\d\d|\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+4\d\d\b|\b401\s+Unauthorized\b|\b403\s+Forbidden\b|\b404\s+Not Found\b|\b429\s+Too Many Requests\b)", re.I)

def parse_log(log: str) -> dict:
    if not isinstance(log, str) or not log.strip():
        raise ValueError("Paste or upload a non-empty log to investigate.")
    text = log.strip()
    lines = text.splitlines()
    js = bool(re.search(r"\bat\s+.+\.(?:js|ts)(?::\d+)?|Cannot read propert(?:y|ies) of (?:undefined|null)", text, re.I))
    checks = [
        # Explicit database diagnostics take priority over an accompanying HTTP 5xx.
        (r"(?:FATAL:\s*)?(?:database|db)\s+[\"']?[\w.-]+[\"']?\s+does not exist|unknown database(?:\s+[\"']?[^\s\"']+)?|no such database", "Database does not exist", "Database / missing database"),
        (r"password authentication failed|FATAL:\s*authentication failed(?: for user [^\s]+)?|access denied for user|login failed for user|invalid authorization specification", "Database authentication error", "Database / authentication"),
        (r"ConnectionRefusedError|could not connect|connection refused|connection timed out|could not translate host name", "Database/connection error", "Database / connectivity"),
        (r"ModuleNotFoundError", "ModuleNotFoundError", "Import / module"),
        (r"ImportError", "ImportError", "Import / module"),
        (r"FileNotFoundError|\bENOENT\b", "FileNotFoundError", "Missing file"),
        (r"PermissionError|\bEACCES\b", "PermissionError", "Permissions"),
        (r"\bTypeError\b", "TypeError", "JavaScript type error" if js else "Python type error"),
        (r"\b(?:SyntaxError|ReferenceError|RangeError)\b", "JavaScript/runtime error", "JavaScript / runtime"),
    ] + [(rf"\b{exception}\b", exception, "Python exception") for exception in (
        "ValueError", "KeyError", "AttributeError", "IndexError", "NameError",
        "ZeroDivisionError", "AssertionError", "RuntimeError", "TimeoutError",
        "ConnectionError", "OSError", "MemoryError", "RecursionError", "UnicodeError",
    )]
    found = next(((typ, cat, pattern) for pattern, typ, cat in checks if re.search(pattern, text, re.I)), None)
    if found:
        error_type, category, selected_pattern = found
    elif HTTP5.search(text):
        error_type, category, selected_pattern = "HTTP 5xx error", "HTTP server error", None
    elif HTTP4.search(text):
        error_type, category, selected_pattern = "HTTP 4xx error", "HTTP client error", None
    else:
        match = re.search(r"(?m)^\s*([A-Za-z_][\w.]*Error|Exception)(?::\s*(.*))?$", text)
        error_type, category = (match.group(1), "Python exception") if match else ("Unknown error", "Unclassified")
        selected_pattern = None

    message = ""
    if selected_pattern:
        message_line = next((line.strip() for line in reversed(lines)
                             if re.search(selected_pattern, line, re.I)), None)
        if message_line:
            message = message_line.split(":", 1)[-1].strip() if ":" in message_line else message_line
    if not message:
        for line in reversed(lines):
            if re.search(r"(?:[A-Za-z_][\w.]*Error|Exception)(?::|$)", line.strip()):
                message = line.strip().split(":", 1)[-1].strip() or line.strip()
                break
    if not message and (HTTP5.search(text) or HTTP4.search(text)):
        message = next((line.strip() for line in lines if HTTP5.search(line) or HTTP4.search(line)), "HTTP error response")
    if not message:
        message = next((line.strip() for line in reversed(lines) if line.strip()), "No error message found.")

    loc = re.search(r'File "([^"]+)", line (\d+)', text) or re.search(r"([\w./\\-]+\.(?:js|ts|py)):(\d+)(?::\d+)?", text)
    location = {"file": loc.group(1), "line": int(loc.group(2))} if loc else None
    http_line = next((line.strip() for line in lines if HTTP5.search(line) or HTTP4.search(line)), None)
    status_match = re.search(r"\b([45]\d\d)\b", http_line) if http_line else None
    http_status = int(status_match.group(1)) if status_match else None
    supporting_context = []
    if http_line:
        supporting_context.append(http_line)
    if location:
        supporting_context.append(f"Source location: {location['file']}:{location['line']}")
    severity = "Critical" if re.search(r"\b(?:FATAL|CRITICAL|panic)\b", text, re.I) else ("Unknown" if error_type == "Unknown error" else ("Medium" if HTTP4.search(text) else "High"))

    root = "The log indicates a failure, but does not establish its exact cause."
    explanation = "Use the error message and nearest application frame as clues; surrounding code and runtime context may change the diagnosis."
    fixes = ["Inspect the failing code path and surrounding logs.", "Reproduce the failure after a targeted change."]
    if error_type == "ModuleNotFoundError":
        root = "The active Python environment could not import the named module. The log does not establish which distribution provides that import."
        explanation = "The application may use a different interpreter or environment from the one where dependencies were installed."
        fixes = ["Check the import name and project dependency list.", "Install the distribution that provides the import into the same environment used to run the application."]
    elif error_type == "TypeError" and js and re.search(r"Cannot read properties of (?:undefined|null)", text, re.I):
        root = "The JavaScript code attempted property access on a null or undefined value, or another operation on an incompatible value."
        explanation = "The stack frame identifies the access site; missing input, asynchronous loading, or an earlier failed lookup may explain the absent value."
        fixes = ["Inspect the value at the reported frame and confirm when it is initialized.", "Validate the value before reading its property and explicitly handle the absent-value case."]
    elif error_type == "TypeError" and js:
        root = "A JavaScript operation received an incompatible value; the TypeError message and stack are needed to identify the exact operation."
        explanation = "Inspect the expression and runtime values at the reported frame; do not assume the problem is a missing property unless the message says so."
        fixes = ["Inspect the operands and values at the reported frame.", "Validate or normalize the value according to the operation's contract."]
    elif error_type == "TypeError":
        root = "An operation received a value of an incompatible type. The traceback alone does not establish which input caused it."
        explanation = "Inspect operands at the reported frame; validate external input and convert values only where the intended format is clear."
        fixes = ["Check operand types and values at the reported line.", "Validate input and perform an explicit, appropriate conversion."]
    elif error_type == "Database does not exist":
        root = "The database server reported that the requested database does not exist."
        explanation = "This identifies the server's response, but the log alone does not show whether the configured database name is wrong or the database has not been created."
        fixes = ["Verify the configured database name against the intended database.", "If the name is correct, provision the database using your normal deployment process."]
    elif error_type == "Database authentication error":
        root = "The database rejected the supplied authentication details or authentication method."
        explanation = "The log does not establish whether credentials, account state, or server authentication policy is responsible."
        fixes = ["Verify the configured database username and secret without printing them.", "Check the database account state and the server's allowed authentication method."]
    elif error_type == "Database/connection error":
        root = "The application could not connect to the configured endpoint; connection refused often means no service is listening there or the endpoint is wrong."
        explanation = "The log does not establish whether service state, configuration, or the network path is responsible."
        fixes = ["Confirm the database service is running and listening on the configured host and port.", "Check connection settings and inspect database and application logs."]
    elif error_type == "FileNotFoundError":
        root = "The requested path could not be found from the application's current filesystem context."
        explanation = "Relative paths depend on the working directory, which may differ between local runs and deployment."
        fixes = ["Confirm the file exists and the process can see its directory.", "Resolve paths relative to a stable application or configuration directory where appropriate."]
    elif error_type == "PermissionError":
        root = "The process was denied access to the named resource."
        explanation = "The log does not distinguish permissions from ownership, policy, or a read-only mount."
        fixes = ["Check the process identity and required resource permissions.", "Grant only the minimum needed access, then retry as the same process identity."]
    elif category == "HTTP server error":
        root = "The server returned an HTTP 5xx response. This log does not identify the server-side failure."
        explanation = "Correlate the request with server logs using its timestamp or request ID; the status alone is not a root-cause diagnosis."
        fixes = ["Find the matching server request and inspect its exception or upstream failure.", "Reproduce the request and verify the response after correcting the underlying failure."]
    elif category == "HTTP client error":
        root = "The server returned an HTTP 4xx response; the status alone is insufficient to identify the request, authorization, or resource issue."
        explanation = "Check the response body and endpoint contract. Authentication, permissions, request fields, or resource existence may be relevant."
        fixes = ["Inspect the response body and confirm URL, method, and fields.", "Check credentials and permissions if the response indicates authorization failure."]
    elif error_type == "ImportError":
        root = "Python could not complete the import; possible causes include a missing dependency or an import name/version conflict."
        fixes = ["Read the full import error and verify the dependency and interpreter.", "Check for local files shadowing the intended package."]
    elif error_type == "Unknown error":
        root = "No supported error signature was found in the supplied text."
        explanation = "The input may be incomplete, malformed, or in a format this lightweight parser does not recognize."
        fixes = ["Include the complete exception and relevant traceback or surrounding log entries.", "Check timestamps and severity fields to locate the original failure."]
    return {"error_type": error_type, "category": category, "message": message, "location": location,
            "http_status": http_status, "supporting_context": supporting_context,
            "severity": severity, "traceback_context": lines[-12:], "summary": f"{error_type}: {message}",
            "root_cause": root, "explanation": explanation, "recommended_fix": fixes, "code_or_commands": "",
            "prevention": ["Add a regression test for this scenario.", "Capture relevant context in structured logs."],
            "confidence": "Low", "uncertainty": "Deterministic log triage only; exact root cause is not established and this is not AI-generated."}





