# LogSage AI

LogSage AI is a Streamlit tool for investigating application logs. Deterministic local rules provide a separate analysis mode. Optional GroqCloud analysis runs only when you choose GroqCloud and click **Analyze with Groq AI**. AI results are validated and labeled; a failed request is reported as an error and never replaced with rule output.

## Requirements

- Python 3.11 or newer
- A GroqCloud API key for optional AI analysis
- Internet access only for Groq analysis; local rules and history do not require it

## Run locally

From the project directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` and replace the placeholder with your own key:

```dotenv
GROQ_API_KEY=your-groq-api-key
```

Keep `.env` private; it is excluded from Git. Start the app:

```powershell
python -m streamlit run app.py
```

On macOS or Linux, activate with `source .venv/bin/activate`; the remaining commands are the same.

## Streamlit Community Cloud

Open the app's **Settings → Secrets** and add this TOML entry, substituting your own key:

```toml
GROQ_API_KEY = "your-key"
```

Never add the real key to source files or commit it. The app reads this secret without displaying it.

## Groq behavior and limits

The default configurable model is `openai/gpt-oss-20b`. At the time this project was updated, Groq listed this model as available and its API supports `max_completion_tokens` and JSON response mode. The request caps normalized log input at 3,000 characters and completion output at 250 tokens. The requested response has a likely root cause, short explanation, exactly two fixes, one prevention tip, and a low/medium/high confidence rating. Local validation rejects malformed output.

Successful responses are cached in the local SQLite database using SHA-256 of normalized log content and model ID. A cache hit is labeled as SQLite cache and makes no Groq request. API-supplied prompt, completion, total, and cached token counts are shown only when present; no missing values are estimated. HTTP errors, missing credentials, invalid keys, unavailable models, timeouts, network failures, and malformed responses are shown as errors. Requests are not automatically retried.

Groq's free plan has usage limits which can change; check the current [rate limits](https://console.groq.com/docs/rate-limits) and [model catalog](https://console.groq.com/docs/models) before use. Use only the Free plan, do not add a payment method or upgrade, and stop using AI analysis if you reach a quota. Do not assume a model remains free or available; Groq's pricing and availability are controlled by Groq. Local rule analysis continues to work without an API key.

## Using the app

Choose **Investigate**, paste or upload a `.txt` or `.log` file, or load an example. Select local rules or GroqCloud AI. Groq is called only when you press its explicit analysis button. Results and investigation history are stored in a local SQLite database. Suggested fixes are displayed as text; the app does not execute them.

## Tests

```powershell
python -m pytest -q
```

The suite covers the five sample logs, unknown and malformed input, deterministic classifications and severity, SQLite history and cache behavior, and mocked Groq success, token accounting, input limits, and service errors. No live API request is required to run tests.

## Limitations

Rule matching is intentionally lightweight and may not recognize unusual formats. Root-cause suggestions cannot account for source code or runtime context absent from the log. Groq analysis requires an API key, network access, an available model, and remaining free-tier quota; AI output may be incorrect even when structurally valid. Review suggestions before acting on them.
