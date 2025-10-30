import os
import json
import requests
from db_service import fetch_flag_value
from logging_config import LoggingConfig

logging_config = LoggingConfig()
logger = logging_config.setup_logger('llm_inference')

# --- Load config (move into a safe block) ---
try:
    script_dir = os.path.dirname(os.path.abspath(__file__)) if '__file__' in globals() else os.getcwd()
    config_path = os.path.join(script_dir, "api_config.json")
    with open(config_path, 'r') as config_file:
        config = json.load(config_file)
except Exception as e:
    # Fall back to sane defaults; function will validate again.
    config = {}
    logger.warning(f"Failed to load api_config.json: {e}")

url = config.get('llm_api_url')
api_key = config.get('api_key') or os.getenv('OPENAI_API_KEY')
MODEL = config.get('model', 'gpt-4.1')

def _extract_text_from_openai_response(data: dict) -> str:
    """Works with both Responses API and Chat Completions."""
    # 1) Responses API convenience
    if isinstance(data.get('output_text'), str):
        return data['output_text']

    # 2) Responses API generic
    out = data.get('output')
    if isinstance(out, list):
        parts = []
        for item in out:
            content = item.get('content', [])
            if isinstance(content, list):
                for chunk in content:
                    # handle {"type":"output_text","text":"..."} and {"text":"..."}
                    if isinstance(chunk, dict) and isinstance(chunk.get('text'), str):
                        parts.append(chunk['text'])
                    elif isinstance(chunk, str):
                        parts.append(chunk)
        if parts:
            return "\n".join(parts)

    # 3) Chat Completions
    choices = data.get('choices')
    if choices:
        msg = choices[0].get('message', {})
        content = msg.get('content')
        if isinstance(content, str):
            return content
        # some SDKs return a list of parts
        if isinstance(content, list):
            return "".join(p.get('text', '') if isinstance(p, dict) else str(p) for p in content)

    return json.dumps(data)

def get_llm_report(node_details):
    try:
        if fetch_flag_value() != 1:
            return 'No report'

        # Validate config inside the function (after safe top-level load)
        if not isinstance(url, str) or not url.startswith('https://'):
            logger.error("Invalid URL format. Ensure the URL starts with 'https://'.")
            return 'No report'
        if not api_key:
            logger.error("Missing API key. Provide it in api_config.json or OPENAI_API_KEY env var.")
            return 'No report'

        processed = [{
            'Node': (item or {}).get('Node'),
            'responsible_protocol': (item or {}).get('responsible_protocol'),
            'error_details': (item or {}).get('error_details', '') or ''
        } for item in (node_details or [])][:5]

        if not processed:
            logger.warning("No node details provided.")
            return 'No report'

        instructions = (
            "You are a Telecom RCA (Root Cause Analysis) Assistant.\n"
            "The input is a JSON array (maximum 5 items), where each item includes:\n\n"
            "Node: Identifier of the affected network node\n\n"
            "responsible_protocol: The protocol responsible for the issue (e.g., SIP, Diameter, NAS)\n\n"
            "error_details: Message, error code, or log line describing the issue\n\n"
            "Analyze the input and return exactly one bullet point in the following format:\n\n"
            "• Root Cause: One concise sentence identifying the protocol and specific error code/message. Mention node(s) if relevant. Be precise, avoid speculation. If data is insufficient to determine the cause, respond with: Insufficient data.\n\n"
            "Formatting Rules:\n\n"
            "Use the bullet symbol • exactly as shown.\n\n"
            "Output must be plain text only — no introduction, no explanation, no extra lines.\n\n"
            "Keep the total response under 2000 characters."
        )

        # Decide payload form by explicit flag instead of substring heuristic
        use_responses = url.rstrip('/').endswith('/v1/responses')

        headers = {
            'Content-Type': 'application/json',
            'Authorization': f'Bearer {api_key}',
        }

        if use_responses:
            payload = {
                "model": MODEL,
                "instructions": instructions,
                "input": f"Input: {json.dumps(processed, ensure_ascii=False)}",
                "max_output_tokens": 800,
                "temperature": 0.2,
            }
        else:
            payload = {
                "model": MODEL,
                "messages": [
                    {"role": "system", "content": instructions},
                    {"role": "user", "content": f"Input: {json.dumps(processed, ensure_ascii=False)}"},
                ],
                "temperature": 0.2,
                "max_tokens": 800,
            }

        resp = requests.post(url, headers=headers, json=payload, timeout=30)
        if not resp.ok:
            # Try to log structured error
            try:
                err = resp.json()
            except Exception:
                err = {"text": resp.text}
            logger.error(f"LLM API error {resp.status_code}: {err}")
            return 'No report'

        # Guard .json() on success path too
        try:
            data = resp.json()
        except Exception:
            logger.error(f"LLM API returned non-JSON success: {resp.text[:500]}")
            return 'No report'

        text = _extract_text_from_openai_response(data) or ''
        return (text or 'No report').replace("\n", "<br>")

    except requests.RequestException as e:
        logger.error(f'Network error calling LLM API: {e}')
        return 'No report'
    except Exception as e:
        logger.error(f'Unexpected error in get_llm_report: {e}')
        return 'No report'
