"""OpenAI-compatible model adapter. Never sends raw OTP or verification answers."""
import json
from service import setting
class ModelUnavailable(Exception): pass
MODEL_VERSION=setting("MODEL_NAME","gpt-4.1-mini")
def complete(system,messages,timeout=20):
    key=setting("MODEL_API_KEY")
    if not key: raise ModelUnavailable("no model is configured")
    try:
        from openai import OpenAI
        client=OpenAI(api_key=key,timeout=timeout)
        response=client.chat.completions.create(
            model=MODEL_VERSION,
            messages=[{"role": "system", "content": system}, *messages]
        )
        text=response.choices[0].message.content or ""
        usage=response.usage
        return text,{"input_tokens":getattr(usage,"prompt_tokens",0) or 0,"output_tokens":getattr(usage,"completion_tokens",0) or 0}
    except Exception as exc: raise ModelUnavailable(type(exc).__name__) from exc
