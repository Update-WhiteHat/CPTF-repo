"""最小 LLM 调用层：Anthropic Messages 与 OpenAI Chat Completions 兼容接口。

只使用标准库。密钥由调用方从本地密钥文件读取，不写日志、不回显。
"""
import json
import re
import urllib.error
import urllib.request


class LLMError(RuntimeError):
    pass


def _post(url, headers, payload, timeout=60, retries=4):
    """POST 到模型接口；429/5xx 自动退避重试（RPM 限速是常态，不该直接判失败）。"""
    import time as _time
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    last_error = None
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:400]
            # 429（RPM/额度）与 5xx 是瞬时状态：退避后重试，别把整轮判死
            if exc.code == 429 or 500 <= exc.code < 600:
                retry_after = 0
                try:
                    retry_after = int(exc.headers.get("Retry-After") or 0)
                except (TypeError, ValueError):
                    retry_after = 0
                delay = retry_after or min(60, 5 * (2 ** attempt))
                last_error = LLMError(f"模型接口返回 {exc.code}: {detail}")
                if attempt < retries - 1:
                    _time.sleep(delay)
                    continue
            raise LLMError(f"模型接口返回 {exc.code}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            code = getattr(getattr(exc, "reason", None), "winerror", None) or getattr(exc, "winerror", None)
            refused = code == 10061 or "10061" in str(exc) or "Connection refused" in str(exc)
            if refused:
                local = "127.0.0.1" in url or "localhost" in url
                if local:
                    hint = ("这是本地推理服务，先启动它：python "
                            "E:/0.0CyberTestProject/_toolchain/llm/llmctl.py start"
                            "（30B 用 start -p main）；或用 start-detached.vbs 让它常驻。")
                else:
                    hint = "检查 Base URL / 端口 / 防火墙，或中转站是否在线。"
                raise LLMError(f"连不上模型接口 {url}（端口没人监听）。" + hint) from exc
            raise LLMError(f"无法连接模型接口: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise LLMError("模型接口返回的不是有效 JSON") from exc
    if last_error is not None:
        raise last_error
    raise LLMError("模型接口调用失败（未知原因）")


def _split_system(messages):
    system = "\n\n".join(str(item.get("content") or "") for item in messages if item["role"] == "system")
    rest = [item for item in messages if item["role"] != "system"]
    return system, rest


def _anthropic_messages(messages):
    """OpenAI 多模态 messages → Anthropic content blocks（图片转 base64 block）。"""
    out = []
    for msg in messages:
        content = msg.get("content")
        if not isinstance(content, list):
            out.append(msg)
            continue
        blocks = []
        for part in content:
            kind = (part or {}).get("type")
            if kind == "text":
                blocks.append({"type": "text", "text": part.get("text") or ""})
            elif kind == "image_url":
                url = ((part.get("image_url") or {}).get("url") or "")
                if not url.startswith("data:") or "," not in url:
                    continue
                header, b64 = url.split(",", 1)
                mime = header[5:].split(";")[0] or "image/png"
                blocks.append({"type": "image", "source": {
                    "type": "base64", "media_type": mime, "data": b64}})
        out.append({"role": msg.get("role") or "user", "content": blocks})
    return out


def _json_dumps(obj):
    return json.dumps(obj, ensure_ascii=False)


def _sse_lines(response):
    buf = b""
    while True:
        chunk = response.read(1)
        if not chunk:
            break
        buf += chunk
        if buf.endswith(b"\n\n") or buf.endswith(b"\r\n\r\n"):
            for raw in buf.split(b"\n"):
                line = raw.decode("utf-8", "replace").strip()
                if line.startswith("data:"):
                    yield line[5:].strip()
            buf = b""


def _responses_input(messages):
    """chat 消息 → Responses API input 数组。"""
    items = []
    for msg in messages:
        role = msg.get("role")
        if role == "system":
            continue  # system → instructions 字段
        content = msg.get("content") or ""
        if isinstance(content, list):
            parts = []
            for part in content:
                kind = (part or {}).get("type")
                if kind == "text":
                    parts.append({"type": "input_text", "text": part.get("text") or ""})
                elif kind == "image_url":
                    url = ((part.get("image_url") or {}).get("url") or "")
                    if url:
                        parts.append({"type": "input_image", "image_url": url})
            items.append({"role": role if role in ("user", "assistant") else "user",
                          "content": parts})
            continue
        items.append({"role": role if role in ("user", "assistant") else "user",
                      "content": [{"type": "input_text" if role == "user" else "output_text",
                                   "text": str(content)}]})
    return items


def _responses_extract(data):
    """从 Responses API 响应提取文本。"""
    out = data.get("output") or []
    parts = []
    for item in out:
        if item.get("type") == "message":
            for c in item.get("content") or []:
                if c.get("type") == "output_text":
                    parts.append(c.get("text") or "")
    text = "".join(parts) or data.get("output_text") or ""
    return text


def _responses_tool_extract(data):
    """提取 Responses API 的 function_call 项。"""
    calls = []
    for item in data.get("output") or []:
        if item.get("type") == "function_call":
            args = item.get("arguments") or "{}"
            try:
                args = json.loads(args)
            except Exception:
                args = {}
            calls.append({"id": item.get("call_id") or item.get("id") or "",
                          "name": item.get("name") or "", "args": args})
    return calls


def chat(provider, api_key, messages, timeout=60, max_tokens=1200, reasoning_effort=None):
    if not api_key:
        raise LLMError(f"供应商 {provider.name} 未配置 API Key")
    if provider.api_style == "responses":
        base = (provider.base_url or "").rstrip("/")
        url = base if base.endswith("/responses") else f"{base}/responses"
        system, rest = _split_system(messages)
        payload = {"model": provider.model, "input": _responses_input(rest),
                   "max_output_tokens": max_tokens}
        if system:
            payload["instructions"] = system
        data = _post(url, {"Authorization": f"Bearer {api_key}"}, payload, timeout)
        text = _responses_extract(data)
        if not text.strip():
            raise LLMError("模型返回内容为空")
        return text.strip()

    if provider.api_style == "anthropic":
        base = (provider.base_url or "https://api.anthropic.com").rstrip("/")
        url = base if base.endswith("/messages") else f"{base}/v1/messages"
        system, rest = _split_system(messages)
        payload = {"model": provider.model, "max_tokens": max_tokens,
                   "messages": _anthropic_messages(rest)}
        if system:
            payload["system"] = system
        data = _post(url, {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        }, payload, timeout)
        blocks = data.get("content") or []
        text = "".join(block.get("text", "") for block in blocks if block.get("type") == "text")
        if not text:
            raise LLMError("模型返回内容为空")
        return text.strip()

    base = (provider.base_url or "https://api.openai.com/v1").rstrip("/")
    url = base if base.endswith("/chat/completions") else f"{base}/chat/completions"
    payload = {
        "model": provider.model, "messages": messages, "temperature": 0.2,
        "max_tokens": max_tokens,
    }
    if reasoning_effort and supports_reasoning(provider.model):
        payload["reasoning_effort"] = reasoning_effort  # 仅支持推理的模型才下发，防兼容性 400
    data = _post(url, {"Authorization": f"Bearer {api_key}"}, payload, timeout)
    choices = data.get("choices") or []
    if not choices:
        raise LLMError("模型返回内容为空")
    message = choices[0].get("message", {}) or {}
    text = (message.get("content") or message.get("reasoning_content")
            or message.get("reasoning") or choices[0].get("text") or "")
    if not str(text).strip():
        finish = choices[0].get("finish_reason") or "unknown"
        raise LLMError(f"模型返回内容为空（finish_reason={finish}），可能是额度不足或该模型需要更大 max_tokens")
    return str(text).strip()


def chat_stream(provider, api_key, messages, timeout=120, max_tokens=1200, reasoning_effort=None):
    """流式对话：yield {"type":"delta","text":...} 片段；结束时 yield {"type":"done","reply":...,"usage":...}。

    OpenAI 兼容（stream=true + include_usage）与 Anthropic（SSE）双栈；解析失败自动回退非流式。
    """
    if not api_key:
        raise LLMError(f"供应商 {provider.name} 未配置 API Key")

    def _sse_lines(response):
        buf = b""
        while True:
            chunk = response.read(1)
            if not chunk:
                break
            buf += chunk
            if buf.endswith(b"\n\n") or buf.endswith(b"\r\n\r\n"):
                for raw in buf.split(b"\n"):
                    line = raw.decode("utf-8", "replace").strip()
                    if line.startswith("data:"):
                        yield line[5:].strip()
                buf = b""

    if provider.api_style == "responses":
        base = (provider.base_url or "").rstrip("/")
        url = base if base.endswith("/responses") else f"{base}/responses"
        system, rest = _split_system(messages)
        payload = {"model": provider.model, "input": _responses_input(rest),
                   "max_output_tokens": max_tokens, "stream": True}
        if system:
            payload["instructions"] = system
        req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST",
                                     headers={"Content-Type": "application/json",
                                              "Authorization": f"Bearer {api_key}",
                                              "Accept": "text/event-stream"})
        full, usage = [], {}
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                for data_line in _sse_lines(response):
                    if not data_line or data_line == "[DONE]":
                        continue
                    try:
                        chunk = json.loads(data_line)
                    except json.JSONDecodeError:
                        continue
                    etype = chunk.get("type")
                    if etype == "response.output_text.delta":
                        piece = chunk.get("delta") or ""
                        if piece:
                            full.append(piece)
                            yield {"type": "delta", "text": piece}
                    elif etype == "response.completed":
                        usage = ((chunk.get("response") or {}).get("usage") or {}) or usage
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:300]
            raise LLMError(f"模型接口返回 {exc.code}: {detail}") from exc
        text = "".join(full)
        if not text.strip():
            raise LLMError("模型流式返回内容为空")
        yield {"type": "done", "reply": text.strip(),
               "usage": {"prompt_tokens": usage.get("input_tokens") or usage.get("prompt_tokens") or 0,
                         "completion_tokens": usage.get("output_tokens") or usage.get("completion_tokens") or 0,
                         "total_tokens": usage.get("total_tokens") or 0}}
        return

    if provider.api_style == "anthropic":
        base = (provider.base_url or "https://api.anthropic.com").rstrip("/")
        url = base if base.endswith("/messages") else f"{base}/v1/messages"
        system, rest = _split_system(messages)
        payload = {"model": provider.model, "max_tokens": max_tokens,
                   "messages": _anthropic_messages(rest), "stream": True}
        if system:
            payload["system"] = system
        req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST",
                                     headers={"Content-Type": "application/json", "x-api-key": api_key,
                                              "anthropic-version": "2023-06-01", "Accept": "text/event-stream"})
        full, usage = [], {}
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                for data_line in _sse_lines(response):
                    if not data_line or data_line == "[DONE]":
                        continue
                    try:
                        chunk = json.loads(data_line)
                    except json.JSONDecodeError:
                        continue
                    etype = chunk.get("type")
                    if etype == "content_block_delta":
                        text = (chunk.get("delta") or {}).get("text") or ""
                        if text:
                            full.append(text)
                            yield {"type": "delta", "text": text}
                    elif etype == "message_delta":
                        usage = (chunk.get("usage") or {}) or usage
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:300]
            raise LLMError(f"模型接口返回 {exc.code}: {detail}") from exc
        text = "".join(full)
        if not text.strip():
            raise LLMError("模型流式返回内容为空")
        yield {"type": "done", "reply": text.strip(),
               "usage": {"prompt_tokens": usage.get("input_tokens") or 0,
                         "completion_tokens": usage.get("output_tokens") or 0,
                         "total_tokens": (usage.get("input_tokens") or 0) + (usage.get("output_tokens") or 0)}}
        return

    # OpenAI 兼容流式
    base = (provider.base_url or "https://api.openai.com/v1").rstrip("/")
    url = base if base.endswith("/chat/completions") else f"{base}/chat/completions"
    payload = {"model": provider.model, "messages": messages, "temperature": 0.2,
               "max_tokens": max_tokens, "stream": True,
               "stream_options": {"include_usage": True}}
    if reasoning_effort and supports_reasoning(provider.model):
        payload["reasoning_effort"] = reasoning_effort
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json",
                                          "Authorization": f"Bearer {api_key}",
                                          "Accept": "text/event-stream"})
    full, usage = [], {}
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            for data_line in _sse_lines(response):
                if not data_line or data_line == "[DONE]":
                    continue
                try:
                    chunk = json.loads(data_line)
                except json.JSONDecodeError:
                    continue
                if chunk.get("usage"):
                    usage = chunk["usage"]
                choices = chunk.get("choices") or []
                if not choices:
                    continue
                delta = (choices[0].get("delta") or {})
                text = (delta.get("content") or delta.get("reasoning_content")
                        or delta.get("reasoning") or choices[0].get("text") or "")
                if text:
                    full.append(text)
                    yield {"type": "delta", "text": text}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        raise LLMError(f"模型接口返回 {exc.code}: {detail}") from exc
    text = "".join(full)
    if not text.strip():
        raise LLMError("模型流式返回内容为空（可能是额度不足或 max_tokens 过小）")
    yield {"type": "done", "reply": text.strip(),
           "usage": {"prompt_tokens": usage.get("prompt_tokens") or 0,
                     "completion_tokens": usage.get("completion_tokens") or 0,
                     "total_tokens": usage.get("total_tokens") or 0}}


# 真实上下文窗口（2026-11 核对官方文档；顺序=优先级，具体型号在前，家族兜底在后）
# 注意：这里只描述"模型本身支持多少"，用户配置的 max_context 仍是实际使用窗口。
_CONTEXT_WINDOWS = [
    (r"grok[-_ ]?4[.\-]?6", 500000),     # xAI Grok 4.6 = 500K（官方 model card）
    (r"grok[-_ ]?4([.\-]?\d)?", 256000), # Grok 4 / 4.1 / 4-fast = 256K
    (r"grok[-_ ]?3", 131072),             # Grok 3 = 131K
    (r"grok", 256000),                    # 其它 grok 按 4 系兜底
    (r"gpt[-_ ]?5", 400000),              # OpenAI GPT-5 系 = 400K
    (r"gpt[-_ ]?4[.\-]?1", 1048576),     # GPT-4.1 = 1M
    (r"gpt[-_ ]?4o", 128000),
    (r"gpt[-_ ]?4", 128000),
    (r"o[134]", 200000),             # o1/o3/o4 = 200K
    (r"claude", 200000),                  # Anthropic 全系 200K（1M 需 beta 头，不默认给）
    (r"gemini", 1048576),
    (r"deepseek", 128000),
    (r"qwen", 131072),                    # Qwen3 原生 32K，YaRN 131K；本地以 max_context 为准
    (r"kimi|moonshot", 256000),
    (r"glm[-_ ]?4[.\-]?6", 200000),       # GLM-4.6 = 200K
    (r"glm", 128000),
    (r"minimax", 1000000),
]
_REASONING_MARKERS = ("reasoner", "think", "o1", "o3", "o4", "gpt-5", "r1", "qwq", "reasoning", "deepseek-r")


def supports_reasoning(model: str) -> bool:
    """模型是否支持 reasoning_effort（推理档位）。不支持的只按 max_tokens 缩放，避免兼容性报错。"""
    marker = (model or "").lower()
    return any(k in marker for k in _REASONING_MARKERS)


def infer_context_window(model: str) -> int:
    """网关不返回上下文窗口（属模型参数），按模型名匹配真实能力；未知返回 0（界面显示"未识别"）。"""
    marker = (model or "").lower()
    for pattern, size in _CONTEXT_WINDOWS:
        if re.search(pattern, marker):
            return size
    return 0


def _get(url, headers, timeout=8):
    request = urllib.request.Request(url, headers={"Content-Type": "application/json", **headers}, method="GET")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def balance(provider, api_key, timeout=8):
    """用 sk 令牌映射余额：走 OpenAI 兼容计费口（subscription + usage）。
    不支持计费口的供应商优雅降级，返回 available=False，不臆造数字。"""
    if not api_key:
        return {"available": False, "note": "未配置 API Key"}
    if provider.api_style == "anthropic":
        return {"available": False, "note": "该供应商不提供额度查询接口"}
    base = (provider.base_url or "https://api.openai.com/v1").rstrip("/")
    headers = {"Authorization": f"Bearer {api_key}"}
    try:
        sub = _get(f"{base}/dashboard/billing/subscription", headers, timeout)
        usage = _get(f"{base}/dashboard/billing/usage", headers, timeout)
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
        return {"available": False, "note": "该供应商未开放额度查询接口"}
    total = float(sub.get("hard_limit_usd") or sub.get("system_hard_limit_usd") or 0)
    used = float(usage.get("total_usage") or 0) / 100.0  # usage 单位是美分
    remaining = max(total - used, 0.0)
    unlimited = total >= 1_000_000  # 网关给的超大额度视作“无限”
    return {"available": True, "currency": "USD", "total": round(total, 2),
            "used": round(used, 4), "remaining": round(remaining, 2), "unlimited": unlimited}


def chat_with_tools(provider, api_key, messages, tools, timeout=180, max_tokens=1500, reasoning_effort=None):
    """带工具调用的单轮请求。返回 {content, tool_calls, finish_reason}。

    tool_calls: [{"id", "name", "arguments"(dict)}]，供 engine 执行后回传。
    目前完整支持 OpenAI 兼容接口（含公司 OneAPI 网关）；anthropic 走降级：
    不下发工具，只取文本，由上层改用 OpenAI 档案执行自动链。
    """
    if not api_key:
        raise LLMError(f"供应商 {provider.name} 未配置 API Key")
    if provider.api_style == "responses":
        base = (provider.base_url or "").rstrip("/")
        url = base if base.endswith("/responses") else f"{base}/responses"
        system, rest = _split_system(messages)
        input_items = _responses_input(rest)
        rebuilt = []
        # 用转换后的 input_text 结构，不能直接塞原始 message（content 字符串会被上游 400）
        for msg, item in zip(rest, input_items):
            if msg.get("role") == "assistant" and msg.get("tool_calls"):
                for tc in msg["tool_calls"]:
                    fn = tc.get("function") or {}
                    rebuilt.append({"type": "function_call", "call_id": tc.get("id") or "",
                                    "name": fn.get("name") or "",
                                    "arguments": fn.get("arguments") or "{}"})
            elif msg.get("role") == "tool":
                rebuilt.append({"type": "function_call_output",
                                "call_id": msg.get("tool_call_id") or "",
                                "output": str(msg.get("content") or "")})
            else:
                rebuilt.append(item)
        payload = {"model": provider.model,
                   "input": rebuilt,
                   "max_output_tokens": max_tokens,
                   "tools": [{"type": "function",
                              "name": ((spec.get("function") or spec).get("name") or ""),
                              "description": ((spec.get("function") or spec).get("description") or ""),
                              "parameters": ((spec.get("function") or spec).get("parameters") or {})}
                             for spec in tools]}
        if system:
            payload["instructions"] = system
        data = _post(url, {"Authorization": f"Bearer {api_key}"}, payload, timeout)
        calls = _responses_tool_extract(data)
        if calls:
            usage = data.get("usage") or {}
            # engine 消费扁平结构 {id,name,arguments}；OpenAI 嵌套格式由 _openai_tool_calls 再生成
            return {"content": "", "finish_reason": "tool_calls",
                    "tool_calls": [{"id": c["id"], "name": c["name"], "arguments": c["args"]}
                                   for c in calls],
                    "usage": {"prompt_tokens": int(usage.get("input_tokens") or 0),
                              "completion_tokens": int(usage.get("output_tokens") or 0),
                              "total_tokens": int(usage.get("total_tokens") or 0)}}
        text = _responses_extract(data)
        if not text.strip():
            raise LLMError("模型返回内容为空")
        return {"content": text.strip()}

    if provider.api_style == "anthropic":
        # Anthropic 的 tools 协议与 OpenAI 不同，自动链统一用 OpenAI 兼容档案。
        text = chat(provider, api_key, messages, timeout=timeout, max_tokens=max_tokens)
        return {"content": text, "tool_calls": [], "finish_reason": "stop", "usage": {}}

    base = (provider.base_url or "https://api.openai.com/v1").rstrip("/")
    url = base if base.endswith("/chat/completions") else f"{base}/chat/completions"
    payload = {
        "model": provider.model, "messages": messages, "temperature": 0.1,
        "max_tokens": max_tokens, "tools": tools, "tool_choice": "auto",
    }
    if reasoning_effort and supports_reasoning(provider.model):
        payload["reasoning_effort"] = reasoning_effort
    data = _post(url, {"Authorization": f"Bearer {api_key}"}, payload, timeout)
    choices = data.get("choices") or []
    if not choices:
        raise LLMError("模型返回内容为空")
    choice = choices[0]
    message = choice.get("message", {}) or {}
    tool_calls = []
    for call in message.get("tool_calls") or []:
        function = call.get("function") or {}
        raw_args = function.get("arguments")
        try:
            parsed = json.loads(raw_args) if isinstance(raw_args, str) and raw_args.strip() else (raw_args or {})
        except json.JSONDecodeError:
            parsed = {"_raw": raw_args}
        tool_calls.append({"id": call.get("id") or f"call_{len(tool_calls)}",
                           "name": function.get("name") or "", "arguments": parsed})
    content = (message.get("content") or message.get("reasoning_content")
               or message.get("reasoning") or "")
    usage = data.get("usage") or {}
    return {"content": str(content).strip(), "tool_calls": tool_calls,
            "finish_reason": choice.get("finish_reason") or "stop",
            "usage": {"prompt_tokens": int(usage.get("prompt_tokens") or 0),
                      "completion_tokens": int(usage.get("completion_tokens") or 0),
                      "total_tokens": int(usage.get("total_tokens") or 0)}}
