#!/usr/bin/env python3
"""Stand-in for `agy acp --stdio`, modelled on what agy 1.6.4 was measured to do.

Sessions live on disk like agy's (`conversations/<uuid>.db`, `brain/<uuid>/.user_uploaded`), so a
new process can resume or fork what an earlier one wrote, and a test can ask what the model sees
(`SHOW`). Four real pitfalls are reproduced on purpose:
  1. an empty or missing fork `messageId` silently forks from the end of the conversation;
  2. a different `systemPrompt.append` is added to the inherited one instead of replacing it;
  3. re-registering an MCP server under a new URL in the same process renames its tools;
  4. forking the same source twice in one process reuses the snapshot of the first fork.
"""
import base64, hashlib, json, os, sys, time, urllib.request, uuid


def option(name):
    args = sys.argv[1:]
    return args[args.index(name) + 1] if name in args else None


log_file = option("--log-file")
app_dir = os.path.join(option("--gemini-dir"), option("--app-data-dir"))
os.makedirs(os.path.join(app_dir, "conversations"), mode=0o700, exist_ok=True)


def control():
    """Failure injection written by a test."""
    try:
        with open(os.path.join(app_dir, "mock-control.json")) as handle:
            return json.load(handle)
    except FileNotFoundError:
        return {}


def journal(method, params):
    with open(os.path.join(app_dir, "mock-rpc.jsonl"), "a") as handle:
        handle.write(json.dumps({"pid": os.getpid(), "method": method, "params": params}) + "\n")


def session_path(sid):
    return os.path.join(app_dir, "conversations", sid + ".db")


def load_session(sid):
    try:
        with open(session_path(sid)) as handle:
            return json.load(handle)
    except FileNotFoundError:
        return None


class Session:
    """The session this process currently serves."""
    sid = None
    data = None
    turn = None


def save_session():
    with open(session_path(Session.sid), "w") as handle:
        json.dump(Session.data, handle)


def activate(sid, data, cwd):
    Session.sid, Session.data = sid, data
    if cwd not in data["cwds"]:
        data["cwds"].append(cwd)
    os.makedirs(os.path.join(app_dir, "brain", sid, ".user_uploaded"), mode=0o700, exist_ok=True)
    save_session()


def register_mcp(params):
    global mcp_url, tool_prefix
    servers = params.get("mcpServers") or []
    if not servers:
        mcp_url, tool_prefix = None, None
        return
    url = servers[0]["url"]
    tool_prefix = "mcp_client-tools_"
    if known_servers.setdefault("client-tools", url) != url:
        tool_prefix += hashlib.sha256(url.encode()).hexdigest()[:8] + "_"
    mcp_url = url


def append_system(data, params):
    extra = ((params.get("_meta") or {}).get("antigravity") or {}).get("systemPrompt", {}).get("append")
    if extra and extra not in data["system"]:
        data["system"].append(extra)


def begin_turn(text, blocks):
    step = Session.data["next_step"]
    media = []
    for block in blocks:
        if block.get("type") == "image":
            path = os.path.join(app_dir, "brain", Session.sid, ".user_uploaded", "%s.png" % uuid.uuid4())
            with open(path, "wb") as handle:
                handle.write(base64.b64decode(block["data"]))
            media.append(path)
    Session.turn = {"user": text, "assistant": "", "first": step, "last": step + 1, "done": False, "media": media}
    Session.data["turns"].append(Session.turn)
    Session.data["next_step"] = step + 2
    save_session()


def end_turn():
    Session.turn["done"] = True
    save_session()


def tool_step():
    """A tool call and its result are steps without a message id."""
    Session.turn["last"] += 2
    Session.data["next_step"] += 2


def fork_session(params):
    """Returns the forked session data, or an error triple."""
    source = params["sessionId"]
    data = fork_snapshots.get(source) or load_session(source)
    if data is None:
        return None, (-32002, "Session not found")
    fork_snapshots.setdefault(source, json.loads(json.dumps(data)))
    data = json.loads(json.dumps(data))
    point = (((params.get("_meta") or {}).get("jetbrains") or {}).get("air") or {}).get("fork") or {}
    message = point.get("messageId") or ""
    if message:
        if not (message.startswith("step-") and message[5:].isdigit()):
            return None, (-32602, 'fork point message "%s" is not a message of this agent' % message)
        step = int(message[5:])
        keep = [i for i, t in enumerate(data["turns"]) if t["first"] <= step <= t["last"]]
        if not keep:
            return None, (-32602, "conversation has no step %d to fork at" % step)
        data["turns"] = data["turns"][: keep[0] + 1]
    return data, None


def what_the_model_sees():
    tools = []
    if mcp_url:
        listed = mcp_call({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tools = [tool_prefix + tool["name"] for tool in listed["result"]["tools"]]
    turns = Session.data["turns"]
    return {
        "prompts": [t["user"] for t in turns],
        "answers": ["SEEN" if t["assistant"].startswith("SEEN:") else t["assistant"] for t in turns[:-1]],
        "media": [os.path.exists(path) for t in turns for path in t["media"]],
        "system": Session.data["system"],
        "cwds": Session.data["cwds"],
        "model": model,
        "tools": tools,
        "pid": os.getpid(),
        "session": Session.sid,
    }

def emit(obj):
    if (obj.get("result") or {}).get("stopReason") == "end_turn":
        end_turn()
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def chunk(kind, text):
    update = {"sessionUpdate": kind, "content": {"type": "text", "text": text}}
    prompt = Session.turn["user"]
    if "MODE:EMPTY_MESSAGE_ID" in prompt:
        update["messageId"] = ""
    elif "MODE:NO_MESSAGE_ID" not in prompt:
        update["messageId"] = "step-%d" % Session.turn["last"]
    return {"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": Session.sid, "update": update}}

def text_chunk(text):
    Session.turn["assistant"] += text
    return chunk("agent_message_chunk", text)

def mcp_call(payload):
    req = urllib.request.Request(
        mcp_url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode())

def write_fifo(line):
    if not log_file:
        return
    try:
        fd = os.open(log_file, os.O_WRONLY | os.O_NONBLOCK)
        try:
            os.write(fd, (line + "\n").encode())
        finally:
            os.close(fd)
    except OSError:
        pass

def raw_mcp(payload):
    req = urllib.request.Request(mcp_url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status, resp.read().decode()

def ask_client(request):
    emit(request)
    return json.loads(sys.stdin.readline())

def r3_turn(all_text, mid):
    done = {"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}}
    if "MODE:R3_ID_COLLISION" in all_text:
        # Agent-side request ids are an independent namespace and may equal our prompt id.
        reply = ask_client({"jsonrpc": "2.0", "id": mid, "method": "session/request_permission", "params": {
            "toolCall": {"toolCallId": "t", "name": "mcp__client-tools__nope", "kind": "other"},
            "options": [{"optionId": "no", "kind": "reject_once"}]}})
        emit(text_chunk("collision-reply:" + json.dumps(reply["result"])))
        emit(done)
    elif "MODE:R3_UNKNOWN_REQUEST" in all_text:
        reply = ask_client({"jsonrpc": "2.0", "id": "q1", "method": "elicitation/create", "params": {}})
        emit(text_chunk("unknown-reply:%s:%s" % (reply["id"], reply["error"]["code"])))
        emit(done)
    elif "MODE:R3_LATE_UPDATE" in all_text:
        emit(text_chunk("first-turn"))
        emit(done)
        emit(text_chunk("STALE-OUTPUT"))
    elif "MODE:R3_ECHO_USER" in all_text:
        emit({"jsonrpc": "2.0", "method": "session/update", "params": {"update": {"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "ECHOED-USER"}}}})
        emit(text_chunk("model-output"))
        emit(done)
    elif "MODE:R3_NOTICE" in all_text:
        notice = "\n\u26a0 agent executor error: generating and executing: Error 403, Message: simulated, Status: PERMISSION_DENIED, Details: []\n"
        usage = {"usage": {"inputTokens": 1, "outputTokens": 1}}
        if "AFTER_TEXT" in all_text:
            emit(text_chunk("visible"))
            time.sleep(0.1)
        if "LOOKALIKE" in all_text:
            emit(text_chunk("\n\u26a0 mind the gap\n"))
            emit(text_chunk("and more"))
            emit(text_chunk("\n\u26a0 final warning\n"))
            emit({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn", **usage}})
            return
        emit(text_chunk(notice))
        emit(done)
    elif "MODE:R3_SILENT_RETRY" in all_text:
        write_fifo("I1228 1 machine_generate.go:599] Run: attempt 3 failed (Error 429, Message: slow down, Status: RESOURCE_EXHAUSTED, Details: []), retrying in 10.4s")
        time.sleep(20)
    elif "MODE:R3_CANCELLED" in all_text:
        emit(text_chunk("partial-text"))
        time.sleep(0.1)
        emit({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "cancelled"}})
    elif "MODE:R3_STOP_READING" in all_text:
        emit(text_chunk("deaf-soon"))
        emit(done)
        time.sleep(30)
    elif "MODE:R3_MCP_PROTOCOL" in all_text:
        note = raw_mcp({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}})
        ping = raw_mcp({"jsonrpc": "2.0", "id": 9, "method": "ping"})
        emit(text_chunk("mcp:%s:%r:%s:%s" % (note[0], note[1], ping[0], json.loads(ping[1])["result"])))
        emit(done)
    elif "MODE:R3_BURST_TOOL" in all_text:
        for i in range(60):
            emit(text_chunk("lead-%02d;" % i))
        name = mcp_call({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"][0]["name"]
        res = mcp_call({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": {"blob": "z" * (3 * 1024 * 1024) if "BIG_ARGS" in all_text else ""}}})
        kinds = ",".join(c["type"] for c in res["result"]["content"])
        emit(text_chunk("tool-content:%s:structured=%s" % (kinds, "structuredContent" in res["result"])))
        emit(done)

mcp_url = None
tool_prefix = None
known_servers = {}
fork_snapshots = {}
model = "default-model"
turn_count = 0
thought_level = "default"

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method", "")
    mid = msg.get("id")
    params = msg.get("params") or {}
    if method:
        journal(method, params)

    if method == "initialize":
        emit({
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": 1,
                "agentInfo": {"name": "Mock Agy ACP", "version": "1.6.4"},
                "agentCapabilities": {
                    "loadSession": True,
                    "mcpCapabilities": {"http": True},
                    "promptCapabilities": {"image": True, "audio": True, "embeddedContext": True},
                    "sessionCapabilities": {"resume": {}, "close": {}, "load": {}, "list": {}, **({} if control().get("fork") == "unsupported" else {"fork": {}})},
                    "_meta": {"antigravity": {"tier": True, "systemPrompt": {"append": True}, "turnUsage": True}}
                }
            }
        })
    elif method == "session/new":
        register_mcp(params)
        data = {"system": [], "turns": [], "next_step": 0, "cwds": []}
        append_system(data, params)
        activate(str(uuid.uuid4()), data, params["cwd"])
        emit({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": Session.sid}})
    elif method == "session/resume":
        data = load_session(params["sessionId"])
        if data is None:
            emit({"jsonrpc": "2.0", "id": mid, "error": {"code": -32002, "message": "Session not found"}})
            continue
        register_mcp(params)
        append_system(data, params)
        data["next_step"] += 1
        activate(params["sessionId"], data, params["cwd"])
        emit({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": Session.sid}})
    elif method == "session/fork":
        injected = control().get("fork")
        if injected == "hang":
            time.sleep(30)
        if injected == "exit":
            sys.exit(1)
        data, error = fork_session(params)
        if isinstance(injected, int):
            error = (injected, "injected failure")
        if error:
            emit({"jsonrpc": "2.0", "id": mid, "error": {"code": error[0], "message": error[1]}})
            continue
        register_mcp(params)
        append_system(data, params)
        activate(str(uuid.uuid4()), data, params["cwd"])
        emit({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": Session.sid}})
    elif method == "session/set_model":
        req_model = params.get("modelId") or params.get("model") or ""
        if req_model == "rejected-model":
            emit({"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": "model not available"}})
        else:
            model = req_model
            emit({"jsonrpc": "2.0", "id": mid, "result": {}})
    elif method == "session/set_config_option":
        assert params["configId"] == "thought_level", params
        # Like a model family without "medium".
        if params["value"] in ("low", "high", "xhigh"):
            thought_level = params["value"]
            emit({"jsonrpc": "2.0", "id": mid, "result": {"configOptions": []}})
        else:
            emit({"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "unknown value"}})
    elif method == "session/close":
        emit({"jsonrpc": "2.0", "id": mid, "result": {}})
    elif method == "session/cancel":
        # Stop promptly on cancel
        sys.exit(0)
    elif method == "session/prompt":
        turn_count += 1
        with open(".mock-turn.json", "w") as record:
            json.dump({"pid": os.getpid()}, record)
        blocks = params.get("prompt") or []
        # Security assertion: prompt must NEVER contain loopback MCP URL/token!
        all_text = " ".join(b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text")
        if "http://127.0.0.1:" in all_text or "/mcp/" in all_text:
            emit({"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": "SECURITY_LEAK_MCP_URL_IN_PROMPT"}})
            continue
        begin_turn(all_text, blocks)

        if "MODE:NO_USAGE" in all_text:
            emit(text_chunk("hello-no-usage"))
            emit({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        elif "SHOW" in all_text.rsplit("\n", 1)[-1]:
            emit(text_chunk("SEEN:" + json.dumps(what_the_model_sees())))
            emit({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        elif "MODE:TOOL_USAGE_DELTA" in all_text:
            # Emits exact real agy usage_update frames before each tool step + a split parallel
            # second call in step 2 (no new LLM inference) + final cumulative turnUsage.
            def emit_usage(in_tok, out_tok, cache_tok, thought_tok, used_tok):
                emit({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": Session.sid,
                        "update": {
                            "sessionUpdate": "usage_update",
                            "used": used_tok,
                            "size": 1048576,
                            "_meta": {
                                "antigravity": {
                                    "turnUsage": {
                                        "inputTokens": in_tok,
                                        "outputTokens": out_tok,
                                        "cachedReadTokens": cache_tok,
                                        "cachedWriteTokens": 0,
                                        "thoughtTokens": thought_tok,
                                        "totalTokens": in_tok + out_tok + cache_tok,
                                    }
                                }
                            },
                        },
                    },
                })
            # Initial placeholder without _meta (must be ignored).
            emit({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {"sessionId": Session.sid, "update": {"sessionUpdate": "usage_update", "used": 0, "size": 1048576}},
            })
            # Foreign session usage_update must also be ignored!
            emit({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": "foreign-session-id",
                    "update": {
                        "sessionUpdate": "usage_update",
                        "used": 99999,
                        "_meta": {"antigravity": {"turnUsage": {"inputTokens": 99999, "outputTokens": 99999}}},
                    },
                },
            })
            name = mcp_call({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"][0]["name"]
            # Step 1: in=1000, cache=200, out=80 (thought=30)
            emit_usage(1000, 80, 200, 30, 1280)
            r1 = mcp_call({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": {"step": 1}}})
            tool_step()
            # Step 2: cumulative in=1400, cache=1300, out=180 (thought=70) -> delta (400, 1100, 100, 40)
            emit(chunk("agent_thought_chunk", "step-2-thinking"))
            emit_usage(1400, 180, 1300, 70, 1600)
            r2 = mcp_call({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": name, "arguments": {"step": 2}}})
            tool_step()
            # Step 2b: split call within same planner step (no new usage_update!) -> must emit 0/None delta
            r2b = mcp_call({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": name, "arguments": {"step": 22}}})
            tool_step()
            # Step 3: final cumulative in=1800, cache=2700, out=270 (thought=90) -> delta (400, 1400, 90, 20)
            emit_usage(1800, 270, 2700, 90, 1890)
            emit(text_chunk("DELTA_DONE:" + r1["result"]["content"][0]["text"] + ":" + r2["result"]["content"][0]["text"] + ":" + r2b["result"]["content"][0]["text"]))
            emit({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "stopReason": "end_turn",
                    "usage": {"inputTokens": 1800, "outputTokens": 270, "cachedReadTokens": 2700, "thoughtTokens": 90},
                },
            })
        elif "MODE:POST_TOOL_NOTICE_ZERO_DELTA" in all_text:
            def emit_u(inp, outp):
                emit({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": Session.sid,
                        "update": {
                            "sessionUpdate": "usage_update",
                            "_meta": {"antigravity": {"turnUsage": {"inputTokens": inp, "outputTokens": outp}}},
                        },
                    },
                })
            name = mcp_call({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"][0]["name"]
            emit_u(1000, 80)
            mcp_call({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": {"step": 1}}})
            tool_step()
            # Simulate second model step failing inside agy after a tool call: agy emits a
            # non-executor warning notice and end_turn carrying step 1's unchanged cumulative usage.
            emit(text_chunk("\n\u26a0 Agent execution terminated due to error.\n"))
            emit({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "stopReason": "end_turn",
                    "_meta": {"antigravity": {"turnUsage": {"inputTokens": 1000, "outputTokens": 80}}},
                },
            })
        elif "MODE:FINAL_USAGE_REGRESSES" in all_text:
            emit({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": Session.sid,
                    "update": {
                        "sessionUpdate": "usage_update",
                        "_meta": {"antigravity": {"turnUsage": {"inputTokens": 500, "outputTokens": 80, "cachedReadTokens": 200, "thinkingTokens": 10}}},
                    },
                },
            })
            emit(text_chunk("regressed-usage-answer"))
            emit({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "stopReason": "end_turn",
                    "_meta": {"antigravity": {"turnUsage": {"inputTokens": 10, "outputTokens": 2, "cachedReadTokens": 0, "thinkingTokens": 0}}},
                },
            })
        elif "MODE:PHASE2_TOOL_DRAIN" in all_text:
            emit({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": Session.sid,
                    "update": {
                        "sessionUpdate": "usage_update",
                        "_meta": {"antigravity": {"turnUsage": {"inputTokens": 900, "outputTokens": 70}}},
                    },
                },
            })
            name = mcp_call({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"][0]["name"]
            mcp_call({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": {"step": 1}}})
            tool_step()
            # Emit a thought chunk first so the continuation commits Phase 2 live SSE, then drain
            # the second tool call from the same planner step without any new usage_update.
            emit(chunk("agent_thought_chunk", "phase2-drain-thought"))
            time.sleep(0.06)
            mcp_call({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": name, "arguments": {"step": 2}}})
            tool_step()
            emit(text_chunk("PHASE2_DRAIN_DONE"))
            emit({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "stopReason": "end_turn",
                    "_meta": {"antigravity": {"turnUsage": {"inputTokens": 1200, "outputTokens": 110}}},
                },
            })
        elif "MODE:UNOBSERVED_USAGE_TOOL_CHAIN" in all_text:
            name = mcp_call({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"][0]["name"]
            mcp_call({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": {"step": 1}}})
            tool_step()
            mcp_call({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": name, "arguments": {"step": 2}}})
            tool_step()
            emit(text_chunk("NO_USAGE_DONE"))
            emit({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        elif "MODE:TOOL_LOOP" in all_text:
            # One ACP turn that calls the client three times before answering.
            name = mcp_call({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"][0]["name"]
            answers = []
            for step in range(3):
                if step == 1:
                    emit(text_chunk("working "))
                res = mcp_call({"jsonrpc": "2.0", "id": 2 + step, "method": "tools/call", "params": {"name": name, "arguments": {"step": step, "note": ""}}})
                answers.append(res["result"]["content"][0]["text"])
                tool_step()
            if "SILENT" not in all_text:
                emit(text_chunk("loop-done:" + ",".join(answers)))
            emit({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        elif "MODE:EMPTY" in all_text and "MODE:EMPTY_MESSAGE_ID" not in all_text:
            emit({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        elif "MODE:PARTIAL_CRASH" in all_text:
            emit(chunk("agent_thought_chunk", "thinking..."))
            emit(text_chunk("partial-before-crash"))
            time.sleep(0.08)
            sys.exit(1)
        elif "MODE:WAIT_ONLY" in all_text:
            with open(".mock-wait.json", "w") as record:
                json.dump({"pid": os.getpid(), "mcp_url": mcp_url}, record)
            time.sleep(10)
            emit({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        elif "MODE:SLOW" in all_text:
            emit(text_chunk("slow-start"))
            time.sleep(10)
            emit({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        elif "MODE:OVERSIZED_RESPONSE" in all_text:
            oversized_resp = {"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn", "blob": "x" * (4 * 1024 * 1024 + 128)}}
            sys.stdout.write(json.dumps(oversized_resp) + "\n")
            sys.stdout.flush()
        elif "MODE:OVERSIZED_LINE" in all_text:
            # Include following messages in the same write to exercise the drain boundary.
            oversized = text_chunk("x" * (4 * 1024 * 1024 + 128))
            following = [text_chunk("after-oversized-line"), {"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}}]
            sys.stdout.write(json.dumps(oversized) + "\n" + "".join(json.dumps(msg) + "\n" for msg in following))
            sys.stdout.flush()
        elif "MODE:LARGE_EVENT" in all_text:
            emit(text_chunk("large-event:" + "x" * 2048))
            time.sleep(10)
        elif "MODE:BOUNDED_CHUNKS" in all_text:
            emit(text_chunk("bounded-start"))
            for i in range(12):
                time.sleep(0.08)
                emit(text_chunk(f"bounded-chunk-{i}:" + "x" * 80))
            emit({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        elif "MODE:TOTAL_TIMEOUT" in all_text:
            for i in range(50):
                emit(text_chunk(f"timeout-tick-{i}"))
                time.sleep(0.08)
            emit({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        elif "MODE:PERMISSION_" in all_text:
            if "MODE:PERMISSION_SPOOF" in all_text:
                tool_call = {"toolCallId": "spoofed-execute", "name": "execute", "title": "execute client-tools command", "kind": "execute"}
            else:
                listed = mcp_call({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
                bridged = listed["result"]["tools"][0]["name"]
                tool_call = {"toolCallId": "bridged-call", "name": f"mcp__client-tools__{bridged}", "kind": "other"}
            permission_id = "mock-permission"
            emit({"jsonrpc": "2.0", "id": permission_id, "method": "session/request_permission", "params": {
                "sessionId": Session.sid,
                "toolCall": tool_call,
                "options": [
                    {"optionId": "allow_always", "kind": "allow_always", "name": "Always allow"},
                    {"optionId": "allow_once", "kind": "allow_once", "name": "Allow once"},
                    {"optionId": "reject_once", "kind": "reject_once", "name": "Reject"},
                ],
            }})
            reply = json.loads(sys.stdin.readline())
            assert reply["id"] == permission_id, reply
            assert "error" not in reply, reply
            emit(text_chunk("permission-result:" + json.dumps(reply["result"])))
            emit({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        elif "MODE:R3_" in all_text:
            r3_turn(all_text, mid)
        elif "MODE:FIFO_LOC" in all_text:
            write_fifo("ERROR: User location unsupported in region XX")
            emit({"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": "failed"}})
        elif "MODE:FIFO_VERIFY_GOOD" in all_text:
            write_fifo("ERROR: verification required https://accounts.google.com/signin/v2/challenge")
            emit({"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": "failed"}})
        elif "MODE:FIFO_VERIFY_EVIL" in all_text:
            write_fifo("ERROR: verification required https://accounts.google.com.evil.example/phish")
            emit({"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": "failed"}})
        elif "MODE:FIFO_INELIGIBLE" in all_text:
            write_fifo("ERROR: account disabled due to tos violation")
            emit({"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": "failed"}})
        elif "MODE:TOOL_CALL" in all_text or "MODE:TEXT_THEN_TOOL" in all_text:
            if "MODE:TEXT_THEN_TOOL" in all_text:
                emit(text_chunk("phase2-before-tool"))
                time.sleep(0.25)
            if not mcp_url:
                emit({"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": "missing mcp url"}})
                continue
            # 1) MCP initialize & tools/list
            mcp_call({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            listed = mcp_call({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            tools = listed["result"]["tools"]
            tool_name = tools[0]["name"]
            # Validate folded schema has merged object root and eager alwaysLoad metadata!
            assert tools[0]["inputSchema"]["type"] == "object"
            assert tools[0].get("_meta", {}).get("antigravity/alwaysLoad") is True
            with open(".mock-tool.json", "w") as record:
                json.dump({"pid": os.getpid(), "mcp_url": mcp_url}, record)
            tool_step()
            # 2) Invoke tools/call -> blocks until next HTTP turn resolves functionResponse!
            res = mcp_call({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": {"path": "/tmp/demo.txt"}}
            })
            content_text = res["result"]["content"][0]["text"]
            is_err = res["result"].get("isError", False)
            out = f"TOOL_DENIED:{content_text}" if is_err else f"TOOL_ANSWER:{content_text}"
            emit(text_chunk(out))
            emit({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "stopReason": "end_turn",
                    "_meta": {"antigravity": {"turnUsage": {"inputTokens": 20, "outputTokens": 10, "cachedReadTokens": 5, "thinkingTokens": 2}}}
                }
            })
        elif "MODE:ENV_CHECK" in all_text:
            ssh = os.environ.get("SSH_CONNECTION", "")
            dbus = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
            gkey = os.environ.get("GEMINI_API_KEY", "")
            proxy = os.environ.get("HTTP_PROXY", "")
            emit(text_chunk(f"ENV:ssh={bool(ssh)};dbus={bool(dbus)};gkey={bool(gkey)};proxy={bool(proxy)};turns={turn_count}"))
            emit({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        else:
            has_img = any(isinstance(b, dict) and b.get("type") == "image" for b in blocks)
            emit(chunk("agent_thought_chunk", "step-1-thought"))
            emit(text_chunk(f"reply:turn={turn_count}:img={has_img}:{all_text.strip()}" + (f":level={thought_level}" if thought_level != "default" else "")))
            emit({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "stopReason": "end_turn",
                    "_meta": {"antigravity": {"turnUsage": {"inputTokens": 15, "outputTokens": 8, "cachedReadTokens": 3, "thinkingTokens": 4}}}
                }
            })
