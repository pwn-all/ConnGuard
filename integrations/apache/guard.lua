local http = require("socket.http")
local ltn12 = require("ltn12")
http.TIMEOUT = 8

local function gate(r, mode, path)
    local host = r.server_name
    local headers = {
        ["host"] = host, ["x-cg-mode"] = mode,
        ["user-agent"] = r.headers_in["User-Agent"] or "",
        ["cookie"] = r.headers_in["Cookie"] or "",
        ["x-cg-client-ip"] = r.useragent_ip,
        ["x-original-uri"] = r.unparsed_uri,
        ["x-original-method"] = r.method,
        ["accept"] = r.headers_in["Accept"] or "",
        ["sec-fetch-dest"] = r.headers_in["Sec-Fetch-Dest"],
        ["sec-purpose"] = r.headers_in["Sec-Purpose"],
        ["purpose"] = r.headers_in["Purpose"],
        ["connection"] = "close",
    }

    local chunks = {}
    local _, status, response = http.request {
        url = "http://127.0.0.1:981" .. path,
        method = "GET",
        redirect = false,
        headers = headers,
        sink = ltn12.sink.table(chunks),
    }
    if type(status) ~= "number" then
        return 503, {}, '{"error":"verification_unavailable"}'
    end
    return status, response, table.concat(chunks)
end

local function send(r, status, headers, body)
    r.status = status
    r.content_type = "application/json; charset=utf-8"
    r.headers_out["Cache-Control"] = "private, no-store"
    r.headers_out["Referrer-Policy"] = "no-referrer"
    r.headers_out["X-Content-Type-Options"] = "nosniff"
    for _, name in ipairs({"location", "set-cookie"}) do
        if headers[name] then
            r.headers_out[name] = headers[name]
        end
    end
    if r.method ~= "HEAD" and body ~= "" then
        r:puts(body)
    end
    return apache2.DONE
end

function protect(r)
    if not r.hostname or r.hostname:lower() ~= r.server_name:lower() then
        return send(r, 421, {}, '{"error":"wrong_site"}')
    end
    -- What only a proxy says. And many applications read X_Real_IP as X-Real-IP;
    -- nginx drops such names too.
    for name in pairs(r:headers_in_table()) do
        local plain = name:lower()
        if plain:find("_", 1, true) or plain:find("^x%-forwarded") or plain:find("^x%-original%-")
            or plain:find("^x%-connguard%-") then
            r.headers_in[name] = nil
        end
    end
    local path = r.uri
    if path == "/__connguard" or path:sub(1, 13) == "/__connguard/" then
        local mode
        if path == "/__connguard/start" then mode = "start" end
        if path == "/__connguard/callback" then mode = "callback" end
        if not mode then
            return send(r, 404, {}, '{"error":"not_found"}')
        end
        if r.method ~= "GET" then
            return send(r, 405, {}, '{"error":"method_not_allowed"}')
        end
        local target = path .. (r.args and ("?" .. r.args) or "")
        return send(r, gate(r, mode, target))
    end

    local status = gate(r, "auth", "/")
    if status == 204 then
        r.headers_in["X-ConnGuard-Verified"] = "1"
        return apache2.DECLINED
    end
    if status ~= 401 then
        return send(r, 503, {}, '{"error":"verification_unavailable"}')
    end
    if path == "/api" or path:sub(1, 5) == "/api/" then
        return send(r, 401, {}, '{"error":"verification_required","verification_url":"/__connguard/start"}')
    end
    return send(r, gate(r, "start", "/"))
end
