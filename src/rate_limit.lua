local key = KEYS[1]
if ARGV[1] == "probe" then
    redis.call("SET", key, "1", "PX", 1000)
    return {0, 0, 0, 0}
end

local rate = tonumber(ARGV[2])
local burst = tonumber(ARGV[3])
local ban_ms = tonumber(ARGV[4])
local max_ban_ms = tonumber(ARGV[5])
local window_ms = tonumber(ARGV[6])
local ttl_ms = tonumber(ARGV[7])
local time = redis.call("TIME")
local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)

local tokens = burst
local wait = 0
local blocked_until = 0
local record = redis.call("GET", key)
if record then
    local balance, updated, blocked = string.match(record, "^([^:]+):(%d+):(%d+)$")
    if not blocked or not tonumber(balance) then
        return redis.error_reply("invalid WAF rate bucket")
    end
    blocked_until = tonumber(blocked)
    if blocked_until <= now then
        now = math.max(now, tonumber(updated))
        tokens = math.min(burst, tonumber(balance) + (now - tonumber(updated)) * rate / 1000)
    end
end

local level = 0
local last_strike = 0
if blocked_until > now or tokens < 1 then
    local strikes = redis.call("GET", KEYS[2])
    if strikes then
        local current, when = string.match(strikes, "^(%d+):(%d+)$")
        if not current then
            return redis.error_reply("invalid WAF strike record")
        end
        level, last_strike = tonumber(current), tonumber(when)
    end
    if blocked_until > now then
        local remaining = blocked_until - now
        return {math.ceil(remaining / 1000), math.max(level, 1), 1, remaining}
    end
end
blocked_until = 0
if tokens >= 1 then
    tokens = tokens - 1
else
    if now - last_strike >= window_ms then
        level = 0
    end
    level = level + 1
    local duration = math.min(max_ban_ms, ban_ms * 2 ^ math.min(level - 1, 20))
    if duration > 0 then
        blocked_until = now + duration
    end
    wait = math.max(1, math.ceil(duration / 1000))
    redis.call("SET", KEYS[2], string.format("%.0f:%.0f", level, now),
        "PX", string.format("%.0f", math.max(window_ms, duration)))
end

redis.call("SET", key, string.format("%.17g:%.0f:%.0f", tokens, now, blocked_until),
    "PX", string.format("%.0f", ttl_ms))
return {wait, wait > 0 and level or 0, 0, blocked_until > 0 and blocked_until - now or 0}
