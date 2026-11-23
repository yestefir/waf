local key = KEYS[1]
if ARGV[5] == "probe" then
    redis.call("SET", key, "1", "PX", 1000)
    return 0
end

local rate = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local ban_ms = tonumber(ARGV[3])
local ttl_ms = tonumber(ARGV[4])
local time = redis.call("TIME")
local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)

local tokens = burst
local record = redis.call("GET", key)
if record then
    local balance, updated, blocked = string.match(record, "^([^:]+):(%d+):(%d+)$")
    local blocked_until = tonumber(blocked)
    if not blocked_until or not tonumber(balance) then
        return redis.error_reply("invalid WAF rate bucket")
    end
    if blocked_until > now then
        return math.ceil((blocked_until - now) / 1000)
    end
    now = math.max(now, tonumber(updated))
    tokens = math.min(burst, tonumber(balance) + (now - tonumber(updated)) * rate / 1000)
end

local wait = 0
local blocked_until = 0
if tokens >= 1 then
    tokens = tokens - 1
else
    if ban_ms > 0 then
        blocked_until = now + ban_ms
    end
    wait = math.max(1, math.ceil(math.max(ban_ms / 1000, (1 - tokens) / rate)))
end

-- Persist the balance, clock and ban with their expiry in a single write.
redis.call("SET", key, string.format("%.17g:%.0f:%.0f", tokens, now, blocked_until),
    "PX", string.format("%.0f", ttl_ms))
return wait
