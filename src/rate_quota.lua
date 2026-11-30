local key = KEYS[1]
local result_key = KEYS[2]
local rate = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local ban_ms = tonumber(ARGV[3])
local ttl_ms = tonumber(ARGV[4])
local result_ttl_ms = tonumber(ARGV[5])
local previous = redis.call("GET", result_key)
if previous then
    local allowed, retry_ms = string.match(previous, "^(%d+):(%d+)$")
    if not retry_ms then
        return redis.error_reply("invalid WAF quota result")
    end
    return {tonumber(allowed), tonumber(retry_ms)}
end
local time = redis.call("TIME")
local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
local tokens = burst
local blocked_until = 0
local record = redis.call("GET", key)

if record then
    local balance, updated, blocked = string.match(record, "^([^:]+):(%d+):(%d+)$")
    if not blocked or not tonumber(balance) then
        return redis.error_reply("invalid WAF quota bucket")
    end
    now = math.max(now, tonumber(updated))
    tokens = math.min(burst, tonumber(balance) + (now - tonumber(updated)) * rate / 1000)
    blocked_until = tonumber(blocked)
end

local allowed = 0
local retry_ms = 0
if blocked_until > now then
    retry_ms = math.ceil(blocked_until - now)
elseif tokens >= 1 then
    tokens = tokens - 1
    allowed = 1
else
    retry_ms = math.max(ban_ms, math.ceil((1 - tokens) * 1000 / rate))
    blocked_until = now + retry_ms
end

redis.call("SET", key, string.format("%.17g:%.0f:%.0f", tokens, now, blocked_until), "PX", ttl_ms)
redis.call("SET", result_key, string.format("%d:%d", allowed, retry_ms), "PX", result_ttl_ms)
return {allowed, retry_ms}
