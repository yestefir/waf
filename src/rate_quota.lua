local key = KEYS[1]
local result_key = KEYS[2]
local rate = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local ban_ms = tonumber(ARGV[3])
local ttl_ms = tonumber(ARGV[4])
local operation_id = ARGV[5]
local fingerprint = ARGV[6]
local max_results = tonumber(ARGV[7])
local previous = redis.call("GET", result_key)
if previous then
    local count = 0
    for entry in string.gmatch(previous, "([^|]+)") do
        local id, hash, allowed, retry_ms = string.match(entry, "^([%da-f]+):([%da-f]+):(%d+):(%d+)$")
        if not retry_ms then
            return redis.error_reply("invalid WAF quota result")
        end
        if id == operation_id then
            if hash ~= fingerprint then
                return redis.error_reply("WAF quota operation ID reused")
            end
            return {tonumber(allowed), tonumber(retry_ms)}
        end
        count = count + 1
    end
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
local results = string.format("%s:%s:%d:%d", operation_id, fingerprint, allowed, retry_ms)
local count = 1
if previous then
    for entry in string.gmatch(previous, "([^|]+)") do
        if count >= max_results then break end
        if not string.match(entry, "^" .. operation_id .. ":") then
            results = results .. "|" .. entry
            count = count + 1
        end
    end
end
redis.call("SET", result_key, results, "PX", ttl_ms)
return {allowed, retry_ms}
