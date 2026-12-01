local epoch = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local blocked = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local fingerprint = ARGV[5]

if not epoch or not window or window < 1 or window > 721 or not ttl then
    return redis.error_reply('invalid adaptive Redis window')
end

local last = tonumber(redis.call('HGET', KEYS[1], 'last_epoch'))
if not last then
    if blocked < 0 then return {0, 0, 0} end
    last = epoch
    redis.call('HSET', KEYS[1], 'last_epoch', last, 'window_buckets', window, 'total', 0, 'blocked', 0)
elseif epoch < last then
    epoch = last
end

local total = tonumber(redis.call('HGET', KEYS[1], 'total')) or 0
local blocked_total = tonumber(redis.call('HGET', KEYS[1], 'blocked')) or 0
local offenders = tonumber(redis.call('HGET', KEYS[1], 'ip_count')) or 0
local stored_window = tonumber(redis.call('HGET', KEYS[1], 'window_buckets')) or window
if epoch > last or stored_window ~= window then
    local oldest = math.max(last, epoch) - window + 1
    local first = last - stored_window + 1
    for bucket = first, last do
        if bucket < oldest then
            local bucket_total = tonumber(redis.call('HGET', KEYS[1], 't:' .. bucket)) or 0
            local bucket_blocked = tonumber(redis.call('HGET', KEYS[1], 'b:' .. bucket)) or 0
            total = math.max(0, total - bucket_total)
            blocked_total = math.max(0, blocked_total - bucket_blocked)
            redis.call('HDEL', KEYS[1], 't:' .. bucket, 'b:' .. bucket)
        end
    end
    local fields = redis.call('HKEYS', KEYS[1])
    for _, field in ipairs(fields) do
        if string.sub(field, 1, 3) == 'ip:' then
            local last_seen = tonumber(redis.call('HGET', KEYS[1], field))
            if last_seen and last_seen < oldest and redis.call('HDEL', KEYS[1], field) == 1 then
                offenders = math.max(0, offenders - 1)
            end
        end
    end
    last = math.max(last, epoch)
    redis.call('HSET', KEYS[1], 'last_epoch', last, 'window_buckets', window)
end

epoch = last

if blocked >= 0 then
    total = total + 1
    redis.call('HINCRBY', KEYS[1], 't:' .. epoch, 1)
    if blocked == 1 then
        blocked_total = blocked_total + 1
        redis.call('HINCRBY', KEYS[1], 'b:' .. epoch, 1)
        if fingerprint ~= '' then
            local field = 'ip:' .. fingerprint
            if redis.call('HEXISTS', KEYS[1], field) == 1 then
                redis.call('HSET', KEYS[1], field, epoch)
            elseif offenders < 1024 then
                redis.call('HSET', KEYS[1], field, epoch)
                offenders = offenders + 1
            end
        end
    end
end

redis.call('HSET', KEYS[1], 'total', total, 'blocked', blocked_total, 'ip_count', offenders)
redis.call('PEXPIRE', KEYS[1], ttl)
return {total, blocked_total, offenders}
