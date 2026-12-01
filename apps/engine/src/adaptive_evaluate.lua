local epoch = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local cooldown = tonumber(ARGV[3])
local ttl = tonumber(ARGV[17])

if not epoch or not window or window < 1 or window > 721 or not cooldown or cooldown < 1 or not ttl then
    return redis.error_reply('invalid adaptive evaluation parameters')
end

local thresholds = {tonumber(ARGV[4]), tonumber(ARGV[5]), tonumber(ARGV[6])}
local offender_thresholds = {tonumber(ARGV[7]), tonumber(ARGV[8]), tonumber(ARGV[9])}
local ratios = {tonumber(ARGV[10]), tonumber(ARGV[11]), tonumber(ARGV[12])}
local multipliers = {tonumber(ARGV[13]), tonumber(ARGV[14]), tonumber(ARGV[15])}
local min_baseline = tonumber(ARGV[16])
if not min_baseline then return redis.error_reply('invalid adaptive evaluation parameters') end

local last = tonumber(redis.call('HGET', KEYS[1], 'last_epoch'))
if not last then
    last = epoch
    redis.call('HSET', KEYS[1], 'last_epoch', last, 'window_buckets', window,
        'total', 0, 'blocked', 0, 'started_epoch', last, 'baseline', 0,
        'evals', 0, 'gear', 0, 'attack_start', 0, 'last_high_epoch', last,
        'escalations', 0, 'last_eval_ms', 0, 'ip_count', 0)
elseif epoch < last then
    epoch = last
end

redis.call('HSETNX', KEYS[1], 'started_epoch', last)
redis.call('HSETNX', KEYS[1], 'baseline', 0)
redis.call('HSETNX', KEYS[1], 'evals', 0)
redis.call('HSETNX', KEYS[1], 'gear', 0)
redis.call('HSETNX', KEYS[1], 'attack_start', 0)
redis.call('HSETNX', KEYS[1], 'last_high_epoch', last)
redis.call('HSETNX', KEYS[1], 'escalations', 0)
redis.call('HSETNX', KEYS[1], 'last_eval_ms', 0)
redis.call('HSETNX', KEYS[1], 'ip_count', 0)

local total = tonumber(redis.call('HGET', KEYS[1], 'total')) or 0
local blocked = tonumber(redis.call('HGET', KEYS[1], 'blocked')) or 0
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
            blocked = math.max(0, blocked - bucket_blocked)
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
    redis.call('HSET', KEYS[1], 'last_epoch', last, 'window_buckets', window,
        'total', total, 'blocked', blocked, 'ip_count', offenders)
end

local clock = redis.call('TIME')
local now_ms = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)
local last_eval_ms = tonumber(redis.call('HGET', KEYS[1], 'last_eval_ms')) or 0
if now_ms - last_eval_ms >= 100 then
    local started = tonumber(redis.call('HGET', KEYS[1], 'started_epoch')) or last
    local elapsed = math.max(1, math.min(last - started, window)) * 5
    local rps = total / elapsed
    local ratio = blocked / math.max(total, 1)
    local baseline = tonumber(redis.call('HGET', KEYS[1], 'baseline')) or 0
    local evals = tonumber(redis.call('HGET', KEYS[1], 'evals')) or 0
    local gear = tonumber(redis.call('HGET', KEYS[1], 'gear')) or 0
    local raw = 0
    for index = 1, 3 do
        local candidate = blocked >= thresholds[index]
            and (offenders >= offender_thresholds[index] or ratio >= ratios[index])
        if evals >= 12 and rps >= math.max(baseline, min_baseline) * multipliers[index] then
            candidate = true
        end
        if candidate then raw = index end
    end
    if raw == 0 and gear == 0 and last - started >= window then
        if evals == 0 then
            baseline = rps
        else
            baseline = baseline + 0.001 * (rps - baseline)
        end
        evals = evals + 1
    end
    local attack_start = tonumber(redis.call('HGET', KEYS[1], 'attack_start')) or 0
    local last_high = tonumber(redis.call('HGET', KEYS[1], 'last_high_epoch')) or last
    local escalations = tonumber(redis.call('HGET', KEYS[1], 'escalations')) or 0
    if raw > gear then
        if gear == 0 then attack_start = last * 5 end
        gear = raw
        last_high = last
        escalations = escalations + 1
    elseif raw == gear and raw > 0 then
        last_high = last
    elseif raw < gear and (last - last_high) * 5 >= cooldown then
        gear = gear - 1
        last_high = last
        if gear == 0 then attack_start = 0 end
    end
    redis.call('HSET', KEYS[1], 'baseline', string.format('%.17g', baseline),
        'evals', evals, 'gear', gear, 'attack_start', attack_start,
        'last_high_epoch', last_high, 'escalations', escalations,
        'last_eval_ms', now_ms)
end

redis.call('PEXPIRE', KEYS[1], ttl)
local seconds = math.max(1, math.min(last - (tonumber(redis.call('HGET', KEYS[1], 'started_epoch')) or last), window)) * 5
local rps = total / seconds
return {total, blocked, offenders, rps, tonumber(redis.call('HGET', KEYS[1], 'baseline')) or 0,
    tonumber(redis.call('HGET', KEYS[1], 'gear')) or 0,
    tonumber(redis.call('HGET', KEYS[1], 'attack_start')) or 0,
    tonumber(redis.call('HGET', KEYS[1], 'escalations')) or 0}
