--!strict
--[[
	Aegis.RateLimiter — token-bucket rate limiting, keyed.

	Why token bucket and not "N calls per second": a fixed window lets an
	attacker fire 2N calls across a window boundary (N at 0.999s, N at 1.001s)
	and still "pass". A token bucket smooths that out and also permits a small,
	configurable burst for legitimate rapid input (a player genuinely clicking
	fast) without permitting a sustained flood.

	The clock is injectable so this module is deterministic and testable off
	the engine. In-game you leave it defaulted to os.clock().

	Keys are arbitrary strings. RemoteGuard keys by `userId .. "/" .. remoteName`
	so one player spamming one remote cannot starve their own other remotes or
	anyone else's budget.
]]

local RateLimiter = {}
RateLimiter.__index = RateLimiter

export type Bucket = {
	tokens: number,
	lastRefill: number,
}

export type RateLimiter = typeof(setmetatable(
	{} :: {
		ratePerSecond: number,
		burst: number,
		clock: () -> number,
		buckets: { [string]: Bucket },
	},
	RateLimiter
))

export type Options = {
	ratePerSecond: number, -- sustained steady-state allowance
	burst: number?, -- max tokens that can accumulate (default: ratePerSecond, min 1)
	clock: (() -> number)?, -- injectable for tests; defaults to os.clock
}

function RateLimiter.new(options: Options): RateLimiter
	assert(options.ratePerSecond > 0, "ratePerSecond must be > 0")
	local burst = options.burst or options.ratePerSecond
	if burst < 1 then
		burst = 1
	end
	return setmetatable({
		ratePerSecond = options.ratePerSecond,
		burst = burst,
		clock = options.clock or os.clock,
		buckets = {},
	}, RateLimiter)
end

-- Returns true if a token was available (and consumes it), false if rate-limited.
function RateLimiter.allow(self: RateLimiter, key: string): boolean
	local now = self.clock()
	local bucket = self.buckets[key]
	if not bucket then
		bucket = { tokens = self.burst, lastRefill = now }
		self.buckets[key] = bucket
	end

	-- Refill based on elapsed time, capped at burst.
	local elapsed = now - bucket.lastRefill
	if elapsed > 0 then
		bucket.tokens = math.min(self.burst, bucket.tokens + elapsed * self.ratePerSecond)
		bucket.lastRefill = now
	end

	if bucket.tokens >= 1 then
		bucket.tokens -= 1
		return true
	end
	return false
end

-- How many whole tokens are currently available for a key (for diagnostics).
function RateLimiter.peek(self: RateLimiter, key: string): number
	local bucket = self.buckets[key]
	if not bucket then
		return self.burst
	end
	local now = self.clock()
	local elapsed = math.max(0, now - bucket.lastRefill)
	return math.floor(math.min(self.burst, bucket.tokens + elapsed * self.ratePerSecond))
end

-- Drop state for a key (call when a player leaves to avoid unbounded growth).
function RateLimiter.forget(self: RateLimiter, key: string)
	self.buckets[key] = nil
end

-- Drop all keys sharing a prefix (e.g. `tostring(userId) .. "/"`).
function RateLimiter.forgetPrefix(self: RateLimiter, prefix: string)
	for key in self.buckets do
		if string.sub(key, 1, #prefix) == prefix then
			self.buckets[key] = nil
		end
	end
end

return RateLimiter
