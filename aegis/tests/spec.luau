--[[
	Aegis unit tests for the pure, engine-free modules.

	These run under the standalone Luau CLI (no Roblox, no Studio) because the
	modules under test have zero dependencies on the engine:
		luau aegis/tests/spec.luau

	Engine-coupled modules (RemoteGuard, Movement, Detections, init) are exercised
	by the Studio integration place in aegis/tests/integration.server.luau, since
	they touch Instances and engine signals that only exist at runtime.
]]

local Validate = require("../src/Validate")
local RateLimiter = require("../src/RateLimiter")
local Nonce = require("../src/Nonce")
local MovementMath = require("../src/MovementMath")

local passed = 0
local failed = 0

local function check(name: string, cond: boolean)
	if cond then
		passed += 1
	else
		failed += 1
		print("  NOT OK - " .. name)
	end
end

-- Helpers to assert on (ok, err) tuples.
local function accepts(name, check_, value)
	local ok = check_(value)
	check(name .. " accepts", ok == true)
end
local function rejects(name, check_, value)
	local ok, err = check_(value)
	check(name .. " rejects", ok == false and type(err) == "string")
end

local NAN = 0 / 0
local INF = math.huge

----------------------------------------------------------------------
-- Validate.number
----------------------------------------------------------------------
do
	local n = Validate.number()
	accepts("number(0)", n, 0)
	accepts("number(-5.5)", n, -5.5)
	rejects("number rejects NaN", n, NAN)
	rejects("number rejects +inf", n, INF)
	rejects("number rejects -inf", n, -INF)
	rejects("number rejects string", n, "5")
	rejects("number rejects table", n, {})

	local ni = Validate.number({ integer = true })
	accepts("integer(3)", ni, 3)
	rejects("integer rejects 3.5", ni, 3.5)
	-- `integer` tests integrality, NOT magnitude: 1e308 has no fractional part so
	-- it is a valid integer. Bounding how large a count can be is min/max's job.
	accepts("integer accepts integral 1e308", ni, 1e308)
	local niBounded = Validate.number({ integer = true, max = 1000 })
	rejects("integer+max rejects 1e308", niBounded, 1e308)

	local nr = Validate.number({ min = 1, max = 10 })
	accepts("range accepts 5", nr, 5)
	rejects("range rejects 0", nr, 0)
	rejects("range rejects 11", nr, 11)
	-- The whole reason NaN handling matters: a naive range check would pass NaN.
	rejects("range STILL rejects NaN", nr, NAN)

	local na = Validate.number({ allowNaN = true })
	accepts("allowNaN accepts NaN", na, NAN)
end

----------------------------------------------------------------------
-- Validate.string
----------------------------------------------------------------------
do
	local s = Validate.string()
	accepts("string('hi')", s, "hi")
	rejects("string rejects number", s, 5)

	local sl = Validate.string({ minLen = 2, maxLen = 4 })
	accepts("len accepts 'abc'", sl, "abc")
	rejects("len rejects 'a'", sl, "a")
	rejects("len rejects 'abcde'", sl, "abcde")

	-- Default ceiling protects against unbounded strings even with no maxLen.
	rejects("string rejects 60k chars by default", s, string.rep("x", 60000))

	local sp = Validate.string({ pattern = "%a+" })
	accepts("pattern accepts letters", sp, "abc")
	rejects("pattern rejects digits", sp, "ab1")
	rejects("pattern is anchored (no partial)", sp, "abc ")
end

----------------------------------------------------------------------
-- boolean / literal / enum / optional / union
----------------------------------------------------------------------
do
	local b = Validate.boolean()
	accepts("boolean(true)", b, true)
	rejects("boolean rejects 1", b, 1)

	local lit = Validate.literal("BUY")
	accepts("literal match", lit, "BUY")
	rejects("literal mismatch", lit, "SELL")

	local enumArr = Validate.enum({ "red", "green", "blue" })
	accepts("enum array accepts 'green'", enumArr, "green")
	rejects("enum array rejects 'purple'", enumArr, "purple")

	local enumSet = Validate.enum({ sword = true, bow = true })
	accepts("enum set accepts 'bow'", enumSet, "bow")
	rejects("enum set rejects 'axe'", enumSet, "axe")

	local opt = Validate.optional(Validate.number())
	accepts("optional accepts nil", opt, nil)
	accepts("optional accepts number", opt, 3)
	rejects("optional rejects string", opt, "x")

	local uni = Validate.union(Validate.number(), Validate.string())
	accepts("union accepts number", uni, 3)
	accepts("union accepts string", uni, "x")
	rejects("union rejects boolean", uni, true)
end

----------------------------------------------------------------------
-- array / map / shape
----------------------------------------------------------------------
do
	local arr = Validate.array(Validate.number(), { maxLen = 3 })
	accepts("array of numbers", arr, { 1, 2, 3 })
	accepts("array empty", arr, {})
	rejects("array rejects too long", arr, { 1, 2, 3, 4 })
	rejects("array rejects bad element", arr, { 1, "x" })
	rejects("array rejects dictionary", arr, { a = 1 })
	rejects("array rejects sparse", arr, { [1] = 1, [3] = 3 })

	local m = Validate.map(Validate.string(), Validate.number())
	accepts("map string->number", m, { a = 1, b = 2 })
	rejects("map rejects bad value", m, { a = "x" })

	local sh = Validate.shape({ x = Validate.number(), y = Validate.number() })
	accepts("shape exact", sh, { x = 1, y = 2 })
	rejects("shape missing field", sh, { x = 1 })
	rejects("shape strict rejects extra", sh, { x = 1, y = 2, z = 3 })

	local shLoose = Validate.shape({ x = Validate.number() }, { strict = false })
	accepts("shape loose allows extra", shLoose, { x = 1, extra = true })
end

----------------------------------------------------------------------
-- Validate.args (the RemoteGuard tuple check)
----------------------------------------------------------------------
do
	local a = Validate.args({ Validate.number({ integer = true }), Validate.string({ maxLen = 8 }) })
	check("args accepts (3,'hi')", (a(3, "hi")) == true)
	check("args rejects arity low", (a(3)) == false)
	check("args rejects arity high", (a(3, "hi", "extra")) == false)
	check("args rejects bad arg1", (a(3.5, "hi")) == false)
	check("args rejects bad arg2", (a(3, 9)) == false)
	-- A client sending nothing at all is just an arity failure, not a crash.
	check("args rejects empty call", (a()) == false)
end

----------------------------------------------------------------------
-- RateLimiter (token bucket, injected clock)
----------------------------------------------------------------------
do
	local t = { now = 0 }
	local rl = RateLimiter.new({ ratePerSecond = 5, burst = 3, clock = function()
		return t.now
	end })

	check("burst allows 1", rl:allow("k") == true)
	check("burst allows 2", rl:allow("k") == true)
	check("burst allows 3", rl:allow("k") == true)
	check("burst blocks 4", rl:allow("k") == false)

	-- 0.2s at 5/s = +1 token.
	t.now = 0.2
	check("refill allows after 0.2s", rl:allow("k") == true)
	check("refill then blocks again", rl:allow("k") == false)

	-- Separate key has its own budget.
	check("other key unaffected", rl:allow("other") == true)

	-- Full refill is capped at burst.
	t.now = 100
	check("peek capped at burst", rl:peek("k") == 3)

	rl:forget("k")
	check("forget resets to full burst", rl:allow("k") == true)
end

----------------------------------------------------------------------
-- Nonce (single-use tokens, injected clock + generator)
----------------------------------------------------------------------
do
	local t = { now = 0 }
	local counter = 0
	local nn = Nonce.new({
		ttlSeconds = 10,
		clock = function()
			return t.now
		end,
		generate = function()
			counter += 1
			return "tok" .. counter
		end,
	})

	local tok = nn:issue("1", "claim")
	check("nonce issued", tok == "tok1")
	check("consume valid once", nn:consume("1", "claim", tok) == true)
	check("consume replay fails", nn:consume("1", "claim", tok) == false)

	local tok2 = nn:issue("1", "claim")
	check("wrong subject fails", nn:consume("2", "claim", tok2) == false)
	-- Consuming (even failing) invalidates, so this is now gone:
	check("post-fail token is burned", nn:consume("1", "claim", tok2) == false)

	local tok3 = nn:issue("1", "claim")
	check("wrong purpose fails", nn:consume("1", "buy", tok3) == false)

	local tok4 = nn:issue("1", "claim")
	t.now = 20
	check("expired token fails", nn:consume("1", "claim", tok4) == false)

	check("non-string token fails", nn:consume("1", "claim", (123 :: any)) == false)

	-- sweep removes expired outstanding nonces.
	t.now = 0
	counter = 100
	nn:issue("1", "claim")
	t.now = 50
	nn:sweep()
	check("sweep burned expired", nn:consume("1", "claim", "tok101") == false)
end

----------------------------------------------------------------------
-- MovementMath (speed / teleport / flight math)
----------------------------------------------------------------------
do
	local config = {
		speedTolerance = 1.35,
		speedBuffer = 8,
		teleportStuds = 70,
		verticalRiseBuffer = 6,
	}
	local function sample(overrides)
		local base = {
			dt = 0.4,
			horizontalDistance = 6.4, -- 16 studs/s * 0.4
			verticalDelta = 0,
			walkSpeed = 16,
			airborne = false,
			humanoidState = "Running",
			sitting = false,
			teleportAllowed = false,
		}
		for k, v in overrides do
			base[k] = v
		end
		return base
	end

	local f, rising = MovementMath.evaluate(sample({}), config)
	check("normal walk: no findings", #f == 0)
	check("normal walk: not rising", rising == false)

	-- speed of 100 studs/s over 0.4s = 40 studs (< teleport threshold)
	f = MovementMath.evaluate(sample({ horizontalDistance = 40 }), config)
	check("speed hack flagged", #f == 1 and f[1].kind == "speed")
	check("big speed is high severity", f[1].severity == "high")

	f = MovementMath.evaluate(sample({ horizontalDistance = 120 }), config)
	check("teleport flagged", #f == 1 and f[1].kind == "teleport")
	check("teleport is high severity", f[1].severity == "high")

	f = MovementMath.evaluate(sample({ horizontalDistance = 120, teleportAllowed = true }), config)
	check("allowed teleport suppressed", #f == 0)

	f = MovementMath.evaluate(sample({ horizontalDistance = 999, sitting = true }), config)
	check("sitting skips all checks", #f == 0)

	local _, r2 = MovementMath.evaluate(
		sample({ airborne = true, verticalDelta = 10, humanoidState = "Running" }),
		config
	)
	check("airborne rising reported", r2 == true)

	local _, r3 = MovementMath.evaluate(
		sample({ airborne = true, verticalDelta = 10, humanoidState = "Freefall" }),
		config
	)
	check("normal jump (Freefall) not flagged as flight", r3 == false)

	check("flightFinding fires at streak", MovementMath.flightFinding(4, 4) ~= nil)
	check("flightFinding quiet below streak", MovementMath.flightFinding(3, 4) == nil)
end

----------------------------------------------------------------------
print(string.format("\nAegis pure tests: %d passed, %d failed", passed, failed))
if failed > 0 then
	error(string.format("%d test(s) failed", failed), 0)
end
