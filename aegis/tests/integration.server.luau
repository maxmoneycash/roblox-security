--!strict
--[[
	Aegis Studio integration smoke test.

	The pure modules are covered off-engine by spec.luau. This script covers the
	engine-coupled pieces that only exist at runtime. Drop it into
	ServerScriptService alongside Aegis (fix the require path), press Play, and read
	the output. It is self-contained and kicks nobody real — it uses a stub player.

	It verifies: Aegis loads in-engine; the detection pipeline accumulates evidence
	and fires a threshold action; Movement starts/stops cleanly; and remotes wire
	through RemoteGuard without error.
]]

local ReplicatedStorage = game:GetService("ReplicatedStorage")
local Aegis = require(ReplicatedStorage.Packages.Aegis)

local passed, failed = 0, 0
local function check(name: string, cond: boolean)
	if cond then
		passed += 1
	else
		failed += 1
		warn("  NOT OK - " .. name)
	end
end

-- 1. Pure modules load and behave in-engine (not just under the CLI).
do
	local V = Aegis.Validate
	check("Validate rejects NaN in-engine", (V.number()(0 / 0)) == false)
	check("Validate accepts int", (V.number({ integer = true })(5)) == true)

	local rl = Aegis.RateLimiter.new({ ratePerSecond = 1, burst = 1 })
	check("RateLimiter allows then blocks", rl:allow("k") == true and rl:allow("k") == false)

	local nonce = Aegis.Nonce.new({ ttlSeconds = 5 })
	local tok = nonce:issue("1", "test")
	check("Nonce single-use", nonce:consume("1", "test", tok) == true and nonce:consume("1", "test", tok) == false)
end

-- 2. Detection pipeline: evidence accumulates and a threshold action fires.
do
	local kicked = false
	local stubPlayer = {
		UserId = -1,
		Name = "StubTester",
		Kick = function(_self: any, _msg: string?)
			kicked = true
		end,
	}

	local det = Aegis.Detections.new({
		actions = { Aegis.Detections.kickAction(10, "test") },
	})
	-- low weight (1) should not trip the score-10 action
	det:report(stubPlayer :: any, "speed", "low", {})
	check("low evidence does not fire action", kicked == false)
	-- high weight (20) crosses the threshold
	det:report(stubPlayer :: any, "teleport", "high", {})
	check("crossing threshold fires kick action", kicked == true)
	check("scoreOf reflects accumulated evidence", det:scoreOf(stubPlayer :: any) >= 10)
end

-- 3. Observe-only controller + movement lifecycle + remote wiring.
do
	local aegis = Aegis.start({ movement = true, kickAtScore = nil })

	local re = Instance.new("RemoteEvent")
	re.Name = "AegisSmokeEvent"
	re.Parent = ReplicatedStorage
	local guard = aegis:guardEvent(re, {
		schema = { Aegis.Validate.number({ integer = true, min = 0 }) },
		onFire = function() end,
	})
	check("guardEvent returns a guard with a limiter", guard ~= nil and guard.limiter ~= nil)

	local rf = Instance.new("RemoteFunction")
	rf.Name = "AegisSmokeFunc"
	rf.Parent = ReplicatedStorage
	local fguard = aegis:guardFunction(rf, {
		schema = {},
		onInvoke = function()
			return true
		end,
	})
	check("guardFunction wires without error", fguard ~= nil)

	aegis:stop()
	re:Destroy()
	rf:Destroy()
	check("controller stop() runs cleanly", true)
end

print(string.format("Aegis integration: %d passed, %d failed", passed, failed))
if failed > 0 then
	warn("Aegis integration test FAILED")
end
