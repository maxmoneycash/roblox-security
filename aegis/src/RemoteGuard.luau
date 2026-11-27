--!strict
--[[
	Aegis.RemoteGuard — a validating, rate-limited wrapper for RemoteEvents and
	RemoteFunctions.

	The #1 exploitable surface in a real Roblox game is not the anti-cheat; it is
	a RemoteEvent whose server handler trusts its arguments. `BuyItem:FireServer(
	itemId)` with no check lets a client buy item -1, or item "a", or 2^53 items,
	or pass a table that errors your handler. `GiveCash:FireServer(amount)` that a
	UI never meant to be callable is a free money printer. These are not exotic;
	they are the bread and butter of every "how I duped X" story.

	RemoteGuard makes the secure path the easy path. You declare, next to the
	handler, exactly what you accept. Everything else is dropped before your logic
	runs, counted against a per-player-per-remote rate budget, and reported to the
	detections pipeline so repeated abuse escalates.

	What it deliberately does NOT do: trust anything from the client, run your
	handler for invalid input, or let one bad handler error tear down the
	connection for everyone.
]]

local Validate = require(script.Parent.Validate)
local RateLimiter = require(script.Parent.RateLimiter)
local Log = require(script.Parent.Log)

type DetectionsLike = {
	report: (self: any, player: any, kind: string, severity: string, details: { [string]: any }?) -> (),
}

local RemoteGuard = {}
RemoteGuard.__index = RemoteGuard

export type RateOptions = {
	ratePerSecond: number,
	burst: number?,
}

export type EventOptions = {
	schema: { Validate.Check }, -- positional schema for the args AFTER `player`
	onFire: (player: Player, ...any) -> (),
	rate: RateOptions?, -- default: 20/s burst 20
	name: string?, -- label for keys/logs; defaults to remote.Name
	detections: DetectionsLike?, -- route rejections here to accumulate evidence
}

export type FunctionOptions = {
	schema: { Validate.Check },
	onInvoke: (player: Player, ...any) -> ...any,
	rate: RateOptions?,
	name: string?,
	detections: DetectionsLike?,
	-- Returned to the client when a call is rejected. Keep it a safe, generic
	-- value — never leak why it failed. Defaults to nil.
	rejectReturn: any?,
}

export type Guard = {
	name: string,
	limiter: RateLimiter.RateLimiter,
	connection: RBXScriptConnection?,
	disconnect: (self: Guard) -> (),
	forgetPlayer: (self: Guard, userId: number) -> (),
}

local function makeLimiter(rate: RateOptions?): RateLimiter.RateLimiter
	if rate then
		return RateLimiter.new({ ratePerSecond = rate.ratePerSecond, burst = rate.burst })
	end
	return RateLimiter.new({ ratePerSecond = 20, burst = 20 })
end

local function report(detections: DetectionsLike?, player: Player, kind: string, severity: string, details: { [string]: any })
	if detections then
		detections:report(player, kind, severity, details)
	end
end

-- Guard a RemoteEvent (client -> server, fire-and-forget).
function RemoteGuard.event(remote: RemoteEvent, options: EventOptions): Guard
	local name = options.name or remote.Name
	local limiter = makeLimiter(options.rate)
	local check = Validate.args(options.schema)

	local self: Guard = setmetatable({
		name = name,
		limiter = limiter,
		connection = nil,
	}, RemoteGuard) :: any

	self.connection = remote.OnServerEvent:Connect(function(player: Player, ...)
		local key = `{player.UserId}/{name}`

		-- 1. Rate limit first: cheap, and a flood should be dropped before we
		--    spend time validating it. A flood is itself evidence.
		if not limiter:allow(key) then
			report(options.detections, player, "remote_flood", "medium", { remote = name })
			return
		end

		-- 2. Validate shape. Invalid args are a strong signal: your real client
		--    cannot produce them.
		local ok, err = check(...)
		if not ok then
			report(options.detections, player, "remote_bad_args", "high", { remote = name, reason = err })
			Log.warn("remote_rejected", { remote = name, user = player.Name, reason = err })
			return
		end

		-- 3. Run the handler in a protected call so a logic error cannot escape
		--    into the connection. A handler error is OUR bug, not the player's —
		--    it is logged, not counted against them.
		local success, runErr = pcall(options.onFire, player, ...)
		if not success then
			Log.critical("handler_error", { remote = name, user = player.Name, error = tostring(runErr) })
		end
	end)

	return self
end

-- Guard a RemoteFunction (client -> server -> value back). Same pipeline, but a
-- rejected call must still return something to avoid leaving the client yielding.
function RemoteGuard.func(remote: RemoteFunction, options: FunctionOptions): Guard
	local name = options.name or remote.Name
	local limiter = makeLimiter(options.rate)
	local check = Validate.args(options.schema)

	local self: Guard = setmetatable({
		name = name,
		limiter = limiter,
		connection = nil,
	}, RemoteGuard) :: any

	remote.OnServerInvoke = function(player: Player, ...)
		local key = `{player.UserId}/{name}`
		if not limiter:allow(key) then
			report(options.detections, player, "remote_flood", "medium", { remote = name })
			return options.rejectReturn
		end
		local ok, err = check(...)
		if not ok then
			report(options.detections, player, "remote_bad_args", "high", { remote = name, reason = err })
			return options.rejectReturn
		end
		local results = table.pack(pcall(options.onInvoke, player, ...))
		if not results[1] then
			Log.critical("handler_error", { remote = name, user = player.Name, error = tostring(results[2]) })
			return options.rejectReturn
		end
		return table.unpack(results, 2, results.n)
	end

	-- RemoteFunctions have no disconnectable signal; clearing OnServerInvoke is
	-- the teardown. Record it so disconnect() below does the right thing.
	self.connection = nil
	self._clearInvoke = function()
		remote.OnServerInvoke = nil :: any
	end :: any

	return self
end

function RemoteGuard.disconnect(self: Guard)
	if self.connection then
		self.connection:Disconnect()
		self.connection = nil
	end
	local clear = (self :: any)._clearInvoke
	if clear then
		clear()
	end
end

-- Drop this player's rate-limit buckets for this guard. Aegis calls it on
-- PlayerRemoving; call it yourself if you use RemoteGuard standalone.
function RemoteGuard.forgetPlayer(self: Guard, userId: number)
	self.limiter:forgetPrefix(`{userId}/`)
end

return RemoteGuard
