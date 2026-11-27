--!strict
--[[
	Aegis — a server-authority anti-exploit toolkit for Roblox.

	Aegis is not a client-side "anti-cheat" you drop into StarterPlayerScripts and
	hope an exploiter doesn't delete. It is a set of SERVER-side primitives for the
	only thing you actually control: what your server accepts, how often, and what
	it does when the input is impossible.

	Three primitives, one controller:
	  * RemoteGuard — validate + rate-limit every RemoteEvent/Function before your
	    handler runs.
	  * Movement    — sample characters server-side for speed/teleport/flight.
	  * Detections  — turn anomalies into a decaying evidence score, and (only if
	    you opt in) a response.

	Quick start (ServerScriptService):

		local Aegis = require(path.to.Aegis)
		local aegis = Aegis.start({
			movement = true,     -- watch movement; observe-only by default
			kickAtScore = nil,   -- leave nil to only log; set e.g. 120 to kick
		})

		local BuyItem = game.ReplicatedStorage.Remotes.BuyItem
		aegis:guardEvent(BuyItem, {
			rate = { ratePerSecond = 4, burst = 6 },
			schema = { Aegis.Validate.string({ maxLen = 64 }), Aegis.Validate.number({ integer = true, min = 1, max = 99 }) },
			onFire = function(player, itemId, quantity)
				-- itemId is a <=64-char string and quantity is an int in [1,99],
				-- GUARANTEED, or this function never runs.
			end,
		})

	Ship it in observe-only mode first. Read the detection logs for a week. Only
	then decide what score deserves a response. The handbook explains why.
]]

local Players = game:GetService("Players")

local Validate = require(script.Validate)
local RemoteGuard = require(script.RemoteGuard)
local RateLimiter = require(script.RateLimiter)
local Nonce = require(script.Nonce)
local Detections = require(script.Detections)
local Movement = require(script.Movement)
local Log = require(script.Log)

local Aegis = {}

-- Re-exports so a consumer only needs to require this one module.
Aegis.Validate = Validate
Aegis.RemoteGuard = RemoteGuard
Aegis.RateLimiter = RateLimiter
Aegis.Nonce = Nonce
Aegis.Detections = Detections
Aegis.Movement = Movement
Aegis.Log = Log

export type Config = {
	-- Response: if set, a kick action is attached at this evidence score.
	-- Leave nil to run observe-only (log, no action) — the recommended start.
	kickAtScore: number?,
	kickMessage: string?,
	-- Detection tuning.
	decayPerSecond: number?,
	weights: { [Detections.Severity]: number }?,
	onReport: ((player: any, kind: string, severity: Detections.Severity, details: { [string]: any }) -> ())?,
	-- Movement: true for defaults, a table to configure, or nil/false to disable.
	movement: (boolean | Movement.Options)?,
	-- Nonce pool lifetime.
	nonceTtlSeconds: number?,
	-- Minimum log level ("debug"|"info"|"warn"|"critical").
	minLogLevel: Log.Level?,
	-- How often (seconds) to decay scores and sweep nonces. Default 1.
	tickSeconds: number?,
}

local Controller = {}
Controller.__index = Controller

export type Controller = typeof(setmetatable(
	{} :: {
		detections: Detections.Detections,
		nonce: Nonce.Nonce,
		movement: Movement.Movement?,
		guards: { RemoteGuard.Guard },
		_running: boolean,
		_connections: { RBXScriptConnection },
		_tickSeconds: number,
	},
	Controller
))

function Aegis.start(config: Config?): Controller
	local c = config or {}
	if c.minLogLevel then
		Log.minLevel = c.minLogLevel
	end

	local actions: { Detections.Action } = {}
	if c.kickAtScore then
		table.insert(actions, Detections.kickAction(c.kickAtScore, c.kickMessage))
	end

	local detections = Detections.new({
		weights = c.weights,
		decayPerSecond = c.decayPerSecond,
		actions = actions,
		onReport = c.onReport,
	})

	local self: Controller = setmetatable({
		detections = detections,
		nonce = Nonce.new({ ttlSeconds = c.nonceTtlSeconds }),
		movement = nil,
		guards = {},
		_running = true,
		_connections = {},
		_tickSeconds = c.tickSeconds or 1,
	}, Controller)

	if c.movement then
		local opts: Movement.Options = if typeof(c.movement) == "table" then c.movement :: Movement.Options else {}
		opts.detections = detections
		local movement = Movement.new(opts)
		movement:start()
		self.movement = movement
	end

	-- One place to clean every per-player table so nothing leaks across sessions.
	table.insert(
		self._connections,
		Players.PlayerRemoving:Connect(function(player)
			for _, guard in self.guards do
				guard:forgetPlayer(player.UserId)
			end
			detections:forget(player)
			self.nonce:forgetSubject(tostring(player.UserId))
		end)
	)

	-- Decay + sweep loop.
	task.spawn(function()
		while self._running do
			task.wait(self._tickSeconds)
			detections:tick()
			self.nonce:sweep()
		end
	end)

	Log.info("aegis_started", {
		movement = c.movement ~= nil and c.movement ~= false,
		mode = if c.kickAtScore then `kick@{c.kickAtScore}` else "observe-only",
	})
	return self
end

-- Guard a RemoteEvent, with detections pre-wired.
function Controller.guardEvent(self: Controller, remote: RemoteEvent, options: RemoteGuard.EventOptions): RemoteGuard.Guard
	options.detections = options.detections or self.detections
	local guard = RemoteGuard.event(remote, options)
	table.insert(self.guards, guard)
	return guard
end

-- Guard a RemoteFunction, with detections pre-wired.
function Controller.guardFunction(self: Controller, remote: RemoteFunction, options: RemoteGuard.FunctionOptions): RemoteGuard.Guard
	options.detections = options.detections or self.detections
	local guard = RemoteGuard.func(remote, options)
	table.insert(self.guards, guard)
	return guard
end

-- Suppress the next legitimate teleport for a player (no-op if movement is off).
function Controller.allowTeleport(self: Controller, player: Player)
	if self.movement then
		self.movement:allowTeleport(player)
	end
end

-- Current evidence score for a player.
function Controller.scoreOf(self: Controller, player: Player): number
	return self.detections:scoreOf(player)
end

function Controller.stop(self: Controller)
	self._running = false
	for _, c in self._connections do
		c:Disconnect()
	end
	table.clear(self._connections)
	for _, guard in self.guards do
		guard:disconnect()
	end
	table.clear(self.guards)
	if self.movement then
		self.movement:stop()
	end
	Log.info("aegis_stopped", {})
end

return Aegis
