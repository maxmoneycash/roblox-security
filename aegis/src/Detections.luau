--!strict
--[[
	Aegis.Detections — a weighted, decaying evidence pipeline.

	The mistake nearly every open-source Roblox "anti-exploit" makes: a single
	anomaly -> instant Kick(). Two things go wrong.
	  1. False positives. Network lag, a legitimate teleporter, a vehicle, or a
	     frame hitch all look like "teleport" or "speed" for one sample. Kicking
	     real players on one sample is how you lose your playerbase, not exploiters.
	  2. It trains the attacker. An instant, deterministic kick tells the exploiter
	     the exact threshold, so they tune to sit just under it.

	Aegis treats each anomaly as *evidence* with a weight. Evidence accumulates
	into a per-player score that DECAYS over time, so isolated blips fade but a
	sustained pattern climbs. You attach actions at score thresholds. By default
	Aegis only observes and logs — you opt in to kicking by setting a threshold.
	This lets you ship it in "watch" mode, read your logs for a week to calibrate,
	and only then arm a response.

	Nothing here is a ban system. Reporting and banning are different decisions
	with different false-positive costs; this module hands you the signal and the
	hooks, and leaves the irreversible call to you.
]]

local Log = require(script.Parent.Log)

local Detections = {}
Detections.__index = Detections

export type Severity = "info" | "low" | "medium" | "high" | "critical"

-- A player-like: anything with a UserId and a Kick method. Real Player works;
-- tests pass a stub. Kept structural so this module is unit-testable.
export type PlayerLike = {
	UserId: number,
	Name: string,
	Kick: (self: any, message: string?) -> (),
}

export type PlayerState = {
	score: number,
	lastUpdate: number,
	counts: { [string]: number }, -- per-kind tally, for triage
}

export type Action = {
	atScore: number,
	label: string,
	run: (player: PlayerLike, state: PlayerState) -> (),
}

export type Options = {
	weights: { [Severity]: number }?,
	decayPerSecond: number?, -- score points shed per second (default 2)
	actions: { Action }?, -- fired when score crosses atScore upward
	clock: (() -> number)?,
	-- Called on every report, before actions. Route to your analytics here.
	onReport: ((player: PlayerLike, kind: string, severity: Severity, details: { [string]: any }) -> ())?,
}

local DEFAULT_WEIGHTS: { [Severity]: number } = {
	info = 0,
	low = 1,
	medium = 5,
	high = 20,
	critical = 100,
}

export type Detections = typeof(setmetatable(
	{} :: {
		weights: { [Severity]: number },
		decayPerSecond: number,
		actions: { Action },
		clock: () -> number,
		onReport: ((PlayerLike, string, Severity, { [string]: any }) -> ())?,
		states: { [number]: PlayerState },
		-- per-player, per-action-index latch so an action fires once per crossing
		fired: { [number]: { [number]: boolean } },
	},
	Detections
))

function Detections.new(options: Options?): Detections
	local o = options or {}
	local actions = o.actions or {}
	table.sort(actions, function(a, b)
		return a.atScore < b.atScore
	end)
	return setmetatable({
		weights = o.weights or DEFAULT_WEIGHTS,
		decayPerSecond = o.decayPerSecond or 2,
		actions = actions,
		clock = o.clock or os.clock,
		onReport = o.onReport,
		states = {},
		fired = {},
	}, Detections)
end

local function decayedScore(self: Detections, state: PlayerState, now: number): number
	local elapsed = now - state.lastUpdate
	if elapsed > 0 then
		state.score = math.max(0, state.score - elapsed * self.decayPerSecond)
		state.lastUpdate = now
	end
	return state.score
end

-- Report one piece of evidence against a player.
function Detections.report(
	self: Detections,
	player: PlayerLike,
	kind: string,
	severity: Severity,
	details: { [string]: any }?
)
	local now = self.clock()
	local id = player.UserId
	local state = self.states[id]
	if not state then
		state = { score = 0, lastUpdate = now, counts = {} }
		self.states[id] = state
		self.fired[id] = {}
	end

	decayedScore(self, state, now)
	local weight = self.weights[severity] or 0
	state.score += weight
	state.counts[kind] = (state.counts[kind] or 0) + 1

	local d = details or {}
	Log.warn("detection", {
		user = player.Name,
		userId = id,
		kind = kind,
		severity = severity,
		weight = weight,
		score = string.format("%.1f", state.score),
	})
	if self.onReport then
		self.onReport(player, kind, severity, d)
	end

	-- Fire each threshold action at most once per upward crossing. The latch
	-- clears in decayedScore()-driven reads via resetLatches below.
	local fired = self.fired[id]
	for index, action in self.actions do
		if state.score >= action.atScore and not fired[index] then
			fired[index] = true
			Log.critical("action", { user = player.Name, userId = id, action = action.label, atScore = action.atScore })
			action.run(player, state)
		end
	end
end

-- Call periodically (e.g. once a second) to let scores decay and re-arm actions
-- that the player has dropped back below. Without this, a latched action never
-- re-fires and scores only move on new reports.
function Detections.tick(self: Detections)
	local now = self.clock()
	for id, state in self.states do
		local score = decayedScore(self, state, now)
		local fired = self.fired[id]
		if fired then
			for index, action in self.actions do
				-- Hysteresis: only re-arm once the player is well clear (half the
				-- threshold) so a player hovering at the line does not thrash.
				if fired[index] and score < action.atScore * 0.5 then
					fired[index] = false
				end
			end
		end
	end
end

function Detections.scoreOf(self: Detections, player: PlayerLike): number
	local state = self.states[player.UserId]
	if not state then
		return 0
	end
	return decayedScore(self, state, self.clock())
end

function Detections.stateOf(self: Detections, player: PlayerLike): PlayerState?
	return self.states[player.UserId]
end

function Detections.forget(self: Detections, player: PlayerLike)
	self.states[player.UserId] = nil
	self.fired[player.UserId] = nil
end

-- A ready-made action: kick with a generic message. Generic on purpose — never
-- tell an exploiter which detector fired; that is free tuning information.
function Detections.kickAction(atScore: number, message: string?): Action
	return {
		atScore = atScore,
		label = "kick",
		run = function(player)
			player:Kick(message or "Disconnected due to unexpected activity.")
		end,
	}
end

return Detections
